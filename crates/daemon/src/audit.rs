//! The connection log: [`starmole_core::audit`] events, one JSON object per line, in
//! `connections.log` in the config directory. When the file passes [`MAX_SIZE`] it moves to
//! `connections.log.1`, replacing the one before, so the log keeps between one and two
//! files' worth.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use starmole_core::audit::TARGET;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::Context as LayerContext;

/// The log's file name in the config directory.
pub const FILE: &str = "connections.log";
/// Size at which the log moves aside and starts over.
pub const MAX_SIZE: u64 = 1 << 20;

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Unix time.
    pub time: u64,
    pub event: String,
    /// The peer's full node id, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<String>,
    /// Everything else the event carried, such as `user`, `command` or `target`.
    #[serde(flatten)]
    pub fields: BTreeMap<String, String>,
}

impl Entry {
    /// One line of the log, without the newline.
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("entries always serialize")
    }

    pub fn from_json(text: &str) -> Result<Self> {
        Ok(serde_json::from_str(text)?)
    }
}

/// A tracing layer that appends connection log events to the log, ignoring all others.
pub struct Recorder {
    log: Mutex<Writer>,
}

impl Recorder {
    /// Records into `dir`'s log. The file is opened on the first event.
    pub fn new(dir: &Path) -> Self {
        Self {
            log: Mutex::new(Writer {
                path: dir.join(FILE),
                file: None,
            }),
        }
    }

    /// Only connection log events, whatever the daemon's log level.
    pub fn layer<S: Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>>(
        self,
    ) -> impl Layer<S> {
        self.with_filter(tracing_subscriber::filter::filter_fn(|meta| {
            meta.target() == TARGET
        }))
    }
}

impl<S: Subscriber> Layer<S> for Recorder {
    fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
        let mut visitor = Fields::default();
        event.record(&mut visitor);
        let entry = Entry {
            time: starmole_core::cert::now(),
            event: visitor.event.unwrap_or_default(),
            peer: visitor.peer,
            fields: visitor.fields,
        };
        let mut log = self.log.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(e) = log.append(&entry) {
            // Not an audit event, so this doesn't come back here.
            tracing::warn!("writing the connection log: {e:#}");
        }
    }
}

struct Writer {
    path: PathBuf,
    file: Option<File>,
}

impl Writer {
    fn append(&mut self, entry: &Entry) -> Result<()> {
        let mut line = entry.to_json();
        line.push('\n');
        let full = fs::metadata(&self.path)
            .map(|m| m.len() + line.len() as u64 > MAX_SIZE)
            .unwrap_or(false);
        if full {
            self.file = None;
            fs::rename(&self.path, older(&self.path))
                .with_context(|| format!("moving {} aside", self.path.display()))?;
        }
        let file = match &mut self.file {
            Some(file) => file,
            None => self.file.insert(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(&self.path)
                    .with_context(|| format!("opening {}", self.path.display()))?,
            ),
        };
        file.write_all(line.as_bytes())?;
        Ok(())
    }
}

/// Collects an event's fields: `event` and `peer` by name, the rest as text. The message
/// is left out, since `event` says the same.
#[derive(Default)]
struct Fields {
    event: Option<String>,
    peer: Option<String>,
    fields: BTreeMap<String, String>,
}

impl Fields {
    fn put(&mut self, field: &Field, value: String) {
        match field.name() {
            "message" => {}
            "event" => self.event = Some(value),
            "peer" => self.peer = Some(value),
            name => {
                self.fields.insert(name.to_string(), value);
            }
        }
    }
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.put(field, value.to_string());
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.put(field, format!("{value:?}"));
    }
}

fn older(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".1");
    PathBuf::from(name)
}

/// The last `limit` entries of `dir`'s log, oldest first. Lines that don't parse are
/// skipped.
pub fn read(dir: &Path, limit: usize) -> Result<Vec<Entry>> {
    let path = dir.join(FILE);
    let mut entries = Vec::new();
    for path in [older(&path), path] {
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        for line in BufReader::new(file).lines() {
            if let Ok(entry) = Entry::from_json(&line?) {
                entries.push(entry);
            }
        }
    }
    let skip = entries.len().saturating_sub(limit);
    entries.drain(..skip);
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;

    fn with_recorder(dir: &Path, f: impl FnOnce()) {
        let subscriber = tracing_subscriber::registry().with(Recorder::new(dir).layer());
        tracing::subscriber::with_default(subscriber, f);
    }

    #[test]
    fn records_only_audit_events_with_their_fields() {
        let dir = tempfile::tempdir().unwrap();
        with_recorder(dir.path(), || {
            tracing::info!("not for the log");
            tracing::info!(
                target: TARGET,
                event = "shell.start",
                peer = "abc",
                user = "alice",
                code = 3,
                "shell session started"
            );
        });
        let entries = read(dir.path(), 10).unwrap();
        assert_eq!(entries.len(), 1, "{entries:?}");
        let entry = &entries[0];
        assert_eq!(entry.event, "shell.start");
        assert_eq!(entry.peer.as_deref(), Some("abc"));
        assert_eq!(entry.fields["user"], "alice");
        assert_eq!(entry.fields["code"], "3");
        assert!(!entry.fields.contains_key("message"));
    }

    #[test]
    fn records_audit_events_whatever_the_log_level() {
        let dir = tempfile::tempdir().unwrap();
        let subscriber = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::sink)
                    .with_filter(tracing_subscriber::filter::LevelFilter::ERROR),
            )
            .with(Recorder::new(dir.path()).layer());
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: TARGET, event = "rejected", peer = "abc");
        });
        assert_eq!(read(dir.path(), 10).unwrap().len(), 1);
    }

    #[test]
    fn moves_a_full_log_aside_and_reads_both() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let filler = Entry {
            time: 1,
            event: "old".into(),
            peer: None,
            fields: BTreeMap::new(),
        };
        let mut text = filler.to_json();
        text.push('\n');
        let lines = (MAX_SIZE as usize / text.len()) + 1;
        fs::write(&path, text.repeat(lines)).unwrap();

        with_recorder(dir.path(), || {
            tracing::info!(target: TARGET, event = "new");
        });
        assert!(older(&path).exists());
        let entries = read(dir.path(), usize::MAX).unwrap();
        assert_eq!(entries.len(), lines + 1);
        assert_eq!(entries.last().unwrap().event, "new");
        assert_eq!(read(dir.path(), 2).unwrap().len(), 2);
    }

    #[test]
    fn reading_a_missing_log_gives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read(dir.path(), 10).unwrap().is_empty());
    }
}
