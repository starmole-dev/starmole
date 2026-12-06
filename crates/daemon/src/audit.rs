//! The connection log: [`starmole_core::audit`] events, one JSON object per line, in
//! `connections.log` in the config directory. When the file passes [`MAX_SIZE`] it moves to
//! `connections.log.1`, replacing the one before, so the log keeps between one and two
//! files' worth.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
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
pub const MAX_SIZE: u64 = 8 << 20;
/// Longest value kept for one field, in bytes. Peers choose much of what's logged, like the
/// name of a service they ask for, and long values would push the real history out.
const MAX_FIELD: usize = 512;
/// Refusals logged per minute for one peer and for all of them. More than that is counted
/// and summed up in one `log.suppressed` line, so being turned away a lot, which costs a
/// stranger nothing, can't push the history out either.
const REFUSALS_PER_PEER: u32 = 10;
const REFUSALS: u32 = 60;
const WINDOW: u64 = 60;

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
                refusals: Refusals::default(),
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
        if let Err(e) = log.record(entry) {
            // Not an audit event, so this doesn't come back here.
            tracing::warn!("writing the connection log: {e:#}");
        }
    }
}

struct Writer {
    path: PathBuf,
    file: Option<File>,
    refusals: Refusals,
}

/// Refusals seen in the current window.
#[derive(Default)]
struct Refusals {
    /// Unix time the window started.
    since: u64,
    by_peer: HashMap<String, u32>,
    total: u32,
    suppressed: u32,
}

/// Whether `event` is this node turning someone away, which anyone can cause at will.
fn is_refusal(event: &str) -> bool {
    event.ends_with(".denied")
        || event.ends_with(".refused")
        || matches!(event, "rejected" | "session.limit" | "tun.route_refused")
}

impl Writer {
    /// Appends `entry`, unless it's a refusal over the limits.
    fn record(&mut self, entry: Entry) -> Result<()> {
        if entry.time >= self.refusals.since.saturating_add(WINDOW) {
            let suppressed = std::mem::take(&mut self.refusals).suppressed;
            self.refusals.since = entry.time;
            if suppressed > 0 {
                self.append(&Entry {
                    time: entry.time,
                    event: "log.suppressed".into(),
                    peer: None,
                    fields: [("refusals".to_string(), suppressed.to_string())].into(),
                })?;
            }
        }
        if is_refusal(&entry.event) {
            let refusals = &mut self.refusals;
            let from_peer = refusals
                .by_peer
                .entry(entry.peer.clone().unwrap_or_default())
                .or_default();
            if *from_peer >= REFUSALS_PER_PEER || refusals.total >= REFUSALS {
                refusals.suppressed += 1;
                return Ok(());
            }
            *from_peer += 1;
            refusals.total += 1;
        }
        self.append(&entry)
    }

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
    fn put(&mut self, field: &Field, mut value: String) {
        if value.len() > MAX_FIELD {
            value.truncate(value.floor_char_boundary(MAX_FIELD));
            value.push('…');
        }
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
    Ok(Tail::start(dir, limit)?.0)
}

/// Follows the log as it grows, for `starmole log --follow`.
pub struct Tail {
    path: PathBuf,
    /// Where the next read starts in the file `inode` names.
    offset: u64,
    inode: Option<u64>,
}

impl Tail {
    /// The last `limit` entries, oldest first, and a tail that picks up after them.
    pub fn start(dir: &Path, limit: usize) -> Result<(Vec<Entry>, Self)> {
        let path = dir.join(FILE);
        let mut entries = match open(&older(&path))? {
            Some(file) => read_lines(file, 0)?.0,
            None => Vec::new(),
        };
        let mut tail = Self {
            path,
            offset: 0,
            inode: None,
        };
        entries.extend(tail.read_new()?);
        let skip = entries.len().saturating_sub(limit);
        entries.drain(..skip);
        Ok((entries, tail))
    }

    /// Entries written since the last call. If the log moved aside in between, the rest of
    /// the old file comes first.
    pub fn read_new(&mut self) -> Result<Vec<Entry>> {
        let Some(file) = open(&self.path)? else {
            return Ok(Vec::new());
        };
        let inode = file.metadata()?.ino();
        let mut entries = Vec::new();
        if self.inode.is_some_and(|known| known != inode) {
            if let Some(old) = open(&older(&self.path))?
                && self.inode == Some(old.metadata()?.ino())
            {
                entries = read_lines(old, self.offset)?.0;
            }
            self.offset = 0;
        }
        self.inode = Some(inode);
        let (more, end) = read_lines(file, self.offset)?;
        entries.extend(more);
        self.offset = end;
        Ok(entries)
    }
}

fn open(path: &Path) -> Result<Option<File>> {
    match File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// The entries in `file` from `offset` on, and the offset after the last whole line. A line
/// still being written is left for the next read.
fn read_lines(file: File, offset: u64) -> Result<(Vec<Entry>, u64)> {
    let mut reader = BufReader::new(file);
    reader.seek(SeekFrom::Start(offset))?;
    let mut entries = Vec::new();
    let mut end = offset;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 || !line.ends_with('\n') {
            return Ok((entries, end));
        }
        end += n as u64;
        if let Ok(entry) = Entry::from_json(&line) {
            entries.push(entry);
        }
    }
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
    fn long_values_are_cut_and_a_flood_of_refusals_is_summed_up() {
        let dir = tempfile::tempdir().unwrap();
        let mut writer = Writer {
            path: dir.path().join(FILE),
            file: None,
            refusals: Refusals::default(),
        };
        let entry = |time, event: &str, peer: &str| Entry {
            time,
            event: event.into(),
            peer: Some(peer.into()),
            fields: BTreeMap::new(),
        };
        for _ in 0..REFUSALS_PER_PEER + 5 {
            writer.record(entry(100, "exchange.refused", "a")).unwrap();
        }
        // Another peer still gets through, and so does anything that isn't a refusal.
        writer.record(entry(100, "shell.denied", "b")).unwrap();
        writer.record(entry(100, "shell.start", "a")).unwrap();
        writer
            .record(entry(100 + WINDOW, "shell.end", "a"))
            .unwrap();
        let events: Vec<_> = read(dir.path(), usize::MAX)
            .unwrap()
            .into_iter()
            .map(|entry| entry.event)
            .collect();
        let refused = events.iter().filter(|e| *e == "exchange.refused").count();
        assert_eq!(refused, REFUSALS_PER_PEER as usize);
        assert_eq!(
            events[refused..],
            ["shell.denied", "shell.start", "log.suppressed", "shell.end"]
        );

        with_recorder(dir.path(), || {
            let long = "é".repeat(MAX_FIELD);
            tracing::info!(target: TARGET, event = "service.open", service = long);
        });
        let last = read(dir.path(), 1).unwrap().remove(0);
        assert_eq!(last.fields["service"].len(), MAX_FIELD + '…'.len_utf8());
    }

    #[test]
    fn reading_a_missing_log_gives_nothing() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read(dir.path(), 10).unwrap().is_empty());
    }

    fn line(event: &str) -> String {
        let entry = Entry {
            time: 1,
            event: event.into(),
            peer: None,
            fields: BTreeMap::new(),
        };
        entry.to_json() + "\n"
    }

    fn append(path: &Path, text: &str) {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
    }

    fn events(entries: Vec<Entry>) -> Vec<String> {
        entries.into_iter().map(|e| e.event).collect()
    }

    #[test]
    fn a_tail_gives_each_new_entry_once() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        append(&path, &(line("a") + &line("b") + &line("c")));
        let (entries, mut tail) = Tail::start(dir.path(), 2).unwrap();
        assert_eq!(events(entries), ["b", "c"]);
        assert!(tail.read_new().unwrap().is_empty());

        append(&path, &line("d"));
        assert_eq!(events(tail.read_new().unwrap()), ["d"]);
        assert!(tail.read_new().unwrap().is_empty());
    }

    #[test]
    fn a_tail_waits_for_a_line_to_be_finished() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        let (_, mut tail) = Tail::start(dir.path(), 10).unwrap();
        let whole = line("a");
        let (first, rest) = whole.split_at(5);
        append(&path, first);
        assert!(tail.read_new().unwrap().is_empty());
        append(&path, rest);
        assert_eq!(events(tail.read_new().unwrap()), ["a"]);
    }

    #[test]
    fn a_tail_finishes_a_log_moved_aside_before_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE);
        append(&path, &line("a"));
        let (_, mut tail) = Tail::start(dir.path(), 10).unwrap();
        append(&path, &line("b"));
        fs::rename(&path, older(&path)).unwrap();
        // Moved aside, the new file not made yet.
        assert!(tail.read_new().unwrap().is_empty());
        append(&path, &line("c"));
        assert_eq!(events(tail.read_new().unwrap()), ["b", "c"]);
        append(&path, &line("d"));
        assert_eq!(events(tail.read_new().unwrap()), ["d"]);
    }
}
