//! When to stop passing on output after the command it came from has exited. What it wrote
//! before then always goes out, however slowly the client takes it. Something it left running
//! can hold its stdout or terminal open, and shouldn't keep the session going.

use std::time::Duration;

use tokio::time::Instant;

#[derive(Debug)]
pub struct Drain {
    /// How long to wait for more output, in all. Time spent sending doesn't count.
    patience: Duration,
    /// Bytes to pass on at most, more than the command can have left behind.
    left: usize,
    deadline: Option<Instant>,
}

impl Drain {
    pub fn new(patience: Duration, left: usize) -> Self {
        Self {
            patience,
            left,
            deadline: None,
        }
    }

    /// The command has exited.
    pub fn start(&mut self) {
        self.deadline = Some(Instant::now() + self.patience);
    }

    /// Notes `bytes` of output that began going out at `since` and now have.
    pub fn sent(&mut self, bytes: usize, since: Instant) {
        if let Some(deadline) = &mut self.deadline {
            *deadline += since.elapsed();
            self.left = self.left.saturating_sub(bytes);
        }
    }

    /// Waits until it's time to stop. While [`Self::open`], only poll it when no output is
    /// ready, so that what's ready goes first.
    pub async fn done(&self) {
        match self.deadline {
            Some(_) if !self.open() => {}
            Some(deadline) => tokio::time::sleep_until(deadline).await,
            None => std::future::pending().await,
        }
    }

    /// Whether more output may go out.
    pub fn open(&self) -> bool {
        self.left > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PATIENCE: Duration = Duration::from_secs(2);

    /// How long until `drain` is done, if within a minute.
    async fn wait(drain: &Drain) -> Option<Duration> {
        let started = Instant::now();
        tokio::time::timeout(Duration::from_secs(60), drain.done())
            .await
            .ok()
            .map(|()| started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_client_doesnt_use_up_the_time() {
        let mut drain = Drain::new(PATIENCE, 100);
        let since = Instant::now();
        tokio::time::sleep(Duration::from_secs(5)).await;
        drain.sent(1_000, since);
        assert_eq!(wait(&drain).await, None, "the command still runs");
        assert!(drain.open());

        drain.start();
        let since = Instant::now();
        tokio::time::sleep(Duration::from_secs(30)).await;
        drain.sent(99, since);
        assert!(drain.open());
        assert_eq!(wait(&drain).await.unwrap().as_secs(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn output_without_end_is_cut_off() {
        let mut drain = Drain::new(PATIENCE, 100);
        drain.start();
        drain.sent(100, Instant::now());
        assert!(!drain.open());
        assert_eq!(wait(&drain).await, Some(Duration::ZERO));
    }
}
