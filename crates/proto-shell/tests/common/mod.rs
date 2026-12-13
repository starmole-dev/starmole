//! Output that is taken slowly, for the session tests.

use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use tokio::io::AsyncWrite;
use tokio::time::{Instant, Sleep};

/// Takes output at `rate` bytes a second after a `pause`, as a busy program or a slow link
/// would. Counts it.
pub struct Slow {
    pub taken: usize,
    rate: f64,
    /// When the next bytes are due.
    due: Instant,
    sleep: Pin<Box<Sleep>>,
}

impl Slow {
    pub fn new(pause: Duration, rate: f64) -> Self {
        let due = Instant::now() + pause;
        Self {
            taken: 0,
            rate,
            due,
            sleep: Box::pin(tokio::time::sleep_until(due)),
        }
    }
}

impl AsyncWrite for Slow {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // Timers are only good to a millisecond, and over many small writes that adds up.
        if self.due > Instant::now() + Duration::from_millis(5) {
            let due = self.due;
            self.sleep.as_mut().reset(due);
            ready!(self.sleep.as_mut().poll(cx));
        }
        self.taken += buf.len();
        let wait = Duration::from_secs_f64(buf.len() as f64 / self.rate);
        self.due = self.due.max(Instant::now()) + wait;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
