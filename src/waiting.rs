use std::future::Future;
use std::time::{Duration, Instant};

use crate::error::{invalid, LastRead, Rail0Error, Result};
use crate::http::is_network;

/// How long `wait_until_settled` waits, and how often it reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitOptions {
    /// Default: 300 s.
    pub timeout: Duration,
    /// The pause between two reads, more than zero. Default: 3 s.
    pub interval: Duration,
}

impl Default for WaitOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(300),
            interval: Duration::from_secs(3),
        }
    }
}

/// Left to the read made at the deadline, which would have no time.
const LAST_READ: Duration = Duration::from_secs(1);

/// Reads at once, then every `interval`, until `settled` or the deadline.
///
/// `read` takes the time it may last. A read lost to the network, a 429 or a 5xx says nothing about
/// the operation, so the wait goes on: anything else is returned. A Retry-After longer than the
/// interval is honored, and nothing is read before it even when it ends after the deadline.
pub(crate) async fn wait_until<T, F>(
    kind: &'static str,
    id: &str,
    options: &WaitOptions,
    read: impl Fn(Duration) -> F,
    settled: impl Fn(&T) -> bool,
    keep: impl Fn(T) -> LastRead,
) -> Result<T>
where
    F: Future<Output = Result<T>>,
{
    let WaitOptions { timeout, interval } = *options;
    if interval.is_zero() {
        return invalid("interval must be more than zero");
    }
    let start = Instant::now();
    let left = || timeout.saturating_sub(start.elapsed());
    let mut last = None;
    loop {
        let mut delay = interval;
        let failure = match read(left().max(LAST_READ)).await {
            Ok(record) if settled(&record) => return Ok(record),
            Ok(record) => {
                last = Some(record);
                None
            }
            Err(err) => {
                match &err {
                    Rail0Error::Api(api) if api.status == 429 || api.status >= 500 => {
                        delay = interval.max(api.retry_after.unwrap_or_default());
                    }
                    err if is_network(err) => {}
                    _ => return Err(err),
                }
                Some(err)
            }
        };
        let left = left();
        tokio::time::sleep(delay.min(left)).await;
        if left.is_zero() || (delay > left && delay > interval) {
            return Err(Rail0Error::WaitTimeout {
                kind,
                id: id.to_owned(),
                timeout,
                last: last.map(|record| Box::new(keep(record))),
                source: failure.map(Box::new),
            });
        }
    }
}
