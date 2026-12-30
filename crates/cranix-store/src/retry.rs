//! How often and when a failed transfer is tried again, as in Nix: the
//! `filetransfer-retry-*` settings, the parameters of the same meaning in a
//! binary cache's URL and the `Retry-After` header.

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher};
use std::sync::RwLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Result;
use crate::binary_cache::redact_url;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retry {
    /// `filetransfer-retry-attempts`: how many times a transfer is tried in
    /// all.
    pub attempts: u32,
    /// `filetransfer-retry-delay`: the first delay in milliseconds; it
    /// doubles with each further one.
    pub delay: u32,
    /// `filetransfer-retry-delay-rate-limited`: the first delay after a
    /// response with status 429 or 503.
    pub delay_rate_limited: u32,
    /// `filetransfer-retry-max-delay`: what the doubling ends at.
    pub max_delay: u32,
    /// `filetransfer-retry-jitter`: whether a delay is chosen at random
    /// between 0 and the computed one.
    pub jitter: bool,
}

/// Nix's defaults.
const DEFAULT: Retry = Retry {
    attempts: 5,
    delay: 100,
    delay_rate_limited: 5000,
    max_delay: 60000,
    jitter: true,
};

impl Default for Retry {
    fn default() -> Self {
        DEFAULT
    }
}

static CONFIGURED: RwLock<Retry> = RwLock::new(DEFAULT);

/// A try of a transfer that did not succeed.
#[derive(Clone, Debug, Default)]
pub struct Failure {
    /// The status of the response, 0 without one.
    pub status: u16,
    /// curl's exit code.
    pub exit: i32,
    /// What curl says about the failure.
    pub error: String,
    /// The value of the `Retry-After` header.
    pub retry_after: Option<String>,
    /// The body of the response, where S3 explains an error.
    pub body: Vec<u8>,
}

/// Errors S3 reports with a status that says little about whether trying
/// again helps.
const S3_TRANSIENT: &[&str] = &[
    "IncompleteBody",
    "InternalError",
    "InternalFailure",
    "InternalServerError",
    "RequestExpired",
    "RequestTimeout",
    "RequestTimeTooSkewed",
    "RequestThrottled",
    "SlowDown",
    "ServiceUnavailable",
    "Throttling",
    "ThrottledException",
];

/// The code in S3's `<Error><Code>…</Code>…</Error>`.
fn s3_error_code(body: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(body).ok()?;
    let error = &s[s.find("<Error>")?..];
    let code = &error[error.find("<Code>")? + "<Code>".len()..];
    Some(&code[..code.find("</Code>")?])
}

impl Failure {
    /// Whether the response has a status that another try may change.
    pub(crate) fn is_transient_status(&self) -> bool {
        self.status != 0 && self.exit == 0 && self.is_transient() && self.status >= 400
    }

    /// Whether another try may succeed.
    pub fn is_transient(&self) -> bool {
        if matches!(self.status, 400 | 403 | 500 | 503)
            && s3_error_code(&self.body).is_some_and(|c| S3_TRANSIENT.contains(&c))
        {
            return true;
        }
        match self.status {
            408 | 429 => true,
            400..=499 | 501 | 505 | 511 => false,
            500..=599 => true,
            // The connection failed or broke, except for errors that every
            // try would end with, such as a malformed URL.
            _ => !matches!(
                self.exit,
                1 | 2 | 3 | 4 | 9 | 23 | 37 | 41 | 42 | 43 | 45 | 47 | 48 | 61 | 77
            ),
        }
    }

    pub(crate) fn message(&self, verb: &str, url: &str) -> String {
        let shown = redact_url(url);
        // curl may quote the URL in its own message.
        let error = self.error.trim().replace(url, &shown);
        let error = error.strip_prefix("curl: ").unwrap_or(&error);
        match (self.status, self.exit) {
            (0, _) => format!("unable to {verb} '{shown}': {error}"),
            // 22 is how `--fail` reports the status.
            (s, 0 | 22) => format!("unable to {verb} '{shown}': HTTP error {s}"),
            (s, _) => {
                format!("unable to {verb} '{shown}': HTTP error {s} (curl error: {error})")
            }
        }
    }
}

impl Retry {
    /// What the settings of this process say.
    pub fn configured() -> Retry {
        *CONFIGURED.read().unwrap()
    }

    /// Sets what [`Retry::configured`] returns.
    pub fn configure(self) {
        *CONFIGURED.write().unwrap() = self;
    }

    /// Applies the `retry-*` parameters of a binary cache's URL.
    pub fn with_params(mut self, params: &BTreeMap<String, String>) -> Result<Retry> {
        for (name, to) in [
            ("retry-attempts", &mut self.attempts),
            ("retry-delay", &mut self.delay),
            ("retry-delay-rate-limited", &mut self.delay_rate_limited),
            ("retry-max-delay", &mut self.max_delay),
        ] {
            if let Some(v) = params.get(name) {
                *to = crate::settings::parse_int(name, v)?;
            }
        }
        Ok(self)
    }

    /// The delay in milliseconds before the try after the `attempt`th,
    /// where `random` chooses a number up to its argument.
    fn delay_after(
        &self,
        attempt: u32,
        status: u16,
        retry_after: Option<u32>,
        random: impl Fn(u32) -> u32,
    ) -> u32 {
        let base = match status {
            429 | 503 => self.delay_rate_limited,
            _ => self.delay,
        };
        let shift = attempt.saturating_sub(1).min(31);
        let backoff = (u64::from(base) << shift).min(self.max_delay.into()) as u32;
        // The server's wish is a minimum, which the maximum does not lower.
        let floor = retry_after.unwrap_or(0);
        match self.jitter {
            true => floor.saturating_add(random(backoff)),
            false => floor.max(backoff),
        }
    }

    /// Runs `f`, which transfers `url`, until it succeeds or trying again is
    /// hopeless. `verb` is `download` or `upload`.
    pub fn run<T>(
        &self,
        verb: &str,
        url: &str,
        f: impl FnMut() -> Result<std::result::Result<T, Failure>>,
    ) -> Result<T> {
        self.run_unless(crate::interrupt::check, verb, url, f)
    }

    /// [`Retry::run`] that waits between two tries only while `check`, which
    /// is asked again and again, returns no error.
    pub(crate) fn run_unless<T>(
        &self,
        check: impl Fn() -> Result<()>,
        verb: &str,
        url: &str,
        mut f: impl FnMut() -> Result<std::result::Result<T, Failure>>,
    ) -> Result<T> {
        let mut attempt = 1;
        loop {
            check()?;
            let result = f()?;
            check()?;
            let failure = match result {
                Ok(v) => return Ok(v),
                Err(e) => e,
            };
            let msg = failure.message(verb, url);
            if attempt >= self.attempts || !failure.is_transient() {
                return Err(msg);
            }
            let after = failure
                .retry_after
                .as_deref()
                .and_then(|v| parse_retry_after(v, unix_now()));
            let ms = self.delay_after(attempt, failure.status, after, random_up_to);
            crate::note!(
                "warning: {msg}; retrying in {ms} ms (attempt {attempt}/{})",
                self.attempts
            );
            let mut left = Duration::from_millis(ms.into());
            while !left.is_zero() {
                check()?;
                let nap = left.min(Duration::from_millis(100));
                std::thread::sleep(nap);
                left -= nap;
            }
            attempt += 1;
        }
    }
}

fn random_up_to(max: u32) -> u32 {
    // Each `RandomState` is seeded differently.
    let n = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    (n % (u64::from(max) + 1)) as u32
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The milliseconds a `Retry-After` header asks for: a number of seconds or
/// a date.
fn parse_retry_after(v: &str, now: u64) -> Option<u32> {
    let v = v.trim();
    let secs = match v.parse::<u32>() {
        Ok(s) => s.into(),
        Err(_) => parse_http_date(v)?.saturating_sub(now),
    };
    Some(u32::try_from(secs.saturating_mul(1000)).unwrap_or(u32::MAX))
}

/// Parses the dates HTTP allows: `Sun, 06 Nov 1994 08:49:37 GMT` and the
/// older `Sunday, 06-Nov-94 08:49:37 GMT` and `Sun Nov  6 08:49:37 1994`,
/// each with or without the day of the week.
fn parse_http_date(v: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (mut day, mut month, mut year, mut time) = (None, None, None, None);
    let v = v.trim();
    let v = ["GMT", "UTC", "+0000", "-0000"]
        .iter()
        .find_map(|z| v.strip_suffix(z))
        .unwrap_or(v);
    for t in v.split([' ', ',', '-']).filter(|t| !t.is_empty()) {
        if let Some(m) = MONTHS.iter().position(|m| t.eq_ignore_ascii_case(m)) {
            month = Some(m as u64 + 1);
        } else if t.contains(':') {
            let mut p = t.split(':').map(|n| n.parse::<u64>().ok());
            time = Some((p.next()??, p.next()??, p.next()??));
        } else if let Ok(n) = t.parse::<u64>() {
            match (day, t.len()) {
                (None, 1 | 2) => day = Some(n),
                (_, 4) => year = Some(n),
                (_, 2) => year = Some(if n < 70 { 2000 + n } else { 1900 + n }),
                _ => return None,
            }
        } else if day.is_some() || !t.chars().all(|c| c.is_ascii_alphabetic()) {
            return None;
        }
    }
    let (day, month, year, (h, m, s)) = (day?, month?, year?, time?);
    if !(1970..=9999).contains(&year) || !(1..=31).contains(&day) || h > 23 || m > 59 || s > 60 {
        return None;
    }
    // Days since 1970, counting years from March so that a leap day is the
    // last day of its year.
    let (y, mp) = match month {
        1 | 2 => (year - 1, month + 9),
        _ => (year, month - 3),
    };
    let days = y * 365 + y / 4 - y / 100 + y / 400 + (mp * 153 + 2) / 5 + day - 1;
    Some((days - 719_468) * 86400 + h * 3600 + m * 60 + s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXED: Retry = Retry {
        attempts: 5,
        delay: 50,
        delay_rate_limited: 200,
        max_delay: 300,
        jitter: false,
    };

    /// The delays Nix 2.35.6 prints with these settings.
    #[test]
    fn delays_double_up_to_the_maximum() {
        let delays = |status, after| -> Vec<u32> {
            (1..=4)
                .map(|a| FIXED.delay_after(a, status, after, |_| unreachable!()))
                .collect()
        };
        assert_eq!(delays(500, None), [50, 100, 200, 300]);
        assert_eq!(delays(0, None), [50, 100, 200, 300]);
        assert_eq!(delays(503, None), [200, 300, 300, 300]);
        assert_eq!(delays(429, Some(1000)), [1000; 4]);
        assert_eq!(FIXED.delay_after(u32::MAX, 500, None, |_| 0), 300);
    }

    #[test]
    fn jitter_adds_to_what_the_server_asks_for() {
        let r = Retry {
            jitter: true,
            ..FIXED
        };
        assert_eq!(r.delay_after(2, 500, None, |max| max), 100);
        assert_eq!(r.delay_after(2, 500, None, |_| 0), 0);
        assert_eq!(r.delay_after(2, 500, Some(1000), |max| max), 1100);
        assert_eq!(r.delay_after(2, 500, Some(u32::MAX), |max| max), u32::MAX);
        assert!((0..100).all(|_| random_up_to(3) <= 3));
        assert_eq!(random_up_to(0), 0);
    }

    #[test]
    fn a_wait_ends_when_it_is_cancelled() {
        let started = std::time::Instant::now();
        let slow = Retry {
            delay: 60_000,
            max_delay: 60_000,
            ..FIXED
        };
        let r: Result<()> = slow.run_unless(
            || match started.elapsed().as_millis() < 250 {
                true => Ok(()),
                false => Err("cancelled".into()),
            },
            "download",
            "https://h.example/x",
            || Ok(Err(Failure::default())),
        );
        assert_eq!(r, Err("cancelled".to_string()));
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn retry_after_is_seconds_or_a_date() {
        assert_eq!(parse_retry_after("2", 0), Some(2000));
        assert_eq!(parse_retry_after("4294967295", 0), Some(u32::MAX));
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        assert_eq!(parse_http_date(date), Some(784_111_777));
        assert_eq!(parse_retry_after(date, 784_111_770), Some(7000));
        assert_eq!(parse_retry_after(date, 784_111_780), Some(0));
        for same in [
            "Sunday, 06-Nov-94 08:49:37 GMT",
            "Sun Nov  6 08:49:37 1994",
            "Sun, 06 Nov 1994 08:49:37 +0000",
            "06 Nov 1994 08:49:37 GMT",
        ] {
            assert_eq!(parse_http_date(same), Some(784_111_777), "{same}");
        }
        assert_eq!(
            parse_http_date("Thu, 29 Feb 2024 00:00:00 GMT"),
            Some(1_709_164_800)
        );
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        for bad in [
            "",
            "soon",
            "-1",
            "Sun, 06 Nov",
            "Sun, 06 Nov 1994 25:00:00 GMT",
        ] {
            assert_eq!(parse_retry_after(bad, 0), None, "{bad}");
        }
    }

    #[test]
    fn only_some_failures_are_transient() {
        let http = |status, body: &str| {
            Failure {
                status,
                body: body.into(),
                ..Default::default()
            }
            .is_transient()
        };
        assert!([408, 429, 500, 502, 503, 504].iter().all(|s| http(*s, "")));
        assert!(
            ![400, 401, 403, 404, 407, 410, 501, 505, 511]
                .iter()
                .any(|s| http(*s, ""))
        );
        let slow = "<?xml version=\"1.0\"?><Error><Code>RequestTimeout</Code></Error>";
        assert!(http(400, slow) && !http(404, slow));
        assert!(!http(403, "<Error><Code>AccessDenied</Code></Error>"));
        let curl = |exit| {
            Failure {
                exit,
                ..Default::default()
            }
            .is_transient()
        };
        // A refused connection, against a malformed URL.
        assert!(curl(7) && !curl(3));
    }
}
