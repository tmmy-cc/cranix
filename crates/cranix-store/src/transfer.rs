//! The settings of every transfer that `curl` makes.

use std::path::Path;
use std::process::Command;
use std::sync::{OnceLock, RwLock};

use crate::Result;
use crate::settings::Settings;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// `connect-timeout` in seconds, 0 for that of curl.
    connect_timeout: u64,
    /// `stalled-download-timeout` in seconds, 0 for none.
    stalled_timeout: u64,
    /// `download-speed` in KiB per second, 0 for no limit.
    speed: u64,
    http2: bool,
    http3: bool,
    /// `user-agent-suffix`.
    user_agent_suffix: String,
    /// `ssl-cert-file` where it is set.
    ca_file: Option<String>,
    netrc_file: String,
}

const DEFAULT: Transfer = Transfer {
    connect_timeout: 15,
    stalled_timeout: 300,
    speed: 0,
    http2: true,
    http3: false,
    user_agent_suffix: String::new(),
    ca_file: None,
    netrc_file: String::new(),
};

static CONFIGURED: RwLock<Transfer> = RwLock::new(DEFAULT);

/// Whether curl can use HTTP/3.
fn has_http3() -> bool {
    static HAS: OnceLock<bool> = OnceLock::new();
    *HAS.get_or_init(|| {
        let out = Command::new("curl").arg("--version").output();
        out.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("HTTP3"))
    })
}

impl Transfer {
    pub fn from_settings(s: &Settings) -> Result<Transfer> {
        let get = |name: &str| s.get(name).unwrap_or_default();
        let int = |name: &str| crate::settings::parse_int(name, &get(name));
        Ok(Transfer {
            connect_timeout: int("connect-timeout")?,
            stalled_timeout: int("stalled-download-timeout")?,
            speed: int("download-speed")?,
            http2: get("http2") == "true",
            http3: get("http3") == "true",
            user_agent_suffix: get("user-agent-suffix"),
            ca_file: match s.build.accepted.get("ssl-cert-file") {
                Some(f) => Some(f.clone()).filter(|f| !f.is_empty()),
                None => crate::settings::default_ca_file(),
            },
            netrc_file: s.netrc_file.clone(),
        })
    }

    /// Makes every later transfer of this process use these settings.
    pub fn configure(self) {
        *CONFIGURED.write().unwrap() = self;
    }

    fn args(&self, has_http3: impl Fn() -> bool) -> Vec<String> {
        let mut args = vec!["--user-agent".to_string(), self.user_agent()];
        let mut option = |name: &str, value: String| args.extend([name.to_string(), value]);
        if self.connect_timeout > 0 {
            option("--connect-timeout", self.connect_timeout.to_string());
        }
        if self.stalled_timeout > 0 {
            option("--speed-limit", "1".into());
            option("--speed-time", self.stalled_timeout.to_string());
        }
        if self.speed > 0 {
            option("--limit-rate", format!("{}K", self.speed));
        }
        if let Some(f) = &self.ca_file {
            option("--cacert", f.clone());
        }
        if !self.netrc_file.is_empty() && Path::new(&self.netrc_file).exists() {
            option("--netrc-file", self.netrc_file.clone());
            args.push("--netrc-optional".into());
        }
        if self.http3 && has_http3() {
            args.push("--http3".into());
        } else if !self.http2 {
            args.push("--http1.1".into());
        }
        args
    }

    /// The user agent names Nix as Nix's does.
    fn user_agent(&self) -> String {
        let agent = format!("curl/8 Nix/{}", cranix_core::NIX_VERSION);
        match self.user_agent_suffix.is_empty() {
            true => agent,
            false => format!("{agent} {}", self.user_agent_suffix),
        }
    }
}

/// curl's arguments for the settings of this process.
pub fn args() -> Vec<String> {
    CONFIGURED.read().unwrap().args(has_http3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_become_arguments() {
        let default = Transfer {
            // The environment may name one.
            ca_file: None,
            netrc_file: String::new(),
            ..Transfer::from_settings(&Settings::default()).unwrap()
        };
        assert_eq!(default, DEFAULT);
        assert!(
            !default
                .args(|| true)
                .iter()
                .any(|a| a.starts_with("--http"))
        );
        let mut s = Settings::default();
        for (name, value) in [
            ("connect-timeout", "0"),
            ("stalled-download-timeout", "7"),
            ("download-speed", "1K"),
            ("http2", "false"),
            ("user-agent-suffix", "ci"),
            ("ssl-cert-file", "/ca.pem"),
        ] {
            s.set(name, value).unwrap();
        }
        let args = Transfer::from_settings(&s).unwrap().args(|| true).join(" ");
        assert!(
            args.contains(" ci --speed-limit 1 --speed-time 7"),
            "{args}"
        );
        assert!(args.ends_with("--limit-rate 1024K --cacert /ca.pem --http1.1"));
        s.set("http3", "true").unwrap();
        let t = Transfer::from_settings(&s).unwrap();
        assert_eq!(t.args(|| true).last().unwrap(), "--http3");
        assert_eq!(t.args(|| false).last().unwrap(), "--http1.1");
    }
}
