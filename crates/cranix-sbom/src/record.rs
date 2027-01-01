//! Signed records of what a manufacturer knew and decided about a
//! vulnerability, and when. Each names the digest of the one before, so that
//! a record that was changed or taken out is noticed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use cranix_core::hash::{Hash, base64_decode};
use cranix_core::signing::{PublicKey, SignerRef};
use serde_json::{Value, json};

use crate::Result;
use crate::cra::parse_time;
use crate::dsse;
use crate::provenance::STATEMENT_TYPE;
use crate::spdx::rfc3339;

pub const PREDICATE_TYPE: &str = "https://cranix.cc/vulnerability-record/v1";
const VERSION: u64 = 1;

/// The directory of the records, in that of the releases.
pub const DIR: &str = "records";
const SUFFIX: &str = ".dsse.json";

/// The notifications of Article 14(2).
pub const NOTIFICATIONS: &[&str] = &["early-warning", "notification", "final-report"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The manufacturer became aware that it is exploited.
    Aware,
    /// Whether a notification is due, and why.
    Decided {
        notify: bool,
        by: String,
        reason: String,
    },
    /// One of [`NOTIFICATIONS`], with what the platform calls it.
    Submitted {
        notification: String,
        reference: String,
    },
    /// A fix or mitigation is available.
    FixAvailable,
}

impl Event {
    pub fn name(&self) -> &'static str {
        match self {
            Event::Aware => "aware",
            Event::Decided { .. } => "decided",
            Event::Submitted { .. } => "submitted",
            Event::FixAvailable => "fix-available",
        }
    }

    /// The event in words.
    pub fn text(&self) -> String {
        match self {
            Event::Aware => "became aware of the exploitation".into(),
            Event::Decided { notify, by, reason } => format!(
                "{by} decided that a notification is {}due: {reason}",
                if *notify { "" } else { "not " }
            ),
            Event::Submitted {
                notification,
                reference,
            } => format!("submitted the {notification} with the reference {reference}"),
            Event::FixAvailable => "a fix or mitigation is available".into(),
        }
    }
}

/// A file or a release by its SHA-256 digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Named {
    pub name: String,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub number: u64,
    pub vulnerability: String,
    pub event: Event,
    /// When it happened, and when it was recorded.
    pub at: i64,
    pub recorded: i64,
    /// What a person wants to add.
    pub note: Option<String>,
    /// The affected releases, by the digest of their manifest.
    pub releases: Vec<Named>,
    /// The files that were submitted.
    pub files: Vec<Named>,
    /// The digest of the file with the record before.
    pub previous: Option<String>,
}

impl Record {
    pub fn statement(&self) -> Value {
        let list = |v: &[Named]| -> Vec<Value> {
            let digest = |n: &Named| json!({ "name": n.name, "digest": { "sha256": n.sha256 } });
            v.iter().map(digest).collect()
        };
        let subject = [list(&self.releases), list(&self.files)].concat();
        let mut event = json!({ "type": self.event.name() });
        match &self.event {
            Event::Aware | Event::FixAvailable => {}
            Event::Decided { notify, by, reason } => {
                event["notify"] = (*notify).into();
                event["by"] = by.as_str().into();
                event["reason"] = reason.as_str().into();
            }
            Event::Submitted {
                notification,
                reference,
            } => {
                event["notification"] = notification.as_str().into();
                event["reference"] = reference.as_str().into();
            }
        }
        json!({
            "_type": STATEMENT_TYPE,
            "subject": subject,
            "predicateType": PREDICATE_TYPE,
            "predicate": {
                "version": VERSION,
                "number": self.number,
                "vulnerability": self.vulnerability,
                "event": event,
                "at": rfc3339(self.at),
                "recorded": rfc3339(self.recorded),
                "note": self.note,
                "releases": list(&self.releases),
                "files": list(&self.files),
                "previous": self.previous,
            },
        })
    }

    pub fn read(st: &Value) -> Result<Record> {
        let p = &st["predicate"];
        if st["predicateType"] != PREDICATE_TYPE || p["version"] != VERSION {
            return Err(format!(
                "it is no statement '{PREDICATE_TYPE}' of version {VERSION}"
            ));
        }
        let text = |v: &Value, k: &str| -> Result<String> {
            let t = v[k].as_str().map(str::to_string);
            t.ok_or_else(|| format!("it has no '{k}'"))
        };
        let time = |k: &str| {
            let t = text(p, k)?;
            parse_time(&t).ok_or_else(|| format!("'{k}' is no time: '{t}'"))
        };
        let list = |k: &str| -> Result<Vec<Named>> {
            let named = |v: &Value| -> Result<Named> {
                Ok(Named {
                    name: text(v, "name")?,
                    sha256: text(&v["digest"], "sha256")?,
                })
            };
            p[k].as_array().into_iter().flatten().map(named).collect()
        };
        let e = &p["event"];
        let event = match text(e, "type")?.as_str() {
            "aware" => Event::Aware,
            "fix-available" => Event::FixAvailable,
            "decided" => Event::Decided {
                notify: e["notify"].as_bool().ok_or("it has no 'notify'")?,
                by: text(e, "by")?,
                reason: text(e, "reason")?,
            },
            "submitted" => Event::Submitted {
                notification: text(e, "notification")?,
                reference: text(e, "reference")?,
            },
            other => return Err(format!("it has the unknown event '{other}'")),
        };
        Ok(Record {
            number: p["number"].as_u64().ok_or("it has no 'number'")?,
            vulnerability: text(p, "vulnerability")?,
            event,
            at: time("at")?,
            recorded: time("recorded")?,
            note: p["note"].as_str().map(str::to_string),
            releases: list("releases")?,
            files: list("files")?,
            previous: p["previous"].as_str().map(str::to_string),
        })
    }

    pub fn json(&self) -> Value {
        self.statement()["predicate"].clone()
    }
}

/// The records of a directory of releases.
#[derive(Debug, Default)]
pub struct Log {
    pub records: Vec<Record>,
    /// The digest of the last record's file.
    pub last: Option<String>,
    /// The names of the keys that signed each record. Empty if the
    /// signatures were not checked.
    pub signed_by: Vec<Vec<String>>,
}

/// The files with records in `top`, by their number.
fn files(top: &Path) -> Result<BTreeMap<u64, PathBuf>> {
    let dir = top.join(DIR);
    let err = |e: std::io::Error| format!("reading '{}': {e}", dir.display());
    let mut out = BTreeMap::new();
    let entries = match std::fs::read_dir(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        r => r.map_err(err)?,
    };
    for e in entries {
        let e = e.map_err(err)?;
        // Others, such as time stamps, lie beside them.
        let name = e.file_name();
        let number = name.to_str().and_then(|n| n.strip_suffix(SUFFIX));
        let Some(n) = number.and_then(|n| n.parse().ok()) else {
            continue;
        };
        if out.insert(n, e.path()).is_some() {
            return Err(format!("'{}' has record {n} twice", dir.display()));
        }
    }
    Ok(out)
}

impl Log {
    /// Reads the records in `top` and checks that each names the one before.
    /// With `keys`, one of them has to have signed each record.
    pub fn read(top: &Path, keys: Option<&[PublicKey]>) -> Result<Log> {
        let mut log = Log::default();
        for (n, path) in files(top)? {
            let fail = |e: String| format!("'{}': {e}", path.display());
            let data = std::fs::read(&path).map_err(|e| fail(e.to_string()))?;
            let (record, names) = Self::open(&data, keys).map_err(fail)?;
            let expected = log.records.len() as u64 + 1;
            if n != expected || record.number != expected {
                return Err(fail(format!("record {expected} is missing")));
            }
            if record.previous != log.last {
                return Err(fail(
                    "the record before it is not the one that it names".into(),
                ));
            }
            log.last = Some(Hash::sha256(&data).to_base16());
            log.records.push(record);
            log.signed_by.extend(names);
        }
        Ok(log)
    }

    fn open(data: &[u8], keys: Option<&[PublicKey]>) -> Result<(Record, Option<Vec<String>>)> {
        let envelope: Value = serde_json::from_slice(data).map_err(|e| format!("{e}"))?;
        let (payload, names) = match keys {
            Some(keys) => {
                let v = dsse::verify(&envelope, keys)?;
                if v.payload_type != dsse::IN_TOTO_PAYLOAD_TYPE {
                    return Err("it is no in-toto statement".into());
                }
                (v.payload, Some(v.keys))
            }
            None => {
                let text = envelope["payload"].as_str().and_then(base64_decode);
                (text.ok_or("it is no signed statement")?, None)
            }
        };
        let st = serde_json::from_slice(&payload).map_err(|e| format!("{e}"))?;
        Ok((Record::read(&st)?, names))
    }

    /// Signs `record` and adds it to those in `top`. Returns its file. The
    /// number and the digest of the one before are filled in.
    pub fn add(top: &Path, mut record: Record, keys: &[SignerRef]) -> Result<PathBuf> {
        let dir = top.join(DIR);
        let err = |e: std::io::Error| format!("writing to '{}': {e}", dir.display());
        std::fs::create_dir_all(&dir).map_err(err)?;
        // Two at the same time would have the same number.
        let lock = std::fs::File::open(&dir).map_err(err)?;
        lock.lock().map_err(err)?;
        let log = Log::read(top, None)?;
        record.number = log.records.len() as u64 + 1;
        record.previous = log.last;
        let payload = record.statement().to_string();
        let envelope = dsse::sign(dsse::IN_TOTO_PAYLOAD_TYPE, payload.as_bytes(), keys)?;
        let path = dir.join(format!("{:04}{SUFFIX}", record.number));
        let tmp = dir.join(format!(".{}", std::process::id()));
        let written = (|| {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            writeln!(f, "{}", serde_json::to_string_pretty(&envelope).unwrap())?;
            f.sync_all()?;
            // A file that is there already is never replaced.
            std::fs::hard_link(&tmp, &path)?;
            lock.sync_all()
        })();
        let _ = std::fs::remove_file(&tmp);
        written.map_err(err)?;
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cranix_core::signing::{SecretKey, Signer};

    #[test]
    fn a_changed_record_is_noticed() {
        let dir = std::env::temp_dir().join(format!("cranix-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let key = SecretKey::from_seed("test-1", &[3; 32]);
        let other = SecretKey::from_seed("test-1", &[4; 32]);
        let record = |event| Record {
            number: 0,
            vulnerability: "CVE-1".into(),
            event,
            at: 60,
            recorded: 120,
            note: None,
            releases: vec![Named {
                name: "p 1".into(),
                sha256: "ab".into(),
            }],
            files: Vec::new(),
            previous: None,
        };
        let events = [
            Event::Aware,
            Event::Decided {
                notify: true,
                by: "a".into(),
                reason: "b".into(),
            },
            Event::Submitted {
                notification: "early-warning".into(),
                reference: "1".into(),
            },
            Event::FixAvailable,
        ];
        let keys: Vec<SignerRef> = vec![std::sync::Arc::new(key.clone())];
        for e in &events {
            Log::add(&dir, record(e.clone()), &keys).unwrap();
        }
        let public = [key.public_key().unwrap()];
        let log = Log::read(&dir, Some(&public)).unwrap();
        let read: Vec<&Event> = log.records.iter().map(|r| &r.event).collect();
        assert_eq!(read, events.iter().collect::<Vec<_>>());
        assert_eq!(log.signed_by[3], ["test-1"]);
        assert_eq!(log.records[1].number, 2);
        assert!(Log::read(&dir, Some(&[other.public_key().unwrap()])).is_err());

        let file = |n: u64| dir.join(DIR).join(format!("{n:04}{SUFFIX}"));
        std::fs::write(dir.join(DIR).join("0001.dsse.json.tsr"), "x").unwrap();
        let second = std::fs::read(file(2)).unwrap();
        std::fs::remove_file(file(2)).unwrap();
        let e = Log::read(&dir, None).unwrap_err();
        assert!(e.contains("record 2 is missing"), "{e}");
        // The same record, written once more, has another digest.
        std::fs::write(file(2), [&second[..], b"\n"].concat()).unwrap();
        let e = Log::read(&dir, None).unwrap_err();
        assert!(e.contains("0003") && e.contains("the record before"), "{e}");
        assert!(Log::add(&dir, record(Event::Aware), &keys).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
