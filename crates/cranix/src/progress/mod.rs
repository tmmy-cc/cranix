//! `--log-format`: how build activity is shown. `raw` prints lines as
//! the build code writes them, `internal-json` writes Nix's `@nix`
//! activity messages, and `tree` draws a live progress tree.

pub mod tree;

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, OnceLock};

use cranix_store::activity::{Field, act, lvl, res};
use cranix_store::build::BuildLogger;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Raw,
    Tree,
    InternalJson,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<LogFormat, String> {
        match s {
            "raw" | "bar" | "bar-with-logs" => Ok(LogFormat::Raw),
            "tree" => Ok(LogFormat::Tree),
            "internal-json" => Ok(LogFormat::InternalJson),
            _ => Err(format!(
                "option '--log-format' has invalid value '{s}'; expected raw, tree or internal-json"
            )),
        }
    }
}

/// One thing a logger is told.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Start {
        id: u64,
        ty: u64,
        text: String,
        fields: Vec<Field>,
        parent: u64,
    },
    Result {
        id: u64,
        ty: u64,
        fields: Vec<Field>,
    },
    Stop {
        id: u64,
    },
    Msg {
        level: u64,
        text: String,
    },
    /// A build failed; Nix's stream has no message for this.
    Failed {
        id: u64,
        error: String,
    },
}

/// The level Nix gives activities of type `ty`.
fn level_of(ty: u64) -> u64 {
    match ty {
        act::REALISE | act::COPY_PATHS | act::BUILDS => lvl::ERROR,
        _ => lvl::INFO,
    }
}

fn field_json(f: &Field) -> Value {
    match f {
        Field::Int(n) => json!(n),
        Field::Str(s) => json!(s),
    }
}

impl Event {
    /// The event as a line of Nix's `internal-json` format.
    pub fn to_json(&self) -> Option<String> {
        let mut m = BTreeMap::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.to_string(), v);
        };
        let fields = |fs: &[Field]| Value::Array(fs.iter().map(field_json).collect());
        match self {
            Event::Start {
                id,
                ty,
                text,
                fields: fs,
                parent,
            } => {
                put("action", json!("start"));
                if !fs.is_empty() {
                    put("fields", fields(fs));
                }
                put("id", json!(id));
                put("level", json!(level_of(*ty)));
                put("parent", json!(parent));
                put("text", json!(text));
                put("type", json!(ty));
            }
            Event::Result { id, ty, fields: fs } => {
                put("action", json!("result"));
                put("fields", fields(fs));
                put("id", json!(id));
                put("type", json!(ty));
            }
            Event::Stop { id } => {
                put("action", json!("stop"));
                put("id", json!(id));
            }
            Event::Msg { level, text } => {
                put("action", json!("msg"));
                put("level", json!(level));
                put("msg", json!(text));
            }
            Event::Failed { .. } => return None,
        }
        Some(format!("@nix {}", serde_json::to_string(&m).ok()?))
    }

    /// Parses a line of the `internal-json` format.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_json(line: &str) -> Option<Event> {
        let v: Value = serde_json::from_str(line.strip_prefix("@nix ")?).ok()?;
        let u = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
        let s = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let fields = || -> Vec<Field> {
            v.get("fields")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .map(|f| match f.as_u64() {
                            Some(n) => Field::Int(n),
                            None => Field::Str(f.as_str().unwrap_or("").to_string()),
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(match v.get("action")?.as_str()? {
            "start" => Event::Start {
                id: u("id"),
                ty: u("type"),
                text: s("text"),
                fields: fields(),
                parent: u("parent"),
            },
            "result" => Event::Result {
                id: u("id"),
                ty: u("type"),
                fields: fields(),
            },
            "stop" => Event::Stop { id: u("id") },
            "msg" => Event::Msg {
                level: u("level"),
                text: s("msg"),
            },
            _ => return None,
        })
    }
}

/// Receives the events of a [`EventLogger`].
pub trait Sink: Send + Sync {
    fn event(&self, e: Event);
}

/// A [`BuildLogger`] that turns every call into an [`Event`].
pub struct EventLogger<S>(pub S);

impl<S> std::fmt::Debug for EventLogger<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EventLogger")
    }
}

impl<S: Sink> BuildLogger for EventLogger<S> {
    fn start(&self, id: u64, drv_path: &str, text: &str) {
        self.start_activity(
            id,
            act::BUILD,
            text,
            &[drv_path.into(), "".into(), 1.into(), 1.into()],
            0,
        );
    }
    fn line(&self, id: u64, line: &str) {
        // The builder's structured messages (stdenv's setPhase) are logged,
        // but Nix does not show them as output.
        if line.starts_with("@nix ") {
            return;
        }
        self.result(id, res::BUILD_LOG_LINE, &[line.into()]);
    }
    fn stop(&self, id: u64) {
        self.0.event(Event::Stop { id });
    }
    fn message(&self, text: &str) {
        self.0.event(Event::Msg {
            level: lvl::INFO,
            text: text.to_string(),
        });
    }
    fn start_activity(&self, id: u64, ty: u64, text: &str, fields: &[Field], parent: u64) {
        self.0.event(Event::Start {
            id,
            ty,
            text: text.to_string(),
            fields: fields.to_vec(),
            parent,
        });
    }
    fn result(&self, id: u64, ty: u64, fields: &[Field]) {
        self.0.event(Event::Result {
            id,
            ty,
            fields: fields.to_vec(),
        });
    }
    fn build_failed(&self, id: u64, error: &str) {
        self.0.event(Event::Failed {
            id,
            error: error.to_string(),
        });
    }
}

/// Writes each event to stderr in the `internal-json` format.
pub struct JsonSink;

impl Sink for JsonSink {
    fn event(&self, e: Event) {
        if let Some(l) = e.to_json() {
            let mut err = std::io::stderr().lock();
            let _ = writeln!(err, "{l}");
        }
    }
}

enum Active {
    Json(Arc<EventLogger<JsonSink>>),
    Tree(Arc<EventLogger<tree::Live>>),
}

static ACTIVE: OnceLock<Option<Active>> = OnceLock::new();

/// Whether stderr can show the tree: a terminal of a usable size, with
/// colour allowed.
fn tree_usable() -> bool {
    if crate::no_color() {
        return false;
    }
    if unsafe { libc::isatty(2) } != 1 {
        return false;
    }
    matches!(tree::terminal_size(), Some((w, h)) if w >= tree::MIN_WIDTH && h >= tree::MIN_HEIGHT)
}

/// Chooses the output for this process. `tree` falls back to `raw` when
/// stderr cannot show it.
pub fn init(fmt: LogFormat) {
    let a = match fmt {
        LogFormat::Raw => None,
        LogFormat::InternalJson => Some(Active::Json(Arc::new(EventLogger(JsonSink)))),
        LogFormat::Tree if tree_usable() => {
            Some(Active::Tree(Arc::new(EventLogger(tree::Live::start()))))
        }
        LogFormat::Tree => None,
    };
    let _ = ACTIVE.set(a);
}

/// The logger builds report to, if not raw.
pub fn logger() -> Option<Arc<dyn BuildLogger>> {
    match ACTIVE.get()?.as_ref()? {
        Active::Json(l) => Some(l.clone()),
        Active::Tree(l) => Some(l.clone()),
    }
}

/// Tells the tree which derivations were asked for and what each one's
/// input derivations and output paths are, so that it can draw builds and
/// downloads as a tree.
pub fn set_graph(
    roots: Vec<String>,
    inputs: BTreeMap<String, Vec<String>>,
    outputs: BTreeMap<String, Vec<String>>,
) {
    if let Some(Some(Active::Tree(l))) = ACTIVE.get() {
        l.0.set_graph(roots, inputs, outputs);
    }
}

/// Prints an informational line on stderr in the chosen format.
pub fn info(text: &str) {
    match ACTIVE.get().and_then(Option::as_ref) {
        None => eprintln!("{text}"),
        Some(Active::Json(l)) => l.0.event(Event::Msg {
            level: lvl::INFO,
            text: text.to_string(),
        }),
        Some(Active::Tree(l)) => l.0.event(Event::Msg {
            level: lvl::INFO,
            text: text.to_string(),
        }),
    }
}

/// Ends a live display, so that what follows on the terminal stays.
pub fn close() {
    if let Some(Some(Active::Tree(l))) = ACTIVE.get() {
        l.0.finish();
    }
}

/// Reports an interrupt (Ctrl-C) the way Nix does in `internal-json`, which
/// nix-output-monitor reads: a message, then a stop for the activity it was
/// in. Then the process ends by the signal, as Nix's does.
pub fn interrupt(waiting: u64) {
    if let Some(Active::Json(l)) = ACTIVE.get().and_then(Option::as_ref) {
        l.0.event(Event::Msg {
            level: lvl::ERROR,
            text: "interrupted by the user".to_string(),
        });
        l.0.event(Event::Stop { id: waiting });
    }
    // SAFETY: raising the signal with its default action ends the process.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::raise(libc::SIGINT);
    }
}

/// Ends the display and prints `error`, if any, in the chosen format.
pub fn finish(error: Option<&str>) {
    match ACTIVE.get().and_then(Option::as_ref) {
        None => {
            if let Some(e) = error {
                eprintln!("{e}");
            }
        }
        Some(Active::Json(l)) => {
            if let Some(e) = error {
                l.0.event(Event::Msg {
                    level: lvl::ERROR,
                    text: e.to_string(),
                });
            }
        }
        Some(Active::Tree(l)) => {
            l.0.finish();
            if let Some(e) = error {
                eprintln!("{e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_matches_nix_key_order() {
        let e = Event::Start {
            id: 7,
            ty: act::BUILD,
            text: "building 'x'".into(),
            fields: vec!["/nix/store/x.drv".into(), "".into(), 1.into(), 1.into()],
            parent: 0,
        };
        assert_eq!(
            e.to_json().unwrap(),
            r#"@nix {"action":"start","fields":["/nix/store/x.drv","",1,1],"id":7,"level":3,"parent":0,"text":"building 'x'","type":105}"#
        );
        assert_eq!(Event::from_json(&e.to_json().unwrap()), Some(e));
        let e = Event::Start {
            id: 1,
            ty: act::REALISE,
            text: String::new(),
            fields: vec![],
            parent: 0,
        };
        assert_eq!(
            e.to_json().unwrap(),
            r#"@nix {"action":"start","id":1,"level":0,"parent":0,"text":"","type":102}"#
        );
        assert_eq!(
            Event::Stop { id: 3 }.to_json().unwrap(),
            r#"@nix {"action":"stop","id":3}"#
        );
    }
}
