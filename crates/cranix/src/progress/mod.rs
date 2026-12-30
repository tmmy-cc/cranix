//! What the program shows while it works and how: the lines or the progress
//! bar of Nix under the names of Nix, a live tree of builds as cranix, or
//! what `--log-format` asks for. Every message, activity and log line comes
//! here as an [`Event`].

mod bar;
mod lines;
mod live;
mod paint;
pub mod tree;

use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use cranix_store::activity::{self, Act, Field, act, level_of_text, lvl, res};
use cranix_store::build::BuildLogger;
use lines::{Lines, RawSink};
use serde_json::{Value, json};

use crate::multicall::program;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogFormat {
    Raw,
    RawWithLogs,
    Bar,
    BarWithLogs,
    Tree,
    InternalJson,
}

impl LogFormat {
    pub fn parse(s: &str) -> Result<LogFormat, String> {
        Ok(match s {
            "raw" => LogFormat::Raw,
            "raw-with-logs" => LogFormat::RawWithLogs,
            "bar" => LogFormat::Bar,
            "bar-with-logs" => LogFormat::BarWithLogs,
            "tree" => LogFormat::Tree,
            "internal-json" => LogFormat::InternalJson,
            _ => return Err(format!("option 'log-format' has an invalid value '{s}'")),
        })
    }

    /// The format without `--log-format`.
    fn default() -> LogFormat {
        match program() {
            None => LogFormat::Tree,
            Some("nix") => LogFormat::Bar,
            Some(_) => LogFormat::Raw,
        }
    }
}

/// One thing a logger is told.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Start {
        id: u64,
        level: u64,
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
    /// A message about the activity `id`, which Nix's stream has as a line of
    /// its output.
    Info {
        id: u64,
        text: String,
    },
    /// The build `id` runs on `machine`; Nix's stream has no message for
    /// this and the next two.
    Machine {
        id: u64,
        drv: String,
        machine: String,
    },
    Failed {
        id: u64,
    },
    /// The build was stopped because another one failed.
    Cancelled {
        id: u64,
    },
}

/// The string at `i`, or an empty one.
fn str_field(fields: &[Field], i: usize) -> &str {
    match fields.get(i) {
        Some(Field::Str(s)) => s,
        _ => "",
    }
}

fn field_json(f: &Field) -> Value {
    match f {
        Field::Int(n) => json!(n),
        Field::Str(s) => json!(s),
    }
}

impl Event {
    /// The event as a line of Nix's `internal-json` format, without its
    /// `@nix ` prefix.
    pub fn to_json(&self) -> Option<String> {
        let mut m = BTreeMap::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.to_string(), v);
        };
        let fields = |fs: &[Field]| Value::Array(fs.iter().map(field_json).collect());
        match self {
            Event::Start {
                id,
                level,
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
                put("level", json!(level));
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
            Event::Info { id, text } => {
                put("action", json!("result"));
                put("fields", json!([text]));
                put("id", json!(id));
                put("type", json!(res::BUILD_LOG_LINE));
            }
            Event::Machine { .. } | Event::Failed { .. } | Event::Cancelled { .. } => return None,
        }
        serde_json::to_string(&m).ok()
    }

    /// Parses a line of the `internal-json` format.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn from_json(line: &str) -> Option<Event> {
        let v: Value = serde_json::from_str(line.strip_prefix("@nix ").unwrap_or(line)).ok()?;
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
                level: u("level"),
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

/// The derivations that were asked for, what each one's input derivations
/// and output paths are.
#[derive(Default)]
pub struct Graph {
    pub roots: Vec<String>,
    pub inputs: BTreeMap<String, Vec<String>>,
    pub outputs: BTreeMap<String, Vec<String>>,
}

/// Shows events.
trait Sink: Send + Sync {
    fn event(&self, e: Event);
    /// Whether the output of builds is shown.
    fn show_output(&self, _on: bool) {}
    fn set_graph(&self, _graph: Graph) {}
    /// Whether [`Sink::set_graph`] has any effect.
    fn shows_graph(&self) -> bool {
        false
    }
    /// Takes a live display off the terminal until the next event, so that
    /// something else can be written there.
    fn give_way(&self) {}
    /// Keeps a live display off the terminal while a program asks there.
    fn pause(&self, _on: bool) {}
    /// Ends a live display.
    fn close(&self) {}
    fn is_json(&self) -> bool {
        false
    }
}

/// Writes each event to stderr in the `internal-json` format.
struct JsonSink;

impl Sink for JsonSink {
    fn event(&self, e: Event) {
        if matches!(e, Event::Msg { level, .. } if level > verbosity()) {
            return;
        }
        if let Some(l) = e.to_json() {
            write_stderr(&format!("@nix {l}\n"));
        }
    }
    fn is_json(&self) -> bool {
        true
    }
}

/// The [`BuildLogger`] that everything in this process reports to.
#[derive(Debug)]
struct Logger;

impl BuildLogger for Logger {
    fn start(&self, id: u64, drv_path: &str, text: &str) {
        let fields = [drv_path.into(), "".into(), 1.into(), 1.into()];
        self.start_activity(id, lvl::INFO, act::BUILD, text, &fields, 0);
    }
    fn line(&self, id: u64, line: &str) {
        // The builder's structured messages (stdenv's setPhase) are logged,
        // but Nix does not show them as output.
        if !line.starts_with("@nix ") {
            self.result(id, res::BUILD_LOG_LINE, &[line.into()]);
        }
    }
    fn stop(&self, id: u64) {
        send(Event::Stop { id });
    }
    fn message(&self, text: &str) {
        self.message_at(level_of_text(text), text);
    }
    fn message_at(&self, level: u64, text: &str) {
        message(level, text);
    }
    fn start_activity(
        &self,
        id: u64,
        level: u64,
        ty: u64,
        text: &str,
        fields: &[Field],
        parent: u64,
    ) {
        send(Event::Start {
            id,
            level,
            ty,
            text: text.to_string(),
            fields: fields.to_vec(),
            parent,
        });
    }
    fn result(&self, id: u64, ty: u64, fields: &[Field]) {
        send(Event::Result {
            id,
            ty,
            fields: fields.to_vec(),
        });
    }
    fn info(&self, id: u64, text: &str) {
        send(Event::Info {
            id,
            text: text.to_string(),
        });
    }
    fn on_machine(&self, id: u64, drv_path: &str, machine: &str) {
        send(Event::Machine {
            id,
            drv: drv_path.to_string(),
            machine: machine.to_string(),
        });
    }
    fn show_output(&self, on: bool) {
        active().show_output(on);
    }
    fn build_failed(&self, id: u64, _error: &str) {
        send(Event::Failed { id });
    }
    fn pause(&self, on: bool) {
        active().pause(on);
    }
    fn build_cancelled(&self, id: u64) {
        send(Event::Cancelled { id });
    }
}

/// The logger that builds report to.
pub fn logger() -> Arc<dyn BuildLogger> {
    Arc::new(Logger)
}

/// Has the messages and activities of the libraries come here.
pub fn install() {
    activity::set_logger(logger());
    cranix_fetchers::print_messages_with(message);
}

/// The file or socket of `json-log-path`.
static LOG: OnceLock<Mutex<Box<dyn Write + Send>>> = OnceLock::new();

/// Writes every event of this process to `path` too, one JSON record per
/// line. As in Nix, a path that cannot be opened is no error.
pub fn open_log(path: &str) {
    let socket = std::fs::metadata(path).is_ok_and(|m| m.file_type().is_socket());
    let opened: std::io::Result<Box<dyn Write + Send>> = match socket {
        true => UnixStream::connect(path).map(|s| Box::new(s) as _),
        false => std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)
            .map(|f| Box::new(f) as _),
    };
    match opened {
        Ok(w) => {
            let _ = LOG.set(Mutex::new(w));
        }
        Err(e) => message(
            lvl::ERROR,
            &format!("error (ignored): opening log file \"{path}\": {e}"),
        ),
    }
}

/// Writes `e` to the file of `json-log-path`.
fn record(e: &Event) {
    if let Some(w) = LOG.get()
        && let Some(l) = e.to_json()
    {
        let _ = w.lock().unwrap().write_all(format!("{l}\n").as_bytes());
    }
}

static ACTIVE: RwLock<Option<Arc<dyn Sink>>> = RwLock::new(None);

/// The format that was asked for.
static FORMAT: Mutex<Option<LogFormat>> = Mutex::new(None);

/// What shows the events, which the first one starts.
fn active() -> Arc<dyn Sink> {
    if let Some(a) = &*ACTIVE.read().unwrap() {
        return a.clone();
    }
    let mut a = ACTIVE.write().unwrap();
    a.get_or_insert_with(|| open(FORMAT.lock().unwrap().unwrap_or(LogFormat::default())))
        .clone()
}

fn send(e: Event) {
    if let Event::Start { ty, .. } = &e
        && matches!(
            *ty,
            act::REALISE | act::BUILDS | act::COPY_PATHS | act::BUILD
        )
    {
        evaluated();
    }
    record(&e);
    active().event(e);
}

/// Shows the events from here on in the format `fmt`.
pub fn init(fmt: LogFormat) {
    *FORMAT.lock().unwrap() = Some(fmt);
    let old = ACTIVE.write().unwrap().replace(open(fmt));
    if let Some(old) = old {
        old.close();
    }
}

/// Whether stderr is a terminal that shows colours, going by what the
/// environment asks for. Nix heeds two variables even when they are empty.
pub fn is_terminal() -> bool {
    let set = |name| std::env::var_os(name).is_some();
    let no_color = match program() {
        Some(_) => set("NO_COLOR") || set("NOCOLOR"),
        None => crate::no_color(),
    };
    let dumb = std::env::var_os("TERM").is_none_or(|t| t == "dumb");
    !no_color && !dumb && std::io::stderr().is_terminal()
}

/// The size of the terminal on stderr, in columns and rows.
fn terminal_size() -> Option<(usize, usize)> {
    // SAFETY: the call fills in the struct, for which zeros are valid.
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(2, libc::TIOCGWINSZ, &mut ws) } != 0 || ws.ws_col == 0 {
        return None;
    }
    Some((ws.ws_col as usize, ws.ws_row as usize))
}

/// What shows events in the format `fmt`: lines in place of a live display
/// where stderr has no room for one.
fn open(fmt: LogFormat) -> Arc<dyn Sink> {
    let color = is_terminal();
    let nix = program().is_some();
    if nix && matches!(fmt, LogFormat::Raw | LogFormat::RawWithLogs) {
        activity::show_plain_logs();
    }
    let logs = matches!(fmt, LogFormat::RawWithLogs | LogFormat::BarWithLogs);
    let mut lines = Lines::new(nix, color, logs);
    // As in Nix, whose bar leaves it out.
    lines.waiting = !matches!(
        fmt,
        LogFormat::Bar | LogFormat::BarWithLogs | LogFormat::Tree if nix || color
    );
    let fits = |(w, h)| w >= tree::MIN_WIDTH && h >= tree::MIN_HEIGHT;
    match fmt {
        LogFormat::InternalJson => Arc::new(JsonSink),
        LogFormat::Bar | LogFormat::BarWithLogs if color => {
            Arc::new(live::Live::start(bar::Bar::default(), lines))
        }
        LogFormat::Tree if color && terminal_size().is_some_and(fits) => {
            Arc::new(live::Live::start(tree::State::default(), lines))
        }
        _ => Arc::new(RawSink(lines)),
    }
}

/// How much more, or less, than by default is printed.
static MORE: AtomicU64 = AtomicU64::new(0);

/// Heeds the options in `args` that say how much is printed.
pub fn set_verbosity(args: &[String]) {
    let mut more = 0i64;
    for a in args {
        match a.as_str() {
            // What follows belongs to another program.
            "--" | "-c" | "--command" | "--run" => break,
            "--quiet" => more -= 1,
            "--verbose" => more += 1,
            "--debug" => more = 7,
            a => {
                let v = a.strip_prefix('-').unwrap_or_default();
                if !v.is_empty() && v.bytes().all(|c| c == b'v') {
                    more += v.len() as i64;
                }
            }
        }
    }
    MORE.store(more as u64, Ordering::Relaxed);
}

/// The options that make another process print as much as this one.
pub fn verbosity_args() -> Vec<String> {
    let more = MORE.load(Ordering::Relaxed) as i64;
    let flag = if more < 0 { "--quiet" } else { "-v" };
    vec![flag.to_string(); more.unsigned_abs() as usize]
}

/// The level up to which messages are printed.
fn verbosity() -> u64 {
    static DEFAULT: OnceLock<u64> = OnceLock::new();
    let default = *DEFAULT.get_or_init(|| match program() {
        // The bar shows what goes on.
        Some("nix") if is_terminal() => lvl::NOTICE,
        Some(_) => lvl::INFO,
        None => lvl::TALKATIVE,
    });
    let more = match (MORE.load(Ordering::Relaxed) as i64, program()) {
        // What cranix says over Nix goes too.
        (less, None) if less < 0 => less - 1,
        (more, _) => more,
    };
    default.saturating_add_signed(more)
}

/// Writes `text` to stderr at once; a closed one is no error.
fn write_stderr(text: &str) {
    let _ = std::io::stderr().lock().write_all(text.as_bytes());
}

/// Whether [`set_graph`] has any effect.
pub fn shows_graph() -> bool {
    active().shows_graph()
}

/// Tells a live tree how builds and downloads belong together.
pub fn set_graph(graph: Graph) {
    active().set_graph(graph);
}

/// Prints an informational line on stderr in the chosen format.
pub fn info(text: &str) {
    message(lvl::INFO, text);
}

/// Shows `text` as what goes on until the result is dropped.
#[must_use]
pub fn step(text: &str) -> Act {
    Act::start(None, act::UNKNOWN, text, &[], 0)
}

/// Shows that the attribute `path` is evaluated until the result is dropped.
/// Nix has a line for each off a terminal.
#[must_use]
pub fn evaluating(path: &[String]) -> Act {
    let level = if program().is_some() {
        lvl::INFO
    } else {
        lvl::CHATTY
    };
    let text = format!("evaluating '{}'", path.join("."));
    Act::at(level, None, act::UNKNOWN, &text, &[], 0)
}

/// What [`evaluation`] shows.
static EVALUATION: Mutex<Option<Act>> = Mutex::new(None);

/// Shows that `what` is evaluated until builds or copies start, something is
/// printed or the display ends.
pub fn evaluation(what: &str) {
    let text = format!("evaluating derivation '{what}'");
    let act = Act::at(lvl::CHATTY, None, act::UNKNOWN, &text, &[], 0);
    let before = EVALUATION.lock().unwrap().replace(act);
    drop(before);
}

fn evaluated() {
    let act = EVALUATION.lock().unwrap().take();
    drop(act);
}

/// Prints `text`, a message of `level`, on stderr in the chosen format.
pub fn message(level: u64, text: &str) {
    send(Event::Msg {
        level,
        text: text.to_string(),
    });
}

/// Prints `text` at the level its first word tells.
pub fn note(text: &str) {
    message(level_of_text(text), text);
}

/// Makes room on the terminal for output that comes next.
pub fn give_way() {
    evaluated();
    if let Some(a) = &*ACTIVE.read().unwrap() {
        a.give_way();
    }
}

/// Ends a live display, so that what follows on the terminal stays.
pub fn close() {
    evaluated();
    let active = ACTIVE.read().unwrap().clone();
    if let Some(a) = active {
        a.close();
    }
}

/// Ends a live display, and has the next activity start a new one.
pub fn rest() {
    evaluated();
    let active = ACTIVE.write().unwrap().take();
    if let Some(a) = active {
        a.close();
    }
}

/// Reports an interrupt (Ctrl-C) as Nix does. In `internal-json` a stop for
/// the activity it was in follows, which nix-output-monitor reads.
pub fn interrupted(waiting: u64) {
    use cranix_store::interrupt::MESSAGE;
    if active().is_json() {
        message(lvl::ERROR, MESSAGE);
        send(Event::Stop { id: waiting });
    } else {
        finish(Some(&format!("error: {MESSAGE}")));
    }
}

/// Ends the display and prints `error`, if any, in the chosen format.
pub fn finish(error: Option<&str>) {
    close();
    if let Some(e) = error {
        message(lvl::ERROR, e);
    }
}

/// Has the terminal as it was before the program ends at once.
pub fn restore_terminal() {
    live::show_cursor();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_matches_nix_key_order() {
        let e = Event::Start {
            id: 7,
            level: lvl::INFO,
            ty: act::BUILD,
            text: "building 'x'".into(),
            fields: vec!["/nix/store/x.drv".into(), "".into(), 1.into(), 1.into()],
            parent: 0,
        };
        assert_eq!(
            e.to_json().unwrap(),
            r#"{"action":"start","fields":["/nix/store/x.drv","",1,1],"id":7,"level":3,"parent":0,"text":"building 'x'","type":105}"#
        );
        assert_eq!(Event::from_json(&e.to_json().unwrap()), Some(e));
        let e = Event::Start {
            id: 1,
            level: lvl::ERROR,
            ty: act::REALISE,
            text: String::new(),
            fields: vec![],
            parent: 0,
        };
        assert_eq!(
            e.to_json().unwrap(),
            r#"{"action":"start","id":1,"level":0,"parent":0,"text":"","type":102}"#
        );
        assert_eq!(
            Event::Stop { id: 3 }.to_json().unwrap(),
            r#"{"action":"stop","id":3}"#
        );
    }
}
