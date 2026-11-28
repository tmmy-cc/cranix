//! The `tree` display: builds drawn along the derivation graph with a
//! spinner, elapsed time and the last lines of their logs, transfers with
//! size and rate, and a summary line. [`State`] collects the events and
//! renders a frame for a given terminal size and time; [`Live`] redraws
//! that frame on stderr.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cranix_store::activity::{act, res, Field};

use super::{Event, Sink};

pub const MIN_WIDTH: usize = 40;
pub const MIN_HEIGHT: usize = 8;
/// Log lines shown under a running build.
const RUNNING_TAIL: usize = 3;
/// Log lines shown under a failed build.
const FAILED_TAIL: usize = 10;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/// The size of the terminal on stderr, in columns and rows.
pub fn terminal_size() -> Option<(usize, usize)> {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    if unsafe { libc::ioctl(2, libc::TIOCGWINSZ, &mut ws) } != 0 || ws.ws_col == 0 {
        return None;
    }
    Some((ws.ws_col as usize, ws.ws_row as usize))
}

#[derive(Debug)]
struct Activity {
    ty: u64,
    fields: Vec<Field>,
    start: f64,
    end: Option<f64>,
    failed: bool,
    lines: VecDeque<String>,
    done: u64,
    expected: u64,
}

impl Activity {
    fn str_field(&self, i: usize) -> &str {
        match self.fields.get(i) {
            Some(Field::Str(s)) => s,
            _ => "",
        }
    }
}

/// What the display knows, fed with events and timestamps in seconds.
#[derive(Debug, Default)]
pub struct State {
    acts: BTreeMap<u64, Activity>,
    /// Build activity of each derivation, the latest one.
    builds: BTreeMap<String, u64>,
    roots: Vec<String>,
    inputs: BTreeMap<String, Vec<String>>,
    /// Messages not printed yet; they go above the tree for good.
    pending: Vec<String>,
    start: f64,
}

/// `name` of a store path `/nix/store/<hash>-<name>`, without `.drv`.
fn name_of(path: &str) -> &str {
    let base = path.rsplit('/').next().unwrap_or(path);
    let name = base.split_once('-').map_or(base, |(_, n)| n);
    name.strip_suffix(".drv").unwrap_or(name)
}

fn duration(secs: f64) -> String {
    let s = secs.max(0.0);
    if s < 60.0 {
        format!("{s:.1}s")
    } else if s < 3600.0 {
        format!("{}m{:02}s", (s / 60.0) as u64, s as u64 % 60)
    } else {
        format!("{}h{:02}m", (s / 3600.0) as u64, (s as u64 / 60) % 60)
    }
}

fn size(bytes: u64) -> String {
    let b = bytes as f64;
    if b < 1024.0 {
        format!("{bytes} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KiB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MiB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GiB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

/// Cuts `s` to `width` characters.
/// Columns `c` takes in a terminal: the emoji-like symbols take two.
fn columns(c: char) -> usize {
    match c {
        '⏱' | '⏵' | '⏸' | '⚠' | '✔' => 2,
        _ => 1,
    }
}

/// Cuts `s` to `width` terminal columns; the last column stays free so
/// that no line wraps and the frame's height stays known.
fn fit(s: &str, width: usize) -> String {
    let room = width.saturating_sub(1);
    if s.chars().map(columns).sum::<usize>() <= room {
        return s.to_string();
    }
    let mut t = String::new();
    let mut used = 0;
    for c in s.chars() {
        if used + columns(c) + 1 > room {
            break;
        }
        used += columns(c);
        t.push(c);
    }
    t.push('…');
    t
}

struct Style {
    color: bool,
}

impl Style {
    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
}

/// One line of a frame: its text and how to paint it.
struct Line {
    text: String,
    code: &'static str,
}

impl State {
    pub fn new(start: f64) -> State {
        State { start, ..State::default() }
    }

    pub fn set_graph(&mut self, roots: Vec<String>, inputs: BTreeMap<String, Vec<String>>) {
        self.roots = roots;
        self.inputs = inputs;
    }

    pub fn apply(&mut self, e: Event, now: f64) {
        match e {
            Event::Start { id, ty, text: _, fields, parent: _ } => {
                let a = Activity { ty, fields, start: now, end: None, failed: false, lines: VecDeque::new(), done: 0, expected: 0 };
                if ty == act::BUILD {
                    self.builds.insert(a.str_field(0).to_string(), id);
                }
                self.acts.insert(id, a);
            }
            Event::Result { id, ty, fields } => {
                let Some(a) = self.acts.get_mut(&id) else { return };
                match (ty, fields.as_slice()) {
                    (res::BUILD_LOG_LINE, [Field::Str(l), ..]) => {
                        a.lines.push_back(l.clone());
                        while a.lines.len() > FAILED_TAIL {
                            a.lines.pop_front();
                        }
                    }
                    (res::PROGRESS, [Field::Int(d), Field::Int(x), ..]) => {
                        a.done = *d;
                        a.expected = *x;
                    }
                    _ => {}
                }
            }
            Event::Stop { id } => {
                if let Some(a) = self.acts.get_mut(&id) {
                    a.end.get_or_insert(now);
                }
            }
            Event::Failed { id, error: _ } => {
                if let Some(a) = self.acts.get_mut(&id) {
                    a.failed = true;
                }
            }
            Event::Msg { level: _, text } => self.pending.push(text),
        }
    }

    /// Messages that arrived since the last call.
    pub fn take_messages(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending)
    }

    fn build(&self, drv: &str) -> Option<&Activity> {
        self.builds.get(drv).and_then(|id| self.acts.get(id))
    }

    /// Whether `drv` or one of its inputs has a build to show.
    fn shown(&self, drv: &str, memo: &mut BTreeMap<String, bool>) -> bool {
        if let Some(&s) = memo.get(drv) {
            return s;
        }
        memo.insert(drv.to_string(), false);
        let s = self.builds.contains_key(drv)
            | self.inputs.get(drv).into_iter().flatten().fold(false, |acc, i| self.shown(i, memo) | acc);
        memo.insert(drv.to_string(), s);
        s
    }

    /// The node of `drv` and its log tail as one block, then the blocks of
    /// its inputs, drawn top-down; [`State::render`] turns them upside down
    /// so that, as in nix-output-monitor, inputs stand above what needs them.
    #[allow(clippy::too_many_arguments)]
    fn build_blocks(&self, drv: &str, prefix: &str, last: bool, depth: usize, now: f64, out: &mut Vec<Vec<Line>>, seen: &mut BTreeSet<String>, memo: &mut BTreeMap<String, bool>) {
        let branch = if depth == 0 { "" } else if last { "┌─ " } else { "├─ " };
        let cont = if depth == 0 { "" } else if last { "   " } else { "│  " };
        let name = name_of(drv);
        let again = !seen.insert(drv.to_string());
        let b = self.build(drv);
        let (mark, code, tail) = match b {
            Some(a) if a.failed => ("⚠", "1;31", FAILED_TAIL),
            Some(a) if a.end.is_some() => ("✔", "32", 0),
            Some(_) => ("⏵", "33", RUNNING_TAIL),
            None => ("⏸", "2", 0),
        };
        let time = match b {
            Some(a) if a.failed => format!(" failed after ⏱ {}", duration(a.end.unwrap_or(now) - a.start)),
            Some(a) if a.end.is_none() => {
                let spin = SPINNER[((now - self.start).max(0.0) * 10.0) as usize % SPINNER.len()];
                format!(" {spin} ⏱ {}", duration(now - a.start))
            }
            Some(a) => format!(" ⏱ {}", duration(a.end.unwrap_or(now) - a.start)),
            None => String::new(),
        };
        let note = if again { " ↴" } else { "" };
        let inner = format!("{prefix}{cont}");
        // Log lines sit above their node once the tree is turned over.
        let mut block = Vec::new();
        if let (Some(a), false) = (b, again) {
            let skip = a.lines.len().saturating_sub(tail);
            for l in a.lines.iter().skip(skip).rev() {
                block.push(Line { text: format!("┃ {inner}   {l}"), code: if a.failed { "31" } else { "2" } });
            }
        }
        block.insert(0, Line { text: format!("┃ {prefix}{branch}{mark} {name}{time}{note}"), code });
        out.push(block);
        if again {
            return;
        }
        let kids: Vec<&String> = self.inputs.get(drv).into_iter().flatten().filter(|i| self.shown(i, memo)).collect();
        for (i, k) in kids.iter().enumerate() {
            self.build_blocks(k, &inner, i + 1 == kids.len(), depth + 1, now, out, seen, memo);
        }
    }

    fn transfer_lines(&self, now: f64, down: bool, out: &mut Vec<Line>) {
        for a in self.acts.values().filter(|a| a.ty == act::COPY_PATH && a.end.is_none() && (a.str_field(2) == "local") == down) {
            let elapsed = (now - a.start).max(0.001);
            let rate = format!("{}/s", size((a.done as f64 / elapsed) as u64));
            let arrow = if down { '↓' } else { '↑' };
            let text = format!("┃ {arrow} {} {} / {} {rate} ⏱ {}", name_of(a.str_field(0)), size(a.done), size(a.expected), duration(now - a.start));
            out.push(Line { text, code: "36" });
        }
    }

    /// The summary bar: running, done, failed and waiting builds, finished
    /// downloads and uploads with their sizes, and the time taken.
    pub fn summary(&self, now: f64) -> String {
        let builds = || self.acts.values().filter(|a| a.ty == act::BUILD);
        let running = builds().filter(|a| a.end.is_none()).count();
        let failed = builds().filter(|a| a.failed).count();
        let done = builds().filter(|a| a.end.is_some() && !a.failed).count();
        let mut memo = BTreeMap::new();
        let waiting = self.inputs.keys().filter(|d| !self.builds.contains_key(*d) && self.shown(d, &mut memo)).count();
        let (mut down, mut downs, mut up, mut ups) = (0, 0, 0, 0);
        for a in self.acts.values().filter(|a| a.ty == act::COPY_PATH && a.end.is_some()) {
            if a.str_field(2) == "local" {
                down += a.done;
                downs += 1;
            } else {
                up += a.done;
                ups += 1;
            }
        }
        let mut s = format!("┗━ ∑ ⏵ {running} │ ✔ {done} │ ⚠ {failed} │ ⏸ {waiting}");
        if downs > 0 {
            s.push_str(&format!(" │ ↓ {downs} {}", size(down)));
        }
        if ups > 0 {
            s.push_str(&format!(" │ ↑ {ups} {}", size(up)));
        }
        s.push_str(&format!(" │ ⏱ {}", duration(now - self.start)));
        s
    }

    /// The frame at `now` for a terminal of `width` × `height`, laid out
    /// as nix-output-monitor draws it; the summary bar is the last line.
    pub fn render(&self, width: usize, height: usize, now: f64, color: bool) -> Vec<String> {
        let mut blocks = Vec::new();
        let mut seen = BTreeSet::new();
        let mut memo = BTreeMap::new();
        let mut roots: Vec<String> = self.roots.iter().filter(|r| self.shown(r, &mut memo)).cloned().collect();
        // Builds outside the known graph, e.g. on a daemon that resolved
        // derivations differently, are listed at the top level.
        let mut reach = BTreeSet::new();
        let mut stack: Vec<&String> = self.roots.iter().collect();
        while let Some(d) = stack.pop() {
            if reach.insert(d.clone()) {
                stack.extend(self.inputs.get(d).into_iter().flatten());
            }
        }
        roots.extend(self.builds.keys().filter(|b| !reach.contains(*b)).cloned());
        for r in &roots {
            self.build_blocks(r, "", true, 0, now, &mut blocks, &mut seen, &mut memo);
        }
        let mut lines = Vec::new();
        if !blocks.is_empty() {
            lines.push(Line { text: "┏━ Dependency Graph:".into(), code: "1" });
            lines.extend(blocks.into_iter().rev().flat_map(|b| b.into_iter().rev()));
        }
        for (down, title) in [(true, "Downloads"), (false, "Uploads")] {
            let mut t = Vec::new();
            self.transfer_lines(now, down, &mut t);
            if !t.is_empty() {
                let head = if lines.is_empty() { "┏━" } else { "┣━━━" };
                lines.push(Line { text: format!("{head} {title}"), code: "1" });
                lines.extend(t);
            }
        }
        let room = height.saturating_sub(1);
        if lines.len() > room {
            let cut = lines.len() - room + 1;
            lines.drain(..cut);
            lines.insert(0, Line { text: format!("┃ … {cut} more lines"), code: "2" });
        }
        let st = Style { color };
        let mut out: Vec<String> = lines.iter().map(|l| st.paint(l.code, &fit(&l.text, width))).collect();
        out.push(st.paint("1", &fit(&self.summary(now), width)));
        out
    }
}

struct Shared {
    state: State,
    /// Lines of the frame on screen, to be cleared before the next.
    drawn: usize,
    done: bool,
}

/// The tree drawn on stderr, redrawn ten times a second by a thread.
pub struct Live {
    shared: Arc<(Mutex<Shared>, Condvar)>,
    t0: Instant,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Live {
    pub fn start() -> Live {
        let t0 = Instant::now();
        let shared = Arc::new((Mutex::new(Shared { state: State::new(0.0), drawn: 0, done: false }), Condvar::new()));
        let s = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            let (m, cv) = &*s;
            let mut g = m.lock().unwrap();
            while !g.done {
                draw(&mut g, t0.elapsed().as_secs_f64(), false);
                g = cv.wait_timeout(g, Duration::from_millis(100)).unwrap().0;
            }
        });
        Live { shared, t0, thread: Mutex::new(Some(thread)) }
    }

    pub fn set_graph(&self, roots: Vec<String>, inputs: BTreeMap<String, Vec<String>>) {
        self.shared.0.lock().unwrap().state.set_graph(roots, inputs);
    }

    /// Stops redrawing and leaves the last frame on screen. Later calls do
    /// nothing.
    pub fn finish(&self) {
        {
            let mut g = self.shared.0.lock().unwrap();
            if g.done {
                return;
            }
            g.done = true;
            draw(&mut g, self.t0.elapsed().as_secs_f64(), true);
        }
        self.shared.1.notify_all();
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

/// Replaces the frame on screen with the current one; messages go above
/// it. A final frame shows only failed builds and the summary.
fn draw(g: &mut Shared, now: f64, last: bool) {
    let (w, h) = terminal_size().unwrap_or((80, 24));
    let mut err = std::io::stderr().lock();
    let mut buf = String::new();
    if g.drawn > 0 {
        buf.push_str(&format!("\x1b[{}A\r\x1b[J", g.drawn));
    }
    for m in g.state.take_messages() {
        buf.push_str(&m);
        buf.push('\n');
    }
    let frame = g.state.render(w, h, now, true);
    g.drawn = frame.len();
    for l in &frame {
        buf.push_str(l);
        buf.push('\n');
    }
    if last {
        g.drawn = 0;
    }
    let _ = err.write_all(buf.as_bytes());
    let _ = err.flush();
}

impl Sink for Live {
    fn event(&self, e: Event) {
        let now = self.t0.elapsed().as_secs_f64();
        let msg = matches!(e, Event::Msg { .. });
        self.shared.0.lock().unwrap().state.apply(e, now);
        if msg {
            self.shared.1.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replays a recorded stream (`<seconds> @nix {...}` per line) and
    /// renders it at 72 × 20 at the given times.
    fn replay(stream: &str, graph: &str, times: &[f64]) -> String {
        let mut st = State::new(0.0);
        let mut roots = Vec::new();
        let mut inputs = BTreeMap::new();
        for l in graph.lines().filter(|l| !l.is_empty()) {
            let (d, ins) = l.split_once(':').unwrap();
            if roots.is_empty() {
                roots.push(d.trim().to_string());
            }
            inputs.insert(d.trim().to_string(), ins.split_whitespace().map(String::from).collect());
        }
        st.set_graph(roots, inputs);
        let events: Vec<(f64, Event)> = stream
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let (t, j) = l.split_once(' ').unwrap();
                let e = if let Some(rest) = j.strip_prefix("failed ") {
                    let (id, err) = rest.split_once(' ').unwrap();
                    Event::Failed { id: id.parse().unwrap(), error: err.into() }
                } else {
                    Event::from_json(j).unwrap()
                };
                (t.parse().unwrap(), e)
            })
            .collect();
        let mut out = String::new();
        let mut i = 0;
        for &t in times {
            while i < events.len() && events[i].0 <= t {
                st.apply(events[i].1.clone(), events[i].0);
                i += 1;
            }
            out.push_str(&format!("--- t={t}\n"));
            for m in st.take_messages() {
                out.push_str(&format!("msg: {m}\n"));
            }
            for l in st.render(72, 20, t, false) {
                out.push_str(&l);
                out.push('\n');
            }
        }
        out
    }

    #[test]
    fn recorded_stream_matches_golden_frames() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/progress");
        let stream = std::fs::read_to_string(format!("{dir}/stream.txt")).unwrap();
        let graph = std::fs::read_to_string(format!("{dir}/graph.txt")).unwrap();
        let got = replay(&stream, &graph, &[0.5, 2.0, 3.5, 6.0]);
        let golden = format!("{dir}/frames.golden");
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&golden, &got).unwrap();
        }
        assert_eq!(got, std::fs::read_to_string(&golden).unwrap());
    }

    #[test]
    fn frame_fits_the_terminal() {
        let mut st = State::new(0.0);
        for i in 0..50 {
            st.apply(
                Event::Start { id: i, ty: act::BUILD, text: String::new(), fields: vec![format!("/nix/store/h-pkg{i}-with-a-long-name.drv").as_str().into()], parent: 0 },
                0.0,
            );
        }
        let f = st.render(MIN_WIDTH, MIN_HEIGHT, 1.0, false);
        assert_eq!(f.len(), MIN_HEIGHT);
        assert!(f.iter().all(|l| l.chars().map(columns).sum::<usize>() < MIN_WIDTH));
        assert!(f[0].starts_with("┃ … "));
    }
}
