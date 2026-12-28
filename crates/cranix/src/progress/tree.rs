//! The `tree` display, laid out as nix-output-monitor draws it: builds and
//! downloads along the derivation graph with a spinner, elapsed time, the
//! build phase and the last lines of their logs, other transfers with size
//! and rate, and a table of builds, downloads and uploads per host. [`State`] collects the events and
//! renders a frame for a given terminal size and time; [`Live`] redraws
//! that frame on stderr.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::Write;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use cranix_store::activity::{Field, act, res};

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
    /// The build phase, from `resSetPhase` or stdenv's `Running phase:`.
    phase: Option<String>,
}

impl Activity {
    fn str_field(&self, i: usize) -> &str {
        match self.fields.get(i) {
            Some(Field::Str(s)) => s,
            _ => "",
        }
    }

    fn running(&self) -> bool {
        self.end.is_none()
    }
}

/// What the display knows, fed with events and timestamps in seconds.
#[derive(Debug, Default)]
pub struct State {
    acts: BTreeMap<u64, Activity>,
    /// Build activity of each derivation, the latest one.
    builds: BTreeMap<String, u64>,
    /// Copy activity of each store path, the latest one.
    copies: HashMap<String, u64>,
    roots: Vec<String>,
    inputs: HashMap<String, Vec<String>>,
    /// Output paths of each derivation in the graph.
    outputs: HashMap<String, Vec<String>>,
    /// The derivations that the roots lead to, and their output paths.
    reached: HashSet<String>,
    reached_outputs: HashSet<String>,
    /// Messages not printed yet; they go above the tree for good.
    pending: Vec<String>,
    start: f64,
}

/// What a derivation in the graph is doing.
enum Node<'a> {
    Build(&'a Activity),
    Download(&'a Activity),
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
    cranix_core::units::human_size(bytes)
}

/// Columns `c` takes in a terminal. Every symbol the display uses is
/// narrow in Unicode's East Asian Width.
fn columns(_c: char) -> usize {
    1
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

/// The lines of one part of a frame and whether they stay on screen when
/// the frame is short of rows; running and failed nodes do.
struct Block {
    lines: Vec<Line>,
    keep: bool,
}

/// One line of a frame: its text and how to paint it.
struct Line {
    text: String,
    code: &'static str,
}

impl State {
    pub fn new(start: f64) -> State {
        State {
            start,
            ..State::default()
        }
    }

    pub fn set_graph(
        &mut self,
        roots: Vec<String>,
        inputs: BTreeMap<String, Vec<String>>,
        outputs: BTreeMap<String, Vec<String>>,
    ) {
        self.roots = roots;
        self.inputs = inputs.into_iter().collect();
        self.outputs = outputs.into_iter().collect();
        self.reached.clear();
        let mut stack: Vec<&String> = self.roots.iter().collect();
        while let Some(d) = stack.pop() {
            if self.reached.insert(d.clone()) {
                stack.extend(self.inputs.get(d).into_iter().flatten());
            }
        }
        self.reached_outputs = (self.outputs.iter())
            .filter(|(d, _)| self.reached.contains(*d))
            .flat_map(|(_, o)| o.iter().cloned())
            .collect();
    }

    pub fn apply(&mut self, e: Event, now: f64) {
        match e {
            Event::Start {
                id,
                ty,
                text: _,
                fields,
                parent: _,
            } => {
                let a = Activity {
                    ty,
                    fields,
                    start: now,
                    end: None,
                    failed: false,
                    lines: VecDeque::new(),
                    done: 0,
                    expected: 0,
                    phase: None,
                };
                match ty {
                    act::BUILD => {
                        self.builds.insert(a.str_field(0).to_string(), id);
                    }
                    act::COPY_PATH => {
                        self.copies.insert(a.str_field(0).to_string(), id);
                    }
                    _ => {}
                }
                self.acts.insert(id, a);
            }
            Event::Result { id, ty, fields } => {
                let Some(a) = self.acts.get_mut(&id) else {
                    return;
                };
                match (ty, fields.as_slice()) {
                    (res::BUILD_LOG_LINE, [Field::Str(l), ..]) => {
                        if let Some(p) = l.strip_prefix("Running phase: ") {
                            a.phase = Some(p.trim().to_string());
                        }
                        a.lines.push_back(l.clone());
                        while a.lines.len() > FAILED_TAIL {
                            a.lines.pop_front();
                        }
                    }
                    (res::SET_PHASE, [Field::Str(p), ..]) => a.phase = Some(p.clone()),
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

    /// The download of an output of `drv`, the running one first.
    fn download(&self, drv: &str) -> Option<&Activity> {
        let mut found: Option<&Activity> = None;
        for o in self.outputs.get(drv).into_iter().flatten() {
            if let Some(a) = self.copies.get(o).and_then(|id| self.acts.get(id))
                && a.str_field(2) == "local"
                && found.is_none_or(|f| !f.running())
            {
                found = Some(a);
            }
        }
        found
    }

    fn node(&self, drv: &str) -> Option<Node<'_>> {
        if let Some(a) = self.builds.get(drv).and_then(|id| self.acts.get(id)) {
            return Some(Node::Build(a));
        }
        self.download(drv).map(Node::Download)
    }

    /// Whether `drv` is finished: built or downloaded.
    fn finished(&self, drv: &str) -> bool {
        match self.node(drv) {
            Some(Node::Build(a)) => !a.running() && !a.failed,
            Some(Node::Download(a)) => !a.running(),
            _ => false,
        }
    }

    /// Whether `drv` or one of its inputs has something to show.
    fn shown<'a>(&'a self, drv: &'a str, memo: &mut HashMap<&'a str, bool>) -> bool {
        if let Some(&s) = memo.get(drv) {
            return s;
        }
        memo.insert(drv, false);
        let s = self.node(drv).is_some()
            | self
                .inputs
                .get(drv)
                .into_iter()
                .flatten()
                .fold(false, |acc, i| self.shown(i, memo) | acc);
        memo.insert(drv, s);
        s
    }

    fn spinner(&self, now: f64) -> char {
        SPINNER[((now - self.start).max(0.0) * 10.0) as usize % SPINNER.len()]
    }

    /// The node of `drv` and its log tail as one block, then the blocks of
    /// its inputs, drawn top-down; [`State::render`] turns them upside down
    /// so that, as in nix-output-monitor, inputs stand above what needs them.
    #[allow(clippy::too_many_arguments)]
    fn build_blocks<'a>(
        &'a self,
        drv: &'a str,
        prefix: &str,
        last: bool,
        depth: usize,
        now: f64,
        out: &mut Vec<Block>,
        seen: &mut HashSet<&'a str>,
        memo: &mut HashMap<&'a str, bool>,
    ) {
        let branch = if depth == 0 {
            ""
        } else if last {
            "┌─ "
        } else {
            "├─ "
        };
        let cont = if depth == 0 {
            ""
        } else if last {
            "   "
        } else {
            "│  "
        };
        let name = name_of(drv);
        // As in nix-output-monitor, a shared input is drawn once.
        if !seen.insert(drv) {
            return;
        }
        let kids: Vec<&String> = self
            .inputs
            .get(drv)
            .into_iter()
            .flatten()
            .filter(|i| self.shown(i, memo))
            .collect();
        let keep = matches!(
            self.node(drv),
            Some(Node::Build(a) | Node::Download(a)) if a.running() || a.failed
        );
        let (head, code, tail): (String, &'static str, Option<&Activity>) = match self.node(drv) {
            Some(Node::Build(a)) if a.failed => (
                format!(
                    "⚠ {name} failed after ⏱ {}",
                    duration(a.end.unwrap_or(now) - a.start)
                ),
                "1;31",
                Some(a),
            ),
            Some(Node::Build(a)) if a.running() => {
                let phase = a
                    .phase
                    .as_ref()
                    .map(|p| format!(" ({p})"))
                    .unwrap_or_default();
                (
                    format!(
                        "⏵ {name}{phase} {} ⏳ {}",
                        self.spinner(now),
                        duration(now - a.start)
                    ),
                    "33",
                    Some(a),
                )
            }
            Some(Node::Build(a)) => (
                format!("✔ {name} ⏱ {}", duration(a.end.unwrap_or(now) - a.start)),
                "32",
                None,
            ),
            Some(Node::Download(a)) if a.running() => {
                let rate = size((a.done as f64 / (now - a.start).max(0.001)) as u64);
                (
                    format!(
                        "↓ ⏵ {name} {} {rate}/s ⏳ {}",
                        cranix_core::units::human_size_pair(a.done, a.expected),
                        duration(now - a.start)
                    ),
                    "33",
                    None,
                )
            }
            Some(Node::Download(a)) => (format!("↓ ✔ {name} {}", size(a.done)), "32", None),
            None => {
                let open = kids.iter().filter(|k| !self.finished(k)).count();
                let waiting = if open > 0 {
                    format!(" waiting for {open} ⏵")
                } else {
                    String::new()
                };
                (format!("⏸ {name}{waiting}"), "34", None)
            }
        };
        let inner = format!("{prefix}{cont}");
        // Log lines sit above their node once the tree is turned over.
        let mut block = Vec::new();
        if let Some(a) = tail {
            let n = if a.failed { FAILED_TAIL } else { RUNNING_TAIL };
            let skip = a.lines.len().saturating_sub(n);
            for l in a.lines.iter().skip(skip).rev() {
                block.push(Line {
                    text: format!("┃ {inner}   {l}"),
                    code: if a.failed { "31" } else { "2" },
                });
            }
        }
        block.insert(
            0,
            Line {
                text: format!("┃ {prefix}{branch}{head}"),
                code,
            },
        );
        out.push(Block { lines: block, keep });
        for (i, k) in kids.iter().enumerate() {
            self.build_blocks(
                k,
                &inner,
                i + 1 == kids.len(),
                depth + 1,
                now,
                out,
                seen,
                memo,
            );
        }
    }

    /// Running copies that are not a node of the graph: downloads of
    /// paths outside it and uploads.
    fn transfer_lines(&self, now: f64, out: &mut Vec<Line>) {
        for a in self
            .acts
            .values()
            .filter(|a| a.ty == act::COPY_PATH && a.running())
            .filter(|a| !self.reached_outputs.contains(a.str_field(0)))
        {
            let down = a.str_field(2) == "local";
            let rate = size((a.done as f64 / (now - a.start).max(0.001)) as u64);
            let arrow = if down { "↓" } else { "↑" };
            let text = format!(
                "┃ {arrow} ⏵ {} {} {rate}/s ⏳ {}",
                name_of(a.str_field(0)),
                cranix_core::units::human_size_pair(a.done, a.expected),
                duration(now - a.start)
            );
            out.push(Line { text, code: "33" });
        }
    }

    /// nix-output-monitor's table: per host the running, done, failed and
    /// waiting builds, running and done downloads and uploads, then the
    /// sums and the time taken.
    fn table<'a>(&'a self, now: f64, memo: &mut HashMap<&'a str, bool>) -> Vec<Line> {
        #[derive(Default, Clone, Copy)]
        struct Row {
            run: usize,
            done: usize,
            failed: usize,
            wait: usize,
            down_run: usize,
            down_done: usize,
            up_run: usize,
            up_done: usize,
        }
        let mut hosts: BTreeMap<String, Row> = BTreeMap::new();
        let host = |h: &str| {
            if h.is_empty() || h == "local" {
                "localhost".to_string()
            } else {
                h.to_string()
            }
        };
        for a in self.acts.values() {
            match a.ty {
                act::BUILD => {
                    let r = hosts.entry(host(a.str_field(1))).or_default();
                    match (a.running(), a.failed) {
                        (_, true) => r.failed += 1,
                        (true, _) => r.run += 1,
                        _ => r.done += 1,
                    }
                }
                act::COPY_PATH if a.str_field(2) == "local" => {
                    let r = hosts.entry(host(a.str_field(1))).or_default();
                    if a.running() {
                        r.down_run += 1
                    } else {
                        r.down_done += 1
                    }
                }
                act::COPY_PATH => {
                    let r = hosts.entry(host(a.str_field(2))).or_default();
                    if a.running() {
                        r.up_run += 1
                    } else {
                        r.up_done += 1
                    }
                }
                _ => {}
            }
        }
        let waiting = self
            .inputs
            .keys()
            .filter(|d| self.node(d).is_none() && self.shown(d, memo))
            .count();
        let mut sum = Row {
            wait: waiting,
            ..Row::default()
        };
        for r in hosts.values() {
            sum.run += r.run;
            sum.done += r.done;
            sum.failed += r.failed;
            sum.down_run += r.down_run;
            sum.down_done += r.down_done;
            sum.up_run += r.up_run;
            sum.up_done += r.up_done;
        }
        let builds = |r: &Row, sum: bool| {
            let mut s = format!("⏵ {}  ✔ {}  ⚠ {}", r.run, r.done, r.failed);
            if sum {
                s.push_str(&format!("  ⏸ {}", r.wait));
            }
            s
        };
        let downs = |r: &Row| format!("⏵ {}  ↓ {}", r.down_run, r.down_done);
        let ups = |r: &Row| format!("⏵ {}  ↑ {}", r.up_run, r.up_done);
        let width = |s: &str| s.chars().map(columns).sum::<usize>();
        let pad = |s: String, w: usize| {
            let n = w.saturating_sub(width(&s));
            format!("{s}{}", " ".repeat(n))
        };
        // Columns without anything to count are left out.
        let show_down = sum.down_run + sum.down_done > 0;
        let show_up = sum.up_run + sum.up_done > 0;
        let wb = width(&builds(&sum, true));
        let wd = width(&downs(&sum)).max("Downloads".len());
        let wu = width(&ups(&sum)).max("Uploads".len());
        let row = |lead: &str, b: String, d: String, u: String, last: &str| {
            let mut t = format!("{lead}{}", pad(b, wb));
            if show_down {
                t.push_str(&format!(" ┃ {}", pad(d, wd)));
            }
            if show_up {
                t.push_str(&format!(" ┃ {}", pad(u, wu)));
            }
            t.push_str(&format!(" ┃ {last}"));
            t
        };
        let mut out = vec![Line {
            text: row(
                "┣━━━ ",
                "Builds".into(),
                "Downloads".into(),
                "Uploads".into(),
                "Host",
            ),
            code: "1",
        }];
        for (h, r) in &hosts {
            out.push(Line {
                text: row("┃    ", builds(r, false), downs(r), ups(r), h),
                code: "0",
            });
        }
        let total = format!("⏱ {}", duration(now - self.start));
        out.push(Line {
            text: row("┗━ ∑ ", builds(&sum, true), downs(&sum), ups(&sum), &total),
            code: "1",
        });
        out
    }

    /// The frame at `now` for a terminal of `width` × `height`, laid out
    /// as nix-output-monitor draws it, with its table at the bottom.
    pub fn render(&self, width: usize, height: usize, now: f64, color: bool) -> Vec<String> {
        let mut blocks = Vec::new();
        let mut seen = HashSet::new();
        let mut memo = HashMap::new();
        let mut roots: Vec<&String> = self
            .roots
            .iter()
            .filter(|r| self.shown(r, &mut memo))
            .collect();
        // Builds outside the known graph, e.g. on a daemon that resolved
        // derivations differently, are listed at the top level.
        roots.extend(self.builds.keys().filter(|b| !self.reached.contains(*b)));
        for r in roots {
            self.build_blocks(r, "", true, 0, now, &mut blocks, &mut seen, &mut memo);
        }
        // The frame top-down, in blocks that are left out as a whole.
        let mut frame = Vec::new();
        if !blocks.is_empty() {
            frame.push(Block {
                lines: vec![Line {
                    text: "┏━ Dependency Graph:".into(),
                    code: "1",
                }],
                keep: true,
            });
            frame.extend(blocks.into_iter().rev().map(|mut b| {
                b.lines.reverse();
                b
            }));
        }
        let mut t = Vec::new();
        self.transfer_lines(now, &mut t);
        if !t.is_empty() {
            t.insert(
                0,
                Line {
                    text: if frame.is_empty() {
                        "┏━ Transfers:"
                    } else {
                        "┣━ Transfers:"
                    }
                    .into(),
                    code: "1",
                },
            );
            frame.push(Block {
                lines: t,
                keep: true,
            });
        }
        let table = self.table(now, &mut memo);
        // The last row stays free: a frame as tall as the terminal pushes
        // its first line into the scrollback on every redraw.
        let room = height.saturating_sub(1).saturating_sub(table.len());
        let mut lines = fit_rows(frame, room);
        lines.extend(table);
        let st = Style { color };
        lines
            .iter()
            .map(|l| st.paint(l.code, &fit(&l.text, width)))
            .collect()
    }
}

/// The lines of `frame` in at most `room` rows. Blocks of finished and
/// waiting nodes go first, from the top, so that running and failed ones
/// stay in view; after them the top lines go. A line at the top counts
/// what was left out.
fn fit_rows(frame: Vec<Block>, room: usize) -> Vec<Line> {
    let total: usize = frame.iter().map(|b| b.lines.len()).sum();
    if total <= room {
        return frame.into_iter().flat_map(|b| b.lines).collect();
    }
    let budget = room.saturating_sub(1);
    let mut over = total - budget;
    let mut hidden = 0;
    let mut lines = Vec::new();
    for b in frame {
        if over > 0 && !b.keep {
            over = over.saturating_sub(b.lines.len());
            hidden += b.lines.len();
        } else {
            lines.extend(b.lines);
        }
    }
    let cut = lines.len().saturating_sub(budget);
    lines.drain(..cut);
    hidden += cut;
    if room > 0 {
        // Below the heading, while it is on screen.
        let at = usize::from(cut == 0 && !lines.is_empty());
        lines.insert(
            at,
            Line {
                text: format!("┃ … {hidden} more lines"),
                code: "2",
            },
        );
    }
    lines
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
        let shared = Arc::new((
            Mutex::new(Shared {
                state: State::new(0.0),
                drawn: 0,
                done: false,
            }),
            Condvar::new(),
        ));
        let s = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            let (m, cv) = &*s;
            let mut g = m.lock().unwrap();
            while !g.done {
                draw(&mut g, t0.elapsed().as_secs_f64(), false);
                g = cv.wait_timeout(g, Duration::from_millis(100)).unwrap().0;
            }
        });
        Live {
            shared,
            t0,
            thread: Mutex::new(Some(thread)),
        }
    }

    pub fn set_graph(
        &self,
        roots: Vec<String>,
        inputs: BTreeMap<String, Vec<String>>,
        outputs: BTreeMap<String, Vec<String>>,
    ) {
        self.shared
            .0
            .lock()
            .unwrap()
            .state
            .set_graph(roots, inputs, outputs);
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
/// it.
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
        super::record(&e);
        let now = self.t0.elapsed().as_secs_f64();
        let msg = matches!(e, Event::Msg { .. });
        let mut g = self.shared.0.lock().unwrap();
        match e {
            // Nothing draws it any more.
            Event::Msg { text, .. } if g.done => eprintln!("{text}"),
            e => g.state.apply(e, now),
        }
        drop(g);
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
        let mut outputs: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for l in graph.lines().filter(|l| !l.is_empty()) {
            if let Some(o) = l.strip_prefix("out ") {
                let (d, p) = o.split_once(' ').unwrap();
                outputs
                    .entry(d.to_string())
                    .or_default()
                    .push(p.to_string());
                continue;
            }
            let (d, ins) = l.split_once(':').unwrap();
            if roots.is_empty() {
                roots.push(d.trim().to_string());
            }
            inputs.insert(
                d.trim().to_string(),
                ins.split_whitespace().map(String::from).collect(),
            );
        }
        st.set_graph(roots, inputs, outputs);
        let events: Vec<(f64, Event)> = stream
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let (t, j) = l.split_once(' ').unwrap();
                let e = if let Some(rest) = j.strip_prefix("failed ") {
                    let (id, err) = rest.split_once(' ').unwrap();
                    Event::Failed {
                        id: id.parse().unwrap(),
                        error: err.into(),
                    }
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
                Event::Start {
                    id: i,
                    ty: act::BUILD,
                    text: String::new(),
                    fields: vec![
                        format!("/nix/store/h-pkg{i}-with-a-long-name.drv")
                            .as_str()
                            .into(),
                    ],
                    parent: 0,
                },
                0.0,
            );
        }
        let f = st.render(MIN_WIDTH, MIN_HEIGHT, 1.0, false);
        assert_eq!(f.len(), MIN_HEIGHT - 1);
        assert!(
            f.iter()
                .all(|l| l.chars().map(columns).sum::<usize>() < MIN_WIDTH)
        );
        assert!(f[0].starts_with("┃ … "));
    }

    fn build(id: u64, name: &str) -> Event {
        Event::Start {
            id,
            ty: act::BUILD,
            text: String::new(),
            fields: vec![format!("/nix/store/h-{name}.drv").as_str().into()],
            parent: 0,
        }
    }

    #[test]
    fn running_builds_stay_in_view() {
        let mut st = State::new(0.0);
        let mut inputs = BTreeMap::new();
        let mut kids = Vec::new();
        for i in 0..40 {
            kids.push(format!("/nix/store/h-dep{i}.drv"));
        }
        inputs.insert("/nix/store/h-top.drv".to_string(), kids);
        st.set_graph(vec!["/nix/store/h-top.drv".into()], inputs, BTreeMap::new());
        // dep0 and dep39 run, the rest has finished.
        for i in 0..40 {
            st.apply(build(i, &format!("dep{i}")), 0.0);
            if i != 0 && i != 39 {
                st.apply(Event::Stop { id: i }, 0.5);
            }
        }
        let f = st.render(60, 16, 1.0, false);
        assert_eq!(f.len(), 15);
        let shown = |n: &str| f.iter().any(|l| l.contains(&format!("⏵ {n} ")));
        assert!(shown("dep0"), "{f:#?}");
        assert!(shown("dep39"), "{f:#?}");
        assert!(f[0].starts_with("┏━ Dependency Graph:"), "{f:#?}");
        assert!(f[1].starts_with("┃ … "), "{f:#?}");
        let running: Vec<_> = f.iter().filter(|l| l.contains("⏵ dep")).collect();
        assert!(running.iter().all(|l| l.contains('⏳') && !l.contains('⏱')));
    }
}
