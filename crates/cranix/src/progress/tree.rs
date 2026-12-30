//! The `tree` display, laid out as nix-output-monitor draws it: builds and
//! downloads along the derivation graph with a spinner, elapsed time, the
//! build phase and the last lines of their logs, other transfers with size
//! and rate, and a table of builds, downloads and uploads per host. [`State`]
//! collects the events and renders a frame for a given terminal size and
//! time, which [`super::live::Live`] draws on stderr.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::Duration;

use cranix_store::activity::{Field, act, name_of, res};

use super::live::Display;
use super::paint::{self, BLUE, BOLD, FAINT, GREEN, RED, YELLOW, fit, paint, width};
use super::{Event, Graph, str_field};

pub const MIN_WIDTH: usize = 40;
pub const MIN_HEIGHT: usize = 8;
/// Log lines shown under a running build.
const RUNNING_TAIL: usize = 3;
/// Log lines shown under a failed build.
const FAILED_TAIL: usize = 10;
/// What runs for less, in seconds, has no status line.
const STATUS_DELAY: f64 = 0.2;
const SPINNER: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

#[derive(Debug)]
struct Activity {
    ty: u64,
    text: String,
    fields: Vec<Field>,
    start: f64,
    end: Option<f64>,
    failed: bool,
    cancelled: bool,
    lines: VecDeque<String>,
    done: u64,
    expected: u64,
    /// The build phase, from `resSetPhase` or stdenv's `Running phase:`.
    phase: Option<String>,
}

impl Activity {
    fn str_field(&self, i: usize) -> &str {
        str_field(&self.fields, i)
    }

    fn running(&self) -> bool {
        self.end.is_none()
    }

    fn phase_suffix(&self) -> String {
        let phase = self.phase.as_ref();
        phase.map_or(String::new(), |p| format!(" ({p})"))
    }

    /// The line of a running copy.
    fn transfer(&self, arrow: &str, now: f64) -> String {
        let secs = now - self.start;
        let rate = size((self.done as f64 / secs.max(0.001)) as u64);
        let name = name_of(self.str_field(0));
        let sizes = cranix_core::units::human_size_pair(self.done, self.expected);
        let took = paint(FAINT, &format!("⏳ {}", duration(secs)));
        let head = paint(YELLOW, &format!("{arrow} ⏵ {name}"));
        format!("{head} {sizes} {rate}/s {took}")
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
    /// When the first build or copy began.
    start: Option<f64>,
    /// The time of day at the end.
    ended: Option<String>,
}

/// What a derivation in the graph is doing.
enum Node<'a> {
    Build(&'a Activity),
    Download(&'a Activity),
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

/// The lines of one part of a frame and whether they stay on screen when
/// the frame is short of rows; running and failed nodes do.
struct Block {
    lines: Vec<String>,
    keep: bool,
}

impl State {
    fn set_graph(&mut self, graph: Graph) {
        // An earlier build of the same command stays in the tree.
        let new = graph.roots.into_iter().filter(|r| !self.roots.contains(r));
        let new: Vec<String> = new.collect();
        self.roots.extend(new);
        self.inputs.extend(graph.inputs);
        self.outputs.extend(graph.outputs);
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

    fn apply(&mut self, e: Event, now: f64) {
        match e {
            Event::Start {
                id,
                ty,
                text,
                fields,
                ..
            } => {
                let a = Activity {
                    ty,
                    text,
                    fields,
                    start: now,
                    end: None,
                    failed: false,
                    cancelled: false,
                    lines: VecDeque::new(),
                    done: 0,
                    expected: 0,
                    phase: None,
                };
                if matches!(ty, act::BUILD | act::COPY_PATH) {
                    self.start.get_or_insert(now);
                }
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
                        a.lines.push_back(paint::plain(l.trim_end()));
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
                let Some(a) = self.acts.get_mut(&id) else {
                    return;
                };
                match a.ty {
                    act::BUILD | act::COPY_PATH => {
                        a.end.get_or_insert(now);
                    }
                    _ => {
                        self.acts.remove(&id);
                    }
                }
            }
            Event::Machine { id, machine, .. } => {
                if let Some(a) = self.acts.get_mut(&id)
                    && let Some(on) = a.fields.get_mut(1)
                {
                    *on = Field::Str(machine);
                }
            }
            Event::Failed { id } => {
                if let Some(a) = self.acts.get_mut(&id) {
                    a.failed = true;
                }
            }
            Event::Cancelled { id } => {
                if let Some(a) = self.acts.get_mut(&id) {
                    a.cancelled = true;
                }
            }
            Event::Msg { .. } | Event::Info { .. } => {}
        }
    }

    /// Whether there is a build or a copy to show.
    fn has_nodes(&self) -> bool {
        self.start.is_some()
    }

    /// The line for what goes on before anything is built or copied.
    fn status(&self, now: f64) -> Option<String> {
        let mut running = self.acts.values().rev().filter(|a| a.running());
        let a = running.find(|a| !a.text.is_empty() && now - a.start > STATUS_DELAY)?;
        let spinner = paint(BLUE, &self.spinner(now).to_string());
        let time = paint(FAINT, &duration(now - a.start));
        Some(format!("{spinner} {} {time}", a.text))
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
            Some(Node::Build(a)) => !a.running() && !a.failed && !a.cancelled,
            Some(Node::Download(a)) => !a.running(),
            _ => false,
        }
    }

    fn failed(&self, drv: &str) -> bool {
        matches!(self.node(drv), Some(Node::Build(a)) if a.failed)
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
        SPINNER[(now * 10.0) as usize % SPINNER.len()]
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
        let time = |icon: char, secs: f64| paint(FAINT, &format!("{icon} {}", duration(secs)));
        let (head, tail): (String, Option<&Activity>) = match self.node(drv) {
            Some(Node::Build(a)) if a.failed => {
                let took = time('⏱', a.end.unwrap_or(now) - a.start);
                let head = paint(RED, &format!("⚠ {name} failed{}", a.phase_suffix()));
                (format!("{head} after {took}"), Some(a))
            }
            Some(Node::Build(a)) if a.cancelled => {
                let took = time('⏱', a.end.unwrap_or(now) - a.start);
                let head = paint(BLUE, &format!("⏹ {name}"));
                (format!("{head} stopped after {took}"), None)
            }
            Some(Node::Build(a)) if a.running() => {
                let head = paint(YELLOW, &format!("⏵ {name}"));
                let phase = paint(BOLD, &a.phase_suffix());
                let took = time('⏳', now - a.start);
                (
                    format!("{head}{phase} {} {took}", self.spinner(now)),
                    Some(a),
                )
            }
            Some(Node::Build(a)) => {
                let took = time('⏱', a.end.unwrap_or(now) - a.start);
                (
                    format!("{} {took}", paint(GREEN, &format!("✔ {name}"))),
                    None,
                )
            }
            Some(Node::Download(a)) if a.running() => (a.transfer("↓", now), None),
            Some(Node::Download(a)) => {
                let head = paint(GREEN, &format!("↓ ✔ {name}"));
                (format!("{head} {}", size(a.done)), None)
            }
            None => {
                let open = kids.iter().filter(|k| !self.finished(k)).count();
                let failed = kids.iter().filter(|k| self.failed(k)).count();
                let waiting = match open {
                    0 => String::new(),
                    _ if failed > 0 => paint(FAINT, &format!(" stopped by {failed} ⚠")),
                    _ => paint(FAINT, &format!(" waiting for {open} ⏵")),
                };
                (
                    format!("{}{waiting}", paint(BLUE, &format!("⏸ {name}"))),
                    None,
                )
            }
        };
        let inner = format!("{prefix}{cont}");
        // Log lines sit above their node once the tree is turned over.
        let mut block = Vec::new();
        // The error that follows the last frame has them.
        if let Some(a) = tail.filter(|_| self.ended.is_none()) {
            let n = if a.failed { FAILED_TAIL } else { RUNNING_TAIL };
            let skip = a.lines.len().saturating_sub(n);
            for l in a.lines.iter().skip(skip).rev() {
                let code = if a.failed { "31" } else { FAINT };
                block.push(format!("┃ {inner}   {}", paint(code, l)));
            }
        }
        block.insert(0, format!("┃ {prefix}{branch}{head}"));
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
    fn transfer_lines(&self, now: f64, out: &mut Vec<String>) {
        for a in self
            .acts
            .values()
            .filter(|a| a.ty == act::COPY_PATH && a.running())
            .filter(|a| !self.reached_outputs.contains(a.str_field(0)))
        {
            let arrow = if a.str_field(2) == "local" {
                "↓"
            } else {
                "↑"
            };
            out.push(format!("┃ {}", a.transfer(arrow, now)));
        }
    }

    /// nix-output-monitor's table: per host the running, done, failed and
    /// waiting builds, running and done downloads and uploads, then the
    /// sums and the time taken.
    fn table<'a>(&'a self, now: f64, memo: &mut HashMap<&'a str, bool>) -> Vec<String> {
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
                        _ if a.cancelled => r.wait += 1,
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
            sum.wait += r.wait;
            sum.down_run += r.down_run;
            sum.down_done += r.down_done;
            sum.up_run += r.up_run;
            sum.up_done += r.up_done;
        }
        // What there is none of is faint.
        let count = |code: &str, icon: &str, n: usize| {
            let code = if n == 0 { FAINT } else { code };
            paint(code, &format!("{icon} {n}"))
        };
        let builds = |r: &Row, sum: bool| {
            let run = count(YELLOW, "⏵", r.run);
            let done = count(GREEN, "✔", r.done);
            let failed = count(RED, "⚠", r.failed);
            let wait = match sum {
                true => format!("  {}", count(BLUE, "⏸", r.wait)),
                false => String::new(),
            };
            format!("{run}  {done}  {failed}{wait}")
        };
        let copies = |arrow: &str, run: usize, done: usize| {
            format!("{}  {}", count(YELLOW, "⏵", run), count(GREEN, arrow, done))
        };
        let downs = |r: &Row| copies("↓", r.down_run, r.down_done);
        let ups = |r: &Row| copies("↑", r.up_run, r.up_done);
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
        let bold = |s: &str| paint(BOLD, s);
        let mut out = vec![row(
            &bold("┣━━━ "),
            bold("Builds"),
            bold("Downloads"),
            bold("Uploads"),
            &bold("Host"),
        )];
        for (h, r) in &hosts {
            out.push(row("┃    ", builds(r, false), downs(r), ups(r), h));
        }
        let took = duration(now - self.start.unwrap_or(now));
        let total = match &self.ended {
            None => format!("⏱ {took}"),
            Some(at) if sum.failed > 0 => {
                let s = if sum.failed == 1 { "" } else { "s" };
                let failed = format!("Failed {} build{s} at {at} after {took}", sum.failed);
                paint(RED, &failed)
            }
            Some(at) => paint(GREEN, &format!("Finished at {at} after {took}")),
        };
        let (b, d, u) = (builds(&sum, true), downs(&sum), ups(&sum));
        out.push(row(&bold("┗━ ∑ "), b, d, u, &total));
        out
    }

    /// The frame at `now` for a terminal of `width` × `height`, laid out
    /// as nix-output-monitor draws it, with its table at the bottom.
    fn render(&self, width: usize, height: usize, now: f64, color: bool) -> Vec<String> {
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
                lines: vec![paint(BOLD, "┏━ Dependency Graph:")],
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
            let corner = if frame.is_empty() { "┏" } else { "┣" };
            t.insert(0, paint(BOLD, &format!("{corner}━ Transfers:")));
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
        // The last column stays free too, so that no line wraps.
        let shown = lines.iter().map(|l| fit(l, width.saturating_sub(1)));
        match color {
            true => shown.collect(),
            false => shown.map(|l| paint::plain(&l)).collect(),
        }
    }
}

/// The lines of `frame` in at most `room` rows. Blocks of finished and
/// waiting nodes go first, from the top, so that running and failed ones
/// stay in view; after them the top lines go. A line at the top counts
/// what was left out.
fn fit_rows(frame: Vec<Block>, room: usize) -> Vec<String> {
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
            format!("┃ {}", paint(FAINT, &format!("… {hidden} more lines"))),
        );
    }
    lines
}

impl Display for State {
    const PERIOD: Duration = Duration::from_millis(100);

    fn apply(&mut self, e: Event, now: f64) {
        State::apply(self, e, now);
    }

    fn prints(&self, e: &Event) -> bool {
        // The tree has the activities.
        !matches!(e, Event::Start { .. } | Event::Machine { .. })
    }

    fn frame(&mut self, (width, height): (usize, usize), now: f64) -> Vec<String> {
        match self.has_nodes() {
            true => self.render(width, height, now, true),
            false => self
                .status(now)
                .map(|l| fit(&l, width - 1))
                .into_iter()
                .collect(),
        }
    }

    fn last_frame(&mut self, (width, height): (usize, usize), now: f64) -> Vec<String> {
        self.ended = Some(clock());
        match self.has_nodes() {
            true => self.render(width, height, now, true),
            false => Vec::new(),
        }
    }

    fn is_idle(&self) -> bool {
        !self.acts.values().any(Activity::running)
    }

    fn set_graph(&mut self, graph: Graph) {
        State::set_graph(self, graph);
    }

    fn shows_graph(&self) -> bool {
        true
    }
}

/// The time of day.
fn clock() -> String {
    // SAFETY: both functions fill in or read the values they are given.
    let t = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&now, &mut t);
        t
    };
    format!("{:02}:{:02}:{:02}", t.tm_hour, t.tm_min, t.tm_sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Replays a recorded stream (`<seconds> @nix {...}` per line) and
    /// renders it at 72 × 20 at the given times.
    fn replay(stream: &str, graph: &str, times: &[f64]) -> String {
        let mut st = State::default();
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
        st.set_graph(Graph {
            roots,
            inputs,
            outputs,
        });
        let events: Vec<(f64, Event)> = stream
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let (t, j) = l.split_once(' ').unwrap();
                let e = if let Some(rest) = j.strip_prefix("failed ") {
                    let (id, _) = rest.split_once(' ').unwrap();
                    Event::Failed {
                        id: id.parse().unwrap(),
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
        let mut st = State::default();
        for i in 0..50 {
            st.apply(
                Event::Start {
                    id: i,
                    level: 3,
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
        assert!(f.iter().all(|l| width(l) < MIN_WIDTH));
        assert!(f[0].starts_with("┃ … "));
    }

    fn build(id: u64, name: &str) -> Event {
        Event::Start {
            id,
            level: 3,
            ty: act::BUILD,
            text: String::new(),
            fields: vec![format!("/nix/store/h-{name}.drv").as_str().into()],
            parent: 0,
        }
    }

    #[test]
    fn cancelled_builds_are_not_done() {
        let mut st = State::default();
        st.apply(build(1, "one"), 0.0);
        st.apply(build(2, "two"), 0.0);
        st.apply(Event::Failed { id: 1 }, 0.4);
        st.apply(Event::Stop { id: 1 }, 0.4);
        st.apply(Event::Cancelled { id: 2 }, 0.5);
        st.apply(Event::Stop { id: 2 }, 0.5);
        let f = st.render(60, 16, 1.0, false).join("\n");
        assert!(f.contains("⏹ two stopped after ⏱ 0.5s"), "{f}");
        assert!(f.contains("∑ ⏵ 0  ✔ 0  ⚠ 1  ⏸ 1"), "{f}");
    }

    #[test]
    fn running_builds_stay_in_view() {
        let mut st = State::default();
        let mut inputs = BTreeMap::new();
        let mut kids = Vec::new();
        for i in 0..40 {
            kids.push(format!("/nix/store/h-dep{i}.drv"));
        }
        inputs.insert("/nix/store/h-top.drv".to_string(), kids);
        st.set_graph(Graph {
            roots: vec!["/nix/store/h-top.drv".into()],
            inputs,
            outputs: BTreeMap::new(),
        });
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
