//! Nix's progress bar: one line with the number of builds, copies and
//! downloads and what the latest activity does.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use cranix_store::activity::{Field, act, name_of, res};

use super::live::Display;
use super::paint::{self, BLUE, BOLD, GREEN, RED, paint};
use super::{Event, str_field};

/// An activity shows when it is older than this, in seconds.
const DELAY: f64 = 0.01;

#[derive(Debug, Default)]
struct Activity {
    ty: u64,
    parent: u64,
    /// What it does, its phase and the last line it printed.
    text: String,
    phase: String,
    last_line: String,
    hidden: bool,
    count: Count,
    expected: BTreeMap<u64, u64>,
    start: f64,
}

#[derive(Clone, Copy, Debug, Default)]
struct Count {
    done: u64,
    expected: u64,
    running: u64,
    failed: u64,
}

#[derive(Debug, Default)]
pub struct Bar {
    activities: HashMap<u64, Activity>,
    /// The activities, the one that did something last at the end.
    order: Vec<u64>,
    /// What activities that ended did, and what was announced, by type.
    ended: HashMap<u64, Count>,
}

impl Bar {
    fn has_ancestor(&self, ty: u64, mut id: u64) -> bool {
        while let Some(a) = self.activities.get(&id) {
            if a.ty == ty {
                return true;
            }
            id = a.parent;
        }
        false
    }

    /// The sum of the activities of the type `ty`.
    fn count(&self, ty: u64) -> Count {
        let ended = self.ended.get(&ty).copied().unwrap_or_default();
        let mut sum = Count {
            expected: ended.done,
            ..ended
        };
        for a in self.activities.values().filter(|a| a.ty == ty) {
            sum.done += a.count.done;
            sum.expected += a.count.expected;
            sum.running += a.count.running;
            sum.failed += a.count.failed;
        }
        sum.expected = sum.expected.max(ended.expected);
        sum
    }

    fn start(&mut self, id: u64, ty: u64, text: String, fields: &[Field], parent: u64, now: f64) {
        let path = str_field(fields, 0);
        let store_name = path.rsplit('/').next().unwrap_or(path);
        let store_name = store_name.split_once('-').map_or("", |(_, n)| n);
        let text = match ty {
            act::BUILD => {
                let on = match str_field(fields, 1) {
                    "" => String::new(),
                    machine => format!(" on {}", paint(BOLD, machine)),
                };
                format!("building {}{on}", paint(BOLD, name_of(path)))
            }
            act::SUBSTITUTE => {
                let from = str_field(fields, 1);
                let verb = match from.starts_with("local") {
                    true => "copying",
                    false => "fetching",
                };
                format!("{verb} {} from {from}", paint(BOLD, store_name))
            }
            act::POST_BUILD_HOOK => format!("post-build {}", paint(BOLD, name_of(path))),
            act::QUERY_PATH_INFO => {
                let on = str_field(fields, 1);
                format!("querying {} on {on}", paint(BOLD, store_name))
            }
            _ => text,
        };
        let below = |of| self.has_ancestor(of, parent);
        let hidden = match ty {
            act::FILE_TRANSFER => below(act::COPY_PATH) || below(act::QUERY_PATH_INFO),
            act::COPY_PATH => below(act::SUBSTITUTE),
            _ => false,
        };
        let a = Activity {
            ty,
            parent,
            text,
            hidden,
            start: now,
            ..Activity::default()
        };
        self.activities.insert(id, a);
        self.order.push(id);
    }

    fn stop(&mut self, id: u64) {
        let Some(a) = self.activities.remove(&id) else {
            return;
        };
        self.order.retain(|i| *i != id);
        let ended = self.ended.entry(a.ty).or_default();
        ended.done += a.count.done;
        ended.failed += a.count.failed;
        for (ty, n) in a.expected {
            let e = self.ended.entry(ty).or_default();
            e.expected = e.expected.saturating_sub(n);
        }
    }

    fn result(&mut self, id: u64, ty: u64, fields: &[Field]) {
        let Some(a) = self.activities.get_mut(&id) else {
            return;
        };
        match (ty, fields) {
            (res::BUILD_LOG_LINE | res::POST_BUILD_LOG_LINE, [Field::Str(l), ..]) => {
                a.last_line = l.trim_end().to_string();
                self.order.retain(|i| *i != id);
                self.order.push(id);
            }
            (res::SET_PHASE, [Field::Str(p), ..]) => a.phase = p.clone(),
            (res::PROGRESS, &[Field::Int(done), Field::Int(expected), ref more @ ..]) => {
                let int = |i: usize| match more.get(i) {
                    Some(Field::Int(n)) => *n,
                    _ => 0,
                };
                a.count = Count {
                    done,
                    expected,
                    running: int(0),
                    failed: int(1),
                };
            }
            (res::SET_EXPECTED, &[Field::Int(of), Field::Int(n), ..]) => {
                let before = a.expected.insert(of, n).unwrap_or(0);
                let e = self.ended.entry(of).or_default();
                e.expected = (e.expected + n).saturating_sub(before);
            }
            _ => {}
        }
    }

    /// The numbers, between the brackets.
    fn status(&self) -> String {
        let mut parts = Vec::new();
        let number = |n: u64| n.to_string();
        parts.extend(counts(self.count(act::BUILDS), number).map(|s| format!("{s} built")));
        let copied = counts(self.count(act::COPY_PATHS), number);
        let sizes = sizes(self.count(act::COPY_PATH));
        if copied.is_some() || sizes.is_some() {
            let copied = copied.map_or("0 copied".into(), |s| with_unit(&s, "copied"));
            let sizes = sizes.map_or(String::new(), |s| format!(" ({s})"));
            parts.push(format!("{copied}{sizes}"));
        }
        parts.extend(self::sizes(self.count(act::FILE_TRANSFER)).map(|s| with_unit(&s, "DL")));
        let of = |ty| counts(self.count(ty), number);
        parts.extend(of(act::OPTIMISE_STORE).map(|s| with_unit(&s, "paths optimised")));
        parts.extend(of(act::VERIFY_PATHS).map(|s| with_unit(&s, "paths verified")));
        parts.join(", ")
    }

    /// The bar at `now`, in at most `width` columns.
    fn line(&self, width: usize, now: f64) -> String {
        let mut line = self.status();
        if !line.is_empty() {
            line = format!("[{line}]");
        }
        let latest = self
            .order
            .iter()
            .rev()
            .filter_map(|i| self.activities.get(i));
        let mut latest = latest.filter(|a| !a.hidden && a.start + DELAY < now);
        if let Some(a) = latest.find(|a| !(a.text.is_empty() && a.last_line.is_empty())) {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&a.text);
            if !a.phase.is_empty() {
                line.push_str(&format!(" ({})", a.phase));
            }
            if !a.last_line.is_empty() {
                if !a.text.is_empty() {
                    line.push_str(": ");
                }
                line.push_str(&a.last_line);
            }
        }
        paint::clean(&line.replace('\n', " "), true, width)
    }
}

/// `s` and what it counts, before the failures if there are any.
fn with_unit(s: &str, unit: &str) -> String {
    match s.split_once(" (\x1b") {
        Some((n, failed)) => format!("{n} {unit} (\x1b{failed}"),
        None => format!("{s} {unit}"),
    }
}

/// How the parts of a count are laid out: `running/done/expected`.
fn layout(c: Count, show: impl Fn(u64) -> String) -> String {
    let done = |n| paint(GREEN, &show(n));
    let running = || paint(BLUE, &show(c.running));
    match (c.running > 0, c.expected != c.done, c.expected > 0) {
        (true, _, true) => format!("{}/{}/{}", running(), done(c.done), show(c.expected)),
        (true, _, false) => format!("{}/{}", running(), done(c.done)),
        (false, true, true) => format!("{}/{}", done(c.done), show(c.expected)),
        (false, true, false) => done(c.done),
        (false, false, _) if c.done > 0 => done(c.done),
        (false, false, _) => show(c.done),
    }
}

fn is_zero(c: Count) -> bool {
    c.running + c.done + c.expected + c.failed == 0
}

fn failures(failed: &str) -> String {
    format!(" ({})", paint(RED, failed))
}

fn counts(c: Count, show: impl Fn(u64) -> String) -> Option<String> {
    (!is_zero(c)).then(|| {
        let mut s = layout(c, show);
        if c.failed > 0 {
            s.push_str(&failures(&format!("{} failed", c.failed)));
        }
        s
    })
}

/// The unit of a size: 0 for bytes, 1 for KiB and so on.
fn unit(mut n: u64) -> usize {
    let mut unit = 0;
    while n > 1024 {
        n /= 1024;
        unit += 1;
    }
    unit
}

/// [`counts`] of bytes, whose unit comes once if all have the same.
fn sizes(c: Count) -> Option<String> {
    if is_zero(c) {
        return None;
    }
    let mut shown = vec![c.done];
    if c.running > 0 {
        shown.push(c.running);
    }
    if c.expected > 0 && (c.running > 0 || c.expected != c.done) {
        shown.push(c.expected);
    }
    let first = unit(shown[0]);
    let full = cranix_core::units::human_size;
    let mut s = match shown.iter().all(|n| unit(*n) == first) {
        true => {
            let bare = |n| full(n).split(' ').next().unwrap_or_default().to_string();
            let sizes = full(c.done);
            let unit = sizes.split(' ').next_back().unwrap_or_default();
            format!("{} {unit}", layout(c, bare))
        }
        false => layout(c, full),
    };
    if c.failed > 0 {
        s.push_str(&failures(&format!("{} failed", full(c.failed))));
    }
    Some(s)
}

impl Display for Bar {
    const PERIOD: Duration = Duration::from_millis(50);

    fn apply(&mut self, e: Event, now: f64) {
        match e {
            Event::Start {
                id,
                ty,
                text,
                fields,
                parent,
                ..
            } => self.start(id, ty, text, &fields, parent, now),
            Event::Result { id, ty, fields } => self.result(id, ty, &fields),
            Event::Stop { id } => self.stop(id),
            Event::Machine { id, machine, drv } => {
                if let Some(a) = self.activities.get_mut(&id) {
                    let (name, on) = (paint(BOLD, name_of(&drv)), paint(BOLD, &machine));
                    a.text = format!("building {name} on {on}");
                }
            }
            Event::Info { .. }
            | Event::Msg { .. }
            | Event::Failed { .. }
            | Event::Cancelled { .. } => {}
        }
    }

    fn prints(&self, _e: &Event) -> bool {
        true
    }

    fn frame(&mut self, (width, _): (usize, usize), now: f64) -> Vec<String> {
        let line = self.line(width, now);
        if line.is_empty() { vec![] } else { vec![line] }
    }

    fn last_frame(&mut self, _size: (usize, usize), _now: f64) -> Vec<String> {
        Vec::new()
    }

    fn is_idle(&self) -> bool {
        self.activities.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(bar: &mut Bar, id: u64, ty: u64, parent: u64, fields: &[&str]) {
        let fields = fields.iter().map(|f| Field::from(*f)).collect();
        let e = Event::Start {
            id,
            level: 0,
            ty,
            text: String::new(),
            fields,
            parent,
        };
        bar.apply(e, 0.0);
    }

    fn result(bar: &mut Bar, id: u64, ty: u64, fields: &[u64]) {
        let fields = fields.iter().map(|n| Field::from(*n)).collect();
        bar.apply(Event::Result { id, ty, fields }, 0.0);
    }

    fn shown(bar: &Bar) -> String {
        paint::plain(&bar.line(200, 1.0))
    }

    #[test]
    fn builds_and_copies() {
        let mut b = Bar::default();
        assert_eq!(shown(&b), "");
        start(&mut b, 1, act::BUILDS, 0, &[]);
        result(&mut b, 1, res::PROGRESS, &[1, 3, 1, 0]);
        start(&mut b, 2, act::BUILD, 0, &["/nix/store/h-foo-1.0.drv", ""]);
        assert_eq!(shown(&b), "[1/1/3 built] building foo-1.0");
        assert_eq!(
            b.line(200, 1.0),
            "[\x1b[34;1m1\x1b[0m/\x1b[32;1m1\x1b[0m/3 built] building \x1b[1mfoo-1.0\x1b[0m"
        );
        let line = |id, text: &str| Event::Result {
            id,
            ty: res::BUILD_LOG_LINE,
            fields: vec![text.into()],
        };
        b.apply(line(2, "compiling"), 0.0);
        let phase = vec!["buildPhase".into()];
        let ty = res::SET_PHASE;
        b.apply(
            Event::Result {
                id: 2,
                ty,
                fields: phase,
            },
            0.0,
        );
        assert_eq!(
            shown(&b),
            "[1/1/3 built] building foo-1.0 (buildPhase): compiling"
        );
        assert_eq!(paint::plain(&b.line(20, 1.0)), "[1/1/3 built] buildi");

        start(&mut b, 3, act::COPY_PATHS, 0, &[]);
        result(&mut b, 3, res::PROGRESS, &[0, 2, 1, 0]);
        let m = 1 << 20;
        result(&mut b, 3, res::SET_EXPECTED, &[act::COPY_PATH, 10 * m]);
        start(
            &mut b,
            4,
            act::SUBSTITUTE,
            0,
            &["/nix/store/h-bar", "https://c"],
        );
        start(
            &mut b,
            5,
            act::COPY_PATH,
            4,
            &["/nix/store/h-bar", "https://c", "local"],
        );
        result(&mut b, 5, res::PROGRESS, &[5 * m, 8 * m, 0, 0]);
        assert_eq!(
            shown(&b),
            "[1/1/3 built, 1/0/2 copied (5.0/10.0 MiB)] fetching bar from https://c"
        );
        for id in [5, 4, 2] {
            b.apply(Event::Stop { id }, 0.0);
        }
        result(&mut b, 3, res::PROGRESS, &[2, 2, 0, 0]);
        result(&mut b, 1, res::PROGRESS, &[2, 3, 0, 1]);
        assert_eq!(shown(&b), "[2/3 (1 failed) built, 2 copied (5.0/10.0 MiB)]");
    }

    #[test]
    fn sizes_with_units() {
        let c = |done, expected| Count {
            done,
            expected,
            ..Count::default()
        };
        let show = |c| paint::plain(&sizes(c).unwrap());
        assert!(sizes(c(0, 0)).is_none());
        assert_eq!(show(c(0, 5000)), "0.0 KiB/4.9 KiB");
        assert_eq!(show(c(3000, 5000)), "2.9/4.9 KiB");
        assert_eq!(show(c(5000, 5000)), "4.9 KiB");
    }
}
