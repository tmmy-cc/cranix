//! A display that is redrawn on the last lines of the terminal. What it
//! shows comes from a [`Display`]; lines that stay go above it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use super::lines::Lines;
use super::{Event, Graph, Sink, terminal_size, write_stderr};

/// What a [`Live`] shows. Times are in seconds since its start.
pub trait Display: Send + 'static {
    /// The time between two frames.
    const PERIOD: Duration;
    fn apply(&mut self, e: Event, now: f64);
    /// Whether the line for `e`, if it has one, goes above the display.
    fn prints(&self, e: &Event) -> bool;
    /// The lines to show, of less than `size` columns and rows.
    fn frame(&mut self, size: (usize, usize), now: f64) -> Vec<String>;
    /// The lines that stay after the end.
    fn last_frame(&mut self, size: (usize, usize), now: f64) -> Vec<String>;
    /// Whether the frame stays empty until the next event.
    fn is_idle(&self) -> bool;
    fn set_graph(&mut self, _graph: Graph) {}
    fn shows_graph(&self) -> bool {
        false
    }
}

struct Screen<D> {
    display: D,
    /// The frame on screen; the cursor is at the end of its last line.
    shown: Vec<String>,
    /// The thread that draws waits for an event.
    waits: bool,
    /// Something else writes to the terminal until the next activity.
    gives_way: bool,
    /// How many programs use the terminal now.
    paused: usize,
    done: bool,
}

struct Shared<D> {
    screen: Mutex<Screen<D>>,
    wake: Condvar,
    lines: Lines,
    start: Instant,
}

pub struct Live<D> {
    shared: Arc<Shared<D>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

static CURSOR_HIDDEN: AtomicBool = AtomicBool::new(false);

/// Shows the cursor again if a display hid it.
pub extern "C" fn show_cursor() {
    if CURSOR_HIDDEN.swap(false, Ordering::Relaxed) {
        write_stderr("\x1b[?25h");
    }
}

fn hide_cursor() -> &'static str {
    static AT_EXIT: std::sync::Once = std::sync::Once::new();
    // SAFETY: the function takes no arguments and may run at any time.
    AT_EXIT.call_once(|| unsafe {
        libc::atexit(show_cursor);
    });
    match CURSOR_HIDDEN.swap(true, Ordering::Relaxed) {
        true => "",
        false => "\x1b[?25l",
    }
}

/// The text that replaces the frame `old`, at whose end the cursor is, with
/// the lines `above`, which stay, and the frame `new`, on a terminal of
/// `columns`.
fn replace(old: &[String], above: &str, new: &[String], columns: usize) -> String {
    let mut out = String::from("\r");
    // A line takes more rows once the terminal has become narrower.
    let rows = |l: &String| super::paint::width(l).div_ceil(columns).max(1);
    let old: usize = old.iter().map(rows).sum();
    if new.is_empty() && old == 1 {
        out.push_str("\x1b[K");
    }
    if old > 1 {
        out.push_str(&format!("\x1b[{}A", old - 1));
    }
    for line in above.lines() {
        out.push_str(&format!("{line}\x1b[0m\x1b[K\n"));
    }
    for (n, line) in new.iter().enumerate() {
        if n > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{line}\x1b[0m\x1b[K"));
    }
    // Rows of the old frame that nothing took the place of.
    if new.is_empty() {
        out.push_str(if old > 1 { "\x1b[J" } else { "" });
    } else if above.lines().count() + new.len() < old {
        out.push_str("\n\x1b[J\x1b[A");
        // Back to the end of the last line.
        let width = new.last().map_or(0, |l| super::paint::width(l));
        out.push_str(&format!("\r\x1b[{}C", width.max(1)));
    }
    out
}

impl<D: Display> Shared<D> {
    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn draw(&self, g: &mut Screen<D>) {
        let size = size();
        let frame = g.display.frame(size, self.now());
        if frame == g.shown {
            return;
        }
        let mut out = replace(&g.shown, "", &frame, size.0);
        match frame.is_empty() {
            true => {
                write_stderr(&out);
                show_cursor();
            }
            false => {
                out.insert_str(0, hide_cursor());
                write_stderr(&out);
            }
        }
        g.shown = frame;
    }

    /// Takes the display off the screen, until it is drawn again.
    fn clear(&self, g: &mut Screen<D>) {
        if !g.shown.is_empty() {
            write_stderr(&replace(&g.shown, "", &[], size().0));
            g.shown.clear();
            show_cursor();
        }
    }

    fn run(&self) {
        let mut g = self.screen.lock().unwrap();
        while !g.done {
            let off = g.gives_way || g.paused > 0;
            if !off {
                self.draw(&mut g);
            }
            if off || g.shown.is_empty() && g.display.is_idle() {
                g.waits = true;
                g = self.wake.wait(g).unwrap();
                g.waits = false;
            } else {
                g = self.wake.wait_timeout(g, D::PERIOD).unwrap().0;
            }
        }
    }
}

fn size() -> (usize, usize) {
    terminal_size().unwrap_or((80, 24))
}

impl<D: Display> Live<D> {
    pub fn start(display: D, lines: Lines) -> Live<D> {
        let shared = Arc::new(Shared {
            screen: Mutex::new(Screen {
                display,
                shown: Vec::new(),
                waits: false,
                gives_way: false,
                paused: 0,
                done: false,
            }),
            wake: Condvar::new(),
            lines,
            start: Instant::now(),
        });
        let s = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("progress".into())
            .spawn(move || s.run());
        Live {
            shared,
            thread: Mutex::new(thread.ok()),
        }
    }

    fn screen(&self) -> MutexGuard<'_, Screen<D>> {
        self.shared.screen.lock().unwrap()
    }
}

impl<D: Display> Sink for Live<D> {
    fn event(&self, e: Event) {
        let line = self.shared.lines.of(&e);
        let mut g = self.screen();
        if g.done {
            if let Some(l) = line {
                write_stderr(&format!("{l}\n"));
            }
            return;
        }
        if let Some(l) = line.filter(|_| g.display.prints(&e)) {
            // An empty message is an empty line.
            let l = if l.is_empty() { "\n".into() } else { l };
            write_stderr(&replace(&g.shown, &l, &g.shown, size().0));
        }
        if matches!(e, Event::Start { .. } | Event::Result { .. }) {
            g.gives_way = false;
        }
        g.display.apply(e, self.shared.now());
        if g.waits && !g.gives_way && g.paused == 0 {
            self.shared.wake.notify_all();
        }
    }

    fn show_output(&self, on: bool) {
        self.shared.lines.show_output(on);
    }

    fn set_graph(&self, graph: Graph) {
        self.screen().display.set_graph(graph);
    }

    fn shows_graph(&self) -> bool {
        let g = self.screen();
        !g.done && g.display.shows_graph()
    }

    fn give_way(&self) {
        let mut g = self.screen();
        g.gives_way = true;
        self.shared.clear(&mut g);
    }

    fn pause(&self, on: bool) {
        let mut g = self.screen();
        if on {
            g.paused += 1;
            self.shared.clear(&mut g);
        } else {
            g.paused = g.paused.saturating_sub(1);
            self.shared.wake.notify_all();
        }
    }

    fn close(&self) {
        self.shared.lines.end();
        {
            let mut g = self.screen();
            if g.done {
                return;
            }
            g.done = true;
            let last = g.display.last_frame(size(), self.shared.now());
            if !last.is_empty() {
                let last = last.join("\n");
                write_stderr(&replace(&g.shown, &last, &[], size().0));
                g.shown.clear();
            }
            self.shared.clear(&mut g);
        }
        show_cursor();
        self.shared.wake.notify_all();
        if let Some(t) = self.thread.lock().unwrap().take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn narrower_terminals_wrap_the_old_frame() {
        let old = ["x".repeat(25), "y".into()];
        let out = replace(&old, "", &["z".into()], 10);
        assert!(out.starts_with("\r\x1b[3Az"), "{out:?}");
    }

    /// The rows of a terminal after it was sent `text`.
    fn rows(text: &str) -> Vec<String> {
        let (mut rows, mut row, mut col) = (vec![Vec::<char>::new()], 0, 0);
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            match c {
                '\n' => {
                    (row, col) = (row + 1, 0);
                    rows.resize(rows.len().max(row + 1), Vec::new());
                }
                '\r' => col = 0,
                '\x1b' => {
                    let seq: String = chars
                        .by_ref()
                        .skip(1)
                        .take_while(|c| c.is_ascii_digit())
                        .collect();
                    // `take_while` took the letter, which the text repeats.
                    let n = seq.parse().unwrap_or(1);
                    match chars.next().unwrap() {
                        'A' => row -= n,
                        'C' => col += n,
                        'K' => rows[row].truncate(col),
                        'J' => {
                            rows[row].truncate(col);
                            rows.truncate(row + 1);
                        }
                        _ => {}
                    }
                }
                c => {
                    let r = &mut rows[row];
                    r.resize(r.len().max(col + 1), ' ');
                    r[col] = c;
                    col += 1;
                }
            }
        }
        rows.iter().map(|r| r.iter().collect()).collect()
    }

    /// Doubles the letter of each sequence, for [`rows`].
    fn doubled(text: &str) -> String {
        regex::Regex::new("\x1b\\[([0-9]*)([A-Za-z])")
            .unwrap()
            .replace_all(text, "\x1b[$1$2$2")
            .into_owned()
    }

    #[test]
    fn frames_replace_each_other() {
        let f = |lines: &[&str]| lines.iter().map(|l| l.to_string()).collect::<Vec<_>>();
        let frames = [
            f(&["one", "two", "three"]),
            f(&["1"]),
            f(&["a", "bb"]),
            f(&[]),
        ];
        let mut text = String::new();
        let mut old = Vec::new();
        let mut above = Vec::new();
        for (n, new) in frames.iter().enumerate() {
            let line = format!("line {n}");
            text += &replace(&old, &line, new, 80);
            above.push(line);
            let want: Vec<String> = above.iter().chain(new).cloned().collect();
            let mut got = rows(&doubled(&text));
            while got.last().is_some_and(String::is_empty) {
                got.pop();
            }
            assert_eq!(got, want);
            old = new.clone();
        }
    }
}
