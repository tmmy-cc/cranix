//! A small line editor for `nix repl` on a terminal: cursor movement,
//! history (kept in a file) and tab completion. Off a terminal the repl
//! reads plain lines instead.

use std::io::{Read, Write};
use std::path::PathBuf;

/// What reading a line gave.
pub enum Input {
    Line(String),
    /// Ctrl-C: the line, and any unfinished input, is dropped.
    Interrupt,
    /// Ctrl-D on an empty line, or the end of the input.
    Eof,
}

/// Lines kept in the history file.
const HISTORY_MAX: usize = 1000;

pub struct Editor {
    history: Vec<String>,
    file: Option<PathBuf>,
}

/// `$XDG_STATE_HOME/cranix/repl-history`, with `~/.local/state` as the
/// default state directory.
pub fn history_file() -> Option<PathBuf> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(|h| PathBuf::from(h).join(".local/state"))
        })?;
    Some(state.join("cranix/repl-history"))
}

/// The width of the terminal that standard output is.
pub fn columns() -> Option<usize> {
    // SAFETY: winsize is plain data, filled in by the ioctl.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let r = unsafe { libc::ioctl(1, libc::TIOCGWINSZ, &mut size) };
    (r == 0 && size.ws_col > 0).then_some(size.ws_col.into())
}

/// Puts the terminal on `fd` into raw mode until dropped.
struct Raw {
    fd: i32,
    old: libc::termios,
}

impl Raw {
    fn new(fd: i32) -> Option<Raw> {
        // SAFETY: termios is plain data, filled in by tcgetattr.
        let mut old: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
            return None;
        }
        let mut raw = old;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
        raw.c_iflag &= !(libc::IXON | libc::ICRNL);
        raw.c_cc[libc::VMIN] = 1;
        raw.c_cc[libc::VTIME] = 0;
        if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &raw) } != 0 {
            return None;
        }
        Some(Raw { fd, old })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.old) };
    }
}

/// The longest prefix all of `words` share.
fn common_prefix(words: &[String]) -> String {
    let Some(first) = words.first() else {
        return String::new();
    };
    let mut n = first.len();
    for w in &words[1..] {
        n = n.min(
            first
                .char_indices()
                .zip(w.chars())
                .take_while(|((_, a), b)| a == b)
                .last()
                .map_or(0, |((i, a), _)| i + a.len_utf8()),
        );
    }
    first[..n].to_string()
}

impl Editor {
    pub fn new(file: Option<PathBuf>) -> Editor {
        let history = file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .map(|s| s.lines().map(str::to_string).collect())
            .unwrap_or_default();
        Editor { history, file }
    }

    /// Adds `line` to the history and its file.
    pub fn add_history(&mut self, line: &str) {
        let line = line.trim_end();
        if line.trim().is_empty() || self.history.last().is_some_and(|l| l == line) {
            return;
        }
        self.history.push(line.to_string());
        let Some(f) = &self.file else { return };
        if let Some(dir) = f.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if self.history.len() > HISTORY_MAX * 2 {
            self.history.drain(..self.history.len() - HISTORY_MAX);
            let _ = std::fs::write(f, self.history.join("\n") + "\n");
        } else if let Ok(mut out) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(f)
        {
            let _ = writeln!(out, "{line}");
        }
    }

    /// Reads a line from the terminal on stdin, showing `prompt` on stderr.
    /// `complete` gets the text before the cursor and returns where the
    /// word being completed starts and the words that may replace it.
    pub fn read_line(
        &mut self,
        prompt: &str,
        complete: &mut dyn FnMut(&str) -> (usize, Vec<String>),
    ) -> Input {
        let Some(raw) = Raw::new(0) else {
            return self.read_plain(prompt);
        };
        let mut err = std::io::stderr();
        let mut buf: Vec<char> = Vec::new();
        let mut cur = 0;
        // Position in the history while browsing it; the line being
        // edited is kept aside meanwhile.
        let mut hist = self.history.len();
        let mut edited: Vec<char> = Vec::new();
        let redraw = |buf: &[char], cur: usize, err: &mut std::io::Stderr| {
            let line: String = buf.iter().collect();
            let back = buf.len() - cur;
            let _ = write!(err, "\r{prompt}{line}\x1b[K");
            if back > 0 {
                let _ = write!(err, "\x1b[{back}D");
            }
            let _ = err.flush();
        };
        redraw(&buf, cur, &mut err);
        let mut stdin = std::io::stdin().lock();
        let mut byte = || {
            let mut b = [0u8];
            match stdin.read(&mut b) {
                Ok(1) => Some(b[0]),
                _ => None,
            }
        };
        loop {
            let Some(b) = byte() else {
                drop(raw);
                let _ = writeln!(err);
                return Input::Eof;
            };
            match b {
                b'\r' | b'\n' => {
                    let _ = write!(err, "\r\n");
                    drop(raw);
                    return Input::Line(buf.into_iter().collect());
                }
                3 => {
                    let _ = write!(err, "^C\r\n");
                    drop(raw);
                    return Input::Interrupt;
                }
                4 if buf.is_empty() => {
                    let _ = write!(err, "\r\n");
                    drop(raw);
                    return Input::Eof;
                }
                4 if cur < buf.len() => {
                    buf.remove(cur);
                }
                1 => cur = 0,
                5 => cur = buf.len(),
                2 => cur = cur.saturating_sub(1),
                6 => cur = (cur + 1).min(buf.len()),
                11 => buf.truncate(cur),
                21 => {
                    buf.drain(..cur);
                    cur = 0;
                }
                23 => {
                    let mut start = cur;
                    while start > 0 && buf[start - 1] == ' ' {
                        start -= 1;
                    }
                    while start > 0 && buf[start - 1] != ' ' {
                        start -= 1;
                    }
                    buf.drain(start..cur);
                    cur = start;
                }
                12 => {
                    let _ = write!(err, "\x1b[H\x1b[2J");
                }
                8 | 127 if cur > 0 => {
                    cur -= 1;
                    buf.remove(cur);
                }
                b'\t' => {
                    let before: String = buf[..cur].iter().collect();
                    let (start, mut words) = complete(&before);
                    words.sort();
                    words.dedup();
                    let start = before[..start.min(before.len())].chars().count();
                    let typed: String = buf[start..cur].iter().collect();
                    let common = common_prefix(&words);
                    if common.len() > typed.len() && common.starts_with(&typed) {
                        let rest: Vec<char> = common[typed.len()..].chars().collect();
                        let n = rest.len();
                        buf.splice(cur..cur, rest);
                        cur += n;
                    } else if words.len() > 1 {
                        let _ = write!(err, "\r\n{}\r\n", words.join("  "));
                    }
                }
                0x1b => {
                    let (Some(b1), Some(b2)) = (byte(), byte()) else {
                        continue;
                    };
                    if b1 != b'[' && b1 != b'O' {
                        continue;
                    }
                    let mut code = b2;
                    // `ESC [ 3 ~` and the like.
                    if code.is_ascii_digit() {
                        let mut n = code;
                        while let Some(c) = byte() {
                            if c == b'~' {
                                break;
                            }
                            n = c;
                        }
                        code = match n {
                            b'3' => b'~',
                            b'1' | b'7' => b'H',
                            b'4' | b'8' => b'F',
                            _ => 0,
                        };
                    }
                    match code {
                        b'A' if hist > 0 => {
                            if hist == self.history.len() {
                                edited = buf.clone();
                            }
                            hist -= 1;
                            buf = self.history[hist].chars().collect();
                            cur = buf.len();
                        }
                        b'B' if hist < self.history.len() => {
                            hist += 1;
                            buf = if hist == self.history.len() {
                                edited.clone()
                            } else {
                                self.history[hist].chars().collect()
                            };
                            cur = buf.len();
                        }
                        b'C' => cur = (cur + 1).min(buf.len()),
                        b'D' => cur = cur.saturating_sub(1),
                        b'H' => cur = 0,
                        b'F' => cur = buf.len(),
                        b'~' if cur < buf.len() => {
                            buf.remove(cur);
                        }
                        _ => {}
                    }
                }
                b if b >= 0x20 => {
                    // The rest of a UTF-8 sequence follows its first byte.
                    let len = match b {
                        0xc0..=0xdf => 2,
                        0xe0..=0xef => 3,
                        0xf0..=0xf7 => 4,
                        _ => 1,
                    };
                    let mut bytes = vec![b];
                    for _ in 1..len {
                        bytes.extend(byte());
                    }
                    for c in String::from_utf8_lossy(&bytes).chars() {
                        buf.insert(cur, c);
                        cur += 1;
                    }
                }
                _ => {}
            }
            redraw(&buf, cur, &mut err);
        }
    }

    /// Reading without line editing, when the terminal cannot be put into
    /// raw mode.
    fn read_plain(&mut self, prompt: &str) -> Input {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        let mut line = String::new();
        match std::io::stdin().read_line(&mut line) {
            Ok(0) | Err(_) => Input::Eof,
            Ok(_) => Input::Line(line.trim_end_matches(['\n', '\r']).to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_prefixes() {
        let w = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(common_prefix(&w(&["attrNames", "attrValues"])), "attr");
        assert_eq!(common_prefix(&w(&["map"])), "map");
        assert_eq!(common_prefix(&w(&["a", "b"])), "");
        assert_eq!(common_prefix(&[]), "");
    }
}
