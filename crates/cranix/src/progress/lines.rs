//! What is printed line by line: all there is without a live display, and
//! what goes above one.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use cranix_store::activity::{Field, act, build_name, level_of_text, lvl, res, shows_plain_logs};

use super::{Event, Sink, paint};

/// Turns events into the lines that stand for them.
#[derive(Default)]
pub struct Lines {
    /// Whether the lines are those of Nix.
    pub nix: bool,
    pub color: bool,
    /// Whether the output of builds is always shown.
    logs: bool,
    /// Whether it is shown what builds wait for, and what derivations
    /// resolve to.
    pub waiting: bool,
    show_output: AtomicBool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The names of the running builds.
    names: HashMap<u64, String>,
    /// The activity that counts the builds, and how many there will be.
    builds: Option<(u64, u64)>,
    started: u64,
    /// The failed builds that were printed, which cranix does not repeat
    /// before the end.
    failures: HashSet<String>,
}

impl Lines {
    pub fn new(nix: bool, color: bool, logs: bool) -> Lines {
        Lines {
            nix,
            color,
            logs,
            waiting: true,
            show_output: logs.into(),
            state: Mutex::default(),
        }
    }

    /// Has the error at the end printed, whatever was before.
    pub fn end(&self) {
        self.state.lock().unwrap().failures.clear();
    }

    pub fn show_output(&self, on: bool) {
        self.show_output.store(on || self.logs, Ordering::Relaxed);
    }

    /// The line for `e`, if the verbosity has one.
    pub fn of(&self, e: &Event) -> Option<String> {
        let line = self.line(e)?;
        Some(paint::clean(&line, self.color, usize::MAX))
    }

    fn line(&self, e: &Event) -> Option<String> {
        let shown = |level: u64| level <= super::verbosity();
        let mut st = self.state.lock().unwrap();
        match e {
            Event::Start {
                id,
                level,
                ty,
                text,
                fields,
                ..
            } => {
                if *ty == act::BUILDS {
                    st.builds = Some((*id, 0));
                    st.started = 0;
                }
                let mut count = None;
                if matches!(*ty, act::BUILD | act::POST_BUILD_HOOK)
                    && let Some(Field::Str(drv)) = fields.first()
                {
                    st.names.insert(*id, build_name(drv).to_string());
                    if *ty == act::BUILD {
                        st.started += 1;
                        count = st.builds.map(|(_, all)| (st.started, all));
                    }
                }
                let hidden = *ty == act::BUILD_WAITING && !self.waiting;
                if text.is_empty() || hidden || !shown(*level) {
                    return None;
                }
                Some(match count {
                    Some((n, all)) if !self.nix && n <= all => format!("{text} ({n}/{all})"),
                    _ => format!("{text}..."),
                })
            }
            Event::Result { id, ty, fields } => {
                if let (res::PROGRESS, [_, Field::Int(all), ..]) = (*ty, fields.as_slice())
                    && let Some((builds, total)) = &mut st.builds
                    && builds == id
                {
                    *total = *all;
                }
                let post = *ty == res::POST_BUILD_LOG_LINE;
                if !post && *ty != res::BUILD_LOG_LINE || !self.show_output.load(Ordering::Relaxed)
                {
                    return None;
                }
                let Some(Field::Str(line)) = fields.first() else {
                    return None;
                };
                // Structured messages of the builder are no output.
                if line.starts_with("@nix ") {
                    return None;
                }
                Some(match (shows_plain_logs(), st.names.get(id)) {
                    (true, _) if post => format!("post-build-hook: {line}"),
                    (false, Some(name)) => {
                        let prefix = format!("{name}{}> ", if post { " (post)" } else { "" });
                        format!("{}{line}", paint::paint(paint::FAINT, &prefix))
                    }
                    _ => line.clone(),
                })
            }
            Event::Stop { id } => {
                st.names.remove(id);
                None
            }
            // A failed build that others need too.
            Event::Msg { text, .. }
                if !self.nix
                    && text.starts_with("error: Cannot build ")
                    && !st.failures.insert(text.clone()) =>
            {
                None
            }
            Event::Msg { level, text } => {
                shown(*level).then(|| paint::message(*level, &self.styled(text)))
            }
            Event::Info { text, .. } => {
                let level = level_of_text(text);
                shown(level).then(|| paint::message(level, text))
            }
            Event::Machine { drv, machine, .. } => {
                shown(lvl::INFO).then(|| format!("building '{drv}' on '{machine}'..."))
            }
            Event::Failed { .. } | Event::Cancelled { .. } => None,
        }
    }

    /// `text`, without what cranix leaves out of Nix's messages: the output
    /// paths of a derivation that failed.
    fn styled(&self, text: &str) -> String {
        const PATHS: &str = "       Output paths:";
        if self.nix || !text.contains(PATHS) {
            return text.to_string();
        }
        let mut skipping = false;
        let kept = text.split('\n').filter(|line| {
            skipping = match *line {
                PATHS => true,
                l => skipping && l.starts_with("         /"),
            };
            !skipping
        });
        kept.collect::<Vec<_>>().join("\n")
    }
}

/// Prints the lines, and nothing else.
pub struct RawSink(pub Lines);

impl Sink for RawSink {
    fn event(&self, e: Event) {
        if let Some(l) = self.0.of(&e) {
            super::write_stderr(&format!("{l}\n"));
        }
    }
    fn show_output(&self, on: bool) {
        self.0.show_output(on);
    }
    fn close(&self) {
        self.0.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start(id: u64, ty: u64, text: &str, fields: Vec<Field>) -> Event {
        Event::Start {
            id,
            level: lvl::INFO,
            ty,
            text: text.into(),
            fields,
            parent: 0,
        }
    }

    fn of(lines: &Lines, events: &[Event]) -> Vec<String> {
        events.iter().filter_map(|e| lines.of(e)).collect()
    }

    #[test]
    fn both_styles() {
        let drv = "/nix/store/h-hello-1.0.drv";
        let events = [
            start(1, act::BUILDS, "", vec![]),
            Event::Result {
                id: 1,
                ty: res::PROGRESS,
                fields: vec![0.into(), 2.into(), 0.into(), 0.into()],
            },
            start(2, act::BUILD, &format!("building '{drv}'"), vec![drv.into()]),
            Event::Result {
                id: 2,
                ty: res::BUILD_LOG_LINE,
                fields: vec!["\x1b[31mhi".into()],
            },
            Event::Msg {
                level: lvl::ERROR,
                text: "error: Cannot build 'x'.\n       Reason: y.\n       Output paths:\n         /o\n       Last"
                    .into(),
            },
        ];
        let nix = Lines::new(true, false, true);
        assert_eq!(
            of(&nix, &events),
            [
                "building '/nix/store/h-hello-1.0.drv'...",
                "hello> hi",
                "error: Cannot build 'x'.\n       Reason: y.\n       Output paths:\n         /o\n       Last"
            ]
        );
        assert_eq!(
            of(&Lines::default(), &events),
            [
                "building '/nix/store/h-hello-1.0.drv' (1/2)",
                "error: Cannot build 'x'.\n       Reason: y.\n       Last"
            ]
        );
    }
}
