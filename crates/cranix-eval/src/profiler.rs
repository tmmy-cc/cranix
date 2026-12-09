//! The stack sampling profiler behind `eval-profiler = flamegraph`.
//!
//! Like Nix's, it looks at the call stack when a function is entered: once
//! the sampling period has passed, or at every call when the frequency is
//! 0. A sample is a stack of function frames; the profile counts equal
//! stacks and is written in the folded format that `flamegraph.pl` reads.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::ast::Pos;
use crate::compile::LambdaDef;

/// One function being run.
#[derive(Clone, Copy)]
pub enum Func {
    /// A lambda and the position it is called from.
    Lambda(&'static LambdaDef, Option<Pos>),
    /// A builtin and the position it is called from.
    Primop(&'static str, Option<Pos>),
}

pub struct Profiler {
    /// `None` samples at every call.
    period: Option<Duration>,
    last: Instant,
    stack: Vec<Func>,
    samples: BTreeMap<String, u64>,
}

impl Profiler {
    pub fn new(hz: u64) -> Profiler {
        Profiler {
            period: (hz > 0).then(|| Duration::from_secs_f64(1.0 / hz as f64)),
            last: Instant::now(),
            stack: Vec::new(),
            samples: BTreeMap::new(),
        }
    }

    /// A function is entered; `render` names a frame.
    pub fn enter(&mut self, f: Func, render: impl Fn(Func) -> String) {
        self.stack.push(f);
        let due = match self.period {
            None => true,
            Some(p) => self.last.elapsed() >= p,
        };
        if due {
            self.last = Instant::now();
            let key = self
                .stack
                .iter()
                .map(|f| render(*f))
                .collect::<Vec<_>>()
                .join(";");
            *self.samples.entry(key).or_default() += 1;
        }
    }

    pub fn leave(&mut self) {
        self.stack.pop();
    }

    /// The profile: one line per stack, `frame;frame;... count`.
    pub fn folded(&self) -> String {
        self.samples
            .iter()
            .map(|(stack, n)| format!("{stack} {n}\n"))
            .collect()
    }
}
