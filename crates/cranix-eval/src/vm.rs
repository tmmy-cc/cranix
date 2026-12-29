//! Bytecode for the resolved IR and the VM that runs it.
//!
//! [`lower`] wraps an expression the evaluator starts from (a file, a lambda
//! body, the value of a thunk) in an [`Expr::Code`] node. The first time the
//! node runs, its expression is compiled into a [`Chunk`]: a flat sequence of
//! [`Op`]s that evaluates it strictly on a value stack. The sub-expressions
//! that stay lazy (arguments, attribute values, `let` bindings, list items)
//! are wrapped the same way and referenced from the ops, so forcing their
//! thunks compiles and runs their own chunks.
//!
//! The ops reuse the tree walker's operations, which keeps results, error
//! messages and traces identical. Error frames and positions that the tree
//! walker adds around a whole sub-expression are recorded as regions over
//! the ops of that sub-expression and applied when an error leaves one.
//! Constants, local variables and lambdas in lazy positions stay plain
//! nodes, so they need no thunk.

use std::cell::{Cell, OnceCell};

use smallvec::SmallVec;

use crate::ast::{BinOp, Pos};
use crate::compile::{AttrsDef, Expr, FormalsDef, Key, LambdaDef, leak};
use crate::eval::{Eval, R, builtin_frame, builtin_of, is_update, operand_frame, side_part};
use crate::place::Part;
use crate::value::{Context, Env, Value};

pub enum Op {
    Const(Value),
    Local {
        up: u32,
        idx: u32,
    },
    /// Evaluates the expression with the tree walker.
    Tree(&'static Expr),
    Select {
        path: &'static [Key],
        default: Option<&'static Expr>,
        pos: Pos,
    },
    HasAttr(&'static [Key]),
    Attrs(&'static AttrsDef),
    List(&'static [&'static Expr]),
    Closure(&'static LambdaDef),
    /// Applies the function on the stack to a lazy argument.
    Call {
        arg: &'static Expr,
        pos: Pos,
    },
    PushLet(&'static [&'static Expr]),
    PushWith(&'static Expr),
    PopEnv,
    Jump(u32),
    /// Pops the condition of an `if`; jumps when it is false.
    Branch {
        target: u32,
        pos: Pos,
    },
    Assert(&'static Expr, Pos),
    /// Checks the Boolean operand of `&&`, `||` or `->`.
    BoolOperand {
        right: bool,
        op: BinOp,
        pos: Pos,
    },
    /// Pops a Boolean; when it equals `when`, pushes `result` and jumps.
    ShortCircuit {
        when: bool,
        result: bool,
        target: u32,
    },
    /// The operator, the offset of its left operand and its position.
    BinOp(BinOp, u32, Pos),
    Not(Pos),
    Neg(Pos),
    StrStart,
    /// Appends a part of the string at the position.
    StrPart(Pos, u32),
    StrEnd,
    /// Starts an interpolated path with the string on the stack.
    PathStart,
    PathPart(Pos, u32),
    PathEnd,
}

enum RegionKind {
    /// A comparison that is the negation of another.
    Negated(Pos),
    Locate(Pos),
    Cond(Pos),
    Assert(Pos),
    /// The operand of `!`.
    Not(Pos),
    /// The operand on a side of an operator.
    Operand(&'static str, BinOp, Pos),
    /// An error without a position is that of a part of the construct.
    Part(Pos, Part),
    /// An operator that is the builtin of the name in Nix.
    Builtin(&'static str, Pos),
}

struct Region {
    start: u32,
    end: u32,
    kind: RegionKind,
}

/// An expression and, once it has run, its chunk.
pub struct Code {
    src: &'static Expr,
    chunk: OnceCell<&'static Chunk>,
}

impl Code {
    /// The expression this is the bytecode of.
    pub fn source(&self) -> &'static Expr {
        self.src
    }

    fn chunk(&self) -> &'static Chunk {
        self.chunk.get_or_init(|| {
            let mut b = Builder {
                ops: Vec::new(),
                regions: Vec::new(),
            };
            b.r#gen(self.src);
            b.regions
                .sort_by_key(|r| (r.end, std::cmp::Reverse(r.start)));
            leak(Chunk {
                ops: b.ops.into_boxed_slice(),
                regions: b.regions.into_boxed_slice(),
            })
        })
    }
}

pub struct Chunk {
    ops: Box<[Op]>,
    /// Ordered by end, so inner regions come before the regions around them.
    regions: Box<[Region]>,
}

fn leak_slice<T>(v: Vec<T>) -> &'static [T] {
    Box::leak(v.into_boxed_slice())
}

/// Rewrites `e`, an expression the evaluator starts from, into a chunk.
pub fn lower(e: &'static Expr) -> &'static Expr {
    match e {
        Expr::Const(_)
        | Expr::Local { .. }
        | Expr::Located(..)
        | Expr::Code(_)
        | Expr::Traced(_) => e,
        Expr::Lambda(def) => leak(Expr::Lambda(lower_lambda(def))),
        _ => leak(Expr::Code(Code {
            src: e,
            chunk: OnceCell::new(),
        })),
    }
}

fn lower_all(es: &[&'static Expr]) -> &'static [&'static Expr] {
    leak_slice(es.iter().map(|e| lower(e)).collect())
}

fn lower_lambda(def: &'static LambdaDef) -> &'static LambdaDef {
    let formals = def.formals.as_ref().map(|f| FormalsDef {
        entries: f
            .entries
            .iter()
            .map(|(n, d)| (n.clone(), d.map(lower)))
            .collect(),
        ellipsis: f.ellipsis,
        positions: f.positions.clone(),
        args: OnceCell::new(),
    });
    leak(LambdaDef {
        name: def.name.clone(),
        arg: def.arg.clone(),
        formals,
        n_slots: def.n_slots,
        body: lower(def.body),
        pos: def.pos,
    })
}

fn lower_keys(path: &[Key]) -> &'static [Key] {
    leak_slice(
        path.iter()
            .map(|k| match k {
                Key::Static(s, _) => Key::Static(s.clone(), Cell::new(0)),
                Key::Dynamic(e) => Key::Dynamic(lower(e)),
            })
            .collect(),
    )
}

struct Builder {
    ops: Vec<Op>,
    regions: Vec<Region>,
}

impl Builder {
    fn here(&self) -> u32 {
        self.ops.len() as u32
    }

    fn region(&mut self, start: u32, kind: RegionKind) {
        self.regions.push(Region {
            start,
            end: self.here(),
            kind,
        });
    }

    fn patch(&mut self, at: u32) {
        let to = self.here();
        match &mut self.ops[at as usize] {
            Op::Jump(t) | Op::Branch { target: t, .. } | Op::ShortCircuit { target: t, .. } => {
                *t = to
            }
            _ => unreachable!(),
        }
    }

    /// Emits part `i` of the string or path at `pos`.
    fn part(&mut self, e: &'static Expr, pos: Pos, i: u32) {
        let start = self.here();
        self.r#gen(e);
        self.region(start, RegionKind::Part(pos, Part::Inside(i)));
    }

    /// Emits an operand of the operator at `pos`.
    fn operand(&mut self, e: &'static Expr, side: &'static str, op: BinOp, pos: Pos) {
        let start = self.here();
        self.r#gen(e);
        self.region(start, RegionKind::Part(pos, side_part(side)));
        let framed = match op {
            BinOp::And | BinOp::Or | BinOp::Impl => true,
            BinOp::Update => !is_update(e),
            _ => false,
        };
        if framed {
            self.region(start, RegionKind::Operand(side, op, pos));
        }
    }

    /// Emits the ops that evaluate `e` strictly and push its value.
    fn r#gen(&mut self, e: &'static Expr) {
        match e {
            Expr::Const(v) => self.ops.push(Op::Const(v.clone())),
            Expr::Local { up, idx } => self.ops.push(Op::Local { up: *up, idx: *idx }),
            Expr::WithVar { .. }
            | Expr::CurPos(_)
            | Expr::Code(_)
            | Expr::Located(..)
            | Expr::Traced(_) => self.ops.push(Op::Tree(e)),
            Expr::Select {
                e,
                path,
                default,
                pos,
            } => {
                let start = self.here();
                self.r#gen(e);
                self.region(start, RegionKind::Locate(*pos));
                self.ops.push(Op::Select {
                    path: lower_keys(path),
                    default: default.map(lower),
                    pos: *pos,
                });
            }
            Expr::HasAttr { e, path } => {
                self.r#gen(e);
                self.ops.push(Op::HasAttr(lower_keys(path)));
            }
            Expr::Attrs(def) => {
                let def = AttrsDef {
                    slots: lower_all(&def.slots).into(),
                    new_env: def.new_env,
                    rec: def.rec,
                    names: def.names.clone(),
                    statics: def.statics.iter().map(|e| lower(e)).collect(),
                    dynamics: def
                        .dynamics
                        .iter()
                        .map(|(k, v, pos)| (lower(k), lower(v), *pos))
                        .collect(),
                };
                self.ops.push(Op::Attrs(leak(def)));
            }
            Expr::Let { slots, body } => {
                self.ops.push(Op::PushLet(lower_all(slots)));
                self.r#gen(body);
                self.ops.push(Op::PopEnv);
            }
            Expr::List(items) => self.ops.push(Op::List(lower_all(items))),
            Expr::Lambda(def) => self.ops.push(Op::Closure(lower_lambda(def))),
            Expr::App { f, args, pos } => {
                let start = self.here();
                self.r#gen(f);
                self.region(start, RegionKind::Locate(*pos));
                for a in args.iter() {
                    self.ops.push(Op::Call {
                        arg: lower(a),
                        pos: *pos,
                    });
                }
            }
            Expr::With { attrs, body } => {
                self.ops.push(Op::PushWith(lower(attrs)));
                self.r#gen(body);
                self.ops.push(Op::PopEnv);
            }
            Expr::If { c, t, e, pos } => {
                let start = self.here();
                self.r#gen(c);
                self.region(start, RegionKind::Part(*pos, Part::Operand));
                self.region(start, RegionKind::Cond(*pos));
                let branch = self.here();
                self.ops.push(Op::Branch {
                    target: 0,
                    pos: *pos,
                });
                self.r#gen(t);
                let jump = self.here();
                self.ops.push(Op::Jump(0));
                self.patch(branch);
                self.r#gen(e);
                self.patch(jump);
            }
            Expr::Assert { c, body, pos } => {
                let start = self.here();
                self.r#gen(c);
                self.region(start, RegionKind::Part(*pos, Part::Operand));
                self.region(start, RegionKind::Assert(*pos));
                self.ops.push(Op::Assert(c, *pos));
                self.r#gen(body);
            }
            Expr::BinOp {
                op,
                l,
                r,
                pos,
                left,
            } => {
                let start = self.here();
                match op {
                    BinOp::And | BinOp::Or | BinOp::Impl => {
                        let (when, result) = match op {
                            BinOp::And => (false, false),
                            BinOp::Or => (true, true),
                            _ => (false, true),
                        };
                        self.operand(l, "left", *op, *pos);
                        self.ops.push(Op::BoolOperand {
                            right: false,
                            op: *op,
                            pos: *pos,
                        });
                        let sc = self.here();
                        self.ops.push(Op::ShortCircuit {
                            when,
                            result,
                            target: 0,
                        });
                        self.operand(r, "right", *op, *pos);
                        self.ops.push(Op::BoolOperand {
                            right: true,
                            op: *op,
                            pos: *pos,
                        });
                        self.patch(sc);
                    }
                    BinOp::Update => {
                        self.operand(r, "right", *op, *pos);
                        self.operand(l, "left", *op, *pos);
                        self.ops.push(Op::BinOp(*op, *left, *pos));
                    }
                    _ => {
                        self.operand(l, "left", *op, *pos);
                        self.operand(r, "right", *op, *pos);
                        self.ops.push(Op::BinOp(*op, *left, *pos));
                    }
                }
                if let Some(name) = builtin_of(*op) {
                    self.region(start, RegionKind::Builtin(name, *pos));
                }
                if let BinOp::Le | BinOp::Ge = op {
                    self.region(start, RegionKind::Negated(*pos));
                }
                self.region(start, RegionKind::Locate(*pos));
            }
            Expr::Not(e, pos) => {
                let start = self.here();
                self.r#gen(e);
                self.region(start, RegionKind::Part(*pos, Part::Operand));
                self.region(start, RegionKind::Not(*pos));
                self.ops.push(Op::Not(*pos));
            }
            Expr::Neg(e, pos) => {
                let start = self.here();
                self.r#gen(e);
                self.region(start, RegionKind::Builtin("sub", *pos));
                self.ops.push(Op::Neg(*pos));
            }
            Expr::Concat { parts, path, pos } => {
                if *path {
                    self.r#gen(parts[0]);
                    self.ops.push(Op::PathStart);
                    for (i, p) in parts.iter().enumerate().skip(1) {
                        self.part(p, *pos, i as u32);
                        self.ops.push(Op::PathPart(*pos, i as u32));
                    }
                    self.ops.push(Op::PathEnd);
                } else {
                    self.ops.push(Op::StrStart);
                    for (i, p) in parts.iter().enumerate() {
                        self.part(p, *pos, i as u32);
                        self.ops.push(Op::StrPart(*pos, i as u32));
                    }
                    self.ops.push(Op::StrEnd);
                }
            }
        }
    }
}

type Stack = SmallVec<[Value; 6]>;

fn lookup(env: &Env, up: u32) -> &Env {
    let mut e = env;
    for _ in 0..up {
        e = e.parent().expect("environment depth");
    }
    e
}

impl Eval {
    /// Runs `chunk` in `env` and returns the value it computes.
    pub(crate) fn run(&self, code: &'static Code, env: &Env) -> R<Value> {
        let chunk = code.chunk();
        let mut stack: Stack = SmallVec::new();
        let mut strs: Vec<(String, Context)> = Vec::new();
        let mut env = env.clone();
        let mut pc = 0usize;
        let ops = &chunk.ops;
        while pc < ops.len() {
            let at = pc;
            let r = self.step(&ops[at], &mut stack, &mut strs, &mut env, &mut pc);
            if let Err(e) = r {
                return Err(self.unwind(chunk, at as u32, e));
            }
        }
        Ok(stack.pop().expect("chunk result"))
    }

    /// Applies the regions around the op at `pc` to an error leaving it.
    fn unwind(
        &self,
        chunk: &Chunk,
        pc: u32,
        e: Box<crate::eval::EvalError>,
    ) -> Box<crate::eval::EvalError> {
        let mut r: R<()> = Err(e);
        for reg in chunk.regions.iter().filter(|g| g.start <= pc && pc < g.end) {
            r = match reg.kind {
                RegionKind::Locate(pos) => self.locate_at(r, pos),
                RegionKind::Part(pos, part) => self.locate_part(r, pos, part),
                RegionKind::Negated(pos) => self.add_frame(r, || crate::eval::negated_frame(pos)),
                RegionKind::Not(pos) => self.add_frame(r, || Eval::not_frame(pos)),
                RegionKind::Operand(side, op, pos) => {
                    self.add_frame(r, || operand_frame(side, op, pos))
                }
                RegionKind::Cond(pos) => self.add_frame(r, || Eval::cond_frame(pos)),
                RegionKind::Builtin(name, pos) => self.add_frame(r, || builtin_frame(name, pos)),
                RegionKind::Assert(pos) => self.add_frame(r, || Eval::assert_frame(pos)),
            };
        }
        match r {
            Err(e) => e,
            Ok(()) => unreachable!(),
        }
    }

    #[inline(always)]
    fn step(
        &self,
        op: &'static Op,
        stack: &mut Stack,
        strs: &mut Vec<(String, Context)>,
        env: &mut Env,
        pc: &mut usize,
    ) -> R<()> {
        *pc += 1;
        match op {
            Op::Const(v) => stack.push(v.clone()),
            Op::Local { up, idx } => {
                stack.push(self.force_slot(lookup(env, *up), *idx as usize)?);
            }
            Op::Tree(e) => stack.push(self.eval(e, env)?),
            Op::Select { path, default, pos } => {
                let v = stack.pop().unwrap();
                stack.push(self.select(v, path, *default, env, *pos)?);
            }
            Op::HasAttr(path) => {
                let v = stack.pop().unwrap();
                stack.push(self.has_attr(v, path, env)?);
            }
            Op::Attrs(def) => stack.push(self.make_attrs(def, env)?),
            Op::List(items) => stack.push(self.make_list(items, env)),
            Op::Closure(def) => stack.push(self.closure(def, env)),
            Op::Call { arg, pos } => {
                let f = stack.pop().unwrap();
                let arg = self.lazy_arg(arg, env);
                stack.push(self.locate_at(self.call_at(&f, arg, Some(*pos)), *pos)?);
            }
            Op::PushLet(slots) => *env = self.let_env(slots, env),
            Op::PushWith(attrs) => *env = self.with_env(attrs, env),
            Op::PopEnv => {
                let parent = env.parent().cloned().expect("environment parent");
                *env = parent;
            }
            Op::Jump(t) => *pc = *t as usize,
            Op::Branch { target, pos } => {
                let v = stack.pop().unwrap();
                if !self.if_cond(v, *pos)? {
                    *pc = *target as usize;
                }
            }
            Op::Assert(cond, pos) => {
                let v = stack.pop().unwrap();
                self.assert_check(v, cond, env, *pos)?;
            }
            Op::BoolOperand { right, op, pos } => {
                let v = stack.pop().unwrap();
                let b = self.bool_operand(v, if *right { "right" } else { "left" }, *op, *pos)?;
                stack.push(Value::Bool(b));
            }
            Op::ShortCircuit {
                when,
                result,
                target,
            } => {
                let Some(Value::Bool(b)) = stack.pop() else {
                    unreachable!()
                };
                if b == *when {
                    stack.push(Value::Bool(*result));
                    *pc = *target as usize;
                }
            }
            Op::BinOp(op, left, pos) => {
                let mut b = stack.pop().unwrap();
                let mut a = stack.pop().unwrap();
                if *op == BinOp::Update {
                    // The right operand came first.
                    std::mem::swap(&mut a, &mut b);
                }
                stack.push(self.binop_values(*op, a, b, *left, *pos)?);
            }
            Op::Not(pos) => {
                let v = stack.pop().unwrap();
                stack.push(self.not(v, *pos)?);
            }
            Op::Neg(pos) => {
                let v = stack.pop().unwrap();
                stack.push(self.neg(v, *pos)?);
            }
            Op::StrStart => strs.push((String::new(), Context::new())),
            Op::StrPart(pos, i) => {
                let v = stack.pop().unwrap();
                let (s, ctx) = strs.last_mut().unwrap();
                self.str_part(s, ctx, &v, *pos, *i)?;
            }
            Op::StrEnd => {
                let (s, ctx) = strs.pop().unwrap();
                stack.push(Value::str_ctx(s, ctx));
            }
            Op::PathStart => match stack.pop() {
                Some(Value::Str(s)) => strs.push((s.s.to_string(), Context::new())),
                _ => unreachable!(),
            },
            Op::PathPart(pos, i) => {
                let v = stack.pop().unwrap();
                let (s, _) = strs.last_mut().unwrap();
                self.path_part(s, &v, *pos, *i)?;
            }
            Op::PathEnd => {
                let (s, _) = strs.pop().unwrap();
                stack.push(Value::Path(crate::parser::canon_path(&s).into()));
            }
        }
        Ok(())
    }
}

/// Whether evaluation uses the VM, which `CRANIX_EVAL=vm` selects.
pub fn enabled() -> bool {
    std::env::var("CRANIX_EVAL").is_ok_and(|v| v == "vm")
}
