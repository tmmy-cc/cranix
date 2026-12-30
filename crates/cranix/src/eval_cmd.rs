//! `cranix eval`, and `nix-instantiate --eval` on top of it.

use std::path::Path;

use cranix_eval::ast::Pos;
use cranix_eval::error::{Frame, Within};
use cranix_eval::eval::{CoerceOpts, err};
use cranix_eval::print::{self, JsonOptions};
use cranix_eval::value::{Context, Value};
use cranix_eval::{Eval, R, xml};

use crate::remote;
use crate::{Cli, JsonPretty, flake_cmd, installable, render_error};

/// What to do with the value of `cranix eval`.
#[derive(Default)]
pub struct Output {
    pub json: bool,
    pub raw: bool,
    /// Prints JSON over several lines.
    pub pretty: bool,
    /// Prints without evaluating nested values.
    pub lazy: bool,
    /// Evaluates without writing derivations and files to the store.
    pub read_only: bool,
    /// A function to apply to the value first.
    pub apply: Option<String>,
    /// Writes strings and sets of strings to this path.
    pub write_to: Option<String>,
}

impl Output {
    /// Removes the options of the output from `args`.
    fn take(args: &mut Vec<String>, pretty: bool) -> Result<Output, String> {
        let mut o = Output {
            pretty,
            ..Default::default()
        };
        let mut rest = Vec::new();
        let mut it = std::mem::take(args).into_iter();
        while let Some(a) = it.next() {
            let mut value = || it.next().ok_or(format!("'{a}' requires an argument"));
            match a.as_str() {
                "--json" => o.json = true,
                "--raw" => o.raw = true,
                "--lazy" => o.lazy = true,
                "--read-only" => o.read_only = true,
                "--apply" => o.apply = Some(value()?),
                "--write-to" => o.write_to = Some(value()?),
                // The values of the options that name what is evaluated.
                "-E" | "--expr" | "-f" | "--file" | "-A" | "--attr" => {
                    let v = value()?;
                    rest.extend([a, v]);
                }
                _ => rest.push(a),
            }
        }
        *args = rest;
        match o.raw && o.json {
            true => Err("--raw and --json are mutually exclusive".into()),
            false => Ok(o),
        }
    }

    /// The name the evaluation cache knows this output by, if the output
    /// depends on the value alone.
    pub fn cache_name(&self) -> Option<&'static str> {
        if self.apply.is_some() || self.write_to.is_some() || self.lazy {
            return None;
        }
        Some(match (self.json, self.raw) {
            (true, _) => "eval-json",
            (_, true) => "eval-raw",
            _ => "eval-value",
        })
    }

    /// What is printed for `v`, defined at `at`.
    pub fn text(&self, ev: &Eval, v: &Value, at: Option<Pos>) -> R<String> {
        let mut v = v.clone();
        if let Some(f) = &self.apply {
            let f = ev.eval_string(f, &crate::cwd())?;
            v = ev.call(&f, v)?;
        }
        let v = ev.force(&v)?;
        if let Some(to) = &self.write_to {
            if Path::new(to).symlink_metadata().is_ok() {
                return err(format!("path '{to}' already exists"));
            }
            write_value(ev, &v, at.filter(|_| self.apply.is_none()), Path::new(to))?;
            return Ok(String::new());
        }
        if self.raw {
            let opts = CoerceOpts {
                more: false,
                copy: true,
            };
            return ev
                .coerce_to_string(&v, &opts, &mut Context::new())
                .map_err(|mut e| {
                    e.trace.push("while generating the eval command output");
                    e
                });
        }
        let mut s = String::new();
        if self.json {
            let opts = JsonOptions {
                strict: true,
                copy: false,
            };
            print::to_json_with(ev, &v, &mut s, &mut Context::new(), opts)?;
            // JSON on a terminal is pretty printed (Nix 2.29).
            if self.pretty
                && let Ok(value) = serde_json::from_str::<serde_json::Value>(&s)
            {
                s = JsonPretty(true).render(&value);
            }
        } else {
            s = print::print_value(ev, &v, !self.lazy)?;
        }
        s.push('\n');
        Ok(s)
    }
}

/// Writes the string `v` to `to`, or a set of them to a directory.
fn write_value(ev: &Eval, v: &Value, at: Option<Pos>, to: &Path) -> R<()> {
    let io = |e: std::io::Error| format!("writing '{}': {e}", to.display());
    match ev.force(v)? {
        Value::Str(s) => std::fs::write(to, &s.s).map_err(io).or_else(err),
        Value::Attrs(a) => {
            std::fs::create_dir(to).map_err(io).or_else(err)?;
            for (k, x) in a.iter() {
                let name = k.as_str();
                // A name with a `/` would leave the directory.
                let r = match name == "." || name == ".." || name.contains('/') {
                    true => err(format!("invalid file name '{name}'")),
                    false => write_value(ev, &x.get(), a.position(k), &to.join(name)),
                };
                r.within_with(|| {
                    let what = format!("while evaluating the attribute '{name}'");
                    Frame::new(what, a.position(k))
                })?;
            }
            Ok(())
        }
        _ => err(format!(
            "value at '{}' is not a string or an attribute set",
            at.map_or("«none»:0".into(), |p| ev.fmt_pos(p))
        )),
    }
}

pub fn cmd_eval(cli: &Cli, args: &[String], json: &JsonPretty) -> Result<(), String> {
    let mut args = args.to_vec();
    if let Some(i) = args.iter().position(|a| a == "--instantiate") {
        args.remove(i);
        return instantiate(cli, &args);
    }
    let output = Output::take(&mut args, json.0)?;
    // `--file` and `--expr` take an attribute path beside them.
    if args
        .iter()
        .any(|a| matches!(a.as_str(), "-f" | "--file" | "--expr"))
    {
        return eval_source(cli, args, &output);
    }
    let flags = flake_cmd::take_flake_flags(&mut args)?;
    let t = crate::parse_target(&args, &[])?;
    let installable = t.file.as_deref().filter(|f| flake_cmd::is_installable(f));
    if let (Some(spec), None) = (installable, &t.expr) {
        let text = flake_cmd::eval_installable_text(cli, spec, &flags, &output)?;
        remote::send_derivations(cli, &text)?;
        crate::progress::close();
        print!("{text}");
        return Ok(());
    }
    let ev = crate::new_eval(cli)?;
    ev.read_only.set(output.read_only || crate::is_dummy(cli));
    let text = (|| {
        let mut v = crate::eval_value(&ev, cli, &t)?;
        if !cli.args.is_empty() {
            v = crate::auto_call(&ev, cli, v)?;
        }
        output.text(&ev, &v, None)
    })();
    let text = text.map_err(|e| render_error(&ev, cli, &e))?;
    remote::send_derivations(cli, &text)?;
    crate::progress::close();
    print!("{text}");
    Ok(())
}

/// `cranix eval (--file FILE | --expr E) [ATTR]`, as `nix eval` has it.
fn eval_source(cli: &Cli, mut args: Vec<String>, output: &Output) -> Result<(), String> {
    let source = installable::take_source(&mut args)?;
    let attrs = crate::parse_target(&args, &[])?;
    let path = match (attrs.attrs.as_slice(), attrs.files.as_slice()) {
        (_, [a, b, ..]) => return Err(format!("unexpected argument '{b}' after '{a}'")),
        ([a, ..], _) => a.as_str(),
        // The outputs of an installable do not matter for its value.
        (_, [a]) => a.split_once('^').map_or(a.as_str(), |(a, _)| a),
        _ => "",
    };
    let path = if path == "." { "" } else { path };
    let ev = crate::new_eval(cli)?;
    ev.read_only.set(output.read_only || crate::is_dummy(cli));
    let text = (|| {
        crate::check_argument_files(cli)?;
        let v = source.value(&ev)?;
        let (v, at) = crate::select_attr_at(&ev, cli, v, path)?;
        output.text(&ev, &v, at)
    })();
    let text = text.map_err(|e| render_error(&ev, cli, &e))?;
    remote::send_derivations(cli, &text)?;
    crate::progress::close();
    print!("{text}");
    Ok(())
}

/// `nix-instantiate --eval ARGS`.
fn instantiate(cli: &Cli, args: &[String]) -> Result<(), String> {
    #[derive(PartialEq)]
    enum Form {
        Plain,
        Raw,
        Xml,
        Json,
    }
    let mut form = Form::Plain;
    let (mut exprs, mut strict, mut location) = (false, false, true);
    let mut find = false;
    let mut read_only = true;
    let (mut attrs, mut files) = (Vec::new(), Vec::new());
    // `-kQ` stands for `-k -Q`.
    let args: Vec<String> = (args.iter())
        .flat_map(|a| match a.strip_prefix('-') {
            Some(l) if l.len() > 1 && l.bytes().all(|c| c.is_ascii_alphabetic()) => {
                l.chars().map(|c| format!("-{c}")).collect()
            }
            _ => vec![a.clone()],
        })
        .collect();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-E" | "--expr" => exprs = true,
            "-A" | "--attr" => attrs.push(
                it.next()
                    .ok_or_else(|| format!("'{a}' requires an argument"))?
                    .as_str(),
            ),
            "--raw" => form = Form::Raw,
            "--xml" => form = Form::Xml,
            "--json" => form = Form::Json,
            "--no-location" => location = false,
            "--strict" => strict = true,
            "--find-file" => find = true,
            "--read-write-mode" => read_only = false,
            "--readonly-mode" => read_only = true,
            // These concern builds and output that an evaluation lacks.
            "--dry-run" | "--indirect" | "--debug" | "-v" | "--eval" | "--eval-only"
            | "--repair" | "--fallback" | "-k" | "--keep-going" | "-K" | "--keep-failed" | "-Q"
            | "--no-build-output" => {}
            "--add-root" | "-j" => {
                it.next()
                    .ok_or_else(|| format!("'{a}' requires an argument"))?;
            }
            "--impure" => {}
            f if f.starts_with('-') && f != "-" => {
                return Err(format!("unrecognised flag '{f}'"));
            }
            f => files.push(f),
        }
    }
    if attrs.is_empty() {
        attrs.push("");
    }
    // Standard input is evaluated first.
    if files.contains(&"-") {
        files.retain(|f| *f != "-");
        files.insert(0, "-");
    } else if files.is_empty() && !exprs && !find {
        files.push("./default.nix");
    }
    let ev = crate::new_eval(cli)?;
    ev.read_only.set(read_only || crate::is_dummy(cli));
    let run = |file: &str| -> R<()> {
        if find {
            let path = ev.eval_string("__nixPath", &crate::cwd())?;
            let opts = CoerceOpts {
                more: false,
                copy: false,
            };
            let found = cranix_eval::builtins::find_file(&ev, &path, file)?;
            println!(
                "{}",
                ev.coerce_to_string(&found, &opts, &mut Context::new())?
            );
            return Ok(());
        }
        let root = match file {
            "-" => {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut text)
                    .map_err(|e| format!("reading standard input: {e}"))
                    .or_else(err)?;
                ev.eval_string(&text, &crate::cwd())?
            }
            e if exprs => ev.eval_string(e, &crate::cwd())?,
            f => crate::import_file(&ev, f)?,
        };
        for path in &attrs {
            let mut v = crate::select_attr(&ev, cli, root.clone(), path)?;
            v = match cli.args.is_empty() {
                true => ev.force(&v)?,
                false => crate::auto_call(&ev, cli, v)?,
            };
            match form {
                Form::Raw => {
                    let opts = CoerceOpts {
                        more: false,
                        copy: true,
                    };
                    let s = ev.coerce_to_string(&v, &opts, &mut Context::new());
                    let s = s.map_err(raw_frame)?;
                    crate::progress::close();
                    print!("{s}");
                }
                Form::Xml => {
                    let opts = xml::XmlOptions { strict, location };
                    let (text, r) = xml::write_xml(&ev, &v, opts);
                    crate::progress::close();
                    print!("{text}");
                    r?;
                }
                Form::Json => {
                    let mut s = String::new();
                    let opts = JsonOptions { strict, copy: true };
                    print::to_json_with(&ev, &v, &mut s, &mut Context::new(), opts)?;
                    crate::progress::close();
                    println!("{s}");
                }
                Form::Plain => {
                    if strict {
                        ev.deep_force(&v)?;
                    }
                    let s = print::print_ambiguous(&ev, &v, strict)?;
                    crate::progress::close();
                    println!("{s}");
                }
            }
        }
        Ok(())
    };
    for f in files {
        run(f).map_err(|e| render_error(&ev, cli, &e))?;
    }
    Ok(())
}

/// Adds the frame of `nix-instantiate --eval --raw` to an error.
fn raw_frame(mut e: Box<cranix_eval::EvalError>) -> Box<cranix_eval::EvalError> {
    use cranix_eval::error::Frame;
    // Nix adds this frame before any of the evaluation's, so it is the
    // outermost one; its list is innermost first. One empty frame follows
    // it in Nix's output.
    let before = std::mem::take(&mut e.trace);
    let mut frames: Vec<Frame> = before.iter().cloned().collect();
    frames.push(Frame::new("", None));
    frames.push(Frame::new(
        "while generating the nix-instantiate output",
        None,
    ));
    // `Trace` keeps the innermost frames it is given first.
    for f in frames.into_iter().rev() {
        e.trace.push(f);
    }
    e
}
