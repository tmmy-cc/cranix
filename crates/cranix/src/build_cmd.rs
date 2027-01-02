//! `build`: makes installables, and links and prints what they are.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::rc::Rc;

use cranix_core::{StoreDir, StorePath};
use cranix_eval::{Eval, print};
use cranix_store::Store;
use cranix_store::build::BuildOptions;
use cranix_store::wanted::Wanted;

use crate::installable::{self, Item, Source, is_verbosity, unknown_flag};
use crate::{Cli, Target, flake_cmd, profiles, progress, remote};

/// What the result of a build is used for.
struct Results {
    /// The name of the links, if there are any.
    link: Option<String>,
    /// The number of the second link.
    second: usize,
    json: bool,
    print: bool,
    /// Whether the paths follow the JSON.
    print_with_json: bool,
    profile: Option<String>,
}

/// A store path, or outputs of a derivation, with the number of its links.
struct Thing {
    what: What,
    number: usize,
}

enum What {
    Path(StorePath),
    Built(StorePath, Vec<String>),
}

/// How things are built.
#[derive(Default)]
struct How {
    opts: BuildOptions,
    dry_run: bool,
    check: bool,
    /// Whether what was changed of the closures is made again.
    repair: bool,
    /// Whether outputs that are in the store of the host will do.
    hosted: bool,
}

/// `cranix build`, and `nix build` with `--installables`, which takes no
/// files as arguments and is silent.
pub fn cmd_build(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    // For `nix-store --realise`, whose status tells how a build failed.
    let realises = args.first().is_some_and(|a| a == "--realise");
    if realises {
        args.remove(0);
        if cli.print_logs {
            cranix_store::activity::show_plain_logs();
        }
    }
    let as_nix = args.first().is_some_and(|a| a == "--installables");
    if as_nix {
        args.remove(0);
    } else if names_file(cli, &args) {
        return crate::cmd_instantiate(cli, &args, true);
    }
    let source = installable::take_source(&mut args)?;
    let mut how = How {
        opts: crate::build_options(cli),
        ..How::default()
    };
    how.opts.own_results = as_nix;
    let mut res = Results {
        link: Some("result".into()),
        second: 1,
        json: false,
        print: !as_nix,
        print_with_json: false,
        profile: None,
    };
    let (mut specs, mut stdin) = (Vec::new(), false);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .ok_or_else(|| format!("flag '{a}' requires 1 argument(s), but only 0 were given"))
        };
        match a.as_str() {
            "-o" | "--out-link" => res.link = Some(value()?),
            "--no-link" => res.link = None,
            "--profile" => res.profile = Some(value()?),
            "--print-out-paths" => (res.print, res.print_with_json) = (true, true),
            "--json" => res.json = true,
            "--dry-run" => how.dry_run = true,
            "--rebuild" | "--check" => how.check = true,
            "--repair" => how.repair = true,
            "--stdin" => stdin = true,
            "-L" | "--print-build-logs" => how.opts.print_logs = true,
            "-K" | "--keep-failed" => how.opts.keep_failed = true,
            "-k" | "--keep-going" => how.opts.keep_going = true,
            "-j" | "--max-jobs" => {
                how.opts.jobs = value()?.parse().map_err(|_| "invalid -j value")?
            }
            "--cores" => how.opts.cores = value()?.parse().map_err(|_| "invalid --cores value")?,
            _ if is_verbosity(&a) => {}
            _ if a.starts_with('-') => return Err(unknown_flag(&a)),
            // `nix-store` writes the outputs of a derivation after a `!`.
            _ => specs.push(match a.split_once(".drv!") {
                Some((d, outs)) if !as_nix => format!("{d}.drv^{outs}"),
                _ => a,
            }),
        }
    }
    if stdin {
        specs.extend(installable::from_stdin()?);
    } else if specs.is_empty() {
        specs.push(".".into());
    }
    let (ev, things) = things(cli, &source, &specs, !as_nix)?;
    let dir = &ev.store.dir;
    how.hosted = !source.is_value() && !specs.iter().any(|s| installable::names_store_path(dir, s));
    // Every failure is reported by then, and the status is 1.
    build(cli, &ev, &things, how, &res).inspect_err(|_| {
        if !realises {
            cranix_store::failure::clear();
        }
    })
}

/// Whether the arguments name a file to evaluate, as `nix-build` takes it,
/// or stand for `default.nix`.
fn names_file(cli: &Cli, args: &[String]) -> bool {
    let has = |names: &[&str]| args.iter().any(|a| names.contains(&a.as_str()));
    if has(&["--legacy-file", "-A", "--attr", "-E"]) {
        return true;
    }
    if has(&["-f", "--file", "--expr", "--stdin"]) {
        return false;
    }
    let mut files = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o"
            | "--out-link"
            | "--profile"
            | "-j"
            | "--max-jobs"
            | "--cores"
            | "--reference-lock-file"
            | "--output-lock-file"
            | "--update-input"
            | "--inputs-from" => {
                it.next();
            }
            "--override-input" | "--override-flake" => {
                it.next();
                it.next();
            }
            a if a.starts_with('-') => {}
            a => files.push(a),
        }
    }
    let dir = |d: &str| {
        let d = Path::new(d);
        d.join("default.nix").exists() && !d.join("flake.nix").exists()
    };
    match files[..] {
        [] => dir("."),
        [f] if flake_cmd::is_installable(f) => false,
        [f] => {
            // A store path, or `./result` that links to one, is itself, also
            // if it has a Nix file. The files below it are files.
            let is_store_path = Path::new(f).canonicalize().is_ok_and(|r| {
                let name = r.file_name().and_then(|n| n.to_str());
                name.is_some_and(|n| StorePath::from_base_name(n).is_ok())
                    && r.parent().is_some_and(|p| {
                        p.ends_with("nix/store")
                            || crate::open_local_store(cli).is_ok_and(|s| {
                                Path::new(s.dir.as_str())
                                    .canonicalize()
                                    .is_ok_and(|d| d == p)
                            })
                    })
            });
            !is_store_path && (Path::new(f).is_file() || dir(f))
        }
        _ => false,
    }
}

/// What `specs` stand for. A derivation without `^` stands for its outputs
/// if `drv_outputs`, and else for itself.
fn things(
    cli: &Cli,
    source: &Source,
    specs: &[String],
    drv_outputs: bool,
) -> Result<(Rc<Eval>, Vec<Thing>), String> {
    let ev = installable::eval_for(cli, source)?;
    let mut slot = Some(ev.clone());
    let dir = ev.store.dir.clone();
    let mut out = Vec::new();
    for items in installable::items_of(cli, source, specs, &dir, &mut slot)? {
        for i in items {
            let what = match i {
                Item::Path(p, _) if drv_outputs && p.name().ends_with(".drv") => {
                    What::Built(p.clone(), output_names(cli, &ev.store, &p, None)?)
                }
                Item::Path(p, _) => What::Path(p),
                Item::Built(d, outs) => {
                    let names = output_names(cli, &ev.store, &d, outs)?;
                    What::Built(d, names)
                }
            };
            out.push(Thing {
                what,
                number: out.len(),
            });
        }
    }
    Ok((ev, out))
}

/// The outputs of `drv` that `wanted` names, all of them if it is `None`.
fn output_names(
    cli: &Cli,
    store: &Store,
    drv: &StorePath,
    wanted: Option<BTreeSet<String>>,
) -> Result<Vec<String>, String> {
    if let Some(w) = wanted {
        return Ok(w.into_iter().collect());
    }
    let d = match (&cli.remote, store.is_valid(drv)) {
        (Some(_), false) => installable::View::open(cli)?.read_derivation(drv)?,
        (None, false) => {
            store.ensure_path(drv)?;
            store.read_derivation(drv)?
        }
        (_, true) => store.read_derivation(drv)?,
    };
    Ok(d.outputs.into_keys().collect())
}

/// Builds the outputs `drvs` that a file evaluates to, for `nix-build`.
pub fn build_file(
    cli: &Cli,
    ev: &Eval,
    t: &Target,
    drvs: Vec<(StorePath, String)>,
    hosted: bool,
) -> Result<(), String> {
    let flag = |names: &[&str]| names.iter().any(|n| t.flags.contains(*n));
    let value = |names: &[&str]| {
        let mut of = t.opts.iter().rev();
        of.find(|(k, _)| names.contains(&k.as_str()))
            .map(|(_, v)| v)
    };
    let mut opts = crate::build_options(cli);
    if let Some(v) = value(&["-j", "--max-jobs"]) {
        opts.jobs = v.parse().map_err(|_| "invalid -j value")?;
    }
    if let Some(v) = value(&["--cores"]) {
        opts.cores = v.parse().map_err(|_| "invalid --cores value")?;
    }
    opts.print_logs = cli.print_logs || flag(&["-L", "--print-build-logs"]);
    opts.keep_failed |= flag(&["-K", "--keep-failed"]);
    opts.keep_going |= flag(&["-k", "--keep-going"]);
    let link = value(&["-o", "--out-link"]).map_or("result", |l| l);
    let res = Results {
        link: (!flag(&["--no-link"])).then(|| link.to_string()),
        second: 2,
        json: flag(&["--json"]),
        print: true,
        print_with_json: false,
        profile: value(&["--profile"]).cloned(),
    };
    // The links are numbered by derivation: `result`, `result-dev`,
    // `result-2`.
    let mut numbers: Vec<StorePath> = Vec::new();
    let mut things: Vec<Thing> = Vec::new();
    for (d, o) in drvs {
        let number = numbers.iter().position(|n| *n == d).unwrap_or_else(|| {
            numbers.push(d.clone());
            numbers.len() - 1
        });
        match things.last_mut() {
            Some(Thing {
                what: What::Built(_, outs),
                number: n,
            }) if *n == number => outs.push(o),
            _ => things.push(Thing {
                what: What::Built(d, vec![o]),
                number,
            }),
        }
    }
    let how = How {
        opts,
        dry_run: flag(&["--dry-run"]),
        check: flag(&["--check", "--rebuild"]),
        repair: flag(&["--repair"]),
        hosted,
    };
    build(cli, ev, &things, how, &res)
}

fn build(
    cli: &Cli,
    ev: &Eval,
    things: &[Thing],
    mut how: How,
    res: &Results,
) -> Result<(), String> {
    let mut drvs: Vec<(StorePath, String)> = Vec::new();
    let mut opaque: Vec<StorePath> = Vec::new();
    for t in things {
        match &t.what {
            What::Path(p) => opaque.push(p.clone()),
            What::Built(d, outs) => drvs.extend(outs.iter().map(|o| (d.clone(), o.clone()))),
        }
    }
    let paths: Vec<StorePath> = drvs.iter().map(|(d, _)| d.clone()).collect();
    crate::show_graph(&ev.store, &paths);
    if how.dry_run {
        return dry_run(cli, &ev.store, things, &opaque, &how.opts, res);
    }
    // A check rebuilds all outputs and compares them.
    let wanted: Wanted = match how.check {
        true => Wanted::all(&paths),
        false => drvs.iter().collect(),
    };
    if how.repair {
        // What is missing is not built from what has to be repaired.
        how.opts.intact.get_or_insert_default();
    }
    // It takes a store that has the outputs itself.
    let present = || match how.hosted && !how.check && !how.repair {
        true => flake_cmd::present_outputs(ev, &wanted),
        false => None,
    };
    let mut session = None;
    let mut announced = false;
    let mut built = BTreeMap::new();
    if !drvs.is_empty() {
        built = match (present(), &cli.remote) {
            (Some(r), _) => r,
            (None, Some(u)) => {
                let mut s = remote::Session::open(u)?;
                let r = s.realise(&ev.store, &wanted, &how.opts)?;
                session = Some(s);
                r
            }
            (None, None) => {
                remote::configure_builders(&mut how.opts, &cli.settings.builders)?;
                let m = ev
                    .store
                    .query_missing(&wanted, &opaque, how.opts.substitution())?;
                crate::print_missing(&ev.store.dir, &m, &ev.store.build_order(&m));
                announced = true;
                ev.store.realise_outputs(&wanted, &how.opts)?
            }
        };
    }
    let missing = opaque.iter().filter(|p| !ev.store.hold(p));
    let missing: Vec<StorePath> = missing.cloned().collect();
    if !missing.is_empty() {
        match announced {
            true => ev.store.ensure_paths(&missing)?,
            false => session = remote::fetch(&ev.store, cli, &missing, session.take())?,
        }
    }
    if how.check {
        match &mut session {
            Some(s) => s.check(&wanted)?,
            None => crate::check_reproducible(&ev.store, &paths, &how.opts)?,
        }
    }
    if how.repair {
        match &mut session {
            // The daemon repaired what it was asked to build.
            Some(_) if opaque.is_empty() => {}
            Some(s) => s.repair(&opaque)?,
            None => {
                let mut paths = opaque.clone();
                paths.extend(built.values().flat_map(|o| o.values().cloned()));
                ev.store.repair_closure(&paths, &how.opts)?
            }
        }
    }
    progress::close();
    // Nix's build registers the resolved form of each derivation it builds
    // along with its realisations; this is what `nix store build-trace`
    // reads, so keep those of the derivations the build used.
    ev.store
        .register_resolved_graph(paths, how.opts.ca_derivations);
    let mut all = Vec::new();
    for t in things {
        let mut outs: Vec<(&str, String)> = Vec::new();
        match &t.what {
            What::Path(p) => outs.push(("out", ev.store.dir.print(p))),
            What::Built(d, names) => {
                for n in names {
                    let p = built
                        .get(d)
                        .and_then(|o| o.get(n))
                        .ok_or_else(|| no_output(cli, &ev.store, d, n))?;
                    outs.push((n, ev.store.dir.print(p)));
                }
            }
        }
        for (n, p) in &outs {
            if res.print && !res.json {
                println!("{p}");
            }
            if let Some(base) = &res.link {
                let link = link_name(base, t.number, res.second, n);
                flake_cmd::place_link(&profiles::absolute(Path::new(&link))?, p)?;
                match &mut session {
                    Some(s) => s.add_indirect_root(Path::new(&link))?,
                    None => ev.store.add_indirect_root(Path::new(&link))?,
                }
            }
        }
        all.push(outs);
    }
    if let Some(p) = &res.profile {
        let paths: Vec<&String> = all.iter().flatten().map(|(_, p)| p).collect();
        let [path] = paths[..] else {
            return Err(format!(
                "'--profile' requires that the arguments produce a single store path, but there are {}",
                paths.len()
            ));
        };
        let p = profiles::absolute(Path::new(p))?;
        profiles::set_generation(cli, &ev.store, &p, path)?;
    }
    let paths: Vec<String> = all.iter().flatten().map(|(_, p)| p.clone()).collect();
    if res.json {
        let known = |outs: Vec<(&str, String)>| -> Vec<(String, Option<String>)> {
            let some = outs.into_iter();
            some.map(|(n, p)| (n.to_string(), Some(p))).collect()
        };
        print_built(&ev.store.dir, things, all.into_iter().map(known).collect());
        if res.print_with_json {
            for p in paths {
                println!("{p}");
            }
        }
    }
    Ok(())
}

pub fn link_name(base: &str, number: usize, second: usize, output: &str) -> String {
    let mut link = match number {
        0 => base.to_string(),
        n => format!("{base}-{}", n - 1 + second),
    };
    if output != "out" {
        link = format!("{link}-{output}");
    }
    link
}

fn no_output(cli: &Cli, store: &Store, d: &StorePath, out: &str) -> String {
    match store.read_derivation(d) {
        Ok(drv) if cli.remote.is_some() && drv.outputs.contains_key(out) => format!(
            "'{}' was built, but the store did not report the path of its output '{out}'; \
             ssh:// stores do not report paths that depend on the build, use ssh-ng://",
            store.dir.print(d)
        ),
        _ => format!("derivation has no output '{out}'"),
    }
}

/// Prints `things` as the `--json` of Nix's `build`. The paths of outputs
/// are not known before the build for content-addressed derivations.
fn print_built(sd: &StoreDir, things: &[Thing], outs: Vec<Vec<(String, Option<String>)>>) {
    let mut s = String::from("[");
    for (n, (t, outs)) in things.iter().zip(outs).enumerate() {
        if n > 0 {
            s.push(',');
        }
        let d = match &t.what {
            What::Path(p) => {
                print::json_string(&sd.print(p), &mut s);
                continue;
            }
            What::Built(d, _) => d,
        };
        s.push_str("{\"drvPath\":");
        print::json_string(&sd.print(d), &mut s);
        s.push_str(",\"outputs\":{");
        for (m, (name, path)) in outs.iter().enumerate() {
            if m > 0 {
                s.push(',');
            }
            print::json_string(name, &mut s);
            s.push(':');
            match path {
                Some(p) => print::json_string(p, &mut s),
                None => s.push_str("null"),
            }
        }
        s.push_str("}}");
    }
    s.push(']');
    println!("{s}");
}

/// `build --dry-run`: tells what building `things` would build and fetch.
fn dry_run(
    cli: &Cli,
    store: &Store,
    things: &[Thing],
    opaque: &[StorePath],
    opts: &BuildOptions,
    res: &Results,
) -> Result<(), String> {
    let mut wanted = Wanted::default();
    for t in things {
        if let What::Built(d, outs) = &t.what {
            wanted.add(d, Some(&outs.iter().cloned().collect()));
        }
    }
    let mut session = match &cli.remote {
        Some(u) => {
            let mut s = remote::Session::with_settings(u, cli)?;
            s.show_missing(store, &wanted, opaque)?;
            Some(s)
        }
        None => {
            let m = store.query_missing(&wanted, opaque, opts.substitution())?;
            crate::print_plan(&store.dir, &m, &store.build_order(&m));
            None
        }
    };
    progress::close();
    if res.json {
        let mut all = Vec::new();
        for t in things {
            let mut outs = Vec::new();
            if let What::Built(d, names) = &t.what {
                let drv = store.read_derivation(d)?;
                for n in names {
                    let path = match &mut session {
                        Some(s) => s.output_path(d, &drv, n)?,
                        None => store.output_path(d, &drv, n)?,
                    };
                    outs.push((n.clone(), path.map(|p| store.dir.print(&p))));
                }
            }
            all.push(outs);
        }
        print_built(&store.dir, things, all);
    }
    Ok(())
}
