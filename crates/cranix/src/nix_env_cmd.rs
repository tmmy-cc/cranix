//! `cranix nix-env`: installs, upgrades, removes and queries packages in a
//! profile whose generations hold `manifest.nix`, as `nix-env` does.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use cranix_eval::print::fmt_float;
use cranix_eval::value::Sym;
use cranix_eval::xml::XmlText;
use cranix_eval::{Eval, Value};
use serde_json::{Map, Value as J, json};

use crate::profiles::{self, DrvName, compare_versions};
use crate::{Cli, auto_call, cwd, render_error};

const USAGE: &str = "\
usage: cranix nix-env [-p PROFILE] [-f FILE] OPERATION [ARGS]
operations:
  -i, --install [-A] [-r] [--preserve-installed] NAME|ATTR|PATH...
  -e, --uninstall NAME...
  -u, --upgrade [NAME...]
  -q, --query [-a] [-s] [-P] [-c] [-b] [--no-name] [--system] [--drv-path] [--out-path]
      [--description] [--json | --xml] [--meta] [-A ATTR] [NAME...]
  --set [-A] NAME|ATTR|PATH
  --set-flag NAME VALUE NAME...
  --rollback | --switch-generation N | -G N
  --list-generations | --delete-generations old|Nd|+N|N...";

/// An element of a user environment, as `manifest.nix` stores it.
#[derive(Clone, Debug)]
pub struct Elem {
    pub name: String,
    pub system: Option<String>,
    pub out_path: String,
    pub drv_path: Option<String>,
    pub outputs: Vec<(String, String)>,
    /// The output that was selected, which a profile does not record.
    pub output_name: String,
    pub meta: Map<String, J>,
    /// Where the element was found in the `-f` expression.
    pub attr_path: String,
}

impl Elem {
    pub fn drv_name(&self) -> DrvName {
        DrvName::parse(&self.name)
    }

    fn description(&self) -> &str {
        self.meta
            .get("description")
            .and_then(J::as_str)
            .unwrap_or("")
    }

    fn priority(&self) -> i64 {
        match self.meta.get("priority") {
            Some(J::Number(n)) => n.as_i64().unwrap_or(5),
            Some(J::String(s)) => s.parse().unwrap_or(5),
            _ => 5,
        }
    }

    fn active(&self) -> bool {
        !matches!(self.meta.get("active"), Some(J::Bool(false)))
            && self.meta.get("active") != Some(&J::String("false".into()))
    }

    /// The element in the form `manifest.nix` lists it; `drvPath` only
    /// with `env-keep-derivations`, as Nix writes it.
    fn to_manifest(&self, keep_drv: bool) -> J {
        let mut o = Map::new();
        o.insert("meta".into(), J::Object(self.meta.clone()));
        o.insert("name".into(), J::String(self.name.clone()));
        o.insert("outPath".into(), J::String(self.out_path.clone()));
        if let Some(d) = self.drv_path.as_ref().filter(|_| keep_drv) {
            o.insert("drvPath".into(), J::String(d.clone()));
        }
        if let Some(s) = &self.system {
            o.insert("system".into(), J::String(s.clone()));
        }
        o.insert("type".into(), J::String("derivation".into()));
        o.insert(
            "outputs".into(),
            J::Array(
                self.outputs
                    .iter()
                    .map(|(n, _)| J::String(n.clone()))
                    .collect(),
            ),
        );
        for (n, p) in &self.outputs {
            o.insert(n.clone(), json!({ "outPath": p }));
        }
        J::Object(o)
    }
}

/// A meta attribute as JSON when Nix considers it valid: strings,
/// numbers, Booleans, and lists and sets (not derivations) of valid
/// values; `null` and functions are not.
fn meta_json(ev: &Eval, v: &Value, depth: usize) -> cranix_eval::R<Option<J>> {
    if depth > 16 {
        return Ok(None);
    }
    Ok(match ev.force(v)? {
        Value::Bool(b) => Some(J::Bool(b)),
        Value::Int(i) => Some(J::from(i)),
        Value::Float(f) => serde_json::Number::from_f64(f).map(J::Number),
        Value::Str(s) => Some(J::String(s.s.to_string())),
        Value::List(l) => {
            let mut out = Vec::new();
            for x in l.iter() {
                let Some(j) = meta_json(ev, &x.get(), depth + 1)? else {
                    return Ok(None);
                };
                out.push(j);
            }
            Some(J::Array(out))
        }
        Value::Attrs(a) => {
            if a.get_str("outPath").is_some() {
                return Ok(None);
            }
            let mut m = Map::new();
            for (k, x) in a.iter() {
                let Some(j) = meta_json(ev, &x.get(), depth + 1)? else {
                    return Ok(None);
                };
                m.insert(k.as_str().to_string(), j);
            }
            Some(J::Object(m))
        }
        _ => None,
    })
}

fn get_str(ev: &Eval, a: &cranix_eval::value::Attrs, k: &str) -> cranix_eval::R<Option<String>> {
    match a.get_str(k) {
        Some(v) => Ok(Some(ev.force_str(&v)?.s.to_string())),
        None => Ok(None),
    }
}

/// Reads an element from a derivation or a `manifest.nix` entry.
pub fn elem_of(ev: &Eval, v: &Value, attr_path: &str) -> cranix_eval::R<Elem> {
    let a = ev.force_attrs(v)?;
    let name = get_str(ev, &a, "name")?.unwrap_or_default();
    let out_path = get_str(ev, &a, "outPath")?.unwrap_or_default();
    let mut meta = Map::new();
    if let Some(m) = a.get_str("meta")
        && let Ok(m) = ev.force_attrs(&m)
    {
        for (k, x) in m.iter() {
            // Meta attributes that fail to evaluate or that Nix does
            // not consider valid are left out.
            if let Ok(Some(j)) = meta_json(ev, &x.get(), 0) {
                meta.insert(k.as_str().to_string(), j);
            }
        }
    }
    let mut names: Vec<String> = match a.get_str("outputs") {
        Some(o) => ev
            .force_list(&o)?
            .iter()
            .map(|x| ev.force_plain_str(x))
            .collect::<Result<_, _>>()?,
        None => vec!["out".into()],
    };
    if let Some(J::Array(want)) = meta.get("outputsToInstall") {
        let want: BTreeSet<&str> = want.iter().filter_map(J::as_str).collect();
        names.retain(|n| want.contains(n.as_str()));
    }
    let mut outputs = Vec::new();
    for n in names {
        let p = match a.get(&Sym::new(&n)) {
            Some(o) => match get_str(ev, &*ev.force_attrs(&o)?, "outPath")? {
                Some(p) => p,
                None => continue,
            },
            None if n == "out" => out_path.clone(),
            None => continue,
        };
        outputs.push((n, p));
    }
    // Nix lists outputs by name.
    outputs.sort();
    if outputs.is_empty() {
        outputs.push(("out".into(), out_path.clone()));
    }
    Ok(Elem {
        name,
        system: get_str(ev, &a, "system")?.filter(|s| !s.is_empty()),
        out_path,
        drv_path: get_str(ev, &a, "drvPath")?,
        outputs,
        output_name: get_str(ev, &a, "outputName")?.unwrap_or_default(),
        meta,
        attr_path: attr_path.to_string(),
    })
}

/// The elements of the profile's current generation.
pub fn installed(ev: &Eval, profile: &Path) -> Result<Vec<Elem>, String> {
    if profile.join("manifest.json").exists() {
        return Err(format!(
            "profile \"{}\" is incompatible with 'nix-env'; please use 'nix profile' instead",
            profile.display()
        ));
    }
    let manifest = profile.join("manifest.nix");
    if !manifest.exists() {
        return Ok(Vec::new());
    }
    let target = std::fs::canonicalize(&manifest)
        .map_err(|e| format!("resolving '{}': {e}", manifest.display()))?;
    let r = (|| -> cranix_eval::R<Vec<Elem>> {
        let target = target.to_string_lossy();
        ev.allow_file(&target);
        let v = ev.import(&target)?;
        let mut out = Vec::new();
        for (i, x) in ev.force_list(&v)?.iter().enumerate() {
            out.push(elem_of(ev, &x.get(), &i.to_string())?);
        }
        Ok(out)
    })();
    r.map_err(|e| format!("reading '{}': {e}", manifest.display()))
}

/// `nix-env -i DRV`, for the repl's `:i`: adds the derivation's package to
/// the default profile, after building it. An environment of `nix profile`
/// there fails as `nix-env` does, and leaves it as it was.
pub fn install_derivation(
    cli: &Cli,
    ev: &Eval,
    drv: &cranix_core::StorePath,
) -> Result<(), String> {
    let elem = elem_of_path(ev, &ev.store.dir.print(drv))?;
    let profile = match std::env::var_os("NIX_PROFILE").map(PathBuf::from) {
        Some(p) => profiles::absolute(&p)?,
        None => profiles::absolute(&profiles::default_env_profile(&cli.settings))?,
    };
    let existing = installed(ev, &profile)?;
    eprintln!("installing '{}'", elem.name);
    realise(cli, ev, std::slice::from_ref(&elem))?;
    let name = elem.drv_name().name;
    let mut elems = Vec::new();
    for e in existing {
        if e.drv_name().name == name {
            eprintln!("replacing old '{}'", e.name);
        } else {
            elems.push(e);
        }
    }
    elems.push(elem);
    create_user_env(cli, ev, &profile, &elems)
}

/// Writes a user environment holding `elems` as the profile's next
/// generation.
pub fn create_user_env(cli: &Cli, ev: &Eval, profile: &Path, elems: &[Elem]) -> Result<(), String> {
    let store = &ev.store;
    let mut refs = BTreeSet::new();
    let mut packages = Vec::new();
    for e in elems {
        for (_, p) in &e.outputs {
            refs.extend(store.dir.to_store_path(p).map(|(sp, _)| sp));
        }
        if let Some(d) = e
            .drv_path
            .as_ref()
            .filter(|_| cli.settings.env_keep_derivations)
        {
            refs.extend(
                store
                    .dir
                    .to_store_path(d)
                    .map(|(sp, _)| sp)
                    .filter(|sp| store.is_valid(sp)),
            );
        }
        packages.push((
            e.outputs.iter().map(|(_, p)| p.clone()).collect(),
            e.active(),
            e.priority(),
        ));
    }
    let mut text = String::new();
    profiles::json_to_nix(
        &J::Array(
            elems
                .iter()
                .map(|e| e.to_manifest(cli.settings.env_keep_derivations))
                .collect(),
        ),
        &mut text,
    );
    profiles::fetch_from_remote(cli, store, &refs)?;
    let manifest = store.add_text("env-manifest.nix", text.as_bytes(), &refs)?;
    profiles::build_user_env(
        cli,
        ev,
        profile,
        "user-environment",
        &packages,
        manifest,
        None,
    )?;
    Ok(())
}

/// Makes sure the outputs of `elems` exist, building them if needed.
fn realise(cli: &Cli, ev: &Eval, elems: &[Elem]) -> Result<(), String> {
    let mut drvs = Vec::new();
    for e in elems {
        let Some(d) = e
            .drv_path
            .as_deref()
            .and_then(|d| ev.store.dir.to_store_path(d))
            .map(|(p, _)| p)
        else {
            continue;
        };
        for (o, _) in &e.outputs {
            drvs.push((d.clone(), o.clone()));
        }
    }
    if !drvs.is_empty() {
        crate::flake_cmd::realise(ev, cli, &drvs)?;
    }
    Ok(())
}

struct Opts {
    profile: PathBuf,
    file: Option<String>,
    attr: bool,
    available: bool,
    attr_path_col: bool,
    out_path_col: bool,
    drv_path_col: bool,
    system_col: bool,
    description_col: bool,
    no_name: bool,
    /// Compares each package with those of the other place.
    compare: bool,
    /// Only what is in the store or a substituter.
    prebuilt: bool,
    /// Only packages of this system, or `*`.
    system_filter: String,
    xml: bool,
    remove_all: bool,
    preserve: bool,
    dry_run: bool,
    json: bool,
    meta: bool,
    status: bool,
}

impl Opts {
    fn shows_system(&self, e: &Elem) -> bool {
        self.system_filter == "*" || e.system.as_ref() == Some(&self.system_filter)
    }
}

/// Splits clustered short options (`-iA`, `-qaP`) into separate ones.
fn expand(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for a in args {
        let b = a.as_bytes();
        if b.len() > 2 && b[0] == b'-' && b[1] != b'-' && b[1].is_ascii_alphabetic() {
            out.extend(a[1..].chars().map(|c| format!("-{c}")));
        } else {
            out.push(a.clone());
        }
    }
    out
}

pub fn cmd_nix_env(cli: &Cli, args: &[String]) -> Result<(), String> {
    let args = expand(args);
    let ev = crate::new_eval(cli)?;
    let mut o = Opts {
        profile: PathBuf::new(),
        file: None,
        attr: false,
        available: false,
        attr_path_col: false,
        out_path_col: false,
        drv_path_col: false,
        system_col: false,
        description_col: false,
        no_name: false,
        compare: false,
        prebuilt: false,
        system_filter: "*".into(),
        xml: false,
        remove_all: false,
        preserve: false,
        dry_run: false,
        json: false,
        meta: false,
        status: false,
    };
    let mut op: Option<String> = None;
    let mut rest = Vec::new();
    // Where in `rest` the argument after the last `-A` is.
    let mut attr_at = 0;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{a} requires an argument"))
        };
        match a.as_str() {
            "-p" | "--profile" => o.profile = PathBuf::from(val()?),
            "-f" | "--file" => o.file = Some(val()?),
            "-A" | "--attr" => {
                o.attr = true;
                attr_at = rest.len();
            }
            "-a" | "--available" => o.available = true,
            "--installed" => o.available = false,
            "-P" | "--attr-path" => o.attr_path_col = true,
            "--out-path" => o.out_path_col = true,
            "--drv-path" => o.drv_path_col = true,
            "--system" => o.system_col = true,
            "--description" => o.description_col = true,
            "--no-name" => o.no_name = true,
            "-c" | "--compare-versions" => o.compare = true,
            "-b" | "--prebuilt-only" => o.prebuilt = true,
            "--system-filter" => o.system_filter = val()?,
            "--xml" => o.xml = true,
            "-r" | "--remove-all" => o.remove_all = true,
            "--preserve-installed" => o.preserve = true,
            "--dry-run" => o.dry_run = true,
            "--json" => o.json = true,
            "--meta" => o.meta = true,
            "-s" | "--status" => o.status = true,
            "--set" => op = Some("set".into()),
            "-i" | "--install" => op = Some("install".into()),
            "-e" | "--uninstall" => op = Some("uninstall".into()),
            "-u" | "--upgrade" => op = Some("upgrade".into()),
            "-q" | "--query" => op = Some("query".into()),
            "--set-flag" => op = Some("set-flag".into()),
            "--rollback" => op = Some("rollback".into()),
            "--list-generations" => op = Some("list-generations".into()),
            "--delete-generations" => op = Some("delete-generations".into()),
            "-G" | "--switch-generation" => {
                op = Some("switch-generation".into());
                rest.push(val()?);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            f if crate::multicall::is_unused_here(f) => {}
            f if f.starts_with('-') => return Err(format!("unknown flag '{f}'")),
            _ => rest.push(a.clone()),
        }
    }
    if o.profile.as_os_str().is_empty() {
        o.profile = profiles::default_env_profile(&cli.settings);
    }
    o.profile = profiles::absolute(&o.profile)?;
    // Like Nix, the default expression is set up even when `-f` is given.
    let defexpr = profiles::default_defexpr(&cli.settings);
    if o.file.is_none() {
        o.file = Some(defexpr.to_string_lossy().into_owned());
    }
    let op = op.ok_or_else(|| format!("no operation specified\n{USAGE}"))?;
    let profile = o.profile.clone();
    ev.read_only.set(op == "query" || crate::is_dummy(cli));
    match op.as_str() {
        "install" => install(cli, &ev, &o, &rest),
        "set" => {
            let [e] = <[Elem; 1]>::try_from(resolve(cli, &ev, &o, &rest)?)
                .map_err(|_| "--set requires exactly one derivation")?;
            eprintln!("installing '{}'", e.name);
            if o.dry_run {
                return Ok(());
            }
            realise(cli, &ev, std::slice::from_ref(&e))?;
            profiles::set_generation(cli, &ev.store, &profile, &e.out_path)?;
            Ok(())
        }
        "uninstall" => {
            let sel: Vec<DrvName> = rest.iter().map(|s| DrvName::parse(s)).collect();
            let mut kept = Vec::new();
            for e in installed(&ev, &profile)? {
                let by_path = rest.iter().any(|r| r == &e.out_path);
                if by_path || sel.iter().any(|s| s.matches(&e.drv_name())) {
                    eprintln!("uninstalling '{}'", e.name);
                } else {
                    kept.push(e);
                }
            }
            if o.dry_run {
                return Ok(());
            }
            create_user_env(cli, &ev, &profile, &kept)
        }
        "upgrade" => upgrade(cli, &ev, &o, &rest),
        "query" => {
            // One attribute path, beside the names.
            let attr = o.attr.then(|| {
                let given = attr_at < rest.len();
                given.then(|| rest.remove(attr_at))
            });
            let attr = attr.map(|a| a.ok_or("--attr requires an argument"));
            query(cli, &ev, &o, attr.transpose()?.as_deref(), &rest)
        }
        "set-flag" => {
            let [flag, value, names @ ..] = rest.as_slice() else {
                return Err("--set-flag requires a flag name, a value and package names".into());
            };
            let sel: Vec<DrvName> = names.iter().map(|s| DrvName::parse(s)).collect();
            let mut elems = installed(&ev, &profile)?;
            for e in elems
                .iter_mut()
                .filter(|e| sel.iter().any(|s| s.matches(&e.drv_name())))
            {
                // Nix stores every flag as a string.
                e.meta.insert(flag.clone(), J::String(value.clone()));
            }
            create_user_env(cli, &ev, &profile, &elems)
        }
        "rollback" => profiles::switch_generation(&profile, None, o.dry_run),
        "switch-generation" => {
            let n = rest
                .first()
                .and_then(|n| n.parse().ok())
                .ok_or("--switch-generation requires a generation number")?;
            profiles::switch_generation(&profile, Some(n), o.dry_run)
        }
        "list-generations" => {
            let cur = profiles::current(&profile);
            for g in profiles::generations(&profile)? {
                println!(
                    "{:>4}   {}   {}",
                    g.number,
                    profiles::format_time(g.created, true),
                    if Some(g.number) == cur {
                        "(current)"
                    } else {
                        ""
                    }
                );
            }
            Ok(())
        }
        "delete-generations" => delete_generations(&profile, &rest, o.dry_run),
        _ => unreachable!(),
    }
}

fn delete_generations(profile: &Path, args: &[String], dry_run: bool) -> Result<(), String> {
    match args {
        [a] if a == "old" => profiles::delete_old_generations(profile, dry_run),
        [a] if a.ends_with('d') => profiles::delete_generations_older_than(
            profile,
            profiles::parse_older_than(a)?,
            dry_run,
        ),
        [a] if a.starts_with('+') => {
            let keep: usize = a[1..]
                .parse()
                .map_err(|_| format!("invalid number of generations to keep '{a}'"))?;
            let cur = profiles::current(profile);
            let gens = profiles::generations(profile)?;
            let old: BTreeSet<u64> = gens
                .iter()
                .rev()
                .skip(keep)
                .map(|g| g.number)
                .filter(|n| Some(*n) != cur)
                .collect();
            profiles::delete_generations(profile, &old, dry_run)
        }
        _ => {
            let numbers = args
                .iter()
                .map(|a| {
                    a.parse()
                        .map_err(|_| format!("invalid generation number '{a}'"))
                })
                .collect::<Result<_, String>>()?;
            profiles::delete_generations(profile, &numbers, dry_run)
        }
    }
}

/// The value of the `-f` expression, auto-called with `--arg`s.
fn top_value(cli: &Cli, ev: &Eval, o: &Opts) -> cranix_eval::R<Value> {
    let v = match &o.file {
        Some(f) => {
            let p = if f.starts_with('/') {
                f.clone()
            } else {
                format!("{}/{f}", cwd())
            };
            if Path::new(&p).is_dir() && !Path::new(&p).join("default.nix").exists() {
                let mut text = String::from("{ _combineChannels = [ ]; ");
                let mut seen = BTreeSet::new();
                channel_exprs(Path::new(&p), &mut seen, &mut text);
                text.push('}');
                return ev.eval_string(&text, &cwd());
            }
            ev.import(&p)?
        }
        None => ev.eval_string("<nixpkgs>", &cwd()).and_then(|p| match p {
            Value::Path(p) => ev.import(&p),
            v => Ok(v),
        })?,
    };
    auto_call(ev, cli, v)
}

/// Adds the Nix expressions in the directory `dir` to `text` as
/// attributes named after them, as Nix reads `~/.nix-defexpr`: files
/// ending in `.nix` and directories with a `default.nix`, recursing into
/// other directories; `manifest.nix` and repeated names are skipped.
fn channel_exprs(dir: &Path, seen: &mut BTreeSet<String>, text: &mut String) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for name in names {
        if name == "manifest.nix" {
            continue;
        }
        let p = dir.join(&name);
        let Ok(md) = std::fs::metadata(&p) else {
            continue;
        };
        let is_expr = (md.is_file() && name.ends_with(".nix"))
            || (md.is_dir() && p.join("default.nix").exists());
        if is_expr {
            let attr = name.strip_suffix(".nix").unwrap_or(&name).to_string();
            if !seen.insert(attr.clone()) {
                cranix_fetchers::warn(format!(
                    "name collision in input Nix expressions, skipping '{}'",
                    p.display()
                ));
                continue;
            }
            let p = p.to_string_lossy();
            text.push_str(&format!(
                "{} = import {}; ",
                profiles::nix_string(&attr),
                profiles::nix_string(&p)
            ));
        } else if md.is_dir() {
            channel_exprs(&p, seen, text);
        }
    }
}

/// The derivations in `v`: `v` itself, the elements of a list, or the
/// attributes of a set, descending into sets with `recurseForDerivations`.
fn derivations(
    ev: &Eval,
    v: &Value,
    prefix: &str,
    top: bool,
    out: &mut Vec<Elem>,
) -> cranix_eval::R<()> {
    let v = ev.force(v)?;
    let join = |k: &str| {
        if prefix.is_empty() {
            k.to_string()
        } else {
            format!("{prefix}.{k}")
        }
    };
    match &v {
        Value::Attrs(a) if ev.is_derivation(a)? => out.push(elem_of(ev, &v, prefix)?),
        Value::Attrs(a) => {
            let recurse = top
                || matches!(
                    a.get_str("recurseForDerivations").map(|r| ev.force(&r)),
                    Some(Ok(Value::Bool(true)))
                );
            if !recurse {
                return Ok(());
            }
            let mut entries: Vec<_> = a
                .iter()
                .map(|(k, x)| (k.as_str().to_string(), x.get()))
                .collect();
            entries.sort_by(|x, y| x.0.cmp(&y.0));
            for (k, x) in entries {
                // Attributes that fail to evaluate are not derivations.
                let Ok(x) = ev.force(&x) else { continue };
                if let Value::Attrs(b) = &x {
                    if ev.is_derivation(b)? {
                        if let Ok(e) = elem_of(ev, &x, &join(&k)) {
                            out.push(e);
                        }
                    } else {
                        derivations(ev, &x, &join(&k), false, out)?;
                    }
                }
            }
        }
        Value::List(l) if top => {
            for (i, x) in l.iter().enumerate() {
                derivations(ev, &x.get(), &join(&i.to_string()), false, out)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn available(cli: &Cli, ev: &Eval, o: &Opts) -> Result<Vec<Elem>, String> {
    let r = top_value(cli, ev, o).and_then(|v| {
        let mut out = Vec::new();
        let combine = match ev.force(&v)? {
            Value::Attrs(a) if a.get_str("_combineChannels").is_some() => Some(a),
            _ => None,
        };
        match combine {
            // Each expression of a `~/.nix-defexpr` directory is searched
            // as if it were the top-level one.
            Some(a) => {
                let mut entries: Vec<_> = a
                    .iter()
                    .filter(|(k, _)| k.as_str() != "_combineChannels")
                    .map(|(k, x)| (k.as_str().to_string(), x.clone()))
                    .collect();
                entries.sort_by(|x, y| x.0.cmp(&y.0));
                for (k, x) in entries {
                    derivations(ev, &auto_call(ev, cli, x.get())?, &k, true, &mut out)?;
                }
            }
            None => derivations(ev, &v, "", true, &mut out)?,
        }
        out.retain(|e| o.shows_system(e));
        Ok(out)
    });
    r.map_err(|e| render_error(ev, cli, &e))
}

/// The derivations at attribute path `path` of the `-f` expression.
fn by_attr(cli: &Cli, ev: &Eval, o: &Opts, path: &str) -> Result<Vec<Elem>, String> {
    let r = top_value(cli, ev, o).and_then(|mut v| {
        for k in path.split('.').filter(|k| !k.is_empty()) {
            v = match ev.force_attrs(&v)?.get(&Sym::new(k)) {
                Some(x) => auto_call(ev, cli, x.clone())?,
                None => {
                    return cranix_eval::eval::err(format!(
                        "attribute '{k}' in selection path '{path}' not found"
                    ));
                }
            };
        }
        let mut out = Vec::new();
        derivations(ev, &v, path, true, &mut out)?;
        out.retain(|e| o.shows_system(e));
        Ok(out)
    });
    r.map_err(|e| render_error(ev, cli, &e))
}

/// An element for a store path given on the command line.
fn elem_of_path(ev: &Eval, arg: &str) -> Result<Elem, String> {
    let (p, _) = ev
        .store
        .dir
        .to_store_path(arg)
        .ok_or_else(|| format!("'{arg}' is not in the Nix store"))?;
    let s = ev.store.dir.print(&p);
    if s.ends_with(".drv") {
        let drv = ev.store.read_derivation(&p)?;
        let outputs: Vec<(String, String)> = drv
            .outputs
            .iter()
            .filter_map(|(n, o)| Some((n.clone(), ev.store.dir.print(o.path.as_ref()?))))
            .collect();
        let out_path = outputs
            .iter()
            .find(|(n, _)| n == "out")
            .or(outputs.first())
            .map(|(_, p)| p.clone())
            .unwrap_or_default();
        return Ok(Elem {
            name: drv.name.clone(),
            system: Some(drv.platform.clone()),
            out_path,
            drv_path: Some(s),
            outputs,
            output_name: String::new(),
            meta: Map::new(),
            attr_path: String::new(),
        });
    }
    Ok(Elem {
        name: profiles::path_name(&s),
        system: None,
        out_path: s.clone(),
        drv_path: None,
        outputs: vec![("out".into(), s)],
        output_name: String::new(),
        meta: Map::new(),
        attr_path: String::new(),
    })
}

/// Of the derivations matching each selector, the best one per name: the
/// highest priority, then the newest version.
fn select(avail: &[Elem], selectors: &[String]) -> Result<Vec<Elem>, String> {
    let mut out: Vec<Elem> = Vec::new();
    for s in selectors {
        let sel = DrvName::parse(s);
        let mut best: Vec<Elem> = Vec::new();
        for e in avail.iter().filter(|e| sel.matches(&e.drv_name())) {
            let n = e.drv_name();
            match best.iter_mut().find(|b| b.drv_name().name == n.name) {
                Some(b) => {
                    let better = e.priority() < b.priority()
                        || (e.priority() == b.priority()
                            && compare_versions(&n.version, &b.drv_name().version).is_gt());
                    if better {
                        *b = e.clone();
                    }
                }
                None => best.push(e.clone()),
            }
        }
        if best.is_empty() {
            return Err(format!("selector '{s}' matches no derivations"));
        }
        out.extend(best);
    }
    Ok(out)
}

/// The derivations that the arguments of `--install` or `--set` name.
fn resolve(cli: &Cli, ev: &Eval, o: &Opts, args: &[String]) -> Result<Vec<Elem>, String> {
    let mut new = Vec::new();
    let mut names = Vec::new();
    for a in args {
        if a.starts_with('/') && !o.attr {
            new.push(elem_of_path(ev, a)?);
        } else if o.attr {
            new.extend(by_attr(cli, ev, o, a)?);
        } else {
            names.push(a.clone());
        }
    }
    if !names.is_empty() {
        new.extend(select(&available(cli, ev, o)?, &names)?);
    }
    Ok(new)
}

fn install(cli: &Cli, ev: &Eval, o: &Opts, args: &[String]) -> Result<(), String> {
    let new = resolve(cli, ev, o, args)?;
    let new_names: BTreeSet<String> = new.iter().map(|e| e.drv_name().name).collect();
    let mut elems = Vec::new();
    if !o.remove_all {
        for e in installed(ev, &o.profile)? {
            if !o.preserve && new_names.contains(&e.drv_name().name) {
                eprintln!("replacing old '{}'", e.name);
            } else {
                elems.push(e);
            }
        }
    }
    for e in &new {
        eprintln!("installing '{}'", e.name);
    }
    if o.dry_run {
        return Ok(());
    }
    realise(cli, ev, &new)?;
    elems.extend(new);
    create_user_env(cli, ev, &o.profile, &elems)
}

fn upgrade(cli: &Cli, ev: &Eval, o: &Opts, args: &[String]) -> Result<(), String> {
    let sel: Vec<DrvName> = args.iter().map(|s| DrvName::parse(s)).collect();
    let avail = available(cli, ev, o)?;
    let mut elems = installed(ev, &o.profile)?;
    let mut changed = Vec::new();
    for e in elems.iter_mut() {
        let n = e.drv_name();
        if !sel.is_empty() && !sel.iter().any(|s| s.matches(&n)) {
            continue;
        }
        let mut best: Option<&Elem> = None;
        for c in avail.iter().filter(|c| c.drv_name().name == n.name) {
            let cv = c.drv_name().version;
            if !compare_versions(&cv, &n.version).is_gt() {
                continue;
            }
            let better = match best {
                None => true,
                Some(b) => {
                    c.priority() < b.priority()
                        || (c.priority() == b.priority()
                            && compare_versions(&cv, &b.drv_name().version).is_gt())
                }
            };
            if better {
                best = Some(c);
            }
        }
        if let Some(b) = best.filter(|b| b.out_path != e.out_path) {
            eprintln!("upgrading '{}' to '{}'", e.name, b.name);
            *e = b.clone();
            changed.push(b.clone());
        }
    }
    if o.dry_run || changed.is_empty() {
        return Ok(());
    }
    realise(cli, ev, &changed)?;
    create_user_env(cli, ev, &o.profile, &elems)
}

/// How the newest version of `e` among `others` compares with its own: the
/// character Nix shows for it, and that version.
fn compare_with(e: &Elem, others: &[Elem]) -> (char, String) {
    let own = e.drv_name();
    let (mut sign, mut version) = ('-', "?".to_string());
    for other in others.iter().map(Elem::drv_name) {
        if other.name != own.name {
            continue;
        }
        let order = compare_versions(&own.version, &other.version);
        if order.is_lt() {
            // Each newer version replaces the one before.
            (sign, version) = ('<', other.version);
        } else if order.is_eq() && sign != '<' {
            (sign, version) = ('=', other.version);
        } else if order.is_gt() && !matches!(sign, '<' | '=') {
            let newer = sign == '-' || compare_versions(&version, &other.version).is_lt();
            sign = '>';
            if newer {
                version = other.version;
            }
        }
    }
    (sign, version)
}

fn query(
    cli: &Cli,
    ev: &Eval,
    o: &Opts,
    attr: Option<&str>,
    args: &[String],
) -> Result<(), String> {
    if o.attr_path_col && !o.available {
        return Err("--attr-path(-P) only works with --available".into());
    }
    let in_expression = || match attr {
        Some(path) => by_attr(cli, ev, o, path),
        None => available(cli, ev, o),
    };
    let (mut elems, others) = match (o.available, o.compare) {
        (true, true) => (in_expression()?, installed(ev, &o.profile)?),
        (true, false) => (in_expression()?, Vec::new()),
        (false, true) => (installed(ev, &o.profile)?, in_expression()?),
        (false, false) => (installed(ev, &o.profile)?, Vec::new()),
    };
    if !args.is_empty() {
        let sel: Vec<DrvName> = args.iter().map(|s| DrvName::parse(s)).collect();
        let mut hit = vec![false; sel.len()];
        elems.retain(|e| {
            let name = e.drv_name();
            let mut found = false;
            for (s, hit) in sel.iter().zip(&mut hit) {
                let matches = s.matches(&name);
                *hit |= matches;
                found |= matches;
            }
            found
        });
        let miss = hit.iter().zip(args).find(|(hit, s)| !**hit && *s != "*");
        if let Some((_, s)) = miss {
            return Err(format!("selector '{s}' matches no derivations"));
        }
    }
    elems.sort_by(|a, b| {
        let lower = |e: &Elem| e.name.to_ascii_lowercase();
        lower(a)
            .cmp(&lower(b))
            .then_with(|| a.attr_path.cmp(&b.attr_path))
    });
    let installed_paths: BTreeSet<String> = if o.status {
        if o.available {
            installed(ev, &o.profile)?
                .into_iter()
                .map(|e| e.out_path)
                .collect()
        } else {
            elems.iter().map(|e| e.out_path.clone()).collect()
        }
    } else {
        BTreeSet::new()
    };
    // Validity and substitutes come from the daemon when `--store` names one.
    let valid_paths: BTreeSet<cranix_core::StorePath> = match (&cli.remote, o.status || o.prebuilt)
    {
        (Some(u), true) => {
            let paths = elems
                .iter()
                .filter_map(|e| ev.store.dir.to_store_path(&e.out_path))
                .map(|(p, _)| p)
                .collect();
            crate::remote::Session::open(u)?.query_valid_paths(&paths)?
        }
        _ => BTreeSet::new(),
    };
    // Whether an element is valid, and whether a substituter has it.
    let presence = |e: &Elem| -> (bool, bool) {
        let sp = ev.store.dir.to_store_path(&e.out_path).map(|(p, _)| p);
        let valid = sp.as_ref().is_some_and(|p| match cli.remote {
            Some(_) => valid_paths.contains(p),
            None => ev.store.is_valid(p),
        });
        let subst = !valid
            && cli.remote.is_none()
            && sp
                .as_ref()
                .is_some_and(|p| ev.store.substitutable(std::slice::from_ref(p)));
        (valid, subst)
    };
    if o.prebuilt {
        elems.retain(|e| matches!(presence(e), (true, _) | (_, true)));
    }
    if o.json {
        let mut root = Map::new();
        for e in &elems {
            root.insert(e.attr_path.clone(), query_json(e, o));
        }
        println!("{}", crate::JsonPretty(true).render(&J::Object(root)));
        return Ok(());
    }
    if o.xml {
        let mut x = XmlText::new();
        x.open("items", &[]);
        for e in &elems {
            let status = o.status.then(|| {
                let (valid, subst) = presence(e);
                [installed_paths.contains(&e.out_path), subst, valid]
            });
            query_xml(&mut x, e, o, status, &others);
        }
        x.close();
        print!("{}", x.finish());
        return Ok(());
    }
    let rows: Vec<Vec<String>> = elems
        .iter()
        .map(|e| {
            let mut row = Vec::new();
            if o.status {
                let (valid, subst) = presence(e);
                let flag = |b: bool, c: char| if b { c } else { '-' };
                let flags = [
                    flag(installed_paths.contains(&e.out_path), 'I'),
                    flag(valid, 'P'),
                    flag(subst, 'S'),
                ];
                row.push(flags.iter().collect());
            }
            if o.attr_path_col {
                row.push(e.attr_path.clone());
            }
            if !o.no_name {
                row.push(e.name.clone());
            }
            if o.compare {
                let (sign, version) = compare_with(e, &others);
                row.push(format!("{sign} {version}"));
            }
            if o.system_col {
                row.push(e.system.clone().unwrap_or_else(|| "unknown".into()));
            }
            if o.drv_path_col {
                row.push(e.drv_path.clone().unwrap_or_else(|| "-".into()));
            }
            if o.out_path_col {
                let outputs = e.outputs.iter().map(|(n, p)| match n.as_str() {
                    "out" => p.clone(),
                    n => format!("{n}={p}"),
                });
                row.push(outputs.collect::<Vec<_>>().join(";"));
            }
            if o.description_col {
                row.push(e.description().replace('\n', " "));
            }
            row
        })
        .collect();
    let ncols = rows.first().map_or(0, Vec::len);
    let widths: Vec<usize> = (0..ncols)
        .map(|c| rows.iter().map(|r| r[c].len()).max().unwrap_or(0))
        .collect();
    for r in rows {
        let mut line = String::new();
        for (c, cell) in r.iter().enumerate() {
            line.push_str(cell);
            if c + 1 < ncols {
                line.push_str(&" ".repeat(widths[c] - cell.len() + 2));
            }
        }
        println!("{line}");
    }
    Ok(())
}

/// An element as `nix-env -q --xml` prints it. `status` is whether it is
/// installed, substitutable and valid.
fn query_xml(x: &mut XmlText, e: &Elem, o: &Opts, status: Option<[bool; 3]>, others: &[Elem]) {
    let name = e.drv_name();
    let mut attrs: BTreeMap<&str, String> = BTreeMap::new();
    if let Some(flags) = status {
        for (k, v) in ["installed", "substitutable", "valid"]
            .into_iter()
            .zip(flags)
        {
            attrs.insert(k, u8::from(v).to_string());
        }
    }
    attrs.insert("attrPath", e.attr_path.clone());
    attrs.insert("name", e.name.clone());
    attrs.insert("pname", name.name);
    attrs.insert("version", name.version);
    if o.compare
        && let (sign, version) = compare_with(e, others)
        && sign != '-'
    {
        attrs.insert("versionDiff", sign.to_string());
        attrs.insert("maxComparedVersion", version);
    }
    attrs.insert(
        "system",
        e.system.clone().unwrap_or_else(|| "unknown".into()),
    );
    if let Some(p) = e.drv_path.as_ref().filter(|_| o.drv_path_col) {
        attrs.insert("drvPath", p.clone());
    }
    attrs.insert("outputName", e.output_name.clone());
    if o.description_col && !e.description().is_empty() {
        attrs.insert("description", e.description().into());
    }
    let attrs: Vec<(&str, &str)> = attrs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    x.open("item", &attrs);
    for (name, path) in &e.outputs {
        match o.out_path_col {
            true => x.empty("output", &[("name", name), ("path", path)]),
            false => x.empty("output", &[("name", name)]),
        }
    }
    for (name, v) in e.meta.iter().filter(|_| o.meta) {
        let mut one = |kind: &str, v: &str| {
            x.empty("meta", &[("name", name), ("type", kind), ("value", v)]);
        };
        match v {
            J::String(s) => one("string", s),
            J::Bool(b) => one("bool", if *b { "true" } else { "false" }),
            J::Number(n) if n.is_f64() => {
                one("float", &fmt_float(n.as_f64().unwrap_or(0.0)));
            }
            J::Number(n) => one("int", &n.to_string()),
            J::Array(l) => {
                x.open("meta", &[("name", name), ("type", "strings")]);
                for v in l.iter().filter_map(J::as_str) {
                    x.empty("string", &[("value", v)]);
                }
                x.close();
            }
            J::Object(m) => {
                x.open("meta", &[("name", name), ("type", "strings")]);
                for (k, v) in m.iter().filter_map(|(k, v)| Some((k, v.as_str()?))) {
                    x.empty("string", &[("type", k), ("value", v)]);
                }
                x.close();
            }
            J::Null => {}
        }
    }
    x.close();
}

/// An element as `nix-env -q --json` prints it.
fn query_json(e: &Elem, o: &Opts) -> J {
    let n = e.drv_name();
    let mut obj = Map::new();
    if let Some(p) = e.drv_path.as_ref().filter(|_| o.drv_path_col) {
        obj.insert("drvPath".into(), J::String(p.clone()));
    }
    if o.meta {
        obj.insert("meta".into(), J::Object(e.meta.clone()));
    }
    obj.insert("name".into(), J::String(e.name.clone()));
    obj.insert("outputName".into(), J::String(e.output_name.clone()));
    let outputs: Map<String, J> = e
        .outputs
        .iter()
        .map(|(name, p)| {
            (
                name.clone(),
                if o.out_path_col {
                    J::String(p.clone())
                } else {
                    J::Null
                },
            )
        })
        .collect();
    obj.insert("outputs".into(), J::Object(outputs));
    obj.insert("pname".into(), J::String(n.name));
    obj.insert(
        "system".into(),
        J::String(e.system.clone().unwrap_or_else(|| "unknown".into())),
    );
    obj.insert("version".into(), J::String(n.version));
    J::Object(obj)
}
