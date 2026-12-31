//! `cranix nix-env`: installs, upgrades, removes and queries packages in a
//! profile whose generations hold `manifest.nix`, as `nix-env` does.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use cranix_core::StorePath;
use cranix_eval::error::{ErrKind, Frame};
use cranix_eval::print::fmt_float;
use cranix_eval::value::{Attrs, Sym};
use cranix_eval::xml::XmlText;
use cranix_eval::{Eval, Value};
use serde_json::{Map, Value as J, json};

use crate::profiles::{self, DrvName, Selector, compare_versions, split_name};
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

/// The number that a `priority` stands for, if it is one.
fn priority_of(v: Option<&J>) -> Option<i64> {
    match v {
        Some(J::Number(n)) => n.as_i64(),
        Some(J::String(s)) => s.parse().ok(),
        _ => None,
    }
}

/// A derivation of the `-f` expression of which only the name has been
/// evaluated. Nixpkgs has a hundred thousand, and evaluating the paths and
/// the metadata of all takes many times the time and memory of the names.
struct Package {
    value: Value,
    name: String,
    attr_path: String,
}

impl Package {
    fn version(&self) -> &str {
        split_name(&self.name).1
    }

    /// The priority that counts when packages are compared: Nix takes one
    /// without any as 0 here, and as 5 when files of an environment clash.
    fn priority(&self, ev: &Eval) -> cranix_eval::R<i64> {
        let Some(meta) = ev.force_attrs(&self.value)?.get_str("meta") else {
            return Ok(0);
        };
        let p = match ev.force_attrs(&meta)?.get_str("priority") {
            Some(p) => meta_json(ev, &p, 0)?,
            None => None,
        };
        Ok(priority_of(p.as_ref()).unwrap_or(0))
    }

    /// Whether this package is the better choice than `other` of the same
    /// name: by its priority, then by its version.
    fn beats(&self, ev: &Eval, other: &Package) -> cranix_eval::R<bool> {
        let (own, others) = (self.priority(ev)?, other.priority(ev)?);
        let newer = || compare_versions(self.version(), other.version()).is_gt();
        Ok(own < others || own == others && newer())
    }

    /// Whether the package is for the system builds are for.
    fn is_native(&self, ev: &Eval, cli: &Cli) -> cranix_eval::R<bool> {
        let system = get_str(ev, &ev.force_attrs(&self.value)?, "system")?;
        Ok(system.as_ref() == Some(&cli.settings.build.system))
    }

    fn elem(&self, ev: &Eval) -> cranix_eval::R<Elem> {
        elem_of(ev, &self.value, &self.attr_path)
    }
}

/// What a query lists by name.
trait Named {
    fn name(&self) -> &str;
    fn attr_path(&self) -> &str;
}

impl Named for Package {
    fn name(&self) -> &str {
        &self.name
    }

    fn attr_path(&self) -> &str {
        &self.attr_path
    }
}

impl Named for Elem {
    fn name(&self) -> &str {
        &self.name
    }

    fn attr_path(&self) -> &str {
        &self.attr_path
    }
}

/// The parts of an element to evaluate; the others stay empty.
#[derive(Clone, Copy)]
struct Parts {
    out_path: bool,
    drv_path: bool,
    system: bool,
    /// The outputs, and whether with their paths.
    outputs: Option<bool>,
    /// Leaves out the outputs that `meta.outputsToInstall` does not name.
    to_install: bool,
    output_name: bool,
    meta: Metadata,
}

#[derive(Clone, Copy, PartialEq)]
enum Metadata {
    Nothing,
    Description,
    All,
}

impl Parts {
    const ALL: Parts = Parts {
        out_path: true,
        drv_path: true,
        system: true,
        outputs: Some(true),
        to_install: true,
        output_name: true,
        meta: Metadata::All,
    };

    /// What `--query` prints with the options `o`.
    fn shown(o: &Opts) -> Parts {
        let structured = o.json || o.xml;
        Parts {
            out_path: o.status || o.prebuilt,
            drv_path: o.drv_path_col,
            system: o.system_col || structured,
            outputs: (o.out_path_col || structured).then_some(o.out_path_col),
            to_install: false,
            output_name: structured,
            meta: match (o.meta && structured, o.description_col) {
                (true, _) => Metadata::All,
                (_, true) => Metadata::Description,
                _ => Metadata::Nothing,
            },
        }
    }
}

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
    /// Those that `meta_json` has no value for.
    pub invalid_meta: Vec<String>,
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
        priority_of(self.meta.get("priority")).unwrap_or(5)
    }

    /// Whether `--set-flag keep true` holds the element back from upgrades.
    fn keep(&self) -> bool {
        match self.meta.get("keep") {
            Some(J::Bool(b)) => *b,
            Some(J::String(s)) => s == "true",
            _ => false,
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
    read_elem(ev, v, attr_path, Parts::ALL)
}

fn read_elem(ev: &Eval, v: &Value, attr_path: &str, parts: Parts) -> cranix_eval::R<Elem> {
    let a = ev.force_attrs(v)?;
    let text = |wanted: bool, k: &str| match wanted {
        true => get_str(ev, &a, k),
        false => Ok(None),
    };
    let name = text(true, "name")?.unwrap_or_default();
    let out_path = text(parts.out_path || parts.outputs == Some(true), "outPath")?;
    let out_path = out_path.unwrap_or_default();
    let mut meta = Map::new();
    let mut invalid_meta = Vec::new();
    if parts.meta == Metadata::Description
        && let Some(m) = a.get_str("meta")
        && let Some(d) = ev.force_attrs(&m)?.get_str("description")
        && let Some(j) = meta_json(ev, &d, 0)?
    {
        meta.insert("description".into(), j);
    }
    if parts.meta == Metadata::All
        && let Some(m) = a.get_str("meta")
        && let Ok(m) = ev.force_attrs(&m)
    {
        for (k, x) in m.iter() {
            // Meta attributes that fail to evaluate or that Nix does
            // not consider valid are left out.
            match meta_json(ev, &x.get(), 0) {
                Ok(Some(j)) => {
                    meta.insert(k.as_str().to_string(), j);
                }
                _ => invalid_meta.push(k.as_str().to_string()),
            }
        }
    }
    let mut outputs = Vec::new();
    if let Some(with_paths) = parts.outputs {
        let mut names: Vec<String> = match a.get_str("outputs") {
            Some(o) => ev
                .force_list(&o)?
                .iter()
                .map(|x| ev.force_text(x))
                .collect::<Result<_, _>>()?,
            None => vec!["out".into()],
        };
        if let Some(J::Array(want)) = meta.get("outputsToInstall").filter(|_| parts.to_install) {
            let want: BTreeSet<&str> = want.iter().filter_map(J::as_str).collect();
            names.retain(|n| want.contains(n.as_str()));
        }
        for n in names {
            let p = match a.get(&Sym::new(&n)) {
                _ if !with_paths => String::new(),
                Some(o) => match get_str(ev, &ev.force_attrs(&o)?, "outPath")? {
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
    }
    Ok(Elem {
        name,
        system: text(parts.system, "system")?.filter(|s| !s.is_empty()),
        out_path,
        drv_path: text(parts.drv_path, "drvPath")?,
        outputs,
        output_name: text(parts.output_name, "outputName")?.unwrap_or_default(),
        meta,
        invalid_meta,
        attr_path: attr_path.to_string(),
    })
}

/// The file that `p` leads to, if there is one. On macOS the lookup fails
/// with `EINVAL` when a link is replaced meanwhile, and is repeated.
fn resolved(p: &Path) -> Result<Option<PathBuf>, String> {
    let mut left = 100;
    loop {
        match std::fs::canonicalize(p) {
            Ok(p) => return Ok(Some(p)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) if e.raw_os_error() == Some(libc::EINVAL) && left > 0 => left -= 1,
            Err(e) => return Err(format!("resolving '{}': {e}", p.display())),
        }
    }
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
    let Some(target) = resolved(&manifest)? else {
        return Ok(Vec::new());
    };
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
pub fn install_derivation(cli: &Cli, ev: &Eval, drv: &StorePath) -> Result<(), String> {
    let elem = elem_of_path(ev, &ev.store.dir.print(drv))?;
    let profile = match std::env::var_os("NIX_PROFILE").map(PathBuf::from) {
        Some(p) => profiles::absolute(&p)?,
        None => profiles::absolute(&profiles::default_env_profile(&cli.settings))?,
    };
    let name = elem.drv_name().name;
    changing(&profile, |before| {
        let existing = installed(ev, &profile)?;
        eprintln!("installing '{}'", elem.name);
        realise(cli, ev, std::slice::from_ref(&elem))?;
        let mut elems = vec![elem.clone()];
        for e in existing {
            if e.drv_name().name == name {
                eprintln!("replacing old '{}'", e.name);
            } else {
                elems.push(e);
            }
        }
        create_user_env(cli, ev, &profile, &elems, before)
    })
}

/// Runs `change`, which gets what the profile points at, until no other
/// program changed the profile meanwhile.
fn changing(
    profile: &Path,
    mut change: impl FnMut(Option<&Path>) -> Result<bool, String>,
) -> Result<(), String> {
    while !change(profiles::seen(profile).as_deref())? {}
    Ok(())
}

/// Writes a user environment holding `elems` as the profile's next
/// generation, if the profile still points at `before`.
fn create_user_env(
    cli: &Cli,
    ev: &Eval,
    profile: &Path,
    elems: &[Elem],
    before: Option<&Path>,
) -> Result<bool, String> {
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
        before,
    )
}

/// The derivations and outputs that `elems` are made of.
fn wanted(ev: &Eval, elems: &[Elem]) -> Vec<(StorePath, String)> {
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
    drvs
}

/// Makes sure the outputs of `elems` exist, building them if needed.
fn realise(cli: &Cli, ev: &Eval, elems: &[Elem]) -> Result<(), String> {
    let drvs = wanted(ev, elems);
    if !drvs.is_empty() {
        crate::flake_cmd::realise_opt(ev, cli, &drvs, true, crate::build_options(cli))?;
    }
    Ok(())
}

/// Which installed versions `--upgrade` replaces.
#[derive(Clone, Copy, PartialEq)]
enum Upgrade {
    Older,
    OlderOrSame,
    Same,
    Any,
}

/// The options that each operation takes beside the common ones.
fn takes(op: &str, option: &str) -> bool {
    let source = ["-E", "--from-expression", "--from-profile", "-A", "--attr"];
    let own: &[&str] = match op {
        "install" => &[
            "--preserve-installed",
            "-P",
            "--remove-all",
            "-r",
            "--priority",
        ],
        "upgrade" => &["--lt", "--leq", "--eq", "--always"],
        "set" => &[],
        "query" => {
            return [
                "-a",
                "--available",
                "--installed",
                "-P",
                "--attr-path",
                "--out-path",
                "--drv-path",
                "--system",
                "--description",
                "--no-name",
                "-c",
                "--compare-versions",
                "--xml",
                "--json",
                "--meta",
                "-s",
                "--status",
                "-A",
                "--attr",
            ]
            .contains(&option);
        }
        _ => return false,
    };
    own.contains(&option) || source.contains(&option)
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
    /// Where the packages to install come from.
    from: From,
    /// Does not say what is installed.
    quiet: bool,
    /// Of what is installed.
    priority: Option<i64>,
    upgrade: Upgrade,
}

enum From {
    /// What the arguments look like.
    Default,
    Expression,
    Profile(PathBuf),
}

impl Opts {
    fn shows_system(&self, ev: &Eval, p: &Package) -> cranix_eval::R<bool> {
        if self.system_filter == "*" {
            return Ok(true);
        }
        let system = get_str(ev, &ev.force_attrs(&p.value)?, "system")?;
        Ok(system.as_ref() == Some(&self.system_filter))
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
        from: From::Default,
        priority: None,
        quiet: false,
        upgrade: Upgrade::Older,
    };
    let mut op: Option<&str> = None;
    // The options that only some operations take.
    let mut given: Vec<&str> = Vec::new();
    let mut rest = Vec::new();
    // Where in `rest` the argument after the last `-A` is.
    let mut attr_at = 0;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| crate::wrong_usage(format!("'{a}' requires an argument")))
        };
        let common = [
            "-p",
            "--profile",
            "-f",
            "--file",
            "-b",
            "--prebuilt-only",
            "--system-filter",
            "--dry-run",
            "--quiet",
        ];
        let operation = OPERATIONS
            .iter()
            .find(|(_, names)| names.contains(&a.as_str()));
        if let Some((name, _)) = operation {
            if op.is_some_and(|op| op != *name) {
                return Err(crate::wrong_usage("only one operation may be specified"));
            }
            op = Some(name);
            continue;
        }
        if a.starts_with('-') && !common.contains(&a.as_str()) {
            given.push(a);
        }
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
            "--dry-run" => {
                eprintln!("(dry run; not doing anything)");
                o.dry_run = true;
            }
            "--lt" => o.upgrade = Upgrade::Older,
            "--leq" => o.upgrade = Upgrade::OlderOrSame,
            "--eq" => o.upgrade = Upgrade::Same,
            "--always" => o.upgrade = Upgrade::Any,
            "--json" => o.json = true,
            "--meta" => o.meta = true,
            "-s" | "--status" => o.status = true,
            "-E" | "--from-expression" => o.from = From::Expression,
            "--from-profile" => o.from = From::Profile(profiles::absolute(&PathBuf::from(val()?))?),
            "--priority" => {
                let n = val()?;
                let n = n
                    .parse()
                    .map_err(|_| "'--priority' requires an integer argument");
                o.priority = Some(n?);
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            "--quiet" => o.quiet = true,
            f if crate::multicall::is_unused_here(f) || crate::multicall::is_verbosity(f) => {
                given.pop();
            }
            f if f.starts_with('-') => {}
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
    let op = op.ok_or_else(|| crate::wrong_usage("no operation specified"))?;
    if let Some(f) = given.iter().find(|f| !takes(op, f)) {
        return Err(format!("unknown flag '{f}'"));
    }
    // `-P` is short for another option there.
    if op == "install" && given.contains(&"-P") {
        o.preserve = true;
    }
    let profile = o.profile.clone();
    ev.read_only.set(op == "query" || crate::is_dummy(cli));
    let one = || match rest.as_slice() {
        [a] => Ok(a.clone()),
        _ => Err("exactly one argument expected"),
    };
    let none = || match rest.is_empty() {
        true => Ok(()),
        false => Err("no arguments expected"),
    };
    match op {
        "install" => install(cli, &ev, &o, &rest),
        "set" => {
            let [e] = <[Elem; 1]>::try_from(resolve(cli, &ev, &o, &rest)?)
                .map_err(|_| "--set requires exactly one derivation")?;
            if o.dry_run {
                return crate::flake_cmd::announce(&ev, cli, &wanted(&ev, &[e]), crate::print_plan);
            }
            realise(cli, &ev, std::slice::from_ref(&e))?;
            profiles::set_generation(cli, &ev.store, &profile, &e.out_path)?;
            Ok(())
        }
        "uninstall" => changing(&profile, |before| {
            let mut kept = installed(&ev, &profile)?;
            for s in &rest {
                let path = s.contains('/').then(|| elem_of_path(&ev, s)).transpose()?;
                let by_name = Selector::parse(s);
                let hit = |e: &Elem| match &path {
                    Some(p) => p.out_path == e.out_path,
                    None => by_name.matches(&e.name),
                };
                let (rest, gone) = split(kept, |e| !hit(e));
                kept = rest;
                if gone.is_empty() {
                    cranix_fetchers::warn(format!(
                        "selector '{s}' matched no installed derivations"
                    ));
                }
                for e in gone {
                    eprintln!("uninstalling '{}'", e.name);
                }
            }
            if o.dry_run {
                return Ok(true);
            }
            create_user_env(cli, &ev, &profile, &kept, before)
        }),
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
                return Err(crate::wrong_usage("not enough arguments to '--set-flag'"));
            };
            let sel: Vec<Selector> = names.iter().map(|s| Selector::parse(s)).collect();
            changing(&profile, |before| {
                let mut used = vec![false; sel.len()];
                let mut elems = installed(&ev, &profile)?;
                for e in &mut elems {
                    let Some(n) = sel.iter().position(|s| s.matches(&e.name)) else {
                        continue;
                    };
                    used[n] = true;
                    eprintln!("setting flag on '{}'", e.name);
                    // Nix stores every flag as a string.
                    e.meta.insert(flag.clone(), J::String(value.clone()));
                }
                if let Some((s, _)) = names.iter().zip(used).find(|(s, u)| !u && *s != "*") {
                    return Err(format!("selector '{s}' matches no derivations"));
                }
                create_user_env(cli, &ev, &profile, &elems, before)
            })
        }
        "switch-profile" => {
            profiles::switch_profile(&cli.settings, &profiles::absolute(Path::new(&one()?))?)
        }
        "rollback" => {
            none()?;
            profiles::switch_generation(&profile, None, o.dry_run)
        }
        "switch-generation" => {
            let n = one()?;
            let n = n.parse().map_err(|_| "expected a generation number")?;
            profiles::switch_generation(&profile, Some(n), o.dry_run)
        }
        "list-generations" => {
            none()?;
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

/// The operations, with the options that name them.
const OPERATIONS: &[(&str, &[&str])] = &[
    ("install", &["-i", "--install"]),
    ("uninstall", &["-e", "--uninstall"]),
    ("upgrade", &["-u", "--upgrade"]),
    ("set-flag", &["--set-flag"]),
    ("set", &["--set"]),
    ("query", &["-q", "--query"]),
    ("switch-profile", &["-S", "--switch-profile"]),
    ("switch-generation", &["-G", "--switch-generation"]),
    ("rollback", &["--rollback"]),
    ("list-generations", &["--list-generations"]),
    ("delete-generations", &["--delete-generations"]),
];

/// The items that `keep` holds for, and the others. Nix moves the last ones
/// to keep to the places of those that go, which decides the store path of
/// the environment.
fn split<T>(mut items: Vec<T>, keep: impl Fn(&T) -> bool) -> (Vec<T>, Vec<T>) {
    let (mut first, mut last) = (0, items.len());
    loop {
        while first < last && keep(&items[first]) {
            first += 1;
        }
        while first < last && !keep(&items[last - 1]) {
            last -= 1;
        }
        if first >= last {
            let gone = items.split_off(first);
            return (items, gone);
        }
        items.swap(first, last - 1);
    }
}

fn delete_generations(profile: &Path, args: &[String], dry_run: bool) -> Result<(), String> {
    match args {
        [a] if a == "old" => profiles::delete_old_generations(profile, dry_run),
        [a] if a.contains('d') => profiles::delete_generations_older_than(
            profile,
            profiles::parse_older_than(a)?,
            dry_run,
        ),
        [a] if a.contains('+') => {
            if a.len() < 2 {
                return Err(format!("invalid number of generations '{a}'"));
            }
            let keep: usize = a
                .get(1..)
                .unwrap_or_default()
                .parse()
                .map_err(|_| format!("invalid number of generations to keep '{a}'"))?;
            profiles::keep_generations(profile, keep, dry_run)
        }
        _ => {
            let numbers = args
                .iter()
                .map(|a| {
                    a.parse()
                        .map_err(|_| crate::wrong_usage(format!("invalid generation number '{a}'")))
                })
                .collect::<Result<_, String>>()?;
            profiles::delete_generations(profile, &numbers, dry_run)
        }
    }
}

/// The value of the `-f` expression, auto-called with `--arg`s.
fn top_value(cli: &Cli, ev: &Eval, o: &Opts) -> cranix_eval::R<Value> {
    auto_call(ev, cli, file_value(ev, o)?)
}

fn file_value(ev: &Eval, o: &Opts) -> cranix_eval::R<Value> {
    Ok(match &o.file {
        Some(f) => {
            let p = if let Some(tree) = crate::named_tree(f) {
                let v = ev.eval_string(&format!("toString ({tree})"), &cwd())?;
                ev.force_str(&v)?.s.to_string()
            } else if f.starts_with('/') {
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
    })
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

/// Collects the derivations of an expression.
struct Search<'a> {
    ev: &'a Eval,
    cli: &'a Cli,
    /// The derivations seen so far, by the address of their sets: one with
    /// several names is listed under the first. The sets are kept, as the
    /// address of one that is gone can be that of another.
    seen: HashMap<usize, Attrs>,
    found: Vec<Package>,
}

/// Whether Nix looks into an attribute of this name.
pub(crate) fn is_attr_name(s: &str) -> bool {
    let rest = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'+');
    s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && s.bytes().all(rest)
}

impl Search<'_> {
    /// Takes the value at `path` if it is a derivation or fails with an
    /// assertion or `throw`, as unsupported packages do. `false` leaves it
    /// to the caller.
    fn takes(&mut self, v: &Value, path: &str) -> cranix_eval::R<bool> {
        let r = self.ev.force(v).and_then(|v| {
            let Value::Attrs(a) = &v else {
                return Ok(false);
            };
            if !self.ev.is_derivation(a)? {
                return Ok(false);
            }
            if self.seen.insert(a.addr(), a.clone()).is_none() {
                let Some(name) = get_str(self.ev, a, "name")? else {
                    return cranix_eval::eval::err("derivation name missing");
                };
                self.found.push(Package {
                    name,
                    attr_path: path.to_string(),
                    value: v,
                });
            }
            Ok(true)
        });
        match r {
            Err(e) if matches!(e.kind, ErrKind::Throw | ErrKind::Assert) => Ok(true),
            r => r,
        }
    }

    /// Takes the derivations in `v`: `v` itself, the elements of a list, or
    /// the attributes of a set and of its sets with `recurseForDerivations`.
    fn walk(&mut self, v: &Value, path: &str) -> cranix_eval::R<()> {
        let (ev, cli) = (self.ev, self.cli);
        crate::walk_drvs(ev, cli, v, path, &mut |x, p| self.takes(x, p))
    }
}

/// The derivations in `v`, which is at `path`.
fn derivations(cli: &Cli, ev: &Eval, v: &Value, path: &str) -> cranix_eval::R<Vec<Package>> {
    let mut search = Search {
        ev,
        cli,
        seen: HashMap::new(),
        found: Vec::new(),
    };
    search.walk(v, path)?;
    Ok(search.found)
}

/// The derivations at attribute path `path` of the `-f` expression.
fn by_attr(cli: &Cli, ev: &Eval, o: &Opts, path: &str) -> Result<Vec<Package>, String> {
    let r = top_value(cli, ev, o)
        .and_then(|v| crate::select_attr(ev, cli, v, path))
        .and_then(|v| derivations(cli, ev, &v, path));
    r.map_err(|e| render_error(ev, cli, &e))
}

/// The derivations of the `-f` expression, or of the attribute path `path`
/// in it, for the system asked for.
fn available(cli: &Cli, ev: &Eval, o: &Opts, path: &str) -> Result<Vec<Package>, String> {
    let mut out = Vec::new();
    for p in by_attr(cli, ev, o, path)? {
        if o.shows_system(ev, &p)
            .map_err(|e| render_error(ev, cli, &e))?
        {
            out.push(p);
        }
    }
    Ok(out)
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
            invalid_meta: Vec::new(),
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
        invalid_meta: Vec::new(),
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

/// The numbers of the packages that each selector of `args` matches.
fn matching(avail: &[Package], args: &[String]) -> Result<Vec<Vec<usize>>, String> {
    let mut out = Vec::new();
    for s in args {
        let sel = Selector::parse(s);
        let hits = (0..avail.len()).filter(|i| sel.matches(&avail[*i].name));
        let hits: Vec<usize> = hits.collect();
        if hits.is_empty() && s != "*" {
            return Err(format!("selector '{s}' matches no derivations"));
        }
        out.push(hits);
    }
    Ok(out)
}

/// Of the derivations matching each selector, the best one per name: one for
/// this system, then the highest priority, then the newest version.
fn select(cli: &Cli, ev: &Eval, avail: &[Package], args: &[String]) -> Result<Vec<Elem>, String> {
    let better = |a: &Package, b: &Package| -> cranix_eval::R<bool> {
        match (a.is_native(ev, cli)?, b.is_native(ev, cli)?) {
            (true, false) => Ok(true),
            (false, true) => Ok(false),
            _ => a.beats(ev, b),
        }
    };
    let mut taken = BTreeSet::new();
    let mut out = Vec::new();
    for hits in matching(avail, args)? {
        let r = (|| -> cranix_eval::R<()> {
            let mut best: BTreeMap<&str, usize> = BTreeMap::new();
            for i in hits {
                let name = split_name(&avail[i].name).0;
                match best.get(name) {
                    Some(b) if !better(&avail[i], &avail[*b])? => {}
                    _ => {
                        best.insert(name, i);
                    }
                }
            }
            for i in best.into_values().filter(|i| taken.insert(*i)) {
                out.push(avail[i].elem(ev)?);
            }
            Ok(())
        })();
        r.map_err(|e| render_error(ev, cli, &e))?;
    }
    Ok(out)
}

/// The derivations that the arguments of `--install` or `--set` name.
fn resolve(cli: &Cli, ev: &Eval, o: &Opts, args: &[String]) -> Result<Vec<Elem>, String> {
    let mut new = Vec::new();
    match &o.from {
        From::Default => {}
        // Functions of the default expression.
        From::Expression => {
            for a in args {
                let r = file_value(ev, o).and_then(|v| {
                    let v = ev.call(&ev.eval_string(a, &cwd())?, v)?;
                    let found = derivations(cli, ev, &v, "")?;
                    found
                        .iter()
                        .map(|p| p.elem(ev))
                        .collect::<Result<Vec<_>, _>>()
                });
                new.extend(r.map_err(|e| render_error(ev, cli, &e))?);
            }
            return Ok(new);
        }
        From::Profile(p) => {
            let sel: Vec<Selector> = args.iter().map(|s| Selector::parse(s)).collect();
            new = installed(ev, p)?;
            new.retain(|e| sel.is_empty() || sel.iter().any(|s| s.matches(&e.name)));
            return Ok(new);
        }
    }
    let mut names = Vec::new();
    for a in args {
        if a.starts_with('/') && !o.attr {
            new.push(elem_of_path(ev, a)?);
        } else if o.attr {
            for p in by_attr(cli, ev, o, a)? {
                new.push(p.elem(ev).map_err(|e| render_error(ev, cli, &e))?);
            }
        } else {
            names.push(a.clone());
        }
    }
    if !names.is_empty() {
        new.extend(select(cli, ev, &available(cli, ev, o, "")?, &names)?);
    }
    Ok(new)
}

fn install(cli: &Cli, ev: &Eval, o: &Opts, args: &[String]) -> Result<(), String> {
    let mut new = resolve(cli, ev, o, args)?;
    if let Some(p) = o.priority {
        for e in &mut new {
            e.meta.insert("priority".into(), J::String(p.to_string()));
        }
    }
    let new_names: BTreeSet<String> = new.iter().map(|e| e.drv_name().name).collect();
    changing(&o.profile, |before| {
        let mut elems = new.clone();
        if !o.remove_all {
            for e in installed(ev, &o.profile)? {
                if !o.preserve && !e.keep() && new_names.contains(&e.drv_name().name) {
                    eprintln!("replacing old '{}'", e.name);
                } else {
                    elems.push(e);
                }
            }
            for e in new.iter().filter(|_| !o.quiet) {
                eprintln!("installing '{}'", e.name);
            }
        }
        if o.dry_run {
            return crate::flake_cmd::announce(ev, cli, &wanted(ev, &new), crate::print_plan)
                .map(|()| true);
        }
        realise(cli, ev, &new)?;
        create_user_env(cli, ev, &o.profile, &elems, before)
    })
}

/// Replaces the installed packages by newer ones that the arguments select,
/// never by one of a lower priority.
fn upgrade(cli: &Cli, ev: &Eval, o: &Opts, args: &[String]) -> Result<(), String> {
    let mut avail = Vec::new();
    if o.attr {
        for path in args {
            avail.extend(by_attr(cli, ev, o, path)?);
        }
    } else {
        avail = available(cli, ev, o, "")?;
    }
    let mut chosen: Vec<usize> = (0..avail.len()).collect();
    if !o.attr && !args.is_empty() {
        let mut taken = BTreeSet::new();
        chosen = matching(&avail, args)?.concat();
        chosen.retain(|i| taken.insert(*i));
    }
    let mut by_name: HashMap<&str, Vec<&Package>> = HashMap::new();
    for p in chosen.into_iter().map(|i| &avail[i]) {
        by_name.entry(split_name(&p.name).0).or_default().push(p);
    }
    let best_for = |e: &Elem| -> cranix_eval::R<Option<Elem>> {
        let (name, version) = split_name(&e.name);
        let own = priority_of(e.meta.get("priority")).unwrap_or(0);
        let mut best: Option<&Package> = None;
        for p in by_name.get(name).into_iter().flatten() {
            let order = compare_versions(version, p.version());
            let wanted = match o.upgrade {
                Upgrade::Older => order.is_lt(),
                Upgrade::OlderOrSame => order.is_le(),
                Upgrade::Same => order.is_eq(),
                Upgrade::Any => true,
            };
            if wanted && p.priority(ev)? <= own && best.map_or(Ok(true), |b| p.beats(ev, b))? {
                best = Some(p);
            }
        }
        best.map(|b| b.elem(ev)).transpose()
    };
    changing(&o.profile, |before| {
        let mut elems = installed(ev, &o.profile)?;
        let mut changed = Vec::new();
        for e in elems.iter_mut().filter(|e| !e.keep()) {
            let best = best_for(e).map_err(|e| render_error(ev, cli, &e))?;
            if let Some(b) = best.filter(|b| b.out_path != e.out_path) {
                let action = match compare_versions(split_name(&e.name).1, split_name(&b.name).1) {
                    std::cmp::Ordering::Greater => "downgrading",
                    _ => "upgrading",
                };
                eprintln!("{action} '{}' to '{}'", e.name, b.name);
                *e = b.clone();
                changed.push(b);
            }
        }
        if o.dry_run {
            return crate::flake_cmd::announce(ev, cli, &wanted(ev, &changed), crate::print_plan)
                .map(|()| true);
        }
        realise(cli, ev, &changed)?;
        create_user_env(cli, ev, &o.profile, &elems, before)
    })
}

/// The versions there are of each package, in the order they were found.
#[derive(Default)]
struct Versions(HashMap<String, Vec<String>>);

impl Versions {
    fn of<T: Named>(all: &[T]) -> Versions {
        let mut out = Versions::default();
        for n in all.iter().map(|x| DrvName::parse(x.name())) {
            out.0.entry(n.name).or_default().push(n.version);
        }
        out
    }

    /// How the newest version of the package compares with that of `e`: the
    /// character Nix shows for it, and that version.
    fn compare(&self, e: &Elem) -> (char, String) {
        let (name, own) = split_name(&e.name);
        let (mut sign, mut version) = ('-', "?");
        for other in self.0.get(name).into_iter().flatten() {
            let order = compare_versions(own, other);
            if order.is_lt() {
                // Each newer version replaces the one before.
                (sign, version) = ('<', other);
            } else if order.is_eq() && sign != '<' {
                (sign, version) = ('=', other);
            } else if order.is_gt() && !matches!(sign, '<' | '=') {
                let newer = sign == '-' || compare_versions(version, other).is_lt();
                sign = '>';
                if newer {
                    version = other;
                }
            }
        }
        (sign, version.to_string())
    }
}

/// Sorts what a query found by name, after leaving out what no argument
/// selects.
fn selected<T: Named>(mut all: Vec<T>, args: &[String]) -> Result<Vec<T>, String> {
    if !args.is_empty() {
        let sel: Vec<Selector> = args.iter().map(|s| Selector::parse(s)).collect();
        let mut hit = vec![false; sel.len()];
        all.retain(|x| {
            let mut found = false;
            for (s, hit) in sel.iter().zip(&mut hit) {
                let matches = s.matches(x.name());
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
    all.sort_by_cached_key(|x| (x.name().to_ascii_lowercase(), x.attr_path().to_string()));
    Ok(all)
}

/// The elements for the packages a query lists, with the parts it prints.
/// Those that fail with an assertion or `throw` are left out.
fn shown(ev: &Eval, o: &Opts, packages: &[Package]) -> cranix_eval::R<Vec<Elem>> {
    let parts = Parts::shown(o);
    let mut out = Vec::new();
    for p in packages {
        match read_elem(ev, &p.value, &p.attr_path, parts) {
            Ok(e) => out.push(e),
            Err(e) if matches!(e.kind, ErrKind::Throw | ErrKind::Assert) => {}
            Err(mut e) => {
                let what = format!("while querying the derivation named '{}'", p.name);
                e.trace.push(Frame::new(what, None));
                return Err(e);
            }
        }
    }
    Ok(out)
}

/// Which of the paths a query lists are in the store, and which a
/// substituter has.
struct Presence {
    valid: BTreeSet<StorePath>,
    substitutable: BTreeSet<StorePath>,
}

impl Presence {
    fn of(cli: &Cli, ev: &Eval, elems: &[Elem]) -> Result<Presence, String> {
        let paths: BTreeSet<StorePath> = elems
            .iter()
            .filter_map(|e| ev.store.dir.to_store_path(&e.out_path))
            .map(|(p, _)| p)
            .collect();
        // The daemon that `--store` names knows what is valid.
        if let Some(u) = &cli.remote {
            let mut session = crate::remote::Session::with_settings(u, cli)?;
            return Ok(Presence {
                valid: session.query_valid_paths(&paths)?,
                substitutable: session.query_substitutable_paths(&paths)?,
            });
        }
        let substitutable = ev.store.offered_paths(&Vec::from_iter(paths.clone()));
        let valid = paths.into_iter().filter(|p| ev.store.is_valid(p));
        Ok(Presence {
            valid: valid.collect(),
            substitutable,
        })
    }

    fn get(&self, ev: &Eval, e: &Elem) -> (bool, bool) {
        let p = ev.store.dir.to_store_path(&e.out_path).map(|(p, _)| p);
        p.map_or((false, false), |p| {
            (self.valid.contains(&p), self.substitutable.contains(&p))
        })
    }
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
        Some(path) => available(cli, ev, o, path),
        None => available(cli, ev, o, ""),
    };
    let (mut elems, others) = if o.available {
        let packages = selected(in_expression()?, args)?;
        let elems = shown(ev, o, &packages).map_err(|e| render_error(ev, cli, &e))?;
        let others = match o.compare {
            true => Versions::of(&installed(ev, &o.profile)?),
            false => Versions::default(),
        };
        (elems, others)
    } else {
        let others = match o.compare {
            true => Versions::of(&in_expression()?),
            false => Versions::default(),
        };
        (selected(installed(ev, &o.profile)?, args)?, others)
    };
    let installed_paths: BTreeSet<String> = match (o.status, o.available) {
        (true, true) => {
            let elems = installed(ev, &o.profile)?.into_iter();
            elems.map(|e| e.out_path).collect()
        }
        (true, false) => elems.iter().map(|e| e.out_path.clone()).collect(),
        (false, _) => BTreeSet::new(),
    };
    let known = match o.status || o.prebuilt {
        true => Some(Presence::of(cli, ev, &elems)?),
        false => None,
    };
    // Whether an element is valid, and whether a substituter has it.
    let presence = |e: &Elem| known.as_ref().map_or((false, false), |k| k.get(ev, e));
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
                let (sign, version) = others.compare(e);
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
fn query_xml(x: &mut XmlText, e: &Elem, o: &Opts, status: Option<[bool; 3]>, others: &Versions) {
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
        && let (sign, version) = others.compare(e)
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
    if o.meta {
        report_invalid_meta(e);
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

fn report_invalid_meta(e: &Elem) {
    for k in &e.invalid_meta {
        eprintln!("derivation '{}' has invalid meta attribute '{k}'", e.name);
    }
}

/// An element as `nix-env -q --json` prints it.
fn query_json(e: &Elem, o: &Opts) -> J {
    let n = e.drv_name();
    let mut obj = Map::new();
    if let Some(p) = e.drv_path.as_ref().filter(|_| o.drv_path_col) {
        obj.insert("drvPath".into(), J::String(p.clone()));
    }
    if o.meta {
        report_invalid_meta(e);
        let mut meta = e.meta.clone();
        meta.extend(e.invalid_meta.iter().map(|k| (k.clone(), J::Null)));
        obj.insert("meta".into(), J::Object(meta));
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
