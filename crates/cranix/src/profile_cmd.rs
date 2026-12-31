//! `cranix profile`: the `nix profile` commands, on profiles whose
//! generations hold a version 3 `manifest.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::LazyLock;

use cranix_core::StorePath;
use cranix_eval::flake::flakeref::{self, FlakeRef};
use cranix_eval::{Eval, Value};
use cranix_store::buildenv::Package;
use regex::Regex;
use serde_json::{Value as J, json};

use crate::flake_cmd::{self, FlakeFlags};
use crate::installable::{self, Item, Outputs};
use crate::profiles::{self, DrvName, EnvError};
use crate::{Cli, render_error};

const USAGE: &str = "\
usage: cranix profile COMMAND [--profile PATH] ...
commands:
  add INSTALLABLE... [--priority N]   flake references, store paths, or -f FILE ATTR / --expr E ATTR
  remove NAME|PATH... | --all | --regex RE
  upgrade NAME|PATH... | --all | --regex RE [--dry-run]
  list [--json]
  rollback [--to N] [--dry-run]
  history
  diff-closures
  wipe-history [--older-than Nd] [--dry-run]";

/// Where a flake element came from, so that it can be upgraded.
#[derive(Clone, Debug)]
pub struct Source {
    pub original_url: String,
    pub url: String,
    pub attr_path: String,
    /// `null`, or the names after `^`.
    pub outputs: J,
}

impl Source {
    /// The outputs, as they are written after an attribute path.
    fn outputs_spec(&self) -> String {
        match &self.outputs {
            J::Array(a) => {
                let names: Vec<&str> = a.iter().filter_map(J::as_str).collect();
                format!("^{}", names.join(","))
            }
            _ => String::new(),
        }
    }

    /// The outputs that installing this again takes.
    fn outputs(&self) -> Outputs {
        let names = self.outputs.as_array()?.iter().filter_map(J::as_str);
        let names: BTreeSet<String> = names.map(String::from).collect();
        Some((!names.contains("*")).then_some(names))
    }

    fn flake_ref(url: &str) -> Option<FlakeRef> {
        flakeref::parse(url, None, true, true).ok()
    }

    /// The name Nix takes from the URL: that of the attribute, else that of
    /// the repository or directory.
    fn name(&self) -> Option<String> {
        static ATTR: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^((?:[a-zA-Z0-9_-]+\.)*)([a-zA-Z0-9_-]+)$").unwrap());
        let is_name = |s: &&str| {
            !s.is_empty()
                && s.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
        };
        let (url, query) = match self.original_url.split_once('?') {
            Some((u, q)) => (u, q),
            None => (self.original_url.as_str(), ""),
        };
        if let Some(dir) = query.split('&').find_map(|q| q.strip_prefix("dir=")) {
            return Some(cranix_fetchers::url::percent_decode(dir).unwrap_or_else(|_| dir.into()));
        }
        if let Some(c) = ATTR.captures(&self.attr_path)
            && &c[1] != "defaultPackage."
            && &c[2] != "default"
        {
            return Some(c[2].to_string());
        }
        let (scheme, path) = url.split_once(':')?;
        let mut parts = path.split('/');
        if matches!(scheme, "github" | "gitlab" | "sourcehut") {
            let owner = parts.next().filter(is_name);
            if let (Some(_), Some(repo)) = (owner, parts.next().filter(is_name)) {
                return Some(repo.to_string());
            }
        }
        let (_, last) = path.rsplit_once('/')?;
        Some(last).filter(is_name).map(String::from)
    }
}

#[derive(Clone, Debug)]
pub struct Element {
    pub store_paths: BTreeSet<String>,
    pub active: bool,
    pub priority: i64,
    pub source: Option<Source>,
}

impl Element {
    /// Nix's identifier: the source, or the names of the store paths.
    fn identifier(&self) -> String {
        match &self.source {
            Some(s) => format!("{}#{}{}", s.original_url, s.attr_path, s.outputs_spec()),
            None => {
                let names: BTreeSet<String> = self
                    .store_paths
                    .iter()
                    .map(|p| DrvName::parse(&profiles::path_name(p)).name)
                    .collect();
                names.into_iter().collect::<Vec<_>>().join(", ")
            }
        }
    }

    fn default_name(&self) -> String {
        let name = self.source.as_ref().and_then(Source::name);
        name.unwrap_or_else(|| self.identifier())
    }

    /// What installs the element.
    fn installables(&self) -> String {
        match &self.source {
            Some(_) => self.identifier(),
            None => Vec::from_iter(self.store_paths.iter().cloned()).join(" "),
        }
    }

    fn versions(&self) -> BTreeSet<String> {
        self.store_paths
            .iter()
            .map(|p| DrvName::parse(&profiles::path_name(p)).version)
            .collect()
    }
}

#[derive(Clone, Debug, Default)]
pub struct Manifest {
    pub elements: BTreeMap<String, Element>,
}

impl Manifest {
    fn add(&mut self, e: Element) {
        let name = e.default_name();
        let mut final_name = name.clone();
        let mut i = 1;
        while self.elements.contains_key(&final_name) {
            final_name = format!("{name}-{i}");
            i += 1;
        }
        self.elements.insert(final_name, e);
    }

    fn parse_element(v: &J, version: u64) -> Result<Element, String> {
        let paths = v
            .get("storePaths")
            .and_then(J::as_array)
            .ok_or("manifest element without 'storePaths'")?;
        let (orig_key, url_key) = if version == 1 {
            ("originalUri", "uri")
        } else {
            ("originalUrl", "url")
        };
        let source = match (
            v.get(orig_key).and_then(J::as_str),
            v.get(url_key).and_then(J::as_str),
            v.get("attrPath").and_then(J::as_str),
        ) {
            (Some(o), Some(u), Some(a)) => Some(Source {
                original_url: o.to_string(),
                url: u.to_string(),
                attr_path: a.to_string(),
                outputs: v.get("outputs").cloned().unwrap_or(J::Null),
            }),
            _ => None,
        };
        Ok(Element {
            store_paths: paths
                .iter()
                .filter_map(J::as_str)
                .map(String::from)
                .collect(),
            active: v.get("active").and_then(J::as_bool).unwrap_or(true),
            priority: v.get("priority").and_then(J::as_i64).unwrap_or(5),
            source,
        })
    }

    /// Reads the manifest of a profile or user environment; a `nix-env`
    /// environment's packages become elements without a source.
    pub fn read(ev: &Eval, profile: &Path) -> Result<Manifest, String> {
        let mut m = Manifest::default();
        let json_path = profile.join("manifest.json");
        // Taken for missing, the packages of the profile would be lost with
        // the next generation.
        let text = match cranix_store::fsutil::steady(|| std::fs::read_to_string(&json_path)) {
            Ok(t) => Some(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("reading '{}': {e}", json_path.display())),
        };
        if let Some(text) = text {
            let j: J = serde_json::from_str(&text)
                .map_err(|e| format!("parsing '{}': {e}", json_path.display()))?;
            let version = j.get("version").and_then(J::as_u64).unwrap_or(0);
            match (version, j.get("elements")) {
                (3, Some(J::Object(es))) => {
                    for (name, v) in es {
                        m.elements.insert(name.clone(), Self::parse_element(v, 3)?);
                    }
                }
                (1 | 2, Some(J::Array(es))) => {
                    for v in es {
                        m.add(Self::parse_element(v, version)?);
                    }
                }
                _ => {
                    return Err(format!(
                        "profile manifest '{}' has unsupported version {version}",
                        json_path.display()
                    ));
                }
            }
        } else {
            for e in crate::nix_env_cmd::installed(ev, profile)? {
                m.add(Element {
                    store_paths: BTreeSet::from([e.out_path]),
                    active: true,
                    priority: 5,
                    source: None,
                });
            }
        }
        Ok(m)
    }

    pub fn to_json(&self) -> J {
        let mut es = serde_json::Map::new();
        for (name, e) in &self.elements {
            let mut o = serde_json::Map::new();
            o.insert("active".into(), J::Bool(e.active));
            if let Some(s) = &e.source {
                o.insert("attrPath".into(), J::String(s.attr_path.clone()));
                o.insert("originalUrl".into(), J::String(s.original_url.clone()));
                o.insert("outputs".into(), s.outputs.clone());
            }
            o.insert("priority".into(), J::from(e.priority));
            o.insert(
                "storePaths".into(),
                J::Array(e.store_paths.iter().cloned().map(J::String).collect()),
            );
            if let Some(s) = &e.source {
                o.insert("url".into(), J::String(s.url.clone()));
            }
            es.insert(name.clone(), J::Object(o));
        }
        json!({ "elements": es, "version": 3 })
    }

    /// Makes the packages the profile's next generation.
    fn write(&self, cli: &Cli, ev: &Eval, profile: &Path) -> Result<(), EnvError> {
        let store = &ev.store;
        let mut refs = BTreeSet::new();
        let mut packages = Vec::new();
        for e in self.elements.values() {
            for p in &e.store_paths {
                refs.extend(store.dir.to_store_path(p).map(|(p, _)| p));
                packages.push(Package {
                    path: p.clone(),
                    active: e.active,
                    priority: e.priority,
                });
            }
        }
        let json = self.to_json().to_string();
        profiles::write_profile(cli, store, profile, &packages, refs, &json)
    }

    /// Explains which package of the profile has a file of a new one.
    fn conflict(&self, a: &str, b: &str, priority: i64) -> Option<String> {
        let of = |name: &String, e: &Element| {
            let has = |f: &&str| e.store_paths.iter().any(|p| f.starts_with(p.as_str()));
            let file = [a, b].into_iter().find(has)?;
            Some((file.to_string(), name.clone(), e.installables()))
        };
        let (old_file, old, _) = self.elements.iter().find_map(|(n, e)| of(n, e))?;
        let (new_file, _, new) = self.elements.iter().rev().find_map(|(n, e)| of(n, e))?;
        let exe = crate::multicall::program().unwrap_or("cranix");
        Some(format!(
            "An existing package already provides the following file:

  \"{old_file}\"

This is the conflicting file from the new package:

  \"{new_file}\"

To remove the existing package:

  {exe} profile remove {old}

The new package can also be added next to the existing one by assigning a different priority.
The conflicting packages have a priority of {priority}.
To prioritise the new package:

  {exe} profile add {new} --priority {}

To prioritise the existing package:

  {exe} profile add {new} --priority {}
",
            priority - 1,
            priority + 1
        ))
    }
}

/// What a flake installable is, before it is built.
struct FlakeItem {
    source: Source,
    priority: Option<i64>,
    items: Vec<Item>,
}

/// Locks and evaluates the flake installable `spec`, of which `outputs` are
/// wanted.
fn flake_item(
    cli: &Cli,
    ev: &Eval,
    flags: &FlakeFlags,
    spec: &str,
    outputs: &Outputs,
) -> Result<FlakeItem, String> {
    let r = (|| -> cranix_eval::R<_> {
        let inst = flake_cmd::lock_installable(ev, flags, spec)?;
        let sel = flake_cmd::eval_locked(ev, cli, &inst, flake_cmd::Kind::Build)?;
        let mut items = Vec::new();
        installable::flake_items(ev, spec, &sel, outputs, &mut items)?;
        let mut priority = None;
        if let Value::Attrs(a) = ev.force(&sel.value)?
            && let Some(meta) = a.get_str("meta")
            && let Some(p) = ev.force_attrs(&meta)?.get_str("priority")
        {
            priority = Some(ev.force_int(&p)?);
        }
        Ok(FlakeItem {
            source: Source {
                original_url: inst.flake_ref.to_string(),
                url: inst.locked.flake.locked_ref.to_string(),
                attr_path: sel.attr_path,
                outputs: match outputs {
                    None => J::Null,
                    Some(None) => json!(["*"]),
                    Some(Some(names)) => json!(names),
                },
            },
            priority,
            items,
        })
    })();
    r.map_err(|e| render_error(ev, cli, &e))
}

/// The store paths of each of `groups`, which are built together.
fn realise(cli: &Cli, ev: &Eval, groups: Vec<Vec<Item>>) -> Result<Vec<BTreeSet<String>>, String> {
    let mut paths = vec![BTreeSet::new(); groups.len()];
    let of: Vec<usize> = groups
        .iter()
        .enumerate()
        .flat_map(|(n, g)| std::iter::repeat_n(n, g.len()))
        .collect();
    for m in flake_cmd::realise_items(ev, cli, groups.into_iter().flatten())? {
        paths[of[m.number]].insert(m.path);
    }
    Ok(paths)
}

fn add(
    cli: &Cli,
    ev: &Rc<Eval>,
    source: &installable::Source,
    c: &Common,
    specs: Vec<String>,
) -> Result<(), String> {
    let mut m = Manifest::read(ev, &c.profile)?;
    let mut groups = Vec::new();
    let mut sources = Vec::new();
    for spec in &specs {
        let (prefix, outputs) = installable::split_outputs(spec);
        if source.is_value() || installable::names_store_path(&ev.store.dir, spec) {
            let mut slot = Some(ev.clone());
            let spec = std::slice::from_ref(spec);
            let items = installable::items_of(cli, source, spec, &ev.store.dir, &mut slot)?;
            groups.extend(items);
            sources.push((None, None));
            continue;
        }
        let i = flake_item(cli, ev, &source.flags, prefix, &outputs)?;
        groups.push(i.items);
        sources.push((Some(i.source), i.priority));
    }
    for (store_paths, (source, priority)) in realise(cli, ev, groups)?.into_iter().zip(sources) {
        if store_paths.is_empty() {
            continue;
        }
        let e = Element {
            store_paths,
            active: true,
            priority: c.priority.or(priority).unwrap_or(5),
            source,
        };
        let name = e.default_name();
        let same = |old: &Element| {
            let of = |e: &Element| {
                let s = e.source.as_ref()?;
                Some((s.original_url.clone(), s.attr_path.clone()))
            };
            old.priority == e.priority && of(old).is_some() && of(old) == of(&e)
        };
        if m.elements.get(&name).is_some_and(same) {
            cranix_fetchers::warn(format!("'{name}' is already added"));
            continue;
        }
        m.add(e);
    }
    m.write(cli, ev, &c.profile).map_err(|e| match &e {
        EnvError::Conflict { a, b, priority } => {
            m.conflict(a, b, *priority).unwrap_or_else(|| e.to_string())
        }
        EnvError::Other(e) => e.clone(),
    })
}

/// What selects packages of a profile.
enum Matcher {
    All,
    Name(String),
    Path(StorePath, String),
    Regex(Regex, String),
}

impl Matcher {
    fn title(&self) -> String {
        match self {
            Matcher::All => "--all".into(),
            Matcher::Name(n) => format!("Package name '{n}'"),
            Matcher::Path(p, _) => format!("Store path '{p}'"),
            Matcher::Regex(_, r) => format!("Regex '{r}'"),
        }
    }

    fn matches(&self, name: &str, e: &Element) -> bool {
        match self {
            Matcher::All => true,
            Matcher::Name(n) => n == name,
            Matcher::Path(_, p) => e.store_paths.contains(p),
            Matcher::Regex(r, _) => r.is_match(&e.identifier()),
        }
    }
}

impl Common {
    /// The matchers for the options and `names`.
    fn matchers(&mut self, ev: &Eval, names: &[String]) -> Result<Vec<Matcher>, String> {
        let mut out = std::mem::take(&mut self.matchers);
        for a in names {
            if let Ok(n) = a.parse::<u64>() {
                return Err(format!(
                    "'{} profile' no longer supports indices ('{n}')",
                    crate::multicall::program().unwrap_or("cranix")
                ));
            }
            out.push(match ev.store.dir.parse(a) {
                Ok(p) => Matcher::Path(p, a.clone()),
                Err(_) => Matcher::Name(a.clone()),
            });
        }
        Ok(out)
    }
}

/// The names of the packages that `matchers` select.
fn matching(m: &Manifest, matchers: &[Matcher]) -> Result<BTreeSet<String>, String> {
    if matchers.is_empty() {
        return Err(crate::wrong_usage("No packages specified."));
    }
    if matchers.len() > 1 && matchers.iter().any(|m| matches!(m, Matcher::All)) {
        return Err("--all cannot be used with package names or regular expressions.".into());
    }
    let mut out = BTreeSet::new();
    if m.elements.is_empty() {
        cranix_fetchers::warn("There are no packages in the profile.");
        return Ok(out);
    }
    for r in matchers {
        let hits = m.elements.iter().filter(|(n, e)| r.matches(n, e));
        let hits: Vec<String> = hits.map(|(n, _)| n.clone()).collect();
        if hits.is_empty() {
            let title = r.title();
            cranix_fetchers::warn(format!(
                "{title} does not match any packages in the profile."
            ));
        }
        out.extend(hits);
    }
    Ok(out)
}

/// Says that no package was selected for what `verb` tells.
fn nothing_to(verb: &str) {
    let exe = crate::multicall::program().unwrap_or("cranix");
    cranix_fetchers::warn(format!(
        "No packages to {verb}. Use '{exe} profile list' to see the current profile."
    ));
}

fn remove(cli: &Cli, ev: &Eval, c: &mut Common, names: &[String]) -> Result<(), String> {
    let matchers = c.matchers(ev, names)?;
    let mut m = Manifest::read(ev, &c.profile)?;
    let names = matching(&m, &matchers)?;
    if names.is_empty() {
        nothing_to("remove");
        return Ok(());
    }
    for name in &names {
        if let Some(e) = m.elements.remove(name) {
            notice!("removing '{}'", e.identifier());
        }
    }
    eprintln!(
        "removed {} packages, kept {} packages",
        names.len(),
        m.elements.len()
    );
    m.write(cli, ev, &c.profile).map_err(|e| e.to_string())
}

fn upgrade(
    cli: &Cli,
    ev: &Eval,
    flags: &FlakeFlags,
    c: &mut Common,
    names: &[String],
) -> Result<(), String> {
    let matchers = c.matchers(ev, names)?;
    let mut m = Manifest::read(ev, &c.profile)?;
    let names = matching(&m, &matchers)?;
    if names.is_empty() {
        nothing_to("upgrade");
        return Ok(());
    }
    let mut checked = false;
    let (mut groups, mut changed) = (Vec::new(), Vec::new());
    for name in names {
        let e = &m.elements[&name];
        let left = |why: &str| {
            cranix_fetchers::warn(format!("Found package '{}', but {why}!", e.identifier()));
        };
        let Some(s) = &e.source else {
            left("it was not added from a flake, so it can't be checked for upgrades");
            continue;
        };
        if Source::flake_ref(&s.original_url).is_some_and(|r| r.input.is_locked()) {
            left("it was added from a locked flake reference so it can't be upgraded");
            continue;
        }
        checked = true;
        let spec = format!("{}#.{}", s.original_url, s.attr_path);
        let new = flake_item(cli, ev, flags, &spec, &s.outputs())?;
        let locked = Source::flake_ref(&new.source.url).is_some_and(|r| r.input.is_locked());
        if locked && new.source.url == s.url {
            continue;
        }
        eprintln!(
            "upgrading '{}' from flake '{}' to '{}'",
            s.attr_path, s.url, new.source.url
        );
        groups.push(new.items);
        changed.push((name, new.source));
    }
    if !checked {
        cranix_fetchers::warn("Found some packages but none of them could be upgraded.");
        return Ok(());
    }
    if c.dry_run {
        return Ok(());
    }
    for (paths, (name, source)) in realise(cli, ev, groups)?.into_iter().zip(changed) {
        if let Some(e) = m.elements.get_mut(&name) {
            (e.store_paths, e.source) = (paths, Some(source));
        }
    }
    m.write(cli, ev, &c.profile).map_err(|e| e.to_string())
}

#[derive(Default)]
struct Common {
    profile: PathBuf,
    dry_run: bool,
    json: bool,
    priority: Option<i64>,
    matchers: Vec<Matcher>,
    to: Option<u64>,
    older_than: Option<String>,
}

/// The sub-commands, with the options of each beside `--profile`.
const COMMANDS: &[(&str, &[&str])] = &[
    ("add", &["--priority", "--stdin"]),
    ("diff-closures", &[]),
    ("history", &[]),
    ("list", &["--json"]),
    ("remove", &["--all", "--regex"]),
    ("rollback", &["--to", "--dry-run"]),
    ("upgrade", &["--all", "--regex", "--dry-run"]),
    ("wipe-history", &["--older-than", "--dry-run"]),
];

pub fn cmd_profile(
    cli: &Cli,
    args: &[String],
    json_pretty: &crate::JsonPretty,
) -> Result<(), String> {
    let Some((sub, args)) = args.split_first() else {
        let names: Vec<&str> = COMMANDS.iter().map(|(n, _)| *n).collect();
        return Err(format!(
            "{} profile requires a sub-command. Available sub-commands:\n\n  \u{b7} {}",
            crate::multicall::program().unwrap_or("cranix"),
            names.join("\n  \u{b7} ")
        ));
    };
    if matches!(sub.as_str(), "-h" | "--help") {
        println!("{USAGE}");
        return Ok(());
    }
    let sub = match sub.as_str() {
        "install" => {
            cranix_fetchers::warn("'install' is a deprecated alias for 'add'");
            "add"
        }
        s => s,
    };
    let Some((_, options)) = COMMANDS.iter().find(|(n, _)| *n == sub) else {
        return Err(format!("'{sub}' is not a recognised command"));
    };
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut c = Common::default();
    let mut rest = Vec::new();
    let mut stdin = false;
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .ok_or_else(|| format!("flag '{a}' requires 1 argument(s), but only 0 were given"))
        };
        let mut number = || {
            let v = val()?;
            v.parse::<i64>()
                .map_err(|_| crate::wrong_usage(format!("'{v}' is not an integer")))
        };
        match a.as_str() {
            "--profile" => c.profile = PathBuf::from(val()?),
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ if installable::is_verbosity(&a) => {}
            f if f.starts_with('-') && !options.contains(&f) => {
                return Err(installable::unknown_flag(f));
            }
            "--dry-run" => c.dry_run = true,
            "--stdin" => stdin = true,
            "--json" => c.json = true,
            "--priority" => c.priority = Some(number()?),
            "--to" => {
                let v = val()?;
                let n = v
                    .parse()
                    .map_err(|_| crate::wrong_usage(format!("'{v}' is not an integer")))?;
                c.to = Some(n);
            }
            "--older-than" => c.older_than = Some(val()?),
            "--all" => c.matchers.push(Matcher::All),
            "--regex" => {
                let r = val()?;
                let compiled = Regex::new(&format!("(?i)^(?:{r})$")).map_err(|e| e.to_string())?;
                c.matchers.push(Matcher::Regex(compiled, r));
            }
            _ => rest.push(a),
        }
    }
    if stdin {
        rest.extend(installable::from_stdin()?);
    } else if sub == "add" && rest.is_empty() {
        rest.push(".".into());
    }
    if !matches!(sub, "add" | "remove" | "upgrade")
        && let Some(a) = rest.first()
    {
        return Err(format!("unexpected argument '{a}'"));
    }
    if c.profile.as_os_str().is_empty() {
        c.profile = profiles::default_profile(&cli.settings);
    }
    c.profile = profiles::absolute(&c.profile)?;
    let profile = c.profile.clone();
    // A file is evaluated impurely, as in Nix.
    let impure = source.flags.impure || source.file.is_some();
    let ev = flake_cmd::new_eval(cli, impure)?;
    if sub == "upgrade" {
        // What a flake is now is looked up again.
        cranix_fetchers::set_settings(|s| s.tarball_ttl = 0);
    }
    match sub {
        "add" => add(cli, &ev, &source, &c, rest),
        "remove" => remove(cli, &ev, &mut c, &rest),
        "upgrade" => upgrade(cli, &ev, &source.flags, &mut c, &rest),
        "list" => {
            let m = Manifest::read(&ev, &profile)?;
            if c.json {
                crate::print_json(json_pretty, &m.to_json());
                return Ok(());
            }
            for (i, (name, e)) in m.elements.iter().enumerate() {
                if i > 0 {
                    println!();
                }
                println!(
                    "Name:               {name}{}",
                    if e.active { "" } else { " (inactive)" }
                );
                if let Some(s) = &e.source {
                    println!("Flake attribute:    {}{}", s.attr_path, s.outputs_spec());
                    println!("Original flake URL: {}", s.original_url);
                    println!("Locked flake URL:   {}", s.url);
                }
                println!(
                    "Store paths:        {}",
                    Vec::from_iter(e.store_paths.iter().cloned()).join(" ")
                );
            }
            Ok(())
        }
        "rollback" => profiles::switch_generation(&profile, c.to, c.dry_run),
        "history" => {
            let mut prev: Option<(u64, Manifest)> = None;
            for (i, g) in profiles::generations(&profile)?.into_iter().enumerate() {
                let m = Manifest::read(&ev, &g.path)?;
                if i > 0 {
                    println!();
                }
                let date = &profiles::format_time(g.created, false)[..10];
                let from = prev
                    .as_ref()
                    .map_or(String::new(), |(n, _)| format!(" <- {n}"));
                println!("Version {} ({date}){from}:", g.number);
                print_diff(
                    prev.as_ref()
                        .map(|(_, m)| m)
                        .unwrap_or(&Manifest::default()),
                    &m,
                    "  ",
                );
                prev = Some((g.number, m));
            }
            Ok(())
        }
        "diff-closures" => {
            let mut prev: Option<(u64, String)> = None;
            let mut first = true;
            for g in profiles::generations(&profile)? {
                let target = cranix_store::fsutil::read_link(&g.path)
                    .map_err(|e| format!("reading '{}': {e}", g.path.display()))?;
                let target = target.to_string_lossy().into_owned();
                if let Some((n, before)) = &prev {
                    if !first {
                        println!();
                    }
                    first = false;
                    println!("Version {n} -> {}:", g.number);
                    print_closure_diff(cli, &ev.store, before, &target, "  ")?;
                }
                prev = Some((g.number, target));
            }
            Ok(())
        }
        "wipe-history" => match &c.older_than {
            Some(t) => profiles::delete_generations_older_than(
                &profile,
                profiles::parse_older_than(t)?,
                c.dry_run,
            ),
            None => profiles::delete_old_generations(&profile, c.dry_run),
        },
        _ => Ok(()),
    }
}

fn show_versions(v: &BTreeSet<String>) -> String {
    if v.is_empty() {
        return "∅".into();
    }
    let v: BTreeSet<&str> = v
        .iter()
        .map(|s| if s.is_empty() { "ε" } else { s.as_str() })
        .collect();
    v.into_iter().collect::<Vec<_>>().join(", ")
}

/// The closure of the store path `root` with each path's NAR size, from
/// the local store or the daemon.
fn closure_sizes(
    cli: &Cli,
    store: &cranix_store::Store,
    root: &str,
) -> Result<BTreeMap<StorePath, u64>, String> {
    let (root, _) = store
        .dir
        .to_store_path(root)
        .ok_or_else(|| format!("'{root}' is not in the Nix store"))?;
    let mut session = match &cli.remote {
        Some(u) => Some(crate::remote::Session::open(u)?),
        None => None,
    };
    let mut out = BTreeMap::new();
    let mut todo = vec![root];
    while let Some(p) = todo.pop() {
        if out.contains_key(&p) {
            continue;
        }
        let info = match &mut session {
            Some(s) => s.query_path_info(&p)?,
            None => store.query_info(&p)?,
        };
        let info = info.ok_or_else(|| format!("path '{}' is not valid", store.dir.print(&p)))?;
        todo.extend(
            info.references
                .iter()
                .filter(|r| !out.contains_key(*r))
                .cloned(),
        );
        out.insert(p, info.nar_size);
    }
    Ok(out)
}

type ClosureInfo = BTreeMap<String, BTreeMap<String, Vec<(StorePath, u64)>>>;

/// A closure grouped by package name and version, as Nix groups it: an
/// output suffix such as `-bin` or `-lib64` is stripped first.
fn closure_info(cli: &Cli, store: &cranix_store::Store, root: &str) -> Result<ClosureInfo, String> {
    static OUTPUT: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new("^(.*)-([a-z]+|lib32|lib64)$").unwrap());
    let mut out = ClosureInfo::new();
    for (p, size) in closure_sizes(cli, store, root)? {
        let name = p.name();
        let name = OUTPUT
            .captures(name)
            .map_or(name, |c| c.get(1).unwrap().as_str());
        let n = profiles::DrvName::parse(name);
        out.entry(n.name)
            .or_default()
            .entry(n.version)
            .or_default()
            .push((p.clone(), size));
    }
    Ok(out)
}

/// Prints how the closures of `before` and `after` differ, as
/// `nix store diff-closures` does: version changes and size changes of
/// at least 8 KiB, per package name.
fn print_closure_diff(
    cli: &Cli,
    store: &cranix_store::Store,
    before: &str,
    after: &str,
    indent: &str,
) -> Result<(), String> {
    use std::io::IsTerminal;
    let color = std::io::stdout().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let (a, b) = (
        closure_info(cli, store, before)?,
        closure_info(cli, store, after)?,
    );
    let empty = BTreeMap::new();
    let names: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    let total = |v: &BTreeMap<String, Vec<(StorePath, u64)>>| {
        v.values().flatten().map(|(_, s)| *s).sum::<u64>()
    };
    for n in names {
        let (va, vb) = (a.get(n).unwrap_or(&empty), b.get(n).unwrap_or(&empty));
        let delta = total(vb) as i64 - total(va) as i64;
        let show_delta = delta.abs() >= 8 * 1024;
        let removed: BTreeSet<String> = va
            .keys()
            .filter(|v| !vb.contains_key(*v))
            .cloned()
            .collect();
        let added: BTreeSet<String> = vb
            .keys()
            .filter(|v| !va.contains_key(*v))
            .cloned()
            .collect();
        if !show_delta && removed.is_empty() && added.is_empty() {
            continue;
        }
        let mut items = Vec::new();
        if !removed.is_empty() || !added.is_empty() {
            items.push(format!(
                "{} \u{2192} {}",
                show_versions(&removed),
                show_versions(&added)
            ));
        }
        if show_delta {
            let kib = format!("{:+.1} KiB", delta as f64 / 1024.0);
            items.push(if color {
                format!(
                    "{}{kib}\x1b[0m",
                    if delta > 0 {
                        "\x1b[31;1m"
                    } else {
                        "\x1b[32;1m"
                    }
                )
            } else {
                kib
            });
        }
        println!("{indent}{n}: {}", items.join(", "));
    }
    Ok(())
}

fn print_diff(prev: &Manifest, cur: &Manifest, indent: &str) {
    let names: BTreeSet<&String> = prev.elements.keys().chain(cur.elements.keys()).collect();
    let mut changes = false;
    for n in names {
        let (a, b) = (prev.elements.get(n), cur.elements.get(n));
        let Some(e) = a.or(b) else { continue };
        let shown = |e: Option<&Element>| e.map_or("∅".into(), |e| show_versions(&e.versions()));
        let (from, to) = (shown(a), shown(b));
        if a.is_some() != b.is_some() || from != to {
            println!("{indent}{}: {from} -> {to}", e.identifier());
            changes = true;
        }
    }
    if !changes {
        println!("{indent}No changes.");
    }
}
