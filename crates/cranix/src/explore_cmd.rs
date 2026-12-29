//! `why-depends`, `search` and `edit`: looking into packages and closures.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Write;
use std::path::Path;

use cranix_core::StorePath;
use cranix_eval::eval::{EvalError, Force};
use cranix_eval::{Eval, R, Value};
use regex::{Regex, RegexBuilder};

use crate::flake_cmd::{self, Kind};
use crate::installable::{self, Source, View};
use crate::objects::Objects;
use crate::profiles::DrvName;
use crate::{Cli, JsonPretty, progress};

const GREEN: &str = "\x1b[32;1m";
const BLUE: &str = "\x1b[34;1m";
const GREY: &str = "\x1b[38;5;244m";
const BOLD: &str = "\x1b[0;1m";
const NORMAL: &str = "\x1b[0m";

const TREE_CONN: &str = "├───";
const TREE_LAST: &str = "└───";
const TREE_LINE: &str = "│   ";
const TREE_NULL: &str = "    ";

/// A path of the closure that is looked at.
struct Node {
    refs: BTreeSet<StorePath>,
    /// The steps to the dependency, if it can be reached.
    dist: Option<usize>,
}

struct Tree<'a, W> {
    graph: &'a BTreeMap<StorePath, Node>,
    package: &'a StorePath,
    dependency: &'a StorePath,
    all: bool,
    /// The store whose files are searched for the references.
    objects: Option<&'a mut Objects>,
    dir: cranix_core::StoreDir,
    visited: BTreeSet<StorePath>,
    out: W,
}

/// Whether the rest of the tree is printed.
type Go = Result<bool, String>;

impl<W: Write> Tree<'_, W> {
    fn line(&mut self, text: &str) -> Result<(), String> {
        writeln!(self.out, "{text}").map_err(|e| e.to_string())
    }

    fn grey(&self, p: &StorePath) -> &'static str {
        match self.visited.contains(p) {
            true => GREY,
            false => "",
        }
    }

    fn node(&mut self, p: &StorePath, first: &str, tail: &str) -> Go {
        let precise = self.objects.is_some();
        let circular = self.package == self.dependency;
        if precise {
            let arrow = if first.is_empty() { "" } else { "→ " };
            let grey = self.grey(p);
            let shown = self.dir.print(p);
            self.line(&format!("{first}{grey}{arrow}{shown}{NORMAL}"))?;
        }
        if p == self.dependency && !self.all && !circular {
            return Ok(false);
        }
        if self.visited.contains(p) {
            return Ok(true);
        }
        if precise {
            self.visited.insert(p.clone());
        }
        // The shortest way comes first.
        let graph = self.graph;
        let mut refs: Vec<(usize, &StorePath)> = graph[p]
            .refs
            .iter()
            .filter(|r| *r != p || circular)
            .filter_map(|r| Some((graph.get(r)?.dist?, r)))
            .collect();
        refs.sort_by_key(|(dist, _)| *dist);
        let mut hits = match &mut self.objects {
            Some(objects) => {
                let wanted: Vec<&str> = refs.iter().map(|(_, r)| r.hash_part()).collect();
                hits(&objects.object(p)?.files, &wanted, self.dependency)?
            }
            None => BTreeMap::new(),
        };
        let count = refs.len();
        for (n, (_, r)) in refs.into_iter().enumerate() {
            let last = !self.all || n + 1 == count;
            let found = hits.remove(r.hash_part()).unwrap_or_default();
            let shown = if self.all { found.len() } else { 1 };
            for (m, hit) in found.iter().take(shown).enumerate() {
                let branch = match (m, last) {
                    (0, true) => TREE_LAST,
                    (0, false) => TREE_CONN,
                    (_, true) => TREE_NULL,
                    (_, false) => TREE_LINE,
                };
                self.line(&format!("{tail}{branch}{hit}"))?;
            }
            if !precise {
                let branch = if last { TREE_LAST } else { TREE_CONN };
                let grey = self.grey(r);
                let shown = self.dir.print(r);
                self.line(&format!("{first}{grey}{branch}{shown}{NORMAL}"))?;
                self.visited.insert(p.clone());
            }
            let pad = format!("{tail}{}", if last { TREE_NULL } else { TREE_LINE });
            if !self.node(r, &pad, &pad)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// `text` with the bytes from `at` for `len` in `colour`.
fn hilite(text: &str, at: usize, len: usize, colour: &str) -> String {
    format!(
        "{}{colour}{}{NORMAL}{}",
        &text[..at],
        &text[at..at + len],
        &text[at + len..]
    )
}

/// Where the files below `top` name the hash parts `hashes`: by hash part,
/// the lines that show it.
fn hits(
    top: &Path,
    hashes: &[&str],
    dependency: &StorePath,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out = BTreeMap::new();
    if hashes.is_empty() {
        return Ok(out);
    }
    let any = regex::bytes::Regex::new(&hashes.join("|")).map_err(|e| e.to_string())?;
    hits_below(top, "", &any, dependency, &mut out)
        .map_err(|e| format!("reading '{}': {e}", top.display()))?;
    Ok(out)
}

fn hits_below(
    path: &Path,
    shown: &str,
    any: &regex::bytes::Regex,
    dependency: &StorePath,
    out: &mut BTreeMap<String, Vec<String>>,
) -> std::io::Result<()> {
    // How much of the file around the hash is shown.
    const MARGIN: usize = 32;
    let colour = |hash: &str| match hash == dependency.hash_part() {
        true => GREEN,
        false => BLUE,
    };
    let md = path.symlink_metadata()?;
    let name = if shown.is_empty() { "/" } else { shown };
    let mut seen = BTreeSet::new();
    if md.is_dir() {
        let mut entries: Vec<_> = std::fs::read_dir(path)?.collect::<Result<_, _>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let below = e.file_name().to_string_lossy().into_owned();
            let below = match shown {
                "" => below,
                s => format!("{s}/{below}"),
            };
            hits_below(&e.path(), &below, any, dependency, out)?;
        }
    } else if md.is_symlink() {
        let target = std::fs::read_link(path)?;
        let text = target.to_string_lossy();
        for m in any.find_iter(text.as_bytes()) {
            let hash = &text[m.range()];
            if seen.insert(hash.to_string()) {
                let line = hilite(&text, m.start(), m.len(), colour(hash));
                let line = format!("{name} -> {line}");
                out.entry(hash.to_string()).or_default().push(line);
            }
        }
    } else {
        let text = std::fs::read(path)?;
        for m in any.find_iter(&text) {
            let hash = String::from_utf8_lossy(m.as_bytes()).into_owned();
            if seen.insert(hash.clone()) {
                let from = m.start().saturating_sub(MARGIN);
                let to = (m.end() + MARGIN).min(text.len());
                let around: String = text[from..to]
                    .iter()
                    .map(|b| match b {
                        0x20..=0x7e => char::from(*b),
                        _ => '.',
                    })
                    .collect();
                let line = hilite(&around, m.start() - from, m.len(), colour(&hash));
                let line = format!("{name}: …{line}…");
                out.entry(hash).or_default().push(line);
            }
        }
    }
    Ok(())
}

/// The one path among `paths`, which `spec` stands for.
fn single(
    cli: &Cli,
    source: &Source,
    mut paths: BTreeSet<StorePath>,
    spec: &str,
) -> Result<StorePath, String> {
    match (paths.pop_first(), paths) {
        (Some(p), rest) if rest.is_empty() => Ok(p),
        _ => Err(format!(
            "argument '{}' should evaluate to one store path",
            installable::what(cli, source, spec)
        )),
    }
}

/// The store path that the installable `spec` stands for, which is built,
/// or its derivation.
pub fn made(
    cli: &Cli,
    source: &Source,
    spec: &String,
    derivation: bool,
) -> Result<StorePath, String> {
    let spec = std::slice::from_ref(spec);
    let paths = if derivation {
        let (mut view, items) = installable::resolve(cli, source, spec.to_vec())?;
        view.derivers(&items)?
    } else {
        let ev = installable::eval_for(cli, source)?;
        flake_cmd::realise_installables(&ev, cli, source, spec)?
            .iter()
            .map(|p| ev.store.dir.parse(p))
            .collect::<Result<_, _>>()?
    };
    single(cli, source, paths, &spec[0])
}

/// `why-depends PACKAGE DEPENDENCY`: the ways by which the closure of one
/// path comes to another.
pub fn cmd_why_depends(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut all = false;
    let mut precise = false;
    let mut derivation = false;
    args.retain(|a| {
        all |= a == "-a" || a == "--all";
        precise |= a == "--precise";
        derivation |= a == "--derivation";
        !matches!(a.as_str(), "-a" | "--all" | "--precise" | "--derivation")
    });
    let specs = installable::only_specs(args)?;
    let [package, dependency] = &specs[..] else {
        return Err(match specs.get(2) {
            Some(extra) => format!("unexpected argument '{extra}'"),
            None => "more arguments are required".into(),
        });
    };
    let from = made(cli, &source, package, derivation)?;
    let mut view = View::open(cli)?;
    // The dependency need not be there.
    let (mut deps, items) = installable::resolve(cli, &source, vec![dependency.clone()])?;
    let to = match derivation {
        true => deps.derivers(&items)?,
        false => deps.outputs(&items)?,
    };
    let to = single(cli, &source, to, dependency)?;
    if crate::parse_store_path(view.dir(), dependency).is_ok() {
        view.missing([&to])?;
    }

    let mut graph: BTreeMap<StorePath, Node> = BTreeMap::new();
    let mut todo = vec![from.clone()];
    while let Some(p) = todo.pop() {
        if graph.contains_key(&p) {
            continue;
        }
        let refs = view.valid(&p)?.info.references.clone();
        todo.extend(refs.iter().cloned());
        graph.insert(p, Node { refs, dist: None });
    }
    progress::close();
    if !graph.contains_key(&to) {
        eprintln!(
            "'{}' does not depend on '{}'",
            installable::what(cli, &source, package),
            installable::what(cli, &source, dependency)
        );
        return Ok(());
    }
    measure(&mut graph, &to);
    let mut objects = match precise {
        true => Some(Objects::open(cli)?),
        false => None,
    };
    let mut tree = Tree {
        graph: &graph,
        package: &from,
        dependency: &to,
        all,
        objects: objects.as_mut(),
        dir: view.dir().clone(),
        visited: BTreeSet::new(),
        out: std::io::stdout().lock(),
    };
    if !precise {
        let shown = tree.dir.print(&from);
        tree.line(&shown)?;
    }
    tree.node(&from, "", "").map(|_| ())
}

/// Fills in how far the paths of `graph` are from `to`.
fn measure(graph: &mut BTreeMap<StorePath, Node>, to: &StorePath) {
    let mut referrers: BTreeMap<StorePath, Vec<StorePath>> = BTreeMap::new();
    for (p, node) in &*graph {
        for r in &node.refs {
            referrers.entry(r.clone()).or_default().push(p.clone());
        }
    }
    let mut todo = VecDeque::from([(to.clone(), 0)]);
    while let Some((p, dist)) = todo.pop_front() {
        let Some(node) = graph.get_mut(&p).filter(|n| n.dist.is_none()) else {
            continue;
        };
        node.dist = Some(dist);
        for r in referrers.get(&p).into_iter().flatten() {
            todo.push_back((r.clone(), dist + 1));
        }
    }
}

/// `text` with the parts `found` in green and `after` following each.
fn hilite_all(text: &str, mut found: Vec<(usize, usize)>, after: &str) -> String {
    found.sort();
    let mut out = String::new();
    let mut done = 0;
    let mut it = found.into_iter().peekable();
    while let Some((start, mut end)) = it.next() {
        while let Some((_, e)) = it.next_if(|(s, _)| *s <= end) {
            end = end.max(e);
        }
        out.push_str(&text[done..start]);
        out.push_str(&format!("{GREEN}{}{after}", &text[start..end]));
        done = end;
    }
    out + &text[done..]
}

struct Search<'a> {
    ev: &'a Eval,
    wanted: Vec<Regex>,
    excluded: Vec<Regex>,
    json: Option<BTreeMap<String, serde_json::Value>>,
    results: usize,
}

impl Search<'_> {
    fn text(&self, a: &cranix_eval::value::Attrs, name: &str) -> R<Option<String>> {
        let Some(v) = a.get_str(name) else {
            return Ok(None);
        };
        Ok(Some(self.ev.force_str(&v)?.s.to_string()))
    }

    /// Looks at `v`, the attribute `path`. `first` is the one searched.
    fn visit(&mut self, v: &(impl Force + ?Sized), path: &[String], first: bool) -> R<()> {
        let _act = crate::progress::evaluating(path);
        match self.look(v, path, first) {
            // Many packages of Nixpkgs do not evaluate.
            Err(_) if path.first().is_some_and(|p| p == "legacyPackages") => Ok(()),
            r => r,
        }
    }

    fn look(&mut self, v: &(impl Force + ?Sized), path: &[String], first: bool) -> R<()> {
        let Value::Attrs(a) = self.ev.force(v)? else {
            return Ok(());
        };
        if self.ev.is_derivation(&a)? {
            return self.package(&a, path);
        }
        let top = path.first().map(String::as_str);
        let legacy = top == Some("legacyPackages");
        let deeper = first
            || path.is_empty()
            || (legacy || top == Some("packages")) && path.len() <= 2
            || legacy
                && match a.get_str("recurseForDerivations") {
                    Some(r) => self.ev.force_bool(&r)?,
                    None => false,
                };
        if deeper {
            for (name, v) in a.iter() {
                let mut path = path.to_vec();
                path.push(name.to_string());
                self.visit(v, &path, false)?;
            }
        }
        Ok(())
    }

    fn package(&mut self, a: &cranix_eval::value::Attrs, path: &[String]) -> R<()> {
        let attr = path.join(".");
        let name = self.text(a, "name")?.unwrap_or_default();
        let DrvName { name, version } = DrvName::parse(&name);
        let description = match a.get_str("meta").map(|m| self.ev.force(&m)).transpose()? {
            Some(Value::Attrs(m)) => self.text(&m, "description")?,
            _ => None,
        };
        let description = description.unwrap_or_default().replace('\n', " ");
        let texts = [attr.as_str(), &name, &description];
        if (self.excluded.iter()).any(|r| texts.iter().any(|t| r.is_match(t))) {
            return Ok(());
        }
        let mut found: [Vec<(usize, usize)>; 3] = Default::default();
        for r in &self.wanted {
            let before: usize = found.iter().map(Vec::len).sum();
            for (text, found) in texts.iter().zip(&mut found) {
                found.extend(r.find_iter(text).map(|m| (m.start(), m.end())));
            }
            if found.iter().map(Vec::len).sum::<usize>() == before {
                return Ok(());
            }
        }
        self.results += 1;
        if let Some(json) = &mut self.json {
            let about = serde_json::json!({
                "pname": name, "version": version, "description": description,
            });
            json.insert(attr, about);
            return Ok(());
        }
        let [in_attr, _, in_description] = found;
        if self.results > 1 {
            println!();
        }
        let version = match version.is_empty() {
            true => String::new(),
            false => format!(" ({version})"),
        };
        let shown = hilite_all(&attr, in_attr, BOLD);
        println!("* {BOLD}{shown}{NORMAL}{version}");
        if !description.is_empty() {
            println!("  {}", hilite_all(&description, in_description, NORMAL));
        }
        Ok(())
    }
}

/// `search INSTALLABLE REGEX...`: the packages whose attribute path, name
/// or description matches every expression.
pub fn cmd_search(cli: &Cli, args: &[String], pretty: &JsonPretty) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut json = false;
    let mut excluded = Vec::new();
    let mut rest = Vec::new();
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "-e" | "--exclude" => {
                excluded.push(it.next().ok_or_else(|| installable::no_value(&a))?)
            }
            _ => rest.push(a),
        }
    }
    let mut specs = installable::only_specs(rest)?.into_iter();
    let spec = specs.next().ok_or("more arguments are required")?;
    let wanted: Vec<String> = specs.collect();
    if wanted.is_empty() {
        return Err(crate::wrong_usage(
            "Must provide at least one regex! To match all packages, use 'nix search <installable> ^'.",
        ));
    }
    let compile = |all: Vec<String>| -> Result<Vec<Regex>, String> {
        all.iter()
            .map(|r| {
                let mut b = RegexBuilder::new(r);
                b.case_insensitive(true).dot_matches_new_line(true);
                b.build()
                    .map_err(|e| format!("invalid regular expression '{r}': {e}"))
            })
            .collect()
    };
    let ev = installable::eval_for(cli, &source)?;
    if crate::given_bool(cli, "allow-import-from-derivation")? != Some(true) {
        ev.allow_ifd.set(false);
    }
    let mut search = Search {
        ev: &ev,
        wanted: compile(wanted)?,
        excluded: compile(excluded)?,
        json: json.then(BTreeMap::new),
        results: 0,
    };
    let show = |e: Box<EvalError>| crate::render_error(&ev, cli, &e);
    let starts = match source.is_value() {
        true => {
            let v = source.select(&ev, cli, &mut None, &spec).map_err(show)?;
            vec![(Vec::new(), v)]
        }
        false => {
            let inst = flake_cmd::lock_installable(&ev, &source.flags, &spec).map_err(show)?;
            flake_cmd::all_candidates(&ev, cli, &inst, Kind::Search).map_err(show)?
        }
    };
    for (path, v) in starts {
        search.visit(&v, &path, true).map_err(show)?;
    }
    if let Some(found) = search.json {
        crate::print_json(pretty, &found.into_iter().collect());
    } else if search.results == 0 {
        return Err("no results for the given search term(s)!".into());
    }
    Ok(())
}

/// `edit [INSTALLABLE]`: opens the file that defines a package.
pub fn cmd_edit(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let source = installable::take_source(&mut args)?;
    let mut specs = installable::only_specs(args)?.into_iter();
    let spec = specs.next().unwrap_or_else(|| ".".into());
    if let Some(extra) = specs.next() {
        return Err(format!("unexpected argument '{extra}'"));
    }
    let ev = installable::eval_for(cli, &source)?;
    let show = |e: Box<EvalError>| crate::render_error(&ev, cli, &e);
    let v = installable::value_of(&ev, cli, &source, &spec, Kind::Build).map_err(show)?;
    let (file, line) = crate::repl::package_position(&ev, cli, &v)?.ok_or_else(|| {
        format!(
            "cannot find position information for '{}'",
            installable::what(cli, &source, &spec)
        )
    })?;
    progress::close();
    crate::repl::edit(&file, Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_are_merged_and_coloured() {
        assert_eq!(hilite_all("abcdef", vec![], NORMAL), "abcdef");
        assert_eq!(
            hilite_all("abcdef", vec![(3, 4), (1, 3), (5, 6)], NORMAL),
            format!("a{GREEN}bcd{NORMAL}e{GREEN}f{NORMAL}")
        );
    }

    #[test]
    fn distances_count_from_the_dependency() {
        let p = |c: char| {
            StorePath::from_base_name(&format!("{}-x", c.to_string().repeat(32))).unwrap()
        };
        let node = |refs: &[char]| Node {
            refs: refs.iter().map(|c| p(*c)).collect(),
            dist: None,
        };
        // 1 → 2 → 3, 1 → 3, 3 → 4, and 2 refers to itself.
        let mut graph = BTreeMap::from([
            (p('1'), node(&['2', '3'])),
            (p('2'), node(&['2', '3'])),
            (p('3'), node(&['4'])),
            (p('4'), node(&[])),
        ]);
        measure(&mut graph, &p('3'));
        let dists: Vec<_> = graph.values().map(|n| n.dist).collect();
        assert_eq!(dists, [Some(1), Some(1), Some(0), None]);
    }

    #[test]
    fn hits_name_the_file_and_what_is_around() {
        let tmp = std::env::temp_dir().join(format!("cranix-hits-{}", std::process::id()));
        let hash = "1".repeat(32);
        let dep = StorePath::from_base_name(&format!("{hash}-x")).unwrap();
        std::fs::create_dir_all(tmp.join("d")).unwrap();
        std::fs::write(tmp.join("d/f"), format!("a\n{hash}b{hash}")).unwrap();
        let _ = std::os::unix::fs::symlink(format!("/s/{hash}-x"), tmp.join("l"));
        let got = hits(&tmp, &[&hash], &dep).unwrap();
        let lines = &got[&hash];
        assert_eq!(
            lines[0],
            format!("d/f: …a.{GREEN}{hash}{NORMAL}b{}…", "1".repeat(31))
        );
        assert_eq!(lines[1], format!("l -> /s/{GREEN}{hash}{NORMAL}-x"));
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}
