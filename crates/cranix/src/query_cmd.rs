//! `nix-store --query`: what a store knows about its paths, printed as Nix
//! 2.35.6 prints it.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use cranix_core::{Derivation, StoreDir, StorePath};

use crate::Cli;
use crate::installable::View;

#[derive(Clone, Copy, PartialEq)]
enum Query {
    Outputs,
    Requisites,
    References,
    Referrers,
    ReferrersClosure,
    Deriver,
    ValidDerivers,
    Binding,
    Hash,
    Size,
    Tree,
    Graph,
    GraphMl,
    Resolve,
    Roots,
}

fn query_of(flag: &str) -> Option<Query> {
    Some(match flag {
        "--outputs" => Query::Outputs,
        "--requisites" | "-R" => Query::Requisites,
        "--references" => Query::References,
        "--referrers" | "--referers" => Query::Referrers,
        "--referrers-closure" | "--referers-closure" => Query::ReferrersClosure,
        "--deriver" | "-d" => Query::Deriver,
        "--valid-derivers" => Query::ValidDerivers,
        "--binding" | "-b" => Query::Binding,
        "--hash" => Query::Hash,
        "--size" => Query::Size,
        "--tree" => Query::Tree,
        "--graph" => Query::Graph,
        "--graphml" => Query::GraphMl,
        "--resolve" => Query::Resolve,
        "--roots" => Query::Roots,
        _ => return None,
    })
}

pub fn cmd_query(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut query = None;
    let mut use_output = false;
    let mut include_outputs = false;
    let mut names = Vec::new();
    for a in args {
        match a.as_str() {
            "--use-output" | "-u" => use_output = true,
            "--include-outputs" => include_outputs = true,
            _ => match query_of(a) {
                Some(q) if query.is_some_and(|p| p != q) => {
                    return Err(format!("query type '{a}' conflicts with earlier flag"));
                }
                Some(q) => query = Some(q),
                None if a.starts_with('-') => {
                    return Err(format!(
                        "unknown flag '{a}'\nTry 'nix-store --help' for more information."
                    ));
                }
                None => names.push(a.clone()),
            },
        }
    }
    let query = query.unwrap_or(Query::Outputs);
    let binding = match query {
        Query::Binding if names.is_empty() => return Err("expected binding name".into()),
        Query::Binding => Some(names.remove(0)),
        _ => None,
    };
    let mut view = View::open(cli)?;
    let dir = view.dir().clone();
    let paths: Vec<StorePath> = names
        .iter()
        .map(|n| follow_links(&dir, n))
        .collect::<Result<_, _>>()?;
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut print = |line: String| writeln!(out, "{line}").map_err(|e| e.to_string());
    // The paths that a question about each argument is asked of.
    let subjects = |view: &mut View| {
        let mut all = Vec::new();
        for p in &paths {
            all.extend(match use_output && is_derivation(p) {
                true => outputs(view, p)?,
                false => BTreeSet::from([p.clone()]),
            });
        }
        Ok::<_, String>(all)
    };
    match query {
        Query::Outputs => {
            for p in &paths {
                let found = match is_derivation(p) {
                    true => outputs(&mut view, p)?,
                    false => BTreeSet::from([p.clone()]),
                };
                for o in found {
                    print(dir.print(&o))?;
                }
            }
        }
        Query::Requisites | Query::References | Query::Referrers | Query::ReferrersClosure => {
            let of = subjects(&mut view)?;
            let found = match query {
                Query::Requisites => requisites(&mut view, of, include_outputs)?,
                Query::ReferrersClosure => referrers(&mut view, of, |_, _| Ok(BTreeSet::new()))?,
                _ => {
                    let mut found = BTreeSet::new();
                    for p in &of {
                        found.extend(match query {
                            Query::References => view.valid(p)?.info.references.clone(),
                            _ => view.referrers(p)?,
                        });
                    }
                    found
                }
            };
            for p in view.sorted(&found)? {
                print(dir.print(&p))?;
            }
        }
        Query::Deriver => {
            for p in &paths {
                let deriver = view.valid(p)?.info.deriver.clone();
                print(deriver.map_or("unknown-deriver".into(), |d| dir.print(&d)))?;
            }
        }
        Query::ValidDerivers => {
            let mut derivers = BTreeSet::new();
            for p in &paths {
                derivers.extend(view.valid_derivers(p)?);
            }
            for d in view.sorted(&derivers)? {
                print(dir.print(&d))?;
            }
        }
        Query::Binding => {
            let name = binding.unwrap_or_default();
            for p in &paths {
                let p = &match is_derivation(p) {
                    true => p.clone(),
                    false => view.valid(p)?.info.deriver.clone().ok_or_else(|| {
                        format!("deriver of path '{}' is not known", dir.print(p))
                    })?,
                };
                let drv = view.read_derivation(p)?;
                let value = drv.env.get(&name).ok_or_else(|| {
                    format!(
                        "derivation '{}' has no environment binding named '{name}'",
                        dir.print(p)
                    )
                })?;
                print(value.to_string())?;
            }
        }
        Query::Hash | Query::Size => {
            for p in subjects(&mut view)? {
                let e = view.valid(&p)?;
                print(match query {
                    Query::Hash => format!("sha256:{}", e.info.nar_hash.to_nix32()),
                    _ => e.info.nar_size.to_string(),
                })?;
            }
        }
        Query::Tree => {
            let mut done = BTreeSet::new();
            for p in &paths {
                let mut lines = Vec::new();
                let whole = tree(&mut view, p, "", "", &mut done, &mut lines);
                lines.into_iter().try_for_each(&mut print)?;
                whole?;
            }
        }
        Query::Graph => {
            let of = subjects(&mut view)?.into_iter().collect();
            let mut edges = 0;
            print("digraph G {".into())?;
            graph(&mut view, of, |view, p| {
                print(format!(
                    "\"{p}\" [label = \"{}\", shape = box, style = filled, fillcolor = \"#ff0000\"];",
                    p.name()
                ))?;
                let references = &view.valid(p)?.info.references;
                for r in references.iter().filter(|r| *r != p) {
                    let colours = ["black", "red", "green", "blue", "magenta", "burlywood"];
                    let colour = colours[edges % colours.len()];
                    edges += 1;
                    print(format!("\"{r}\" -> \"{p}\" [color = \"{colour}\"];"))?;
                }
                Ok(())
            })?;
            print("}".into())?;
        }
        Query::GraphMl => {
            let of = subjects(&mut view)?.into_iter().collect();
            print(GRAPHML_HEAD.into())?;
            graph(&mut view, of, |view, p| {
                let entry = view.valid(p)?;
                let (size, references) = (entry.info.nar_size, &entry.info.references);
                let (kind, name) = match p.name().strip_suffix(".drv") {
                    Some(name) => ("derivation", name),
                    None => ("output-path", p.name()),
                };
                // To Nix the name goes up to its first dash.
                let name = match crate::multicall::program() {
                    Some(_) => &p.name()[..p.name().find('-').map_or(0, |i| i + 1)],
                    None => name,
                };
                print(format!(
                    "  <node id=\"{p}\">\n    <data key=\"narSize\">{size}</data>\n    \
                     <data key=\"name\">{name}</data>\n    <data key=\"type\">{kind}</data>\n  </node>"
                ))?;
                for r in references.iter().filter(|r| *r != p) {
                    print(format!("  <edge source=\"{p}\" target=\"{r}\"/>"))?;
                }
                Ok(())
            })?;
            print("</graph>\n</graphml>".into())?;
        }
        Query::Resolve => {
            for p in &paths {
                print(dir.print(p))?;
            }
        }
        Query::Roots => {
            let on = |name| cli.settings.get(name).as_deref() == Some("true");
            let (derivations, built) = (on("keep-derivations"), on("keep-outputs"));
            let of = subjects(&mut view)?;
            // A collection keeps these with the paths that keep them alive.
            let kept = |view: &mut View, p: &StorePath| {
                let mut kept = BTreeSet::new();
                if derivations && is_derivation(p) {
                    kept.extend(valid_outputs(view, p)?);
                }
                if built {
                    kept.extend(view.valid_derivers(p)?);
                }
                Ok(kept)
            };
            let found = referrers(&mut view, of, kept)?;
            for (link, target) in view.roots()? {
                if found.contains(&target) {
                    print(format!("{link} -> {}", dir.print(&target)))?;
                }
            }
        }
    }
    out.flush().map_err(|e| e.to_string())
}

const GRAPHML_HEAD: &str = "<?xml version='1.0' encoding='utf-8'?>
<graphml xmlns='http://graphml.graphdrawing.org/xmlns'
    xmlns:xsi='http://www.w3.org/2001/XMLSchema-instance'
    xsi:schemaLocation='http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd'>
<key id='narSize' for='node' attr.name='narSize' attr.type='long'/><key id='name' for='node' attr.name='name' attr.type='string'/><key id='type' for='node' attr.name='type' attr.type='string'/><graph id='G' edgedefault='directed'>";

fn is_derivation(p: &StorePath) -> bool {
    p.name().ends_with(".drv")
}

/// The path of the store that `name` leads to, over symbolic links from
/// outside of it.
pub(crate) fn follow_links(dir: &StoreDir, name: &str) -> Result<StorePath, String> {
    let mut path = absolute(Path::new(&crate::cwd()), Path::new(name));
    // As many links as the kernel follows.
    for _ in 0..40 {
        if dir.is_in_store(&path.to_string_lossy()) {
            break;
        }
        let Ok(target) = std::fs::read_link(&path) else {
            break;
        };
        path = absolute(path.parent().unwrap_or(Path::new("/")), &target);
    }
    let shown = path.to_string_lossy();
    match dir.to_store_path(&shown) {
        Some((p, _)) => Ok(p),
        // A store in another directory, whose paths may be given as files.
        None => crate::parse_store_path(dir, &shown)
            .map_err(|_| format!("path \"{shown}\" is not in the Nix store")),
    }
}

/// `path` seen from `base`, without `.` and `..`.
fn absolute(base: &Path, path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in base.join(path).components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    out
}

/// The output paths of the derivation `p`.
fn outputs(view: &mut View, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
    let drv = view.read_derivation(p)?;
    let paths = drv.outputs.values().map(|o| o.path.clone());
    paths.collect::<Option<_>>().ok_or_else(|| {
        "Cannot use output path of floating content-addressing derivation until we know what it \
         is (e.g. by building it)"
            .into()
    })
}

/// The output paths of the derivation `p` that are valid.
fn valid_outputs(view: &mut View, p: &StorePath) -> Result<BTreeSet<StorePath>, String> {
    let drv: Derivation = view.read_derivation(p)?;
    let mut valid = BTreeSet::new();
    for o in drv.outputs.keys() {
        if let Some(path) = view.output_path(p, &drv, o)?
            && view.info(&path)?.is_some()
        {
            valid.insert(path);
        }
    }
    Ok(valid)
}

/// The closure of `paths`, with the outputs of its derivations if asked.
fn requisites(
    view: &mut View,
    paths: Vec<StorePath>,
    include_outputs: bool,
) -> Result<BTreeSet<StorePath>, String> {
    let mut seen = BTreeSet::new();
    let mut todo = paths;
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        todo.extend(view.valid(&p)?.info.references.iter().cloned());
        if include_outputs && is_derivation(&p) {
            todo.extend(valid_outputs(view, &p)?);
        }
    }
    Ok(seen)
}

/// `paths` with all that refers to them, and what `more` gives for each.
fn referrers(
    view: &mut View,
    paths: Vec<StorePath>,
    more: impl Fn(&mut View, &StorePath) -> Result<BTreeSet<StorePath>, String>,
) -> Result<BTreeSet<StorePath>, String> {
    let mut seen = BTreeSet::new();
    let mut todo = paths;
    while let Some(p) = todo.pop() {
        if !seen.insert(p.clone()) {
            continue;
        }
        todo.extend(view.referrers(&p)?);
        todo.extend(more(view, &p)?);
    }
    Ok(seen)
}

/// Calls `node` with each path of the closure of `todo`, the smallest
/// path that is known first.
fn graph(
    view: &mut View,
    mut todo: BTreeSet<StorePath>,
    mut node: impl FnMut(&mut View, &StorePath) -> Result<(), String>,
) -> Result<(), String> {
    let mut done: BTreeSet<StorePath> = BTreeSet::new();
    while let Some(p) = todo.pop_first() {
        if !done.insert(p.clone()) {
            continue;
        }
        node(view, &p)?;
        let entry = view.valid(&p)?;
        todo.extend(entry.info.references.iter().filter(|r| **r != p).cloned());
    }
    Ok(())
}

fn tree(
    view: &mut View,
    p: &StorePath,
    first: &str,
    rest: &str,
    done: &mut BTreeSet<StorePath>,
    out: &mut Vec<String>,
) -> Result<(), String> {
    let shown = view.dir().print(p);
    if !done.insert(p.clone()) {
        out.push(format!("{first}{shown} [...]"));
        return Ok(());
    }
    out.push(format!("{first}{shown}"));
    let references = view.valid(p)?.info.references.clone();
    let sorted = view.sorted(&references)?;
    let last = sorted.len().saturating_sub(1);
    for (i, r) in sorted.iter().enumerate() {
        let (branch, line) = match i == last {
            true => ("└───", "    "),
            false => ("├───", "│   "),
        };
        tree(
            view,
            r,
            &format!("{rest}{branch}"),
            &format!("{rest}{line}"),
            done,
            out,
        )?;
    }
    Ok(())
}
