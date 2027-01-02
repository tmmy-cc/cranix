//! What the commands on store paths share: the installables and the options
//! that choose among them, and `store verify`, `store copy-sigs`, `store
//! sign` and `store make-content-addressed`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;

use cranix_core::hash::{Hash, HashAlgo};
use cranix_core::signing::{PathToSign, fingerprint};
use cranix_core::{StoreDir, StorePath};
use cranix_daemon::client::StoreUri;
use cranix_store::Verdict;
use cranix_store::binary_cache::read_signers;
use cranix_store::substitute::default_keys;

use crate::installable::{self, Entry, Source, View};
use crate::objects::Objects;
use crate::{Cli, JsonPretty, flake_cmd, parse_store_path};

/// The store paths that a command is asked for.
pub struct Operands {
    pub source: Source,
    pub specs: Vec<String>,
    /// Whether their closures are meant.
    pub recursive: bool,
    pub all: bool,
    /// Whether the derivations are meant, and not their outputs.
    pub derivation: bool,
    stdin: bool,
}

impl Operands {
    /// Takes the options that name a [`Source`] from `args`.
    pub fn new(args: &mut Vec<String>, recursive: bool) -> Result<Operands, String> {
        Ok(Operands {
            recursive,
            ..Operands::of(installable::take_source(args)?)
        })
    }

    /// No operands yet, which are taken from `source`.
    pub fn of(source: Source) -> Operands {
        Operands {
            source,
            specs: Vec::new(),
            recursive: false,
            all: false,
            derivation: false,
            stdin: false,
        }
    }

    /// Takes one argument that no option of the command itself is.
    pub fn accept(&mut self, a: &str) -> Result<(), String> {
        match a {
            "-r" | "--recursive" => self.recursive = true,
            "--no-recursive" => self.recursive = false,
            "--all" => self.all = true,
            "--stdin" => self.stdin = true,
            "--derivation" => self.derivation = true,
            "-L" | "--print-build-logs" => {}
            _ if installable::is_verbosity(a) => {}
            _ if a.starts_with('-') => return Err(installable::unknown_flag(a)),
            _ => self.specs.push(a.to_string()),
        }
        Ok(())
    }

    /// Reads what `--stdin` announces. Without any installable the package
    /// of the flake here is meant.
    pub fn complete(&mut self) -> Result<(), String> {
        if self.stdin {
            self.specs.extend(installable::from_stdin()?);
        }
        if self.all && !self.specs.is_empty() {
            return Err(crate::usage_error(
                "nix",
                "'--all' does not expect arguments",
            ));
        }
        if !self.all && !self.stdin && self.specs.is_empty() {
            self.specs.push(".".into());
        }
        Ok(())
    }

    /// The store that `cli` names and the paths asked for in it, each after
    /// those that it refers to. Nothing is built.
    pub fn paths(mut self, cli: &Cli) -> Result<(View, Vec<StorePath>), String> {
        self.complete()?;
        if self.all {
            let mut view = View::open(cli)?;
            let all = view.all()?;
            let sorted = view.sorted(&all)?;
            return Ok((view, sorted));
        }
        if self.specs.is_empty() {
            return Ok((View::open(cli)?, Vec::new()));
        }
        let (mut view, items) = installable::resolve(cli, &self.source, self.specs)?;
        let mut paths = if self.derivation {
            view.derivers(&items)?
        } else {
            view.show_missing(cli, &items)?;
            view.outputs(&items)?
        };
        if self.recursive {
            paths = view.closure(paths)?;
        }
        let sorted = view.sorted(&paths)?;
        Ok((view, sorted))
    }

    /// Whether nothing says which paths are meant.
    pub fn is_empty(&self) -> bool {
        !self.all && !self.stdin && !self.source.is_value() && self.specs.is_empty()
    }

    /// Whether every operand is a path of the store.
    pub fn is_plain(&self, dir: &StoreDir) -> bool {
        !self.source.is_value() && self.specs.iter().all(|s| parse_store_path(dir, s).is_ok())
    }
}

/// `cli` with the store `uri` in place of its own. A directory is the root
/// of a store, as in Nix.
pub fn at_store(cli: &Cli, uri: &str) -> Cli {
    let mut cli = cli.clone();
    cli.remote = StoreUri::parse(uri);
    let uri = match crate::local_url::directory(uri) {
        Some(root) => crate::local_url::of_root(&root),
        None => uri.to_string(),
    };
    cli.store = cli.remote.is_none().then(|| PathBuf::from(uri));
    cli
}

/// The value of the option `a`.
fn value<'a>(a: &str, it: &mut impl Iterator<Item = &'a String>) -> Result<String, String> {
    it.next().cloned().ok_or_else(|| installable::no_value(a))
}

/// `store verify`: whether the contents are what was recorded, and whether
/// enough signatures vouch for them.
pub fn cmd_verify(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut of = Operands::new(&mut args, false)?;
    let (mut contents, mut trust, mut needed) = (true, true, 0);
    let mut others = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-contents" => contents = false,
            "--no-trust" => trust = false,
            // What is done anyway.
            "--check-contents" => {}
            "-n" | "--sigs-needed" => {
                let v = value(a, &mut it)?;
                needed = v
                    .parse::<usize>()
                    .map_err(|_| format!("'{v}' is not an integer"))?;
            }
            "-s" | "--substituter" => others.push(value(a, &mut it)?),
            _ => of.accept(a)?,
        }
    }
    // cranix's own form: whether the whole store is unchanged.
    if of.is_empty() && crate::multicall::program().is_none() {
        of.all = true;
        trust &= needed > 0;
    }
    let (mut view, paths) = of.paths(cli)?;
    let mut others: Vec<View> = others
        .iter()
        .map(|u| View::open(&at_store(cli, u)))
        .collect::<Result<_, _>>()?;
    let dir = view.dir().clone();
    // As Nix's exit status: 1 for a modified path, 2 for an untrusted one
    // and 4 for one that could not be checked.
    let mut status = 0;
    let mut entries = Vec::new();
    for p in paths {
        match view.valid(&p) {
            Ok(e) => entries.push((p, e)),
            Err(e) => {
                eprintln!("error: {e}");
                status |= 4;
            }
        }
    }
    // Nix announces the paths while its threads hash them, so the
    // announcements come before what they find.
    for (p, _) in &entries {
        eprintln!("checking '{}'...", dir.print(p));
    }
    if contents {
        let hash = |h: &Hash| format!("{}:{}", h.algo, h.to_nix32());
        for (p, verdict) in verdicts(cli, &entries)? {
            let shown = dir.print(&p);
            match verdict {
                Verdict::Intact => {}
                Verdict::Missing => {
                    problem!("path '{shown}' is missing from the store");
                    status |= 4;
                }
                Verdict::Modified { expected, got } => {
                    problem!(
                        "path '{shown}' was modified! expected hash '{}', got '{}'",
                        hash(&expected),
                        hash(&got)
                    );
                    status |= 1;
                }
                Verdict::Misaddressed(e) => {
                    problem!("{e}");
                    status |= 1;
                }
                Verdict::Unreadable(e) => {
                    eprintln!("error: {e}");
                    status |= 4;
                }
            }
        }
    }
    if trust {
        let keys = default_keys(&cli.settings);
        for (p, e) in &entries {
            if e.reg.ultimate && needed == 0 {
                continue;
            }
            let print = fingerprint(
                &dir,
                p,
                &e.info.nar_hash,
                e.info.nar_size,
                &e.info.references,
            );
            let mut seen = BTreeSet::new();
            let mut good = |sigs: &[String]| {
                let Ok(print) = &print else { return 0 };
                sigs.iter()
                    .filter(|s| seen.insert(s.to_string()))
                    .filter(|s| keys.iter().any(|k| k.verify(print.as_bytes(), s)))
                    .count()
            };
            let is_ca = |e: &Entry| e.info.is_trusted(&dir, &[], &[]);
            let mut trusted = is_ca(e);
            let mut count = good(&e.reg.sigs);
            for other in &mut others {
                if trusted || count >= needed.max(1) {
                    break;
                }
                match other.info(p) {
                    Ok(Some(o)) => {
                        trusted = is_ca(&o);
                        count += good(&o.reg.sigs);
                    }
                    Ok(None) => {}
                    Err(e) => eprintln!("error: {e}"),
                }
            }
            if !trusted && count < needed.max(1) {
                problem!("path '{}' is untrusted", dir.print(p));
                status |= 2;
            }
        }
    }
    match status {
        0 => Ok(()),
        s => std::process::exit(s),
    }
}

type Entries = [(StorePath, std::rc::Rc<Entry>)];

/// What reading the contents of `paths` in the store of `cli` shows.
fn verdicts(cli: &Cli, paths: &Entries) -> Result<Vec<(StorePath, Verdict)>, String> {
    let mut objects = Objects::open(cli)?;
    if let Objects::Local(store) = &objects {
        let paths: Vec<StorePath> = paths.iter().map(|(p, _)| p.clone()).collect();
        return store.verify_paths(&paths, true);
    }
    let mut out = Vec::new();
    for (p, e) in paths {
        cranix_store::interrupt::check()?;
        let mut sink = cranix_core::hash::HashSink::new(HashAlgo::Sha256);
        let verdict = match objects.dump(p, &mut sink) {
            Err(e) => Verdict::Unreadable(e),
            Ok(()) => match sink.finish().0 {
                got if got == e.info.nar_hash => match objects.wrong_address(&e.info) {
                    Ok(None) => Verdict::Intact,
                    Ok(Some(e)) => Verdict::Misaddressed(e),
                    Err(e) => Verdict::Unreadable(e),
                },
                got => Verdict::Modified {
                    expected: e.info.nar_hash.clone(),
                    got,
                },
            },
        };
        out.push((p.clone(), verdict));
    }
    Ok(out)
}

/// `store copy-sigs`: takes the signatures that other stores have for the
/// same contents.
pub fn cmd_copy_sigs(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut of = Operands::new(&mut args, false)?;
    let mut urls = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-s" | "--substituter" => urls.push(value(a, &mut it)?),
            _ => of.accept(a)?,
        }
    }
    if urls.is_empty() {
        return Err(crate::usage_error(
            "nix",
            "you must specify at least one substituter using '-s'",
        ));
    }
    let (mut view, paths) = of.paths(cli)?;
    let mut others = Vec::new();
    for u in &urls {
        let other = View::open(&at_store(cli, u))?;
        if other.dir() != view.dir() {
            return Err(format!(
                "binary cache '{u}' is for Nix stores with prefix '{}', not '{}'",
                other.dir().as_str(),
                view.dir().as_str()
            ));
        }
        others.push(other);
    }
    let mut imported = 0;
    for p in &paths {
        let e = view.valid(p)?;
        let mut have: BTreeSet<String> = e.reg.sigs.iter().cloned().collect();
        let mut added = Vec::new();
        for other in &mut others {
            // A path the other lacks is skipped; one that fails is not.
            let Some(o) = other.info(p)? else { continue };
            // A signature covers the hash, the size and the references: it
            // is of this very object or of none.
            if o.info.nar_hash != e.info.nar_hash
                || o.info.nar_size != e.info.nar_size
                || o.info.references != e.info.references
            {
                continue;
            }
            added.extend(
                o.reg
                    .sigs
                    .iter()
                    .filter(|s| have.insert(s.to_string()))
                    .cloned(),
            );
        }
        if !added.is_empty() {
            view.add_signatures(p, &added)?;
            imported += added.len();
        }
    }
    eprintln!("imported {imported} signatures");
    Ok(())
}

/// `store sign` with key files, PKCS#11 URIs or a remote signer.
pub fn cmd_sign(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut of = Operands::new(&mut args, false)?;
    let mut keys = Vec::new();
    // `--signer` is a setting of its own, which `read_signers` adds.
    let mut settings = cli.settings.clone();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-k" | "--key-file" | "--key" => keys.push(value(a, &mut it)?),
            "--signer" => settings.signer = value(a, &mut it)?,
            _ => of.accept(a)?,
        }
    }
    let keys = read_signers(keys.iter().map(String::as_str), &settings)?;
    if keys.is_empty() {
        return Err("store sign: pass a key file or PKCS#11 URI with --key-file, or a remote signer with --signer".into());
    }
    let (mut view, paths) = of.paths(cli)?;
    let dir = view.dir().clone();
    let mut items = Vec::new();
    let mut have: Vec<BTreeSet<String>> = Vec::new();
    for p in &paths {
        let e = view.valid(p)?;
        let i = &e.info;
        items.push(PathToSign::new(fingerprint(
            &dir,
            p,
            &i.nar_hash,
            i.nar_size,
            &i.references,
        )?));
        have.push(e.reg.sigs.iter().cloned().collect());
    }
    let mut new: Vec<Vec<String>> = vec![Vec::new(); paths.len()];
    for k in &keys {
        let sigs = k.sign_paths(&items)?;
        if sigs.len() != paths.len() {
            return Err(format!(
                "signer '{}' returned {} signatures for {} paths",
                k.key_name(),
                sigs.len(),
                paths.len()
            ));
        }
        for (n, s) in sigs.into_iter().enumerate() {
            if have[n].insert(s.clone()) {
                new[n].push(s);
            }
        }
    }
    let mut added = 0;
    for (p, sigs) in paths.iter().zip(&new).filter(|(_, s)| !s.is_empty()) {
        view.add_signatures(p, sigs)?;
        added += sigs.len();
    }
    eprintln!("added {added} signatures");
    Ok(())
}

/// `store make-content-addressed`: rewrites closures so that each path is
/// named after its contents. Between stores that are not the local one the
/// work is done in a temporary store.
pub fn cmd_make_content_addressed(
    cli: &Cli,
    args: &[String],
    json_pretty: &JsonPretty,
) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut of = Operands::new(&mut args, false)?;
    let mut json = false;
    let (mut from, mut to) = (None, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" => json = true,
            "--from" => from = Some(value(a, &mut it)?),
            "--to" => to = Some(value(a, &mut it)?),
            _ => of.accept(a)?,
        }
    }
    of.complete()?;
    let source = from
        .as_ref()
        .map_or_else(|| cli.clone(), |u| at_store(cli, u));
    let local = from.is_none() && cli.remote.is_none();
    if local && !of.all && !of.derivation && !of.is_plain(&crate::open_local_store(cli)?.dir) {
        let ev = installable::eval_for(cli, &of.source)?;
        of.specs = flake_cmd::realise_installables(&ev, cli, &of.source, &of.specs)?;
        of.source.file = None;
        of.source.expr = None;
    }
    let (mut view, asked) = of.paths(&source)?;
    let roots: BTreeSet<StorePath> = asked.iter().cloned().collect();
    // All of them are valid before anything is written.
    view.need(&roots)?;
    view.closure(roots.clone())?;
    let dir = view.dir().clone();
    let tmp = match local && to.is_none() {
        true => None,
        false => Some(Scratch(crate::private_temp_dir("cranix-ca")?)),
    };
    let work = match &tmp {
        None => cli.clone(),
        Some(t) => Cli {
            quiet: true,
            ..at_store(cli, &t.store(&dir))
        },
    };
    // Nothing of these is an output that was asked for.
    let none = BTreeSet::new();
    if tmp.is_some() {
        let source = Cli {
            quiet: true,
            ..source.clone()
        };
        crate::copy_cmd::between(&source, &work, &asked, &none, true, None, false)?;
    }
    let store = crate::open_local_store(&work)?;
    let done = store.make_content_addressed(&roots, |old, new| {
        if let Some(new) = new {
            notice!("rewriting '{}' to '{}'", dir.print(old), dir.print(new));
        }
    })?;
    if tmp.is_some() {
        let dest = to
            .as_ref()
            .map_or_else(|| cli.clone(), |u| at_store(cli, u));
        let new: Vec<StorePath> = asked.iter().filter_map(|p| done.get(p).cloned()).collect();
        drop(store);
        crate::copy_cmd::between(&work, &dest, &new, &none, true, None, false)?;
    }
    if json {
        let m: serde_json::Map<String, serde_json::Value> = done
            .iter()
            .filter(|(o, _)| roots.contains(*o))
            .map(|(o, n)| (dir.print(o), dir.print(n).into()))
            .collect();
        crate::print_json(json_pretty, &serde_json::json!({ "rewrites": m }));
        return Ok(());
    }
    for (o, n) in done.iter().filter(|(o, _)| roots.contains(*o)) {
        notice!("rewrote '{}' to '{}'", dir.print(o), dir.print(n));
    }
    Ok(())
}

/// A directory that is removed with what a store wrote into it.
pub struct Scratch(pub PathBuf);

impl Scratch {
    /// The URL of a store for the paths of `dir` that is kept here.
    fn store(&self, dir: &StoreDir) -> String {
        let at = |name: &str| self.0.join(name).to_string_lossy().into_owned();
        crate::local_url::print(&BTreeMap::from([
            ("store".to_string(), dir.as_str().to_string()),
            ("real".to_string(), at("store")),
            ("state".to_string(), at("var")),
        ]))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = cranix_store::fsutil::remove_all(&self.0);
    }
}

/// `store dump-path`: the NAR of the only path that is named.
pub fn cmd_dump_path(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut args = args.to_vec();
    let mut of = Operands::new(&mut args, false)?;
    for a in &args {
        of.accept(a)?;
    }
    let (_, paths) = of.paths(cli)?;
    let [p] = &paths[..] else {
        return Err(crate::usage_error(
            "nix",
            "this command requires exactly one store path",
        ));
    };
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    Objects::open(cli)?.dump(p, &mut out)?;
    out.flush().map_err(|e| e.to_string())
}
