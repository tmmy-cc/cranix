//! `provenance`: in-toto statements with SLSA provenance for the outputs
//! of an installable, signed as DSSE envelopes and stored in binary
//! caches, and their verification.

use std::io::Read;

use cranix_core::hash::Hash;
use cranix_core::signing::PublicKey;
use cranix_core::{StoreDir, StorePath};
use cranix_sbom::{compiled, dsse, provenance};
use cranix_store::binary_cache::{BinaryCache, read_signers};
use cranix_store::substitute::{open_cache, trusted_keys};
use serde_json::Value;

use crate::{
    Cli, build_options, collect_drvs, eval_target, flake_cmd, new_eval, parse_target, render_error,
    sbom_cmd,
};

const USAGE: &str = "usage: cranix provenance [FILE | --expr E | INSTALLABLE] [-A ATTR] [-o FILE] [--sign] [--to URL]
       cranix provenance verify [FILE | --from URL PATH...] [--public-key KEY]...";

pub fn cmd_provenance(cli: &Cli, args: &[String]) -> Result<(), String> {
    if args.first().map(String::as_str) == Some("verify") {
        return verify(cli, &args[1..], Kind::Provenance);
    }
    let mut file = None;
    let mut sign = false;
    let mut to = None;
    let mut rest = Vec::new();
    let mut it = args.iter().cloned();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-o" | "--output" => file = Some(it.next().ok_or("-o requires an argument")?),
            "--sign" => sign = true,
            "--to" => to = Some(it.next().ok_or("--to requires an argument")?),
            _ => rest.push(a),
        }
    }
    let flags = flake_cmd::take_flake_flags(&mut rest)?;
    let t = parse_target(&rest, &[])?;
    if let Some(f) = t.flags.iter().next() {
        return Err(format!("provenance: unknown flag '{f}'\n{USAGE}"));
    }
    let installable = t
        .file
        .clone()
        .filter(|f| t.expr.is_none() && flake_cmd::is_installable(f));
    let ev = match &installable {
        Some(_) => flake_cmd::new_eval(cli, flags.impure)?,
        None => new_eval(cli)?,
    };
    let value = match &installable {
        Some(spec) => flake_cmd::eval_installable(&ev, cli, &flags, spec, flake_cmd::Kind::Build)
            .map(|s| s.value),
        None => eval_target(&ev, cli, &t),
    }
    .map_err(|e| render_error(&ev, cli, &e))?;
    // A NixOS configuration stands for its system.
    let (value, _) = sbom_cmd::nixos_parts(&ev, &value).unwrap_or((value, Vec::new()));
    let mut drvs = Vec::new();
    collect_drvs(&ev, cli, &value, &mut drvs).map_err(|e| render_error(&ev, cli, &e))?;
    if drvs.is_empty() {
        return Err("provenance: the expression names no derivation".into());
    }
    flake_cmd::realise(&ev, cli, &drvs)?;

    let keys = if sign || to.is_some() {
        let keys = read_signers(
            cli.settings.secret_key_files.iter().map(String::as_str),
            &cli.settings,
        )?;
        if keys.is_empty() {
            return Err("provenance: signing needs a key in 'secret-key-files'".into());
        }
        keys
    } else {
        Vec::new()
    };
    let cache = to
        .as_deref()
        .map(|u| open_cache(u, &cli.settings))
        .transpose()?;
    let opts = build_options(cli);
    let mut seen = std::collections::BTreeSet::new();
    let mut text = String::new();
    for (d, _) in &drvs {
        if !seen.insert(d.clone()) {
            continue;
        }
        let statements = provenance::statements(&ev.store, d, &opts)?;
        let outputs = ev.store.output_paths(d, &ev.store.read_derivation(d)?)?;
        let missing: Vec<&str> = outputs
            .iter()
            .filter(|(_, p)| !statements.iter().any(|s| s.1 == **p))
            .map(|(n, _)| n.as_str())
            .collect();
        if !missing.is_empty() {
            eprintln!(
                "warning: '{}' has outputs that are not in the store and have no provenance: {}",
                ev.store.dir.print(d),
                missing.join(", ")
            );
        }
        for (_, p, st) in statements {
            let payload = serde_json::to_string(&st).unwrap();
            let line = if keys.is_empty() {
                payload
            } else {
                serde_json::to_string(&dsse::sign(
                    dsse::IN_TOTO_PAYLOAD_TYPE,
                    payload.as_bytes(),
                    &keys,
                )?)
                .unwrap()
            };
            if let Some(c) = &cache {
                let tmp = std::env::temp_dir().join(format!(
                    "cranix-provenance-{}-{}",
                    std::process::id(),
                    p.hash_part()
                ));
                std::fs::write(&tmp, &line)
                    .map_err(|e| format!("writing '{}': {e}", tmp.display()))?;
                let r = c.put_file(&provenance::cache_file(&p), &tmp, "application/json");
                let _ = std::fs::remove_file(&tmp);
                r?;
            }
            text.push_str(&line);
            text.push('\n');
        }
    }
    match file {
        Some(f) => std::fs::write(&f, text).map_err(|e| format!("writing '{f}': {e}")),
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

pub(crate) fn read_key(s: &str) -> Result<PublicKey, String> {
    let text = match std::fs::read_to_string(s) {
        Ok(t) => t,
        Err(_) => s.to_string(),
    };
    PublicKey::parse(&text)
}

/// What a signed statement is about.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Provenance,
    CompiledSources,
}

impl Kind {
    fn command(self) -> &'static str {
        match self {
            Kind::Provenance => "provenance",
            Kind::CompiledSources => "compiled-sources",
        }
    }

    fn usage(self) -> &'static str {
        match self {
            Kind::Provenance => USAGE,
            Kind::CompiledSources => crate::compiled_cmd::USAGE,
        }
    }

    /// The statement about `p` in `cache`.
    fn fetch(
        self,
        cache: &BinaryCache,
        dir: &StoreDir,
        p: &StorePath,
    ) -> Result<Option<Vec<u8>>, String> {
        if self == Kind::Provenance {
            return cache.get_file(&provenance::cache_file(p));
        }
        // One statement is about all outputs of a derivation.
        let drv = match p.is_derivation() {
            true => Some(p.clone()),
            false => cache
                .query_narinfo(dir, p.hash_part())?
                .and_then(|n| n.deriver),
        };
        let Some(drv) = drv else { return Ok(None) };
        let data = cache.get_file(&compiled::cache_file(&drv))?;
        data.map(|d| cranix_store::sources::unpack(&d)).transpose()
    }
}

/// Checks each envelope: a valid signature by a trusted key, an in-toto
/// statement as payload, and subjects whose digests match the store
/// paths this store holds.
pub fn verify(cli: &Cli, args: &[String], kind: Kind) -> Result<(), String> {
    let (command, usage) = (kind.command(), kind.usage());
    let mut keys = trusted_keys(&cli.settings.trusted_public_keys);
    let mut file = None;
    let mut from = None;
    let mut paths = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--public-key" => keys.push(read_key(
                it.next().ok_or("--public-key requires an argument")?,
            )?),
            "--from" => from = Some(it.next().ok_or("--from requires an argument")?.clone()),
            f if f.starts_with('-') && f != "-" => {
                return Err(format!("{command} verify: unknown flag '{f}'\n{usage}"));
            }
            f if from.is_some() => paths.push(f.to_string()),
            f => file = Some(f.to_string()),
        }
    }
    let store = crate::open_local_store(cli).ok();
    let mut docs: Vec<(String, Option<String>)> = Vec::new();
    match &from {
        Some(url) => {
            if paths.is_empty() {
                return Err(format!(
                    "{command} verify --from needs store paths\n{usage}"
                ));
            }
            let cache = open_cache(url, &cli.settings)?;
            let dir = &store.as_ref().map(|s| s.dir.clone()).unwrap_or_default();
            for p in &paths {
                let sp = dir
                    .parse(p)
                    .or_else(|_| StorePath::from_base_name(p.rsplit('/').next().unwrap_or(p)))?;
                let full = dir.print(&sp);
                let data = kind
                    .fetch(&cache, dir, &sp)?
                    .ok_or_else(|| format!("the cache has no {command} for '{full}'"))?;
                docs.push((String::from_utf8_lossy(&data).into_owned(), Some(full)));
            }
        }
        None => {
            let mut text = String::new();
            match file.as_deref() {
                None | Some("-") => std::io::stdin()
                    .read_to_string(&mut text)
                    .map_err(|e| format!("reading stdin: {e}"))?,
                Some(f) => {
                    text = std::fs::read_to_string(f).map_err(|e| format!("reading '{f}': {e}"))?;
                    0
                }
            };
            docs.extend(
                text.lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| (l.to_string(), None)),
            );
        }
    }
    if docs.is_empty() {
        return Err(format!("{command} verify: no envelopes to verify"));
    }
    let mut failed = 0;
    for (i, (doc, want)) in docs.iter().enumerate() {
        let what = want
            .clone()
            .unwrap_or_else(|| format!("envelope {}", i + 1));
        match verify_one(doc, want.as_deref(), &keys, store.as_ref(), kind) {
            Ok(line) => println!("{line}"),
            Err(e) => {
                eprintln!("error: {what}: {e}");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        return Err(format!(
            "{failed} of {} statements failed verification",
            docs.len()
        ));
    }
    Ok(())
}

fn verify_one(
    doc: &str,
    want: Option<&str>,
    keys: &[PublicKey],
    store: Option<&cranix_store::Store>,
    kind: Kind,
) -> Result<String, String> {
    let env: Value = serde_json::from_str(doc).map_err(|e| format!("not JSON: {e}"))?;
    let v = dsse::verify(&env, keys)?;
    if v.payload_type != dsse::IN_TOTO_PAYLOAD_TYPE {
        return Err(format!(
            "payload type '{}' is not an in-toto statement",
            v.payload_type
        ));
    }
    let st: Value =
        serde_json::from_slice(&v.payload).map_err(|e| format!("the payload is not JSON: {e}"))?;
    if st["_type"] != provenance::STATEMENT_TYPE {
        return Err("the payload is not an in-toto Statement v1".into());
    }
    let is_compiled = st["predicateType"] == compiled::PREDICATE_TYPE;
    if is_compiled != (kind == Kind::CompiledSources) {
        return Err(format!("the statement is a '{}'", st["predicateType"]));
    }
    let subjects = st["subject"]
        .as_array()
        .ok_or("the statement has no subjects")?;
    let mut names = Vec::new();
    for s in subjects {
        let name = s["name"].as_str().ok_or("a subject has no name")?;
        let sha = s["digest"]["sha256"]
            .as_str()
            .ok_or_else(|| format!("subject '{name}' has no sha256 digest"))?;
        // The subjects are files with debug information.
        if is_compiled && st["predicate"]["evidence"] == "debug-information" {
            if let Ok(data) = std::fs::read(name)
                && Hash::sha256(&data).to_base16() != sha
            {
                return Err(format!(
                    "'{name}' has other contents than the statement says"
                ));
            }
        } else if let Some(store) = store
            && let Ok(p) = store.dir.parse(name)
            && let Some(info) = store.query_info(&p)?
            && info.nar_hash.to_base16() != sha
        {
            return Err(format!(
                "subject '{name}' has digest {sha}, but the store holds {}",
                info.nar_hash.to_base16()
            ));
        }
        names.push(name.to_string());
    }
    if let Some(w) = want
        && !names.iter().any(|n| n == w)
        && (!is_compiled || st["predicate"]["derivation"] != w)
    {
        return Err(format!("the statement is about {}", names.join(", ")));
    }
    let note = match st["predicate"]["rebuild"]["identical"] == false {
        true if is_compiled => " (about a rebuild with other outputs)",
        _ => "",
    };
    Ok(format!(
        "{}: signed by {}{note}",
        names.join(", "),
        v.keys.join(", ")
    ))
}
