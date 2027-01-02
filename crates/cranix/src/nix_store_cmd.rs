//! The operations of `nix-store` that no command of cranix does.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Seek, Write};

use cranix_core::hash::{HashAlgo, HashSink};
use cranix_core::store_path::FileIngestion;
use cranix_core::wire::{ReadExt, WriteExt};
use cranix_core::{Hash, StorePath, nar};
use cranix_store::{PathInfo, Registered, Store};

use crate::installable::{View, unknown_flag};
use crate::objects::Objects;
use crate::{Cli, check_cmd, parse_store_path, progress, remote};

/// Follows a path of `nix-store --export`.
const EXPORT_MAGIC: u64 = 0x4558_494e;

fn usage(message: impl std::fmt::Display) -> String {
    crate::usage_error("nix-store", message)
}

/// Runs the operation `args[0]`, given without its dashes, with its options
/// and arguments.
pub fn run(cli: &Cli, args: &[String]) -> Result<(), String> {
    let (op, args) = args.split_first().ok_or("no operation specified")?;
    let (flags, args): (Vec<String>, Vec<String>) = args
        .iter()
        .filter(|a| !crate::installable::is_verbosity(a))
        .cloned()
        .partition(|a| a.starts_with('-'));
    let flags = |known: &[&str]| match flags.iter().find(|f| !known.contains(&f.as_str())) {
        Some(f) => Err(usage(format!("unknown flag '{f}'"))),
        None => Ok(known
            .iter()
            .map(|k| flags.iter().any(|f| f == k))
            .collect::<Vec<bool>>()),
    };
    let none = || match args.is_empty() {
        true => Ok(()),
        false => Err(usage("no arguments expected")),
    };
    match op.as_str() {
        "print-fixed-path" => {
            let method = match flags(&["--recursive"])?[0] {
                true => FileIngestion::Recursive,
                false => FileIngestion::Flat,
            };
            let [algo, hash, name] = &args[..] else {
                return Err(usage("'--print-fixed-path' requires three arguments"));
            };
            let algo = HashAlgo::parse(algo)?;
            let hash = Hash::parse(hash, Some(algo))?;
            let dir = View::open(cli)?.dir().clone();
            let p = dir.make_fixed_output_path(method, &hash, name, &BTreeSet::new(), false)?;
            println!("{}", dir.print(&p));
            Ok(())
        }
        "print-env" => {
            flags(&[])?;
            let [drv] = &args[..] else {
                return Err(usage("'--print-env' requires one derivation store path"));
            };
            print_env(cli, drv)
        }
        "check-validity" => {
            let print = flags(&["--print-invalid"])?[0];
            let mut view = View::open(cli)?;
            for a in &args {
                let p = parse_store_path(view.dir(), a)?;
                match (view.info(&p)?.is_some(), print) {
                    (true, _) => {}
                    (false, true) => println!("{}", view.dir().print(&p)),
                    (false, false) => {
                        return Err(format!("path '{}' is not valid", view.dir().print(&p)));
                    }
                }
            }
            Ok(())
        }
        "register-validity" => {
            let given = flags(&["--reregister", "--hash-given"])?;
            none()?;
            crate::register_validity(&crate::open_local_store(cli)?, given[0], given[1], true)
        }
        "init" => {
            flags(&[])?;
            none()?;
            View::open(cli).map(|_| ())
        }
        "verify" => {
            let given = flags(&["--check-contents", "--repair"])?;
            none()?;
            verify(cli, given[0], given[1])
        }
        "verify-path" => {
            flags(&[])?;
            verify_path(cli, &args)
        }
        "repair-path" => {
            flags(&[])?;
            let dir = View::open(cli)?.dir().clone();
            for a in &args {
                check_cmd::repair_path(cli, &parse_store_path(&dir, a)?)?;
            }
            progress::close();
            Ok(())
        }
        "export" => {
            flags(&[])?;
            export(cli, &args)
        }
        "import" => {
            flags(&[])?;
            none()?;
            import(cli)
        }
        "generate-binary-cache-key" => {
            flags(&[])?;
            let [name, secret, public] = &args[..] else {
                return Err(usage("three arguments expected"));
            };
            generate_key(name, secret, public)
        }
        // The paths that no store or cache has.
        "print-unknown" => {
            flags(&[])?;
            let store = crate::open_store(cli)?;
            let paths = args.iter().map(|a| parse_store_path(&store.dir, a));
            let paths = paths.collect::<Result<Vec<_>, _>>()?;
            let wanted = Default::default();
            let missing = match &cli.remote {
                Some(u) => {
                    remote::Session::with_settings(u, cli)?.missing(None, &wanted, &paths)?
                }
                None => store.query_missing(&wanted, &paths, cli.settings.build.substitution())?,
            };
            for p in &missing.unknown {
                println!("{}", store.dir.print(p));
            }
            Ok(())
        }
        o => Err(unknown_flag(&format!("--{o}"))),
    }
}

fn print_env(cli: &Cli, drv: &str) -> Result<(), String> {
    let mut view = View::open(cli)?;
    let p = view.dir().parse(drv)?;
    let drv = view.read_derivation(&p)?;
    let mut out = io::stdout().lock();
    // An empty line follows each variable, as in Nix.
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    for (name, value) in &drv.env {
        writeln!(out, "export {name}; {name}={}\n", quote(value)).map_err(|e| e.to_string())?;
    }
    writeln!(out, "export _args; _args={}", quote(&drv.args.join(" "))).map_err(|e| e.to_string())
}

fn verify(cli: &Cli, contents: bool, repair: bool) -> Result<(), String> {
    let left = match &cli.remote {
        Some(u) => remote::Session::with_settings(u, cli)?.verify_store(contents, repair)?,
        None => {
            let mut opts = crate::build_options(cli);
            remote::configure_builders(&mut opts, &cli.settings.builders)?;
            let mut report = |m: &str| progress::info(m);
            crate::open_store(cli)?.verify_store(contents, repair.then_some(&opts), &mut report)?
        }
    };
    progress::close();
    if left {
        eprintln!("warning: not all store errors were fixed");
        std::process::exit(1);
    }
    Ok(())
}

/// A hash as Nix writes it in messages.
fn shown(h: &Hash) -> String {
    format!("{}:{}", h.algo, h.to_nix32())
}

fn verify_path(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut objects = Objects::open(cli)?;
    let mut view = View::open(cli)?;
    let mut intact = true;
    for a in args {
        let p = parse_store_path(view.dir(), a)?;
        let entry = view.valid(&p)?;
        let expected = entry.info.nar_hash.clone();
        let mut sink = HashSink::new(expected.algo);
        objects.dump(&p, &mut sink)?;
        let got = sink.finish().0;
        if got != expected {
            problem!(
                "path '{}' was modified! expected hash '{}', got '{}'",
                view.dir().print(&p),
                shown(&expected),
                shown(&got)
            );
            intact = false;
        } else if let Some(e) = objects.wrong_address(&entry.info)? {
            problem!("{e}");
            intact = false;
        }
    }
    match intact {
        true => Ok(()),
        false => std::process::exit(1),
    }
}

/// Writes `args`, each after the paths it refers to, as one stream that
/// [`import`] reads.
fn export(cli: &Cli, args: &[String]) -> Result<(), String> {
    let mut objects = Objects::open(cli)?;
    let mut view = View::open(cli)?;
    let dir = view.dir().clone();
    let paths = args.iter().map(|a| parse_store_path(&dir, a));
    let paths = paths.collect::<Result<BTreeSet<_>, _>>()?;
    for p in &paths {
        view.valid(p)?;
    }
    let mut out = BufWriter::new(io::stdout().lock());
    let io = |e: io::Error| format!("writing the export: {e}");
    for p in view.sorted(&paths)? {
        let info = view.valid(&p)?.info.clone();
        out.write_u64(1).map_err(io)?;
        let mut hashed = HashedWriter {
            out: &mut out,
            sink: HashSink::new(info.nar_hash.algo),
        };
        objects.dump(&p, &mut hashed)?;
        let got = hashed.sink.finish().0;
        // A damaged path does not spread.
        if got != info.nar_hash {
            return Err(format!(
                "hash of path '{}' has changed from '{}' to '{}'!",
                dir.print(&p),
                shown(&info.nar_hash),
                shown(&got)
            ));
        }
        (|| {
            out.write_u64(EXPORT_MAGIC)?;
            out.write_str(&dir.print(&p))?;
            out.write_u64(info.references.len() as u64)?;
            for r in &info.references {
                out.write_str(&dir.print(r))?;
            }
            let deriver = info.deriver.as_ref().map(|d| dir.print(d));
            out.write_str(&deriver.unwrap_or_default())?;
            out.write_u64(0)
        })()
        .map_err(io)?;
    }
    out.write_u64(0).and_then(|()| out.flush()).map_err(io)
}

struct HashedWriter<'a, W> {
    out: &'a mut W,
    sink: HashSink,
}

impl<W: Write> Write for HashedWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.sink.write_all(&buf[..n])?;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

/// Copies what is read to `to`.
struct Tee<'a, R, W> {
    inp: &'a mut R,
    to: W,
}

impl<R: Read, W: Write> Read for Tee<'_, R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inp.read(buf)?;
        self.to.write_all(&buf[..n])?;
        Ok(n)
    }
}

/// Copies the NAR that `inp` starts with to `file`, and returns its hash and
/// size.
fn keep_nar(inp: &mut impl Read, file: &mut File) -> io::Result<(Hash, u64)> {
    let mut to = BufWriter::new(HashedWriter {
        out: file,
        sink: HashSink::new(HashAlgo::Sha256),
    });
    let mut tee = Tee { inp, to: &mut to };
    nar::read_listing(&mut tee, &mut |_, _| Ok(()))?;
    let hashed = to.into_inner().map_err(|e| e.into_error())?;
    Ok(hashed.sink.finish())
}

/// Where the paths of [`import`] go.
enum Target {
    Local(Box<Store>),
    Daemon(Box<remote::Session>),
}

/// Adds the paths that [`export`] wrote to standard input, and prints them.
fn import(cli: &Cli) -> Result<(), String> {
    let store = crate::open_local_store(cli)?;
    let dir = store.dir.clone();
    let mut target = match &cli.remote {
        Some(u) => Target::Daemon(Box::new(remote::Session::open(u)?)),
        None => Target::Local(Box::new(store)),
    };
    let mut inp = BufReader::new(io::stdin().lock());
    let io = |e: io::Error| format!("reading the export: {e}");
    let tmp = crate::private_temp_dir("cranix-import")?;
    let done = (|| {
        loop {
            match inp.read_u64().map_err(io)? {
                0 => return Ok(()),
                1 => {}
                _ => {
                    return Err(
                        "input doesn't look like something created by 'nix-store --export'".into(),
                    );
                }
            }
            // What the path is called comes after its contents.
            let at = tmp.join("nar");
            let mut file = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&at)
                .map_err(|e| format!("creating '{}': {e}", at.display()))?;
            let (nar_hash, nar_size) = keep_nar(&mut inp, &mut file).map_err(io)?;
            if inp.read_u64().map_err(io)? != EXPORT_MAGIC {
                return Err("Nix archive cannot be imported; wrong format".into());
            }
            let path = dir.parse(&inp.read_string().map_err(io)?)?;
            let references = inp.read_strings().map_err(io)?;
            let references = references.iter().map(|r| dir.parse(r));
            let deriver = inp.read_string().map_err(io)?;
            let deriver = match deriver.is_empty() {
                true => None,
                false => Some(dir.parse(&deriver)?),
            };
            // A signature of the days before signed caches.
            if inp.read_u64().map_err(io)? == 1 {
                inp.read_string().map_err(io)?;
            }
            let info = PathInfo {
                path: path.clone(),
                nar_hash,
                nar_size,
                references: references.collect::<Result<_, _>>()?,
                deriver,
                ca: None,
            };
            file.rewind()
                .map_err(|e| format!("reading '{}': {e}", at.display()))?;
            take(&mut target, &info, file)?;
            println!("{}", dir.print(&path));
        }
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    done
}

fn take(target: &mut Target, info: &PathInfo, nar: File) -> Result<(), String> {
    match target {
        Target::Local(s) if s.is_valid(&info.path) => Ok(()),
        Target::Local(s) => {
            if let Some(r) = missing_reference(s, info) {
                return Err(format!(
                    "cannot import path '{}': its reference '{}' is not valid",
                    s.dir.print(&info.path),
                    s.dir.print(&r)
                ));
            }
            s.import_from(info, &Registered::default(), BufReader::new(nar))
        }
        Target::Daemon(s) => s.add_nar_file(info, nar),
    }
}

fn missing_reference(s: &Store, info: &PathInfo) -> Option<StorePath> {
    let mut refs = info.references.iter();
    refs.find(|r| **r != info.path && !s.is_valid(r)).cloned()
}

fn generate_key(name: &str, secret: &str, public: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let key = cranix_core::signing::SecretKey::generate(name)?;
    for (path, text, mode) in [
        (public, key.to_public().to_string(), 0o666),
        (secret, key.to_string(), 0o600),
    ] {
        File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(mode)
            .open(path)
            .and_then(|mut f| {
                f.write_all(text.as_bytes())?;
                f.sync_all()
            })
            .map_err(|e| format!("writing '{path}': {e}"))?;
    }
    Ok(())
}
