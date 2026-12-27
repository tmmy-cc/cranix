//! `builtins.path` and `builtins.filterSource`: names, references, expected
//! hashes and flat copies, as in Nix 2.35.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use cranix_eval::{Eval, Options};
use cranix_store::Store;

struct Env {
    root: PathBuf,
    ev: std::rc::Rc<Eval>,
}

fn evaluator(store: Store) -> std::rc::Rc<Eval> {
    let opts = Options {
        search_path: Vec::new(),
        system: cranix_store::build::host_system(),
        pure: false,
        trace_verbose: false,
        experimental_features: Default::default(),
        resolve_search: None,
        deprecations: Default::default(),
        literal_lints: Default::default(),
        max_call_depth: cranix_eval::eval::DEFAULT_MAX_CALL_DEPTH,
    };
    Eval::new(store, opts)
}

impl Env {
    fn new(name: &str) -> Env {
        let root = std::env::temp_dir().join(format!("cranix-path-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("tree/sub")).unwrap();
        std::fs::write(root.join("tree/a"), "a").unwrap();
        std::fs::write(root.join("exe"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(root.join("exe"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let store = Store::open_at(&root.join("store")).expect("opening a temporary store");
        Env {
            root,
            ev: evaluator(store),
        }
    }

    /// Evaluates `src`, in which `@` is the directory of the test.
    fn eval(&self, src: &str) -> Result<String, String> {
        let src = src.replace('@', &self.root.display().to_string());
        let v = self
            .ev
            .eval_string(&src, "/")
            .map_err(|e| e.msg.to_string())?;
        let s = self.ev.force_str(&v).map_err(|e| e.msg.to_string())?;
        Ok(s.s.to_string())
    }

    fn ok(&self, src: &str) -> String {
        self.eval(src).unwrap_or_else(|e| panic!("{src}: {e}"))
    }

    fn fails(&self, src: &str, want: &str) {
        let e = self.eval(src).unwrap_err();
        assert!(e.contains(want), "{src}: {e}");
    }

    fn info(&self, path: &str) -> cranix_store::PathInfo {
        let p = self.ev.store.dir.parse(path).unwrap();
        self.ev.store.query_info(&p).unwrap().unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::process::Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.root)
            .status();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn the_name_is_the_last_component() {
    let env = Env::new("name");
    let want = env.ok("builtins.path { path = @/tree; }");
    assert!(want.ends_with("-tree"));
    for src in [
        "builtins.path { path = \"@/tree/\"; }",
        "builtins.path { path = \"@/tree/.\"; }",
        "builtins.path { path = \"@/tree/sub/..\"; }",
        "builtins.path { path = @/tree; name = \"\"; }",
        "builtins.filterSource (_: _: true) \"@/tree/\"",
    ] {
        assert_eq!(env.ok(src), want, "{src}");
    }
    env.fails(
        "builtins.path { path = @/tree; foo = 1; }",
        "unsupported argument 'foo'",
    );
    env.fails(
        "builtins.path { name = \"x\"; }",
        "missing required 'path' attribute",
    );
}

/// The copy of a store path keeps its references if the string that names
/// it has context.
#[test]
fn references_are_kept() {
    let env = Env::new("refs");
    let dep = env.ok("builtins.toFile \"dep\" \"x\"");
    let s = "(builtins.toFile \"s\" \"dep: ${builtins.toFile \"dep\" \"x\"}\")";
    let plain = env.ok(&format!(
        "builtins.path {{ name = \"c\"; path = builtins.unsafeDiscardStringContext {s}; }}"
    ));
    assert!(env.info(&plain).references.is_empty());
    for filter in ["", "filter = _: _: true;"] {
        let copy = env.ok(&format!(
            "builtins.path {{ name = \"c\"; path = {s}; {filter} }}"
        ));
        assert_ne!(copy, plain);
        let refs: Vec<String> = env
            .info(&copy)
            .references
            .iter()
            .map(|p| env.ev.store.dir.print(p))
            .collect();
        assert_eq!(refs, std::slice::from_ref(&dep));
    }
    env.fails(
        &format!("builtins.path {{ name = \"c\"; path = {s}; recursive = false; }}"),
        "is not allowed to refer to other store paths",
    );
}

/// A store that keeps its objects elsewhere reads the paths it lacks from
/// the store at the location, and their references from its database.
#[test]
fn references_come_from_the_host_store() {
    let host = Env::new("host");
    let s = host.ok("builtins.toFile \"s\" \"dep: ${builtins.toFile \"dep\" \"x\"}\"");
    let copy = |path: &str| {
        format!("builtins.path {{ name = \"c\"; path = {path}; filter = _: _: true; }}")
    };
    let named = copy(&format!("builtins.storePath \"{s}\""));
    // The copy the other store makes is computed first, so that the host
    // does not have it.
    let other = Env {
        root: host.root.join("other"),
        ev: evaluator(
            Store::open(
                host.ev.store.dir.clone(),
                host.root.join("other/store"),
                host.root.join("other/var"),
            )
            .unwrap(),
        ),
    };
    let there = other.ok(&named);
    assert_eq!(other.info(&there).references, host.info(&s).references);
    assert_eq!(host.ok(&named), there);
}

/// A derivation output is built before it is copied.
#[test]
fn outputs_are_built() {
    let env = Env::new("drv");
    let copy = env.ok(
        "builtins.path { name = \"c\"; path = derivation { name = \"d\"; \
         system = builtins.currentSystem; builder = \"/bin/sh\"; \
         args = [ \"-c\" \"echo built > $out\" ]; }; }",
    );
    assert_eq!(std::fs::read_to_string(copy).unwrap(), "built\n");
}

#[test]
fn an_expected_hash_is_checked_and_used() {
    let env = Env::new("hash");
    let hash = "builtins.hashFile \"sha256\" @/tree/a";
    let zeros = "0".repeat(52);
    for flat in ["recursive = false;", ""] {
        for bad in [zeros.as_str(), ""] {
            env.fails(
                &format!("builtins.path {{ path = @/tree/a; {flat} sha256 = \"{bad}\"; }}"),
                "store path mismatch",
            );
        }
    }
    let copy = env.ok(&format!(
        "builtins.path {{ name = \"k\"; path = @/tree/a; recursive = false; sha256 = {hash}; }}"
    ));
    // The path is in the store, so its source is not needed.
    assert_eq!(
        env.ok(&format!(
            "builtins.path {{ name = \"k\"; path = @/none; recursive = false; sha256 = {hash}; }}"
        )),
        copy
    );
}

#[test]
fn a_flat_copy_is_not_executable() {
    let env = Env::new("flat");
    let copy = env.ok("builtins.path { path = @/exe; recursive = false; }");
    let mode = std::fs::metadata(&copy).unwrap().permissions().mode();
    assert_eq!(mode & 0o111, 0);
    let (hash, _) = Store::nar_hash(std::path::Path::new(&copy)).unwrap();
    assert_eq!(hash, env.info(&copy).nar_hash);
}
