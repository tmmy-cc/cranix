//! Messages of the Nix worker protocol (the protocol `nix-daemon` speaks
//! over its socket and over `--stdio`), up to protocol version 1.38 with
//! the protocol features of Nix 2.35.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};

use cranix_core::hash::{Hash, HashAlgo};
use cranix_core::{Derivation, Output, StoreDir, StorePath};
use cranix_store::{PathInfo, Registered};

use crate::wire::{ReadExt, WriteExt, bad};

pub const WORKER_MAGIC_1: u64 = 0x6e697863;
pub const WORKER_MAGIC_2: u64 = 0x6478696f;
/// The version Nix 2.35 sends (`WorkerProto::latest`); since 1.38 the
/// peers also exchange the protocol features they support.
pub const PROTOCOL_VERSION: u64 = 1 << 8 | 38;
/// Oldest client version served; 1.23 introduced framed NAR transfers,
/// which every operation here relies on.
pub const MIN_CLIENT_VERSION: u64 = 1 << 8 | 23;

/// The Nix release whose protocol this implements, reported to clients.
pub const NIX_VERSION: &str = cranix_core::NIX_VERSION;

pub fn minor(v: u64) -> u64 {
    v & 0xff
}

/// The negotiated protocol features travel in the version number, above
/// the 16 bits of the version itself, so that the serialisers that take
/// the version see them too.
pub const FEATURE_REALISATION_WITH_PATH: u64 = 1 << 32;
/// `CollectGarbage` of a given set of paths, optionally with their
/// referrers, as `nix store delete --skip-alive` asks for.
pub const FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS: u64 = 1 << 33;
/// The client sends no `SetOptions`; a daemon of recursive Nix offers it.
pub const FEATURE_DISABLE_SET_OPTIONS: u64 = 1 << 34;

const FEATURES: [(u64, &str); 3] = [
    (
        FEATURE_REALISATION_WITH_PATH,
        "realisation-with-path-not-hash",
    ),
    (
        FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS,
        "delete-dead-specific-referrers",
    ),
    (FEATURE_DISABLE_SET_OPTIONS, "disable-set-options"),
];

/// Whether the negotiated `version` carries `feature`.
pub fn has(version: u64, feature: u64) -> bool {
    version & feature != 0
}

/// The names of the features in `bits`, as the handshake sends them.
pub fn feature_names(bits: u64) -> Vec<&'static str> {
    FEATURES
        .iter()
        .filter(|(b, _)| bits & b != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// The features among `names` this implementation knows; unknown ones
/// are ignored, as the intersection of the handshake drops them.
pub fn feature_bits<S: AsRef<str>>(names: &[S]) -> u64 {
    FEATURES
        .iter()
        .filter(|(_, n)| names.iter().any(|m| m.as_ref() == *n))
        .fold(0, |acc, (b, _)| acc | b)
}

pub const STDERR_NEXT: u64 = 0x6f6c6d67;
pub const STDERR_READ: u64 = 0x64617461;
pub const STDERR_WRITE: u64 = 0x64617416;
pub const STDERR_LAST: u64 = 0x616c7473;
pub const STDERR_ERROR: u64 = 0x63787470;
pub const STDERR_START_ACTIVITY: u64 = 0x53545254;
pub const STDERR_STOP_ACTIVITY: u64 = 0x53544f50;
pub const STDERR_RESULT: u64 = 0x52534c54;

/// Activity result type carrying one line of build output.
pub const RES_BUILD_LOG_LINE: u64 = 101;

macro_rules! ops {
    ($($name:ident = $n:expr_2021,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Op { $($name = $n,)* }
        impl Op {
            pub fn from_u64(n: u64) -> Option<Op> {
                match n { $($n => Some(Op::$name),)* _ => None }
            }
        }
    };
}

ops! {
    IsValidPath = 1,
    HasSubstitutes = 3,
    QueryPathHash = 4,
    QueryReferences = 5,
    QueryReferrers = 6,
    AddToStore = 7,
    AddTextToStore = 8,
    BuildPaths = 9,
    EnsurePath = 10,
    AddTempRoot = 11,
    AddIndirectRoot = 12,
    SyncWithGC = 13,
    FindRoots = 14,
    ExportPath = 16,
    QueryDeriver = 18,
    SetOptions = 19,
    CollectGarbage = 20,
    QuerySubstitutablePathInfo = 21,
    QueryDerivationOutputs = 22,
    QueryAllValidPaths = 23,
    QueryFailedPaths = 24,
    ClearFailedPaths = 25,
    QueryPathInfo = 26,
    ImportPaths = 27,
    QueryDerivationOutputNames = 28,
    QueryPathFromHashPart = 29,
    QuerySubstitutablePathInfos = 30,
    QueryValidPaths = 31,
    QuerySubstitutablePaths = 32,
    QueryValidDerivers = 33,
    OptimiseStore = 34,
    VerifyStore = 35,
    BuildDerivation = 36,
    AddSignatures = 37,
    NarFromPath = 38,
    AddToStoreNar = 39,
    QueryMissing = 40,
    QueryDerivationOutputMap = 41,
    RegisterDrvOutput = 42,
    QueryRealisation = 43,
    AddMultipleToStore = 44,
    AddBuildLog = 45,
    BuildPathsWithResults = 46,
    AddPermRoot = 47,
}

/// Store paths travel as their printed absolute form.
pub fn read_path(r: &mut (impl Read + ?Sized), sd: &StoreDir) -> io::Result<StorePath> {
    let s = r.read_string()?;
    sd.parse(&s).map_err(bad)
}

pub fn read_opt_path(r: &mut (impl Read + ?Sized), sd: &StoreDir) -> io::Result<Option<StorePath>> {
    let s = r.read_string()?;
    if s.is_empty() {
        Ok(None)
    } else {
        sd.parse(&s).map(Some).map_err(bad)
    }
}

pub fn read_paths(r: &mut (impl Read + ?Sized), sd: &StoreDir) -> io::Result<BTreeSet<StorePath>> {
    let n = r.read_u64()?;
    (0..n).map(|_| read_path(r, sd)).collect()
}

pub fn write_path(w: &mut (impl Write + ?Sized), sd: &StoreDir, p: &StorePath) -> io::Result<()> {
    w.write_str(&sd.print(p))
}

pub fn write_opt_path(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    p: Option<&StorePath>,
) -> io::Result<()> {
    w.write_str(&p.map(|p| sd.print(p)).unwrap_or_default())
}

pub fn write_paths<'a>(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    ps: impl IntoIterator<Item = &'a StorePath>,
) -> io::Result<()> {
    let ps: Vec<&StorePath> = ps.into_iter().collect();
    w.write_u64(ps.len() as u64)?;
    for p in ps {
        write_path(w, sd, p)?;
    }
    Ok(())
}

/// `ValidPathInfo` without its path. Signatures, the registration time and
/// the `ultimate` flag are not tracked by the store, so they are written
/// as empty and dropped on reading.
pub fn write_path_info_unkeyed(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    info: &PathInfo,
    version: u64,
) -> io::Result<()> {
    write_registered(w, sd, info, &Registered::default(), version)
}

/// [`write_path_info_unkeyed`] with what the store recorded of the path.
pub fn write_registered(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    info: &PathInfo,
    reg: &Registered,
    version: u64,
) -> io::Result<()> {
    write_opt_path(w, sd, info.deriver.as_ref())?;
    w.write_str(&info.nar_hash.to_base16())?;
    write_paths(w, sd, &info.references)?;
    w.write_u64(reg.time)?;
    w.write_u64(info.nar_size)?;
    if minor(version) >= 16 {
        w.write_bool(reg.ultimate)?;
        w.write_strings(reg.sigs.iter().map(String::as_str))?;
        w.write_str(info.ca.as_deref().unwrap_or(""))?;
    }
    Ok(())
}

pub fn read_path_info_unkeyed(
    r: &mut (impl Read + ?Sized),
    sd: &StoreDir,
    path: StorePath,
    version: u64,
) -> io::Result<PathInfo> {
    Ok(read_registered(r, sd, path, version)?.0)
}

/// [`read_path_info_unkeyed`] with what the store recorded of the path.
pub fn read_registered(
    r: &mut (impl Read + ?Sized),
    sd: &StoreDir,
    path: StorePath,
    version: u64,
) -> io::Result<(PathInfo, Registered)> {
    let deriver = read_opt_path(r, sd)?;
    let nar_hash = Hash::parse(&r.read_string()?, Some(HashAlgo::Sha256)).map_err(bad)?;
    let references = read_paths(r, sd)?;
    let mut reg = Registered {
        time: r.read_u64()?,
        ..Registered::default()
    };
    let nar_size = r.read_u64()?;
    let mut ca = None;
    if minor(version) >= 16 {
        reg.ultimate = r.read_bool()?;
        reg.sigs = r.read_strings()?;
        let s = r.read_string()?;
        if !s.is_empty() {
            ca = Some(s);
        }
    }
    let info = PathInfo {
        path,
        nar_hash,
        nar_size,
        references,
        deriver,
        ca,
    };
    Ok((info, reg))
}

pub fn write_path_info(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    info: &PathInfo,
    version: u64,
) -> io::Result<()> {
    write_path(w, sd, &info.path)?;
    write_path_info_unkeyed(w, sd, info, version)
}

pub fn read_path_info(
    r: &mut (impl Read + ?Sized),
    sd: &StoreDir,
    version: u64,
) -> io::Result<PathInfo> {
    let p = read_path(r, sd)?;
    read_path_info_unkeyed(r, sd, p, version)
}

/// What `BuildPaths` and friends are asked to realise: a store path, or
/// outputs of a derivation.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DerivedPath {
    Opaque(StorePath),
    /// `None` selects all outputs (`drv!*`).
    Built {
        drv: StorePath,
        outputs: Option<BTreeSet<String>>,
    },
}

impl DerivedPath {
    /// Parses the legacy form `/nix/store/…drv!out,dev`; `^` is accepted
    /// as the separator too.
    pub fn parse(sd: &StoreDir, s: &str) -> Result<DerivedPath, String> {
        match s.rfind(['!', '^']) {
            Some(i) if s[..i].ends_with(".drv") => {
                let drv = sd.parse(&s[..i])?;
                let outs = &s[i + 1..];
                let outputs = if outs == "*" {
                    None
                } else {
                    Some(outs.split(',').map(String::from).collect())
                };
                Ok(DerivedPath::Built { drv, outputs })
            }
            _ => Ok(DerivedPath::Opaque(sd.parse(s)?)),
        }
    }

    pub fn render(&self, sd: &StoreDir) -> String {
        match self {
            DerivedPath::Opaque(p) => sd.print(p),
            DerivedPath::Built { drv, outputs: None } => format!("{}!*", sd.print(drv)),
            DerivedPath::Built {
                drv,
                outputs: Some(o),
            } => {
                format!(
                    "{}!{}",
                    sd.print(drv),
                    o.iter().cloned().collect::<Vec<_>>().join(",")
                )
            }
        }
    }
}

pub fn read_derived_paths(
    r: &mut (impl Read + ?Sized),
    sd: &StoreDir,
) -> io::Result<Vec<DerivedPath>> {
    r.read_strings()?
        .iter()
        .map(|s| DerivedPath::parse(sd, s).map_err(bad))
        .collect()
}

pub fn write_derived_paths(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    ps: &[DerivedPath],
) -> io::Result<()> {
    let v: Vec<String> = ps.iter().map(|p| p.render(sd)).collect();
    w.write_strings(v.iter().map(String::as_str))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuildStatus {
    Built = 0,
    Substituted = 1,
    AlreadyValid = 2,
    PermanentFailure = 3,
    InputRejected = 4,
    OutputRejected = 5,
    TransientFailure = 6,
    CachedFailure = 7,
    TimedOut = 8,
    MiscFailure = 9,
    DependencyFailed = 10,
    LogLimitExceeded = 11,
    NotDeterministic = 12,
    ResolvesToAlreadyValid = 13,
    NoSubstituters = 14,
}

impl BuildStatus {
    pub fn from_u64(n: u64) -> BuildStatus {
        use BuildStatus::*;
        [
            Built,
            Substituted,
            AlreadyValid,
            PermanentFailure,
            InputRejected,
            OutputRejected,
            TransientFailure,
            CachedFailure,
            TimedOut,
            MiscFailure,
            DependencyFailed,
            LogLimitExceeded,
            NotDeterministic,
            ResolvesToAlreadyValid,
            NoSubstituters,
        ]
        .get(n as usize)
        .copied()
        .unwrap_or(MiscFailure)
    }

    pub fn success(self) -> bool {
        matches!(
            self,
            BuildStatus::Built
                | BuildStatus::Substituted
                | BuildStatus::AlreadyValid
                | BuildStatus::ResolvesToAlreadyValid
        )
    }
}

/// A built output: the derivation and output it realises, the path that
/// realises it and the signatures of the record. Travels as the JSON of
/// Nix's `Realisation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Realisation {
    pub drv_path: Option<StorePath>,
    /// The output name; with `drv_path`, Nix 2.35's `DrvOutput`.
    pub id: String,
    pub out_path: StorePath,
    pub signatures: BTreeSet<String>,
}

impl Realisation {
    /// The realisation of `id`, a `DrvOutput` or the hash modulo form of
    /// the protocol before it.
    pub fn new(id: String, out_path: StorePath) -> Realisation {
        Realisation {
            drv_path: None,
            id,
            out_path,
            signatures: BTreeSet::new(),
        }
    }

    /// The realisation of `drv_path^output`.
    pub fn for_output(drv_path: StorePath, output: &str, out_path: StorePath) -> Realisation {
        Realisation {
            drv_path: Some(drv_path),
            id: output.to_string(),
            out_path,
            signatures: BTreeSet::new(),
        }
    }

    /// The output name.
    pub fn output(&self) -> &str {
        self.id
            .rsplit_once('!')
            .map_or(self.id.as_str(), |(_, o)| o)
    }

    /// The key of this realisation: Nix 2.35's `{"drvPath", "outputName"}`
    /// for a derivation output, and the hash modulo form before it.
    pub fn to_json(&self) -> String {
        let key = match &self.drv_path {
            Some(d) => serde_json::json!({ "drvPath": d.base_name(), "outputName": self.id }),
            None => serde_json::json!({ "id": self.id }),
        };
        let mut signature_objects = Vec::new();
        for s in &self.signatures {
            signature_objects.push(match s.split_once(':') {
                Some((k, sig)) => serde_json::json!({ "keyName": k, "sig": sig }),
                None => serde_json::Value::String(s.clone()),
            });
        }
        match &self.drv_path {
            Some(_) => serde_json::json!({
                "key": key,
                "value": { "outPath": self.out_path.base_name(), "signatures": signature_objects },
            }),
            None => serde_json::json!({
                "dependentRealisations": serde_json::Map::new(),
                "id": self.id,
                "outPath": self.out_path.base_name(),
                "signatures": self.signatures.iter().collect::<Vec<_>>(),
            }),
        }
        .to_string()
    }

    pub fn from_json(s: &str) -> io::Result<Realisation> {
        let v: serde_json::Value =
            serde_json::from_str(s).map_err(|e| bad(format!("invalid realisation: {e}")))?;
        let path =
            |s: &str| StorePath::from_base_name(s.rsplit('/').next().unwrap_or(s)).map_err(bad);
        let (key, value) = match (v.get("key"), v.get("value")) {
            (Some(key), Some(value)) => (key.clone(), value.clone()),
            _ => (v.clone(), v.clone()),
        };
        let out = value["outPath"]
            .as_str()
            .ok_or_else(|| bad("realisation without outPath"))?;
        let mut r = match (key["drvPath"].as_str(), key["outputName"].as_str()) {
            (Some(d), Some(o)) => Realisation::for_output(path(d)?, o, path(out)?),
            _ => Realisation::new(
                key["id"]
                    .as_str()
                    .ok_or_else(|| bad("realisation without id"))?
                    .to_string(),
                path(out)?,
            ),
        };
        for s in value["signatures"].as_array().into_iter().flatten() {
            match s {
                serde_json::Value::String(x) => r.signatures.insert(x.clone()),
                s => match (s["keyName"].as_str(), s["sig"].as_str()) {
                    (Some(k), Some(sig)) => r.signatures.insert(format!("{k}:{sig}")),
                    _ => false,
                },
            };
        }
        Ok(r)
    }

    /// Nix 2.35's `UnkeyedRealisation`: the output path and signatures,
    /// keyed by the derivation path and output elsewhere.
    pub fn write_unkeyed(&self, w: &mut (impl Write + ?Sized), sd: &StoreDir) -> io::Result<()> {
        write_path(w, sd, &self.out_path)?;
        w.write_strings(self.signatures.iter().map(String::as_str))
    }

    pub fn read_unkeyed(
        r: &mut (impl Read + ?Sized),
        sd: &StoreDir,
        output: &str,
    ) -> io::Result<Realisation> {
        let mut real = Realisation::new(output.to_string(), read_path(r, sd)?);
        real.signatures = r.read_strings()?.into_iter().collect();
        Ok(real)
    }

    /// The store's form of this realisation; fails for ids without a
    /// derivation path.
    pub fn to_store(&self) -> std::result::Result<cranix_store::realisation::Realisation, String> {
        use cranix_store::realisation::{DrvOutput, Realisation as R};
        let drv_path = self
            .drv_path
            .clone()
            .ok_or_else(|| format!("realisation '{}' has no derivation path", self.id))?;
        let mut r = R::new(
            DrvOutput::new(drv_path, self.id.clone()),
            self.out_path.clone(),
        );
        r.signatures = self.signatures.clone();
        Ok(r)
    }
}

impl From<&cranix_store::realisation::Realisation> for Realisation {
    fn from(r: &cranix_store::realisation::Realisation) -> Realisation {
        Realisation {
            drv_path: Some(r.id.drv_path.clone()),
            id: r.id.output.clone(),
            out_path: r.out_path.clone(),
            signatures: r.signatures.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildResult {
    pub status: BuildStatus,
    pub error_msg: String,
    pub times_built: u64,
    pub is_non_deterministic: bool,
    pub start_time: u64,
    pub stop_time: u64,
    /// CPU time the builder spent in user and in kernel mode, in
    /// microseconds, when the build ran in a cgroup.
    pub cpu_user: Option<u64>,
    pub cpu_system: Option<u64>,
    /// Output name to realisation.
    pub built_outputs: BTreeMap<String, Realisation>,
}

impl BuildResult {
    pub fn new(status: BuildStatus) -> BuildResult {
        BuildResult {
            status,
            error_msg: String::new(),
            times_built: 0,
            is_non_deterministic: false,
            start_time: 0,
            stop_time: 0,
            cpu_user: None,
            cpu_system: None,
            built_outputs: BTreeMap::new(),
        }
    }

    /// Takes the CPU time of the build of `drv` from those recorded in
    /// `opts`.
    pub fn set_cpu_times(&mut self, opts: &cranix_store::build::BuildOptions, drv: &StorePath) {
        if let Some(t) = opts.cpu_times.lock().unwrap().remove(drv) {
            self.cpu_user = Some(t.user_usec);
            self.cpu_system = Some(t.system_usec);
        }
    }

    pub fn failure(msg: String) -> BuildResult {
        BuildResult {
            error_msg: msg,
            ..BuildResult::new(BuildStatus::MiscFailure)
        }
    }

    pub fn write(
        &self,
        w: &mut (impl Write + ?Sized),
        sd: &StoreDir,
        version: u64,
    ) -> io::Result<()> {
        w.write_u64(self.status as u64)?;
        w.write_str(&self.error_msg)?;
        if minor(version) >= 29 {
            w.write_u64(self.times_built)?;
            w.write_bool(self.is_non_deterministic)?;
            w.write_u64(self.start_time)?;
            w.write_u64(self.stop_time)?;
        }
        if minor(version) >= 37 {
            for t in [self.cpu_user, self.cpu_system] {
                match t {
                    Some(t) => {
                        w.write_u64(1)?;
                        w.write_u64(t)?;
                    }
                    None => w.write_u64(0)?,
                }
            }
        }
        if has(version, FEATURE_REALISATION_WITH_PATH) {
            write_built_outputs(w, sd, &self.built_outputs)?;
        } else if minor(version) >= 28 {
            write_built_outputs_json(w, &self.built_outputs)?;
        }
        Ok(())
    }

    pub fn read(
        r: &mut (impl Read + ?Sized),
        sd: &StoreDir,
        version: u64,
    ) -> io::Result<BuildResult> {
        let mut res = BuildResult::new(BuildStatus::from_u64(r.read_u64()?));
        res.error_msg = r.read_string()?;
        if minor(version) >= 29 {
            res.times_built = r.read_u64()?;
            res.is_non_deterministic = r.read_bool()?;
            res.start_time = r.read_u64()?;
            res.stop_time = r.read_u64()?;
        }
        if minor(version) >= 37 {
            let mut opt = || -> io::Result<Option<u64>> {
                Ok(if r.read_bool()? {
                    Some(r.read_u64()?)
                } else {
                    None
                })
            };
            res.cpu_user = opt()?;
            res.cpu_system = opt()?;
        }
        if has(version, FEATURE_REALISATION_WITH_PATH) {
            res.built_outputs = read_built_outputs(r, sd)?;
        } else if minor(version) >= 28 {
            res.built_outputs = read_built_outputs_json(r)?;
        }
        Ok(res)
    }
}

type BuiltOutputs = BTreeMap<String, Realisation>;

/// The outputs of a `BuildResult` as Nix 2.35 sends them: by name, with the
/// path and the signatures.
pub fn write_built_outputs(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    outputs: &BuiltOutputs,
) -> io::Result<()> {
    w.write_u64(outputs.len() as u64)?;
    for (name, r) in outputs {
        w.write_str(name)?;
        r.write_unkeyed(w, sd)?;
    }
    Ok(())
}

pub fn read_built_outputs(r: &mut (impl Read + ?Sized), sd: &StoreDir) -> io::Result<BuiltOutputs> {
    let mut out = BTreeMap::new();
    for _ in 0..r.read_u64()? {
        let name = r.read_string()?;
        let real = Realisation::read_unkeyed(r, sd, &name)?;
        out.insert(name, real);
    }
    Ok(out)
}

/// The outputs of a `BuildResult` for Nix before 2.35: JSON realisations
/// keyed by `<hash modulo>!<output>`. Nix reads the output name and the path
/// alone, so like Nix 2.35 this sends a hash of zeros.
pub fn write_built_outputs_json(
    w: &mut (impl Write + ?Sized),
    outputs: &BuiltOutputs,
) -> io::Result<()> {
    w.write_u64(outputs.len() as u64)?;
    for (name, r) in outputs {
        let id = format!("sha256:{}!{name}", "0".repeat(64));
        w.write_str(&id)?;
        w.write_str(&Realisation::new(id, r.out_path.clone()).to_json())?;
    }
    Ok(())
}

pub fn read_built_outputs_json(r: &mut (impl Read + ?Sized)) -> io::Result<BuiltOutputs> {
    let mut out = BTreeMap::new();
    for _ in 0..r.read_u64()? {
        let id = r.read_string()?;
        let real = Realisation::from_json(&r.read_string()?)?;
        let (_, name) = id
            .split_once('!')
            .ok_or_else(|| bad(format!("invalid derivation output id '{id}'")))?;
        out.insert(name.to_string(), real);
    }
    Ok(out)
}

/// A derivation without its input derivations (`BasicDerivation`), as sent
/// with `BuildDerivation`; the sender lists all input paths in `inputSrcs`.
pub fn write_basic_derivation(
    w: &mut (impl Write + ?Sized),
    sd: &StoreDir,
    d: &Derivation,
) -> io::Result<()> {
    w.write_u64(d.outputs.len() as u64)?;
    for (name, o) in &d.outputs {
        w.write_str(name)?;
        write_opt_path(w, sd, o.path.as_ref())?;
        w.write_str(&o.hash_algo)?;
        w.write_str(&o.hash)?;
    }
    write_paths(w, sd, &d.input_srcs)?;
    w.write_str(&d.platform)?;
    w.write_str(&d.builder)?;
    w.write_strings(d.args.iter().map(String::as_str))?;
    w.write_u64(d.env.len() as u64)?;
    for (k, v) in &d.env {
        w.write_str(k)?;
        w.write_str(v)?;
    }
    Ok(())
}

pub fn read_basic_derivation(
    r: &mut (impl Read + ?Sized),
    sd: &StoreDir,
    name: &str,
) -> io::Result<Derivation> {
    let mut d = Derivation {
        name: name.to_string(),
        ..Default::default()
    };
    let n = r.read_u64()?;
    for _ in 0..n {
        let out = r.read_string()?;
        let path = read_opt_path(r, sd)?;
        let hash_algo = r.read_string()?;
        let hash = r.read_string()?;
        d.outputs.insert(
            out,
            Output {
                path,
                hash_algo,
                hash,
            },
        );
    }
    d.input_srcs = read_paths(r, sd)?;
    d.platform = r.read_string()?;
    d.builder = r.read_string()?;
    d.args = r.read_strings()?;
    let n = r.read_u64()?;
    for _ in 0..n {
        let k = r.read_string()?;
        let v = r.read_string()?;
        d.env.insert(k, v);
    }
    Ok(d)
}

/// `STDERR_ERROR` payload in the structured form of protocol 1.26 on.
pub fn write_error(w: &mut (impl Write + ?Sized), msg: &str, version: u64) -> io::Result<()> {
    w.write_u64(STDERR_ERROR)?;
    if minor(version) >= 26 {
        w.write_str("Error")?;
        w.write_u64(0)?; // lvlError
        w.write_str("Error")?;
        w.write_str(msg)?;
        w.write_u64(0)?; // no position
        w.write_u64(0)?; // no traces
    } else {
        w.write_str(msg)?;
        w.write_u64(1)?;
    }
    Ok(())
}

pub fn read_error(r: &mut (impl Read + ?Sized), version: u64) -> io::Result<String> {
    if minor(version) >= 26 {
        let _ty = r.read_string()?;
        let _level = r.read_u64()?;
        let _name = r.read_string()?;
        let mut msg = r.read_string()?;
        if r.read_bool()? {
            return Err(bad("error positions on the wire are not supported"));
        }
        let traces = r.read_u64()?;
        for _ in 0..traces {
            if r.read_bool()? {
                return Err(bad("error positions on the wire are not supported"));
            }
            msg.push_str("\n… ");
            msg.push_str(&r.read_string()?);
        }
        Ok(msg)
    } else {
        let msg = r.read_string()?;
        let _status = r.read_u64()?;
        Ok(msg)
    }
}

pub use cranix_store::activity::Field;

pub fn write_fields(w: &mut (impl Write + ?Sized), fields: &[Field]) -> io::Result<()> {
    w.write_u64(fields.len() as u64)?;
    for f in fields {
        match f {
            Field::Int(n) => {
                w.write_u64(0)?;
                w.write_u64(*n)?;
            }
            Field::Str(s) => {
                w.write_u64(1)?;
                w.write_str(s)?;
            }
        }
    }
    Ok(())
}

pub fn read_fields(r: &mut (impl Read + ?Sized)) -> io::Result<Vec<Field>> {
    let n = r.read_u64()?;
    (0..n)
        .map(|_| match r.read_u64()? {
            0 => Ok(Field::Int(r.read_u64()?)),
            1 => Ok(Field::Str(r.read_string()?)),
            t => Err(bad(format!("unknown activity field type {t}"))),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cranix_core::StoreDir;

    fn sd() -> StoreDir {
        StoreDir::default()
    }

    fn sp(s: &str) -> StorePath {
        StorePath::from_base_name(s).unwrap()
    }

    #[test]
    fn path_info_roundtrip() {
        let info = PathInfo {
            path: sp("g1w7hy3qg1w7hy3qg1w7hy3qg1w7hy3q-foo"),
            nar_hash: Hash::sha256(b"x"),
            nar_size: 120,
            references: [sp("00000000000000000000000000000000-bar")].into(),
            deriver: Some(sp("11111111111111111111111111111111-foo.drv")),
            ca: Some("fixed:r:sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s".into()),
        };
        for v in [PROTOCOL_VERSION, 1 << 8 | 15] {
            let mut buf = Vec::new();
            write_path_info(&mut buf, &sd(), &info, v).unwrap();
            let got = read_path_info(&mut &buf[..], &sd(), v).unwrap();
            let want = if minor(v) >= 16 {
                info.clone()
            } else {
                PathInfo {
                    ca: None,
                    ..info.clone()
                }
            };
            assert_eq!(got, want);
        }
    }

    #[test]
    fn derived_paths() {
        let s = "/nix/store/11111111111111111111111111111111-foo.drv!dev,out";
        let p = DerivedPath::parse(&sd(), s).unwrap();
        assert_eq!(
            p,
            DerivedPath::Built {
                drv: sp("11111111111111111111111111111111-foo.drv"),
                outputs: Some(["out".to_string(), "dev".to_string()].into())
            }
        );
        assert_eq!(p.render(&sd()), s);
        let all = DerivedPath::parse(
            &sd(),
            "/nix/store/11111111111111111111111111111111-foo.drv^*",
        )
        .unwrap();
        assert_eq!(
            all.render(&sd()),
            "/nix/store/11111111111111111111111111111111-foo.drv!*"
        );
        let o = "/nix/store/00000000000000000000000000000000-bar";
        assert_eq!(
            DerivedPath::parse(&sd(), o).unwrap(),
            DerivedPath::Opaque(sp("00000000000000000000000000000000-bar"))
        );
    }

    #[test]
    fn build_result_roundtrip() {
        let mut res = BuildResult::new(BuildStatus::Built);
        res.times_built = 1;
        res.start_time = 5;
        res.stop_time = 7;
        res.cpu_user = Some(1500);
        res.built_outputs.insert(
            "out".into(),
            Realisation::new(
                format!("{}!out", Hash::sha256(b"d")),
                sp("00000000000000000000000000000000-bar"),
            ),
        );
        let path_keyed = PROTOCOL_VERSION | FEATURE_REALISATION_WITH_PATH;
        for v in [path_keyed, PROTOCOL_VERSION, 1 << 8 | 36, 1 << 8 | 27] {
            let mut buf = Vec::new();
            res.write(&mut buf, &sd(), v).unwrap();
            let mut r = &buf[..];
            let got = BuildResult::read(&mut r, &sd(), v).unwrap();
            assert!(r.is_empty());
            // Each version carries what the wire holds for it: the outputs
            // by name with the feature, as JSON from 1.28, the times from
            // 1.29 and the CPU times from 1.37.
            let mut want = res.clone();
            if has(v, FEATURE_REALISATION_WITH_PATH) {
                want.built_outputs.get_mut("out").unwrap().id = "out".into();
            } else {
                let id = format!("sha256:{}!out", "0".repeat(64));
                want.built_outputs.get_mut("out").unwrap().id = id;
            }
            if minor(v) < 37 {
                want.cpu_user = None;
                want.cpu_system = None;
            }
            if minor(v) < 29 {
                want.times_built = 0;
                want.start_time = 0;
                want.stop_time = 0;
            }
            if minor(v) < 28 {
                want.built_outputs.clear();
            }
            assert_eq!(got, want);
        }
    }

    /// The bytes Nix reads: 2.35 a path by output name, versions before it
    /// JSON by `<hash>!<output>`.
    #[test]
    fn built_outputs_on_the_wire() {
        let path = "00000000000000000000000000000000-bar";
        let mut res = BuildResult::new(BuildStatus::Built);
        let real = Realisation::for_output(
            sp("11111111111111111111111111111111-bar.drv"),
            "dev",
            sp(path),
        );
        res.built_outputs.insert("dev".into(), real);
        let strings = |buf: &[u8]| {
            let mut r = buf;
            assert_eq!(r.read_u64().unwrap(), 1);
            [r.read_string().unwrap(), r.read_string().unwrap()]
        };
        let mut buf = Vec::new();
        let v = PROTOCOL_VERSION | FEATURE_REALISATION_WITH_PATH;
        res.write(&mut buf, &sd(), v).unwrap();
        let head = 8 + 8 + 4 * 8 + 2 * 8;
        assert_eq!(
            strings(&buf[head..]),
            ["dev".to_string(), format!("/nix/store/{path}")]
        );
        buf.clear();
        res.write(&mut buf, &sd(), PROTOCOL_VERSION).unwrap();
        let [id, json] = strings(&buf[head..]);
        assert_eq!(id, format!("sha256:{}!dev", "0".repeat(64)));
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(json["id"], id);
        assert_eq!(json["outPath"], path);

        // The serve protocol switched with version 2.8.
        for (v, first) in [(2 << 8 | 8, "dev"), (2 << 8 | 7, id.as_str())] {
            buf.clear();
            crate::serve::write_build_result(&mut buf, &sd(), &res, v).unwrap();
            assert_eq!(strings(&buf[8 + 8 + 4 * 8..])[0], first);
            let got = crate::serve::read_build_result(&mut &buf[..], &sd(), v).unwrap();
            assert_eq!(got.built_outputs["dev"].out_path, sp(path));
        }
    }

    #[test]
    fn features() {
        let bits = feature_bits(&[
            "disable-set-options",
            "unknown",
            "realisation-with-path-not-hash",
        ]);
        assert!(has(bits, FEATURE_REALISATION_WITH_PATH));
        assert!(has(bits, FEATURE_DISABLE_SET_OPTIONS));
        assert!(!has(bits, FEATURE_DELETE_DEAD_SPECIFIC_REFERRERS));
        assert_eq!(minor(PROTOCOL_VERSION | bits), 38);
        assert_eq!(
            feature_names(bits),
            ["realisation-with-path-not-hash", "disable-set-options"]
        );
    }

    #[test]
    fn basic_derivation_roundtrip() {
        let mut d = Derivation {
            name: "foo".into(),
            platform: "x86_64-linux".into(),
            builder: "/bin/sh".into(),
            ..Default::default()
        };
        d.args = vec!["-c".into(), "echo > $out".into()];
        d.outputs.insert(
            "out".into(),
            Output {
                path: Some(sp("00000000000000000000000000000000-foo")),
                ..Default::default()
            },
        );
        d.input_srcs
            .insert(sp("11111111111111111111111111111111-src"));
        d.env.insert(
            "out".into(),
            "/nix/store/00000000000000000000000000000000-foo".into(),
        );
        let mut buf = Vec::new();
        write_basic_derivation(&mut buf, &sd(), &d).unwrap();
        assert_eq!(
            read_basic_derivation(&mut &buf[..], &sd(), "foo").unwrap(),
            d
        );
    }

    #[test]
    fn error_roundtrip() {
        for v in [PROTOCOL_VERSION, 1 << 8 | 25] {
            let mut buf = Vec::new();
            write_error(&mut buf, "boom", v).unwrap();
            let mut r = &buf[..];
            assert_eq!(r.read_u64().unwrap(), STDERR_ERROR);
            assert_eq!(read_error(&mut r, v).unwrap(), "boom");
            assert!(r.is_empty());
        }
    }
}
