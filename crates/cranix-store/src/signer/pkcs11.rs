//! Ed25519 keys on PKCS#11 tokens (Nitrokey 3, YubiKey 5.7+, SoftHSM 2.6+).
//!
//! The module comes from `pkcs11-module` or the URI's `module-path`, and is
//! loaded when a key is first used. The PIN comes from `pkcs11-pin-file`,
//! the URI's `pin-source`, or a prompt on the terminal; it is never
//! printed, and errors name the token, never the PIN.
//!
//! A key is the private key object the URI selects. Its Nix key name (the
//! part of a signature before the colon) is the URI's `x-key-name`, or
//! else the object label.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use cranix_core::signing::{PublicKey, Signer, SignerRef};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::{Mechanism, MechanismType};
use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;

use crate::settings::Settings;
use crate::Result;

/// DER of id-Ed25519 (1.3.101.112, RFC 8410), the `CKA_EC_PARAMS` that
/// new Ed25519 keys get.
const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// DER of the printable string "edwards25519", which PKCS#11 3.0 also
/// allows.
const ED25519_NAME: &[u8] = b"\x13\x0cedwards25519";
/// DER of the older GnuPG OID 1.3.6.1.4.1.11591.15.1, which some tokens
/// report for keys made elsewhere.
const ED25519_GNU_OID: &[u8] = &[
    0x06, 0x09, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xda, 0x47, 0x0f, 0x01,
];

/// The parts of an RFC 7512 URI that select a key.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Pkcs11Uri {
    pub token: Option<String>,
    pub serial: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub object: Option<String>,
    pub id: Option<Vec<u8>>,
    pub module_path: Option<String>,
    pub pin_source: Option<String>,
    pub key_name: Option<String>,
}

fn pct_decode(s: &str) -> Result<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = s
                .get(i + 1..i + 3)
                .ok_or_else(|| format!("bad percent escape in PKCS#11 URI attribute '{s}'"))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| format!("bad percent escape in PKCS#11 URI attribute '{s}'"))?,
            );
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn pct_text(s: &str) -> Result<String> {
    String::from_utf8(pct_decode(s)?)
        .map_err(|_| format!("PKCS#11 URI attribute '{s}' is not UTF-8"))
}

impl Pkcs11Uri {
    pub fn parse(uri: &str) -> Result<Pkcs11Uri> {
        let rest = uri
            .strip_prefix("pkcs11:")
            .ok_or_else(|| format!("'{uri}' is not a PKCS#11 URI"))?;
        let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let mut u = Pkcs11Uri::default();
        for attr in path.split(';').filter(|a| !a.is_empty()) {
            let (k, v) = attr
                .split_once('=')
                .ok_or_else(|| format!("PKCS#11 URI attribute '{attr}' has no value"))?;
            match k {
                "token" => u.token = Some(pct_text(v)?),
                "serial" => u.serial = Some(pct_text(v)?),
                "manufacturer" => u.manufacturer = Some(pct_text(v)?),
                "model" => u.model = Some(pct_text(v)?),
                "object" => u.object = Some(pct_text(v)?),
                "id" => u.id = Some(pct_decode(v)?),
                "type" => {
                    if v != "private" {
                        return Err(format!(
                            "PKCS#11 URI selects a '{v}' object, but signing needs type=private"
                        ));
                    }
                }
                // Library attributes say nothing about the key.
                "library-manufacturer"
                | "library-description"
                | "library-version"
                | "slot-id"
                | "slot-description"
                | "slot-manufacturer" => {}
                _ => return Err(format!("unknown PKCS#11 URI attribute '{k}'")),
            }
        }
        for attr in query.split('&').filter(|a| !a.is_empty()) {
            let (k, v) = attr.split_once('=').ok_or_else(|| {
                format!("PKCS#11 URI query attribute '{k}' has no value", k = attr)
            })?;
            match k {
                "module-path" => u.module_path = Some(pct_text(v)?),
                "pin-source" => u.pin_source = Some(pct_text(v)?),
                "x-key-name" => u.key_name = Some(pct_text(v)?),
                // A PIN in a URI ends up in configuration files, shell
                // history and process listings.
                "pin-value" => {
                    return Err(
                        "PKCS#11 URIs with pin-value are refused; put the PIN in pkcs11-pin-file"
                            .into(),
                    )
                }
                "module-name" => return Err(
                    "PKCS#11 URI module-name is not supported; use module-path or pkcs11-module"
                        .into(),
                ),
                _ => return Err(format!("unknown PKCS#11 URI query attribute '{k}'")),
            }
        }
        if u.object.is_none() && u.id.is_none() {
            return Err(format!(
                "PKCS#11 URI '{}' names no key; add object=<label> or id=<id>",
                u.shown()
            ));
        }
        Ok(u)
    }

    /// The Nix key name of the selected key.
    pub fn nix_name(&self) -> Result<String> {
        self.key_name
            .clone()
            .or_else(|| self.object.clone())
            .ok_or_else(|| {
                format!(
                    "PKCS#11 URI '{}' has neither object= nor x-key-name=",
                    self.shown()
                )
            })
    }

    /// The URI without its query, for messages.
    pub fn shown(&self) -> String {
        let mut parts = Vec::new();
        if let Some(t) = &self.token {
            parts.push(format!("token={t}"));
        }
        if let Some(s) = &self.serial {
            parts.push(format!("serial={s}"));
        }
        if let Some(o) = &self.object {
            parts.push(format!("object={o}"));
        }
        if let Some(id) = &self.id {
            let mut s = String::from("id=");
            for b in id {
                s.push('%');
                s.push_str(&cranix_core::hash::hex_encode(&[*b]));
            }
            parts.push(s);
        }
        format!("pkcs11:{}", parts.join(";"))
    }

    fn module(&self, s: &Settings) -> Result<String> {
        match (&self.module_path, s.pkcs11_module.as_str()) {
            (Some(m), _) => Ok(m.clone()),
            (None, m) if !m.is_empty() => Ok(m.to_string()),
            _ => Err(format!(
                "cannot open '{}': set pkcs11-module to the token's PKCS#11 library",
                self.shown()
            )),
        }
    }

    fn slot(&self, ctx: &Pkcs11) -> Result<Slot> {
        let slots = ctx
            .get_slots_with_token()
            .map_err(|e| format!("listing PKCS#11 slots: {e}"))?;
        for slot in slots {
            let Ok(info) = ctx.get_token_info(slot) else {
                continue;
            };
            let ok = |want: &Option<String>, have: &str| {
                want.as_deref().is_none_or(|w| w == have.trim_end())
            };
            if ok(&self.token, info.label())
                && ok(&self.serial, info.serial_number())
                && ok(&self.manufacturer, info.manufacturer_id())
                && ok(&self.model, info.model())
            {
                return Ok(slot);
            }
        }
        Err(format!("no PKCS#11 token matches '{}'", self.shown()))
    }

    fn template(&self, class: ObjectClass) -> Vec<Attribute> {
        let mut t = vec![Attribute::Class(class)];
        if let Some(o) = &self.object {
            t.push(Attribute::Label(o.as_bytes().to_vec()));
        }
        if let Some(id) = &self.id {
            t.push(Attribute::Id(id.clone()));
        }
        t
    }
}

static CONTEXTS: OnceLock<Mutex<HashMap<String, Pkcs11>>> = OnceLock::new();

/// Runs `C_Finalize` on every module at exit. Modules such as SoftHSM
/// tear down their state in static destructors, which crash when the
/// library is still initialised.
extern "C" fn finalize_all() {
    if let Some(m) = CONTEXTS.get() {
        if let Ok(mut map) = m.lock() {
            for (_, ctx) in map.drain() {
                let _ = ctx.finalize();
            }
        }
    }
}

/// One initialised context per module: `C_Initialize` may run only once
/// per process.
fn context(module: &str) -> Result<Pkcs11> {
    let mut map = CONTEXTS.get_or_init(Default::default).lock().unwrap();
    if let Some(c) = map.get(module) {
        return Ok(c.clone());
    }
    let ctx = Pkcs11::new(module).map_err(|e| format!("loading PKCS#11 module '{module}': {e}"))?;
    ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .map_err(|e| format!("initialising PKCS#11 module '{module}': {e}"))?;
    // Handlers run in reverse order, so registering after the module has
    // loaded runs this before the module's own destructors.
    // SAFETY: registers a plain function without arguments.
    unsafe { libc::atexit(finalize_all) };
    map.insert(module.to_string(), ctx.clone());
    Ok(ctx)
}

/// Reads the PIN: `pin-source=file:…` or a bare path, `pkcs11-pin-file`,
/// or a prompt when standard input is a terminal.
fn read_pin(u: &Pkcs11Uri, s: &Settings) -> Result<AuthPin> {
    let file = match &u.pin_source {
        Some(src) => Some(src.strip_prefix("file:").unwrap_or(src).to_string()),
        None if !s.pkcs11_pin_file.is_empty() => Some(s.pkcs11_pin_file.clone()),
        None => None,
    };
    let pin = match file {
        Some(f) => {
            let t = std::fs::read_to_string(&f)
                .map_err(|e| format!("reading PKCS#11 PIN file '{f}': {e}"))?;
            t.trim_end_matches(['\n', '\r']).to_string()
        }
        None => prompt_pin(&format!("PIN for {}: ", u.shown()))?,
    };
    Ok(AuthPin::from(pin))
}

/// Asks on `/dev/tty` with echo off.
fn prompt_pin(prompt: &str) -> Result<String> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| {
            "a PKCS#11 PIN is needed: set pkcs11-pin-file, or run on a terminal".to_string()
        })?;
    let fd = tty.as_raw_fd();
    // SAFETY: termios is plain data, and fd stays open for the calls.
    let mut old: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut old) } != 0 {
        return Err("a PKCS#11 PIN is needed: set pkcs11-pin-file, or run on a terminal".into());
    }
    let mut quiet = old;
    quiet.c_lflag &= !libc::ECHO;
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) };
    let mut w = &tty;
    let _ = w.write_all(prompt.as_bytes());
    let mut line = String::new();
    let r = std::io::BufReader::new(&tty).read_line(&mut line);
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &old) };
    let _ = w.write_all(b"\n");
    r.map_err(|e| format!("reading the PIN: {e}"))?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

/// A logged-in session on the token that holds a URI's key.
fn login(u: &Pkcs11Uri, s: &Settings, rw: bool) -> Result<(Pkcs11, Slot, Session)> {
    let ctx = context(&u.module(s)?)?;
    let slot = u.slot(&ctx)?;
    let mechs = ctx
        .get_mechanism_list(slot)
        .map_err(|e| format!("listing mechanisms of '{}': {e}", u.shown()))?;
    if !mechs.contains(&MechanismType::EDDSA) {
        return Err(format!(
            "the token of '{}' does not support Ed25519 signatures (CKM_EDDSA), which Nix signatures need; \
             use a token with PKCS#11 3.0 EdDSA support such as a Nitrokey 3, YubiKey 5.7+ or SoftHSM 2.6+",
            u.shown()
        ));
    }
    let session = if rw {
        ctx.open_rw_session(slot)
    } else {
        ctx.open_ro_session(slot)
    }
    .map_err(|e| format!("opening a session on '{}': {e}", u.shown()))?;
    let pin = read_pin(u, s)?;
    match session.login(UserType::User, Some(&pin)) {
        Ok(()) => {}
        Err(cryptoki::error::Error::Pkcs11(cryptoki::error::RvError::UserAlreadyLoggedIn, _)) => {}
        // Only the return code: the PIN never goes into a message.
        Err(e) => return Err(format!("logging in to '{}': {e}", u.shown())),
    }
    Ok((ctx, slot, session))
}

fn is_ed25519(params: &[u8]) -> bool {
    params == ED25519_OID || params == ED25519_NAME || params == ED25519_GNU_OID
}

/// The 32 key bytes of a `CKA_EC_POINT`, which tokens report either raw or
/// wrapped in a DER OCTET STRING.
fn point_bytes(p: &[u8]) -> Option<&[u8]> {
    match p {
        [0x04, 0x20, rest @ ..] if rest.len() == 32 => Some(rest),
        _ if p.len() == 32 => Some(p),
        _ => None,
    }
}

fn find_one(
    session: &Session,
    u: &Pkcs11Uri,
    class: ObjectClass,
    what: &str,
) -> Result<Option<ObjectHandle>> {
    let found = session
        .find_objects(&u.template(class))
        .map_err(|e| format!("searching '{}': {e}", u.shown()))?;
    match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found[0])),
        n => Err(format!(
            "'{}' matches {n} {what} keys; add id= or object= to pick one",
            u.shown()
        )),
    }
}

/// Reads the Ed25519 public key of `u` from the token.
fn public_key(session: &Session, u: &Pkcs11Uri, name: &str) -> Result<PublicKey> {
    let h = find_one(session, u, ObjectClass::PUBLIC_KEY, "public")?
        .ok_or_else(|| format!("'{}' has no public key object on the token", u.shown()))?;
    let attrs = session
        .get_attributes(
            h,
            &[
                AttributeType::KeyType,
                AttributeType::EcParams,
                AttributeType::EcPoint,
            ],
        )
        .map_err(|e| format!("reading the public key of '{}': {e}", u.shown()))?;
    let mut point = None;
    for a in attrs {
        match a {
            Attribute::KeyType(k) if k != KeyType::EC_EDWARDS => {
                return Err(format!(
                    "'{}' is a {k} key; Nix signatures need an Ed25519 key",
                    u.shown()
                ))
            }
            Attribute::EcParams(p) if !is_ed25519(&p) => {
                return Err(format!(
                    "'{}' is an Edwards key on another curve; Nix signatures need Ed25519",
                    u.shown()
                ))
            }
            Attribute::EcPoint(p) => point = Some(p),
            _ => {}
        }
    }
    let point = point.ok_or_else(|| format!("'{}' has no CKA_EC_POINT", u.shown()))?;
    let raw = point_bytes(&point)
        .ok_or_else(|| format!("'{}' has a public point of an unexpected form", u.shown()))?;
    PublicKey::from_bytes(name, raw)
}

/// A key on a token. The session is shared, and PKCS#11 sessions take one
/// operation at a time, so signing holds its lock.
pub struct Pkcs11Signer {
    name: String,
    shown: String,
    public: PublicKey,
    key: ObjectHandle,
    session: Mutex<Session>,
    _ctx: Pkcs11,
}

impl Pkcs11Signer {
    pub fn open(uri: &str, s: &Settings) -> Result<SignerRef> {
        let u = Pkcs11Uri::parse(uri)?;
        let name = u.nix_name()?;
        let (ctx, _, session) = login(&u, s, false)?;
        let key = find_one(&session, &u, ObjectClass::PRIVATE_KEY, "private")?
            .ok_or_else(|| format!("'{}' has no private key on the token", u.shown()))?;
        let public = public_key(&session, &u, &name)?;
        let signer = Pkcs11Signer {
            name,
            shown: u.shown(),
            public,
            key,
            session: Mutex::new(session),
            _ctx: ctx,
        };
        // A key that signs something its public half does not verify is
        // not the key the URI promised; finding out now beats publishing
        // signatures nobody accepts.
        let probe = signer.sign_bytes(b"cranix pkcs11 self-test")?;
        if !signer.public.verify(b"cranix pkcs11 self-test", &probe) {
            return Err(format!(
                "the private and public keys of '{}' do not match",
                signer.shown
            ));
        }
        Ok(Arc::new(signer))
    }
}

impl Signer for Pkcs11Signer {
    fn key_name(&self) -> &str {
        &self.name
    }

    fn public_key(&self) -> Result<PublicKey> {
        Ok(self.public.clone())
    }

    fn sign_bytes(&self, data: &[u8]) -> Result<String> {
        let mech = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Pure));
        let sig = self
            .session
            .lock()
            .unwrap()
            .sign(&mech, self.key, data)
            .map_err(|e| format!("signing with '{}': {e}", self.shown))?;
        if sig.len() != 64 {
            return Err(format!(
                "'{}' returned a {}-byte signature; Ed25519 signatures have 64",
                self.shown,
                sig.len()
            ));
        }
        Ok(format!(
            "{}:{}",
            self.name,
            cranix_core::hash::base64_encode(&sig)
        ))
    }
}

/// Generates an Ed25519 key pair on the token, labelled and identified as
/// the URI says, and returns its public key. The private key is marked
/// sensitive and not extractable, so it never leaves the token.
pub fn generate(uri: &str, s: &Settings) -> Result<PublicKey> {
    let u = Pkcs11Uri::parse(uri)?;
    let name = u.nix_name()?;
    let (_ctx, _, session) = login(&u, s, true)?;
    if find_one(&session, &u, ObjectClass::PRIVATE_KEY, "private")?.is_some() {
        return Err(format!("'{}' already exists on the token", u.shown()));
    }
    let mut common = Vec::new();
    if let Some(o) = &u.object {
        common.push(Attribute::Label(o.as_bytes().to_vec()));
    }
    let id = u.id.clone().unwrap_or_else(|| name.as_bytes().to_vec());
    common.push(Attribute::Id(id));
    let mut public = vec![
        Attribute::Token(true),
        Attribute::Verify(true),
        Attribute::EcParams(ED25519_OID.to_vec()),
    ];
    public.extend(common.iter().cloned());
    let mut private = vec![
        Attribute::Token(true),
        Attribute::Private(true),
        Attribute::Sensitive(true),
        Attribute::Extractable(false),
        Attribute::Sign(true),
    ];
    private.extend(common);
    session
        .generate_key_pair(&Mechanism::EccEdwardsKeyPairGen, &public, &private)
        .map_err(|e| format!("generating an Ed25519 key on '{}': {e}", u.shown()))?;
    public_key(&session, &u, &name)
}

/// The public key of `uri`, read from the token.
pub fn read_public(uri: &str, s: &Settings) -> Result<PublicKey> {
    let u = Pkcs11Uri::parse(uri)?;
    let name = u.nix_name()?;
    let (_ctx, _, session) = login(&u, s, false)?;
    public_key(&session, &u, &name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc7512_uris() {
        let u = Pkcs11Uri::parse(
            "pkcs11:token=cranix;object=cache%20key;id=%01%02?module-path=/lib/x.so&x-key-name=c-1",
        )
        .unwrap();
        assert_eq!(u.token.as_deref(), Some("cranix"));
        assert_eq!(u.object.as_deref(), Some("cache key"));
        assert_eq!(u.id.as_deref(), Some(&[1u8, 2][..]));
        assert_eq!(u.module_path.as_deref(), Some("/lib/x.so"));
        assert_eq!(u.nix_name().unwrap(), "c-1");
        assert_eq!(u.shown(), "pkcs11:token=cranix;object=cache key;id=%01%02");
        assert_eq!(
            Pkcs11Uri::parse("pkcs11:object=k")
                .unwrap()
                .nix_name()
                .unwrap(),
            "k"
        );
    }

    #[test]
    fn refuses_pins_in_uris_and_unknown_attributes() {
        let e = Pkcs11Uri::parse("pkcs11:object=k?pin-value=123456").unwrap_err();
        assert!(!e.contains("123456"), "{e}");
        assert!(Pkcs11Uri::parse("pkcs11:object=k;colour=red").is_err());
        assert!(Pkcs11Uri::parse("pkcs11:token=t").is_err());
        assert!(Pkcs11Uri::parse("pkcs11:object=k;type=public").is_err());
    }

    #[test]
    fn reads_both_point_encodings() {
        let raw = [7u8; 32];
        let mut der = vec![0x04, 0x20];
        der.extend_from_slice(&raw);
        assert_eq!(point_bytes(&raw), Some(&raw[..]));
        assert_eq!(point_bytes(&der), Some(&raw[..]));
        assert_eq!(point_bytes(&[1, 2, 3]), None);
    }
}
