//! Key references and the signers behind them.
//!
//! `secret-key-files`, a cache's `secret-key` parameter and `--key` name
//! either a key file or an RFC 7512 PKCS#11 URI (`pkcs11:token=…;object=…`).
//! The `signer` setting adds a remote signer. All of them implement
//! [`cranix_core::signing::Signer`], so the places that sign never see a
//! secret key.

pub mod pkcs11;
pub mod remote;

use std::fs;
use std::sync::{Arc, OnceLock};

use cranix_core::signing::{PathToSign, PublicKey, SecretKey, Signer, SignerRef};

use crate::Result;
use crate::settings::Settings;

/// Whether `r` is a PKCS#11 URI rather than a file name.
pub fn is_pkcs11(r: &str) -> bool {
    r.starts_with("pkcs11:")
}

/// The signer for one key reference.
pub fn open_key(r: &str, s: &Settings) -> Result<SignerRef> {
    if is_pkcs11(r) {
        let name = pkcs11::Pkcs11Uri::parse(r)?.nix_name()?;
        let (r, s) = (r.to_string(), s.clone());
        return Ok(Lazy::new_ref(name, move || {
            pkcs11::Pkcs11Signer::open(&r, &s)
        }));
    }
    let t = fs::read_to_string(r).map_err(|e| format!("reading secret key file '{r}': {e}"))?;
    Ok(SecretKey::parse(&t)?.signer())
}

/// A remote signer, connected on first use.
pub fn open_remote(url: &str, s: &Settings) -> Result<SignerRef> {
    let name = remote::SignerUrl::parse(url)?.key;
    let (url, s) = (url.to_string(), s.clone());
    Ok(Lazy::new_ref(name, move || {
        remote::RemoteSigner::open(&url, &s)
    }))
}

type Opener = Box<dyn Fn() -> Result<SignerRef> + Send + Sync>;

/// A signer opened when it first signs, so that opening a store or a
/// cache never asks for a PIN or connects to a signer it does not use.
struct Lazy {
    name: String,
    open: Opener,
    inner: OnceLock<std::result::Result<SignerRef, String>>,
}

impl Lazy {
    fn new_ref(
        name: String,
        open: impl Fn() -> Result<SignerRef> + Send + Sync + 'static,
    ) -> SignerRef {
        Arc::new(Lazy {
            name,
            open: Box::new(open),
            inner: OnceLock::new(),
        })
    }

    fn get(&self) -> Result<&SignerRef> {
        self.inner
            .get_or_init(|| (self.open)())
            .as_ref()
            .map_err(Clone::clone)
    }
}

impl Signer for Lazy {
    fn key_name(&self) -> &str {
        match self.inner.get() {
            Some(Ok(s)) => s.key_name(),
            _ => &self.name,
        }
    }

    fn public_key(&self) -> Result<PublicKey> {
        self.get()?.public_key()
    }

    fn sign_bytes(&self, data: &[u8]) -> Result<String> {
        self.get()?.sign_bytes(data)
    }

    fn sign_batch(&self, data: &[&[u8]]) -> Result<Vec<String>> {
        self.get()?.sign_batch(data)
    }

    fn sign_paths(&self, items: &[PathToSign]) -> Result<Vec<String>> {
        self.get()?.sign_paths(items)
    }

    fn sign_data(&self, kind: &str, data: &[&[u8]]) -> Result<Vec<String>> {
        self.get()?.sign_data(kind, data)
    }

    fn wants_evidence(&self) -> bool {
        self.get().is_ok_and(|s| s.wants_evidence())
    }
}
