//! S3 and S3 compatible object stores as binary cache backends.
//!
//! `s3://BUCKET[/PREFIX]?region=…&endpoint=…&scheme=…&profile=…` names a
//! bucket. Requests are made with an [`HttpClient`] and signed with AWS
//! signature version 4. Credentials come from the first of: the
//! environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`,
//! `AWS_SESSION_TOKEN`), a single sign-on session, the shared credentials
//! and config files, a web identity token, the container credentials
//! endpoint and the instance role of an EC2 instance. The profile is the
//! `profile` parameter, else `AWS_PROFILE`, else `default`. Without any
//! credentials, requests go unsigned, which reads public buckets.
//!
//! Without `endpoint` the bucket is at AWS, addressed as
//! `BUCKET.s3.REGION.amazonaws.com`; with one (`host[:port]` or a URL) it
//! is addressed by path, `ENDPOINT/BUCKET/KEY`, which is what S3
//! compatible services expect. `addressing-style=path|virtual` overrides
//! either. With `multipart-upload=true`, files larger than
//! `multipart-threshold` bytes (default 100 MiB) go up in parts of
//! `multipart-chunk-size` bytes (default 5 MiB).
//!
//! Signing keys and session tokens go to curl on its standard input with
//! the other headers, and never appear in messages.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use cranix_core::hash::{Hash, HashAlgo, HashSink};
use sha2::{Digest, Sha256};

use crate::Result;
use crate::binary_cache::redact_url;
use crate::compression::Compression;
use crate::fsutil::TempFile;
use crate::http::{HttpClient, Response};

/// The SHA-256 of nothing, the payload hash of requests without a body.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// S3's smallest part, except for the last one.
const MIN_PART: u64 = 5 << 20;

/// S3's largest part, and the largest file that goes up in one request.
const MAX_PART: u64 = 5 << 30;

/// The most parts of one file.
const MAX_PARTS: u64 = 10000;

/// An access key, its secret and, for temporary credentials, a session
/// token.
#[derive(Clone)]
pub struct Credentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Credentials {{ session_token: {} }}",
            self.session_token.is_some()
        )
    }
}

fn hex(b: &[u8]) -> String {
    cranix_core::hash::hex_encode(b)
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

/// HMAC-SHA256 (RFC 2104).
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(data);
    let mut outer = Sha256::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// Percent-encodes everything but the unreserved characters
/// `A-Za-z0-9-._~`, and `/` when `slash` is false.
pub fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~')
            || (b == b'/' && !encode_slash)
        {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `secs` since the epoch as `YYYYMMDDTHHMMSSZ`.
pub fn amz_date(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

/// What one request signs.
pub struct Request<'a> {
    pub method: &'a str,
    /// The path, already URI-encoded.
    pub path: &'a str,
    /// Query parameters, not encoded.
    pub query: &'a [(&'a str, &'a str)],
    /// The headers to sign, `host` and `x-amz-date` among them.
    pub headers: &'a [(&'a str, &'a str)],
    /// The hex SHA-256 of the body, or `UNSIGNED-PAYLOAD`.
    pub payload_hash: &'a str,
}

/// The `Authorization` header of AWS signature version 4 for `req`, made
/// at `date` (`YYYYMMDDTHHMMSSZ`) for `service` in `region`.
pub fn authorization(
    creds: &Credentials,
    region: &str,
    service: &str,
    date: &str,
    req: &Request,
) -> String {
    let mut query: Vec<(String, String)> = req
        .query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    query.sort();
    let query: Vec<String> = query.into_iter().map(|(k, v)| format!("{k}={v}")).collect();
    let mut headers: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (n, v) in req.headers {
        let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
        headers.entry(n.to_ascii_lowercase()).or_default().push(v);
    }
    let canonical_headers: String = headers.iter().fold(String::new(), |mut s, (n, v)| {
        s.push_str(&format!("{n}:{}\n", v.join(",")));
        s
    });
    let signed_headers = headers.keys().cloned().collect::<Vec<_>>().join(";");
    let canonical = format!(
        "{}\n{}\n{}\n{canonical_headers}\n{signed_headers}\n{}",
        req.method,
        req.path,
        query.join("&"),
        req.payload_hash
    );
    let day = &date[..8];
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let mut key = hmac_sha256(
        format!("AWS4{}", creds.secret_key).as_bytes(),
        day.as_bytes(),
    );
    for part in [region, service, "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes());
    }
    let sig = hex(&hmac_sha256(&key, to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.access_key
    )
}

/// The section `[name]` (or `[profile name]`) of an INI file.
fn ini_section(text: &str, name: &str) -> BTreeMap<String, String> {
    let mut here = false;
    let mut found = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.starts_with(';') || line.is_empty() {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let s = s.trim();
            here = s.strip_prefix("profile ").map_or(s, str::trim) == name;
        } else if here && let Some((k, v)) = line.split_once('=') {
            found.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    found
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// The section `name` of the shared config file, with the credentials file
/// on top of it.
fn shared_section(name: &str) -> BTreeMap<String, String> {
    let read = |var: &str, rel: &str| {
        let file = env(var).or_else(|| Some(format!("{}/{rel}", env("HOME")?)));
        let text = file.and_then(|f| fs::read_to_string(f).ok());
        ini_section(&text.unwrap_or_default(), name)
    };
    let mut all = read("AWS_CONFIG_FILE", ".aws/config");
    all.extend(read("AWS_SHARED_CREDENTIALS_FILE", ".aws/credentials"));
    all
}

fn from_env() -> Option<Credentials> {
    Some(Credentials {
        access_key: env("AWS_ACCESS_KEY_ID")?,
        secret_key: env("AWS_SECRET_ACCESS_KEY")?,
        session_token: env("AWS_SESSION_TOKEN"),
    })
}

/// The keys in the `section` of a profile.
fn static_keys(section: &BTreeMap<String, String>) -> Option<Credentials> {
    let get = |k: &str| section.get(k).filter(|v| !v.is_empty()).cloned();
    Some(Credentials {
        access_key: get("aws_access_key_id")?,
        secret_key: get("aws_secret_access_key")?,
        session_token: get("aws_session_token"),
    })
}

/// Credentials from the shared files for the profile `section`: its keys,
/// or the role it assumes with the credentials of another profile.
fn from_profile(section: &BTreeMap<String, String>, region: &str) -> Option<Credentials> {
    let role = section.get("role_arn");
    let source = match (
        section.get("source_profile"),
        section.get("credential_source"),
    ) {
        _ if role.is_none() => return static_keys(section),
        (Some(p), _) => static_keys(&shared_section(p)),
        (None, Some(s)) => match s.as_str() {
            "Environment" => from_env(),
            "EcsContainer" => from_container(),
            "Ec2InstanceMetadata" => from_instance(),
            _ => None,
        },
        (None, None) => return static_keys(section),
    }?;
    let name = section.get("role_session_name");
    let mut query = vec![
        ("RoleArn", role?.clone()),
        (
            "RoleSessionName",
            name.cloned().unwrap_or_else(session_name),
        ),
    ];
    query.extend(
        section
            .get("external_id")
            .map(|id| ("ExternalId", id.clone())),
    );
    sts("AssumeRole", &query, region, Some(&source))
}

/// `host[:port]` as curl sends it, without the default port of `scheme`.
fn signed_host<'a>(scheme: &str, host: &'a str) -> &'a str {
    let port = match scheme {
        "http" => ":80",
        _ => ":443",
    };
    host.strip_suffix(port).unwrap_or(host)
}

fn session_name() -> String {
    format!("cranix-{}", std::process::id())
}

/// Credentials from the security token service of `region`.
fn sts(
    action: &str,
    query: &[(&str, String)],
    region: &str,
    signer: Option<&Credentials>,
) -> Option<Credentials> {
    let origin = env("AWS_ENDPOINT_URL_STS")
        .unwrap_or_else(|| format!("https://sts.{region}.amazonaws.com"));
    let origin = origin.trim_end_matches('/');
    let mut form = format!("Action={action}&Version=2011-06-15");
    for (k, v) in query {
        form.push_str(&format!("&{k}={}", uri_encode(v, true)));
    }
    let content_type = "application/x-www-form-urlencoded";
    let mut client = HttpClient::new()
        .no_redirects()
        .header("Content-Type", content_type);
    if let Some(creds) = signer {
        let date = now();
        let (scheme, host) = origin.split_once("://").unwrap_or(("https", origin));
        let host = signed_host(scheme, host);
        let mut headers = vec![
            ("content-type", content_type),
            ("host", host),
            ("x-amz-date", date.as_str()),
        ];
        if let Some(t) = &creds.session_token {
            headers.push(("x-amz-security-token", t));
        }
        let req = Request {
            method: "POST",
            path: "/",
            query: &[],
            headers: &headers,
            payload_hash: &sha256_hex(form.as_bytes()),
        };
        let auth = authorization(creds, region, "sts", &date, &req);
        for (n, v) in headers.iter().skip(2) {
            client = client.header(n, v);
        }
        client = client.header("Authorization", &auth);
    }
    let resp = client
        .form(form)
        .send("POST", &format!("{origin}/"), &[], None)
        .ok()
        .filter(|r| r.status == 200)?;
    let xml = String::from_utf8_lossy(&resp.body);
    Some(Credentials {
        access_key: xml_value(&xml, "AccessKeyId")?,
        secret_key: xml_value(&xml, "SecretAccessKey")?,
        session_token: xml_value(&xml, "SessionToken"),
    })
}

/// Credentials of the role that the web identity token in a file may take
/// on, as Kubernetes and CI services provide it.
fn from_web_identity(section: &BTreeMap<String, String>, region: &str) -> Option<Credentials> {
    let get = |var: &str, key: &str| env(var).or_else(|| section.get(key).cloned());
    let file = get("AWS_WEB_IDENTITY_TOKEN_FILE", "web_identity_token_file")?;
    let query = [
        ("RoleArn", get("AWS_ROLE_ARN", "role_arn")?),
        (
            "RoleSessionName",
            get("AWS_ROLE_SESSION_NAME", "role_session_name").unwrap_or_else(session_name),
        ),
        (
            "WebIdentityToken",
            fs::read_to_string(file).ok()?.trim().to_string(),
        ),
    ];
    sts("AssumeRoleWithWebIdentity", &query, region, None)
}

/// Credentials for the account and role of a single sign-on profile, with
/// the token that `aws sso login` stored.
fn from_sso(section: &BTreeMap<String, String>) -> Option<Credentials> {
    let session = section.get("sso_session");
    let shared = session.map(|s| shared_section(&format!("sso-session {s}")));
    let get = |k: &str| {
        let own = section.get(k);
        own.or_else(|| shared.as_ref()?.get(k)).map(String::as_str)
    };
    let account = get("sso_account_id")?;
    let role = get("sso_role_name")?;
    let region = get("sso_region")?;
    let name = match session {
        Some(s) => s,
        None => get("sso_start_url")?,
    };
    let name = Hash::digest(HashAlgo::Sha1, name.as_bytes()).to_base16();
    let file = format!("{}/.aws/sso/cache/{name}.json", env("HOME")?);
    let token: serde_json::Value = serde_json::from_slice(&fs::read(file).ok()?).ok()?;
    let origin = env("AWS_ENDPOINT_URL_SSO")
        .unwrap_or_else(|| format!("https://portal.sso.{region}.amazonaws.com"));
    let url = format!(
        "{}/federation/credentials?account_id={}&role_name={}",
        origin.trim_end_matches('/'),
        uri_encode(account, true),
        uri_encode(role, true)
    );
    let resp = HttpClient::new()
        .no_redirects()
        .header(
            "x-amz-sso_bearer_token",
            token.get("accessToken")?.as_str()?,
        )
        .get(&url)
        .ok()
        .filter(|r| r.status == 200)?;
    let v: serde_json::Value = serde_json::from_slice(&resp.body).ok()?;
    let get = |k: &str| Some(v.get("roleCredentials")?.get(k)?.as_str()?.to_string());
    Some(Credentials {
        access_key: get("accessKeyId")?,
        secret_key: get("secretAccessKey")?,
        session_token: get("sessionToken"),
    })
}

/// Credentials from the JSON that the container and instance metadata
/// endpoints return.
fn from_json(body: &[u8]) -> Option<Credentials> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
    Some(Credentials {
        access_key: s("AccessKeyId")?,
        secret_key: s("SecretAccessKey")?,
        session_token: s("Token"),
    })
}

fn has_container() -> bool {
    env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").is_some()
        || env("AWS_CONTAINER_CREDENTIALS_FULL_URI").is_some()
}

fn metadata_client() -> HttpClient {
    HttpClient::new()
        .no_redirects()
        .attempts(1)
        .timeout(Duration::from_secs(2))
}

/// Credentials of an ECS task or another container credentials provider.
fn from_container() -> Option<Credentials> {
    let url = match (
        env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
        env("AWS_CONTAINER_CREDENTIALS_FULL_URI"),
    ) {
        (Some(rel), _) => format!("http://169.254.170.2{rel}"),
        (None, Some(full)) => full,
        _ => return None,
    };
    let mut client = metadata_client();
    let token = env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")
        .and_then(|f| fs::read_to_string(f).ok())
        .or_else(|| env("AWS_CONTAINER_AUTHORIZATION_TOKEN"));
    if let Some(t) = token {
        client = client.header("Authorization", t.trim());
    }
    let resp = client.get(&url).ok().filter(|r| r.status == 200)?;
    from_json(&resp.body)
}

/// Credentials of the instance role, through IMDSv2.
fn from_instance() -> Option<Credentials> {
    if env("AWS_EC2_METADATA_DISABLED").is_some_and(|v| v.eq_ignore_ascii_case("true")) {
        return None;
    }
    let base =
        env("AWS_EC2_METADATA_SERVICE_ENDPOINT").unwrap_or_else(|| "http://169.254.169.254".into());
    let base = base.trim_end_matches('/');
    let client = metadata_client();
    let token = client
        .send(
            "PUT",
            &format!("{base}/latest/api/token"),
            &[("X-aws-ec2-metadata-token-ttl-seconds", "21600")],
            None,
        )
        .ok()
        .filter(|r| r.status == 200)?;
    let client = client.header(
        "X-aws-ec2-metadata-token",
        String::from_utf8_lossy(&token.body).trim(),
    );
    let roles = client
        .get(&format!(
            "{base}/latest/meta-data/iam/security-credentials/"
        ))
        .ok()
        .filter(|r| r.status == 200)?;
    let role = String::from_utf8_lossy(&roles.body)
        .lines()
        .next()?
        .trim()
        .to_string();
    let resp = client
        .get(&format!(
            "{base}/latest/meta-data/iam/security-credentials/{role}"
        ))
        .ok()
        .filter(|r| r.status == 200)?;
    from_json(&resp.body)
}

/// The first credentials found for `profile` (the `profile` parameter). A
/// token service without a region of its own is that of `region`.
pub fn find_credentials(profile: Option<&str>, region: &str) -> Option<Credentials> {
    let profile = profile
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .or_else(|| env("AWS_PROFILE"))
        .unwrap_or_else(|| "default".into());
    from_env().or_else(|| {
        let section = shared_section(&profile);
        let own = env("AWS_REGION").or_else(|| env("AWS_DEFAULT_REGION"));
        let region = own.unwrap_or_else(|| region.to_string());
        from_sso(&section)
            .or_else(|| from_profile(&section, &region))
            .or_else(|| from_web_identity(&section, &region))
            .or_else(|| match has_container() {
                true => from_container(),
                false => from_instance(),
            })
    })
}

/// A bucket, or a prefix in one.
pub struct S3 {
    bucket: String,
    prefix: String,
    region: String,
    /// `scheme://host[:port]`.
    origin: String,
    /// `host[:port]`, as signed.
    host: String,
    /// Whether the bucket is the first path segment instead of part of
    /// the host name.
    path_style: bool,
    profile: Option<String>,
    /// The path of the endpoint, encoded.
    base: String,
    /// The size from which files go up in parts, if they do.
    multipart_threshold: Option<u64>,
    part_size: u64,
    storage_class: Option<String>,
    /// The credentials, and when they were looked for.
    creds: Mutex<Option<(Instant, Option<Credentials>)>>,
}

impl std::fmt::Debug for S3 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "S3({}/{})", self.origin, self.bucket)
    }
}

/// Whether `b` can be part of a host name in a certificate: lower case and
/// without dots.
fn dns_bucket(b: &str) -> bool {
    (3..=63).contains(&b.len())
        && b.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && !b.starts_with('-')
        && !b.ends_with('-')
}

/// `n` bytes for messages.
fn show_size(n: u64) -> String {
    let mut n = n as f64 / 1024.0;
    let mut units = "KMGTPE".chars();
    let mut unit = units.next().unwrap();
    while n >= 1024.0 {
        let Some(u) = units.next() else { break };
        (n, unit) = (n / 1024.0, u);
    }
    format!("{n:.1} {unit}iB")
}

fn size_param(params: &BTreeMap<String, String>, name: &str, default: u64) -> Result<u64> {
    match params.get(name) {
        None => Ok(default),
        Some(v) => crate::settings::parse_int(name, v),
    }
}

impl S3 {
    /// Opens `s3://bucket[/prefix]` with the parameters of the cache URL.
    pub fn open(url: &str, params: &BTreeMap<String, String>) -> Result<S3> {
        let rest = url
            .strip_prefix("s3://")
            .ok_or_else(|| format!("'{}' is not an s3:// URL", redact_url(url)))?;
        let (bucket, prefix) = rest.split_once('/').unwrap_or((rest, ""));
        let ok = !bucket.is_empty()
            && bucket
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'));
        if !ok {
            return Err(format!("invalid S3 bucket name in '{}'", redact_url(url)));
        }
        let prefix = prefix.trim_matches('/');
        if !prefix.is_empty() {
            crate::registry::validate_rel(prefix)
                .map_err(|_| format!("invalid S3 key prefix in '{}'", redact_url(url)))?;
        }
        let region = params
            .get("region")
            .filter(|r| !r.is_empty())
            .cloned()
            .unwrap_or_else(|| "us-east-1".into());
        let scheme = params.get("scheme").map(String::as_str).unwrap_or("https");
        if !matches!(scheme, "http" | "https") {
            return Err(format!(
                "unsupported S3 scheme '{scheme}'; use 'http' or 'https'"
            ));
        }
        let endpoint = params.get("endpoint").filter(|e| !e.is_empty());
        let style = params
            .get("addressing-style")
            .map(String::as_str)
            .unwrap_or("auto");
        let path_style = match style {
            "path" => true,
            "virtual" if bucket.contains('.') => {
                return Err(format!(
                    "bucket name '{bucket}' contains a dot, which is incompatible with virtual-hosted-style addressing (causes TLS certificate errors); use 'addressing-style=path' or 'addressing-style=auto' instead"
                ));
            }
            "virtual" => false,
            "auto" => endpoint.is_some() || !dns_bucket(bucket),
            s => {
                return Err(format!(
                    "unknown S3 addressing style '{s}'; use 'auto', 'path' or 'virtual'"
                ));
            }
        };
        let default = format!("s3.{region}.amazonaws.com");
        let endpoint = endpoint.unwrap_or(&default).trim_end_matches('/');
        let (scheme, endpoint) = endpoint.split_once("://").unwrap_or((scheme, endpoint));
        let (base_host, base) = match endpoint.find('/') {
            Some(i) => endpoint.split_at(i),
            None => (endpoint, ""),
        };
        if base_host.is_empty() || endpoint.contains(['@', '?', '#']) {
            return Err(format!("invalid S3 endpoint '{}'", redact_url(endpoint)));
        }
        let base_host = base_host.to_string();
        let host = if path_style {
            base_host
        } else {
            format!("{bucket}.{base_host}")
        };
        let chunk = "multipart-chunk-size";
        let old = size_param(params, "buffer-size", MIN_PART)?;
        let part_size = size_param(params, chunk, old)?;
        for (wrong, bound, limit) in [
            (part_size < MIN_PART, "least", MIN_PART),
            (part_size > MAX_PART, "most", MAX_PART),
        ] {
            if wrong {
                return Err(format!(
                    "{chunk} must be at {bound} {}, got {}",
                    show_size(limit),
                    show_size(part_size)
                ));
            }
        }
        let threshold = size_param(params, "multipart-threshold", 100 << 20)?;
        let multipart = match params.get("multipart-upload") {
            Some(v) => crate::settings::parse_bool("multipart-upload", v)?,
            None => false,
        };
        if multipart && threshold < part_size {
            static WARNED: std::sync::Once = std::sync::Once::new();
            WARNED.call_once(|| {
                crate::note!(
                    "warning: multipart-threshold ({}) is less than {chunk} ({}), which may result in single-part multipart uploads",
                    show_size(threshold),
                    show_size(part_size)
                )
            });
        }
        Ok(S3 {
            bucket: bucket.to_string(),
            prefix: prefix.to_string(),
            region,
            origin: format!("{scheme}://{host}"),
            host: signed_host(scheme, &host).to_string(),
            path_style,
            base: base.to_string(),
            profile: params.get("profile").cloned(),
            multipart_threshold: multipart.then_some(threshold),
            part_size,
            storage_class: params
                .get("storage-class")
                .filter(|c| !c.is_empty())
                .cloned(),
            creds: Mutex::new(None),
        })
    }

    /// The credentials. Temporary ones are looked for again before the
    /// services that hand them out let them expire.
    fn credentials(&self) -> Option<Credentials> {
        let mut known = self.creds.lock().unwrap();
        if let Some((at, creds)) = known.as_ref() {
            let temporary = creds.as_ref().is_some_and(|c| c.session_token.is_some());
            if !temporary || at.elapsed() < Duration::from_secs(240) {
                return creds.clone();
            }
        }
        let creds = find_credentials(self.profile.as_deref(), &self.region);
        if creds.is_none() {
            // As Nix, which goes on without a signature too.
            crate::note!(
                "warning: AWS authentication failed for S3 request {}: no credentials were found",
                self.url(&self.path(""), &[])
            );
        }
        *known = Some((Instant::now(), creds.clone()));
        creds
    }

    /// The encoded path of `rel`.
    fn path(&self, rel: &str) -> String {
        let key = if self.prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{}/{rel}", self.prefix)
        };
        let key = uri_encode(&key, false);
        if self.path_style {
            format!("{}/{}/{key}", self.base, uri_encode(&self.bucket, true))
        } else {
            format!("{}/{key}", self.base)
        }
    }

    fn url(&self, path: &str, query: &[(&str, &str)]) -> String {
        let mut u = format!("{}{path}", self.origin);
        for (i, (k, v)) in query.iter().enumerate() {
            u.push(if i == 0 { '?' } else { '&' });
            u.push_str(&uri_encode(k, true));
            if !v.is_empty() || *k != "uploads" {
                u.push('=');
                u.push_str(&uri_encode(v, true));
            }
        }
        u
    }

    /// `http` with the signature headers of a `method` request for `path`.
    fn signed(
        &self,
        http: &HttpClient,
        method: &str,
        path: &str,
        query: &[(&str, &str)],
        payload_hash: &str,
        extra: &[(&str, &str)],
    ) -> HttpClient {
        let mut http = http.clone();
        for (n, v) in extra {
            http = http.header(n, v);
        }
        let Some(creds) = self.credentials() else {
            return http;
        };
        let owned = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let extra: Vec<_> = extra
            .iter()
            .copied()
            .filter(|(n, _)| n.starts_with("x-amz-"))
            .collect();
        let (extra, query) = (owned(&extra), owned(query));
        let (method, path) = (method.to_string(), path.to_string());
        let (region, host) = (self.region.clone(), self.host.clone());
        let payload_hash = payload_hash.to_string();
        http.signed_by(move || {
            let date = now();
            let mut own = vec![
                ("x-amz-content-sha256", payload_hash.as_str()),
                ("x-amz-date", date.as_str()),
            ];
            own.extend(
                creds
                    .session_token
                    .iter()
                    .map(|t| ("x-amz-security-token", t.as_str())),
            );
            let mut headers = vec![("host", host.as_str())];
            headers.extend(&own);
            headers.extend(extra.iter().map(|(n, v)| (n.as_str(), v.as_str())));
            let query: Vec<_> = query
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let request = Request {
                method: &method,
                path: &path,
                query: &query,
                headers: &headers,
                payload_hash: &payload_hash,
            };
            let auth = authorization(&creds, &region, "s3", &date, &request);
            own.push(("Authorization", &auth));
            own.iter()
                .map(|(n, v)| (n.to_string(), v.to_string()))
                .collect()
        })
    }

    fn error(&self, what: &str, url: &str, resp: &Response) -> String {
        let body = String::from_utf8_lossy(&resp.body);
        let code = xml_value(&body, "Code")
            .map(|c| format!(" ({c})"))
            .unwrap_or_default();
        format!(
            "{what} '{}': HTTP status {}{code}",
            redact_url(url),
            resp.status
        )
    }

    /// Reads `rel`; `None` when it does not exist. S3 answers 403 for a
    /// missing object when the caller may not list the bucket.
    pub fn get(&self, http: &HttpClient, rel: &str) -> Result<Option<Vec<u8>>> {
        let path = self.path(rel);
        let url = self.url(&path, &[]);
        let resp = self
            .signed(http, "GET", &path, &[], EMPTY_SHA256, &[])
            .get(&url)?;
        match resp.status {
            200 => resp.decoded(&url).map(Some),
            403 | 404 | 410 => Ok(None),
            _ => Err(self.error("downloading", &url, &resp)),
        }
    }

    pub fn open_file(&self, http: &HttpClient, rel: &str) -> Result<Box<dyn Read + Send>> {
        let path = self.path(rel);
        Ok(Box::new(
            self.signed(http, "GET", &path, &[], EMPTY_SHA256, &[])
                .open(&self.url(&path, &[]))?,
        ))
    }

    pub fn exists(&self, http: &HttpClient, rel: &str) -> Result<bool> {
        let path = self.path(rel);
        let url = self.url(&path, &[]);
        match self
            .signed(http, "HEAD", &path, &[], EMPTY_SHA256, &[])
            .head(&url)?
        {
            200 => Ok(true),
            403 | 404 | 410 => Ok(false),
            s => Err(format!("querying '{}': HTTP status {s}", redact_url(&url))),
        }
    }

    /// Sends one signed request with the file `body`.
    fn send(
        &self,
        http: &HttpClient,
        method: &str,
        rel_path: &str,
        query: &[(&str, &str)],
        headers: &[(&str, &str)],
        body: &Path,
    ) -> Result<(String, Response)> {
        let hash = sha256_file(body)?;
        let url = self.url(rel_path, query);
        let resp = self
            .signed(http, method, rel_path, query, &hash, headers)
            .send(method, &url, &[], Some(body))?;
        Ok((url, resp))
    }

    /// Stores the file at `src`, compressed with `encoding`, as `rel`.
    pub fn put(
        &self,
        http: &HttpClient,
        rel: &str,
        src: &Path,
        content_type: &str,
        encoding: Option<Compression>,
    ) -> Result<()> {
        let size = fs::metadata(src)
            .map_err(|e| format!("reading '{}': {e}", src.display()))?
            .len();
        let path = self.path(rel);
        let mut headers = vec![("Content-Type", content_type)];
        headers.extend(encoding.map(|e| ("Content-Encoding", e.name())));
        let class = self.storage_class.as_deref();
        headers.extend(class.map(|c| ("x-amz-storage-class", c)));
        if self.multipart_threshold.is_some_and(|t| size > t) {
            return self.put_multipart(http, &path, src, size, &headers);
        }
        if size > MAX_PART {
            return Err(format!(
                "file too large for S3 upload without multipart: {} would exceed maximum size of {}. Consider enabling multipart-upload.",
                show_size(size),
                show_size(MAX_PART)
            ));
        }
        let md5 = md5_file(src)?;
        headers.push(("Content-MD5", &md5));
        let (url, resp) = self.send(http, "PUT", &path, &[], &headers, src)?;
        match resp.status {
            200..=299 => Ok(()),
            _ => Err(self.error("uploading to", &url, &resp)),
        }
    }

    /// The size of the parts of a file of `size` bytes.
    fn part_size(&self, size: u64) -> Result<u64> {
        let least = size.div_ceil(MAX_PARTS);
        if least <= self.part_size {
            return Ok(self.part_size);
        }
        if least > MAX_PART {
            return Err(format!(
                "file too large for S3 multipart upload: {} would require chunk size of {} (max {}) to stay within {MAX_PARTS} part limit",
                show_size(size),
                show_size(least),
                show_size(MAX_PART)
            ));
        }
        crate::note!(
            "warning: adjusting S3 multipart chunk size from {} to {} to stay within {MAX_PARTS} part limit for {} file",
            show_size(self.part_size),
            show_size(least),
            show_size(size)
        );
        Ok(least)
    }

    fn put_multipart(
        &self,
        http: &HttpClient,
        path: &str,
        src: &Path,
        size: u64,
        headers: &[(&str, &str)],
    ) -> Result<()> {
        let part_size = self.part_size(size)?;
        let empty = TempFile::new("s3", b"")?;
        let (url, resp) = self.send(
            http,
            "POST",
            path,
            &[("uploads", "")],
            headers,
            empty.path(),
        )?;
        if resp.status != 200 {
            return Err(self.error("starting multipart upload to", &url, &resp));
        }
        let body = String::from_utf8_lossy(&resp.body).to_string();
        let id = xml_value(&body, "UploadId").ok_or_else(|| {
            format!(
                "starting multipart upload to '{}': no upload ID in the reply",
                redact_url(&url)
            )
        })?;
        let r = self.upload_parts(http, path, src, (size, part_size), &id);
        if r.is_err() {
            let _ = self.send(
                http,
                "DELETE",
                path,
                &[("uploadId", &id)],
                &[],
                empty.path(),
            );
        }
        r
    }

    fn upload_parts(
        &self,
        http: &HttpClient,
        path: &str,
        src: &Path,
        (size, part_size): (u64, u64),
        id: &str,
    ) -> Result<()> {
        let mut f = fs::File::open(src).map_err(|e| format!("reading '{}': {e}", src.display()))?;
        let mut etags = Vec::new();
        let mut left = size;
        while left > 0 {
            let n = left.min(part_size);
            let mut buf = Vec::with_capacity(n as usize);
            (&mut f)
                .take(n)
                .read_to_end(&mut buf)
                .map_err(|e| format!("reading '{}': {e}", src.display()))?;
            left -= n;
            let part = TempFile::new("s3", &buf)?;
            let number = (etags.len() + 1).to_string();
            let (url, resp) = self.send(
                http,
                "PUT",
                path,
                &[("partNumber", &number), ("uploadId", id)],
                &[],
                part.path(),
            )?;
            let etag = resp.header("etag").map(str::to_string);
            match (resp.status, etag) {
                (200, Some(e)) => etags.push(e),
                _ => return Err(self.error("uploading part to", &url, &resp)),
            }
        }
        let mut xml = String::from("<CompleteMultipartUpload>");
        for (i, e) in etags.iter().enumerate() {
            xml.push_str(&format!(
                "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
                i + 1,
                xml_escape(e)
            ));
        }
        xml.push_str("</CompleteMultipartUpload>");
        let done = TempFile::new("s3", xml.as_bytes())?;
        let (url, resp) = self.send(
            http,
            "POST",
            path,
            &[("uploadId", id)],
            &[("Content-Type", "application/xml")],
            done.path(),
        )?;
        // S3 may answer 200 and report a failure in the body.
        if resp.status != 200 || String::from_utf8_lossy(&resp.body).contains("<Error>") {
            return Err(self.error("completing multipart upload to", &url, &resp));
        }
        Ok(())
    }
}

/// The text of the first `<tag>` element in `xml`.
fn xml_value(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    Some(
        xml[start..end]
            .replace("&quot;", "\"")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).map_err(|e| format!("reading '{}': {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("reading '{}': {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// The `Content-MD5` header for the file at `path`.
fn md5_file(path: &Path) -> Result<String> {
    let err = |e| format!("reading '{}': {e}", path.display());
    let mut sink = HashSink::new(HashAlgo::Md5);
    let mut file = fs::File::open(path).map_err(err)?;
    std::io::copy(&mut file, &mut sink).map_err(err)?;
    Ok(sink.finish().0.to_base64())
}

/// The time as AWS signatures have it.
fn now() -> String {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    amz_date(since.map_or(0, |d| d.as_secs()))
}

/// The HTTP URL of the object `s3://BUCKET/KEY?…`, and curl's options to
/// download it, signed where there are credentials.
pub fn resolve(url: &str) -> Result<(String, String)> {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let params: BTreeMap<String, String> = query
        .split('&')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect();
    let bucket = base["s3://".len()..].split('/').next().unwrap_or_default();
    let root = format!("s3://{bucket}");
    let key = percent_decode(base[root.len()..].trim_start_matches('/'));
    if key.is_empty() {
        return Err(format!("S3 URL '{}' names no object", redact_url(url)));
    }
    let s3 = S3::open(&root, &params)?;
    let version = params.get("versionId");
    let query: Vec<(&str, &str)> = version
        .map(|v| ("versionId", v.as_str()))
        .into_iter()
        .collect();
    let path = s3.path(&key);
    let client = s3.signed(&HttpClient::new(), "GET", &path, &query, EMPTY_SHA256, &[]);
    Ok((s3.url(&path, &query), client.config()))
}

/// `s` with its `%XX` sequences decoded.
pub(crate) fn percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let mut rest = s.as_bytes();
    while let Some((&b, tail)) = rest.split_first() {
        let hex = |b: u8| (b as char).to_digit(16);
        rest = match tail {
            [a, c, tail @ ..] if b == b'%' && hex(*a).is_some() && hex(*c).is_some() => {
                out.push((hex(*a).unwrap() * 16 + hex(*c).unwrap()) as u8);
                tail
            }
            _ => {
                out.push(b);
                tail
            }
        };
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds(a: &str, s: &str) -> Credentials {
        Credentials {
            access_key: a.into(),
            secret_key: s.into(),
            session_token: None,
        }
    }

    /// From the AWS Signature Version 4 test suite.
    #[test]
    fn sigv4_test_suite() {
        let c = creds("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        let date = "20150830T123600Z";
        let headers = [("Host", "example.amazonaws.com"), ("X-Amz-Date", date)];
        let auth = |path, query: &[(&str, &str)]| {
            authorization(
                &c,
                "us-east-1",
                "service",
                date,
                &Request {
                    method: "GET",
                    path,
                    query,
                    headers: &headers,
                    payload_hash: EMPTY_SHA256,
                },
            )
        };
        // get-vanilla
        assert_eq!(
            auth("/", &[]),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        // get-vanilla-query-order-key-case
        assert!(
            auth("/", &[("Param2", "value2"), ("Param1", "value1")]).ends_with(
                "Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
            )
        );
    }

    /// The examples of the S3 documentation on signing with the
    /// `Authorization` header.
    #[test]
    fn sigv4_s3_examples() {
        let c = creds(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let date = "20130524T000000Z";
        let host = "examplebucket.s3.amazonaws.com";
        // GET Object
        let headers = [
            ("host", host),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", date),
        ];
        let a = authorization(
            &c,
            "us-east-1",
            "s3",
            date,
            &Request {
                method: "GET",
                path: "/test.txt",
                query: &[],
                headers: &headers,
                payload_hash: EMPTY_SHA256,
            },
        );
        assert_eq!(
            a,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
        // PUT Object
        let body = sha256_hex(b"Welcome to Amazon S3.");
        assert_eq!(
            body,
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        let headers = [
            ("date", "Fri, 24 May 2013 00:00:00 GMT"),
            ("host", host),
            ("x-amz-content-sha256", &body),
            ("x-amz-date", date),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
        ];
        let path = uri_encode("/test$file.text", false);
        let a = authorization(
            &c,
            "us-east-1",
            "s3",
            date,
            &Request {
                method: "PUT",
                path: &path,
                query: &[],
                headers: &headers,
                payload_hash: &body,
            },
        );
        assert!(
            a.ends_with(
                "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            ),
            "{a}"
        );
        // GET Bucket lifecycle
        let headers = [
            ("host", host),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", date),
        ];
        let a = authorization(
            &c,
            "us-east-1",
            "s3",
            date,
            &Request {
                method: "GET",
                path: "/",
                query: &[("lifecycle", "")],
                headers: &headers,
                payload_hash: EMPTY_SHA256,
            },
        );
        assert!(
            a.ends_with(
                "Signature=fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"
            ),
            "{a}"
        );
    }

    #[test]
    fn hmac_rfc4231() {
        assert_eq!(
            hex(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn dates() {
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(1369353600), "20130524T000000Z");
        assert_eq!(amz_date(1440938160), "20150830T123600Z");
        assert_eq!(amz_date(951782400), "20000229T000000Z");
    }

    #[test]
    fn default_ports_are_not_signed() {
        for (scheme, host, want) in [
            ("http", "h:80", "h"),
            ("https", "h:443", "h"),
            ("http", "h:443", "h:443"),
            ("https", "h:8443", "h:8443"),
        ] {
            assert_eq!(signed_host(scheme, host), want);
        }
    }

    #[test]
    fn addressing() {
        let p = |q: &[(&str, &str)]| {
            q.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        let s = S3::open("s3://my-cache", &p(&[("region", "eu-west-1")])).unwrap();
        assert_eq!(
            s.url(&s.path("nar/x.nar.xz"), &[]),
            "https://my-cache.s3.eu-west-1.amazonaws.com/nar/x.nar.xz"
        );
        let s = S3::open("s3://my.cache/pre", &p(&[])).unwrap();
        assert_eq!(
            s.url(&s.path("a:b"), &[]),
            "https://s3.us-east-1.amazonaws.com/my.cache/pre/a%3Ab"
        );
        let s = S3::open(
            "s3://c",
            &p(&[("endpoint", "localhost:9000"), ("scheme", "http")]),
        )
        .unwrap();
        assert_eq!(
            s.url(&s.path("x"), &[("uploads", "")]),
            "http://localhost:9000/c/x?uploads"
        );
        assert_eq!(s.host, "localhost:9000");
        let s = S3::open(
            "s3://cache",
            &p(&[
                ("endpoint", "https://minio.example:9000"),
                ("addressing-style", "virtual"),
            ]),
        )
        .unwrap();
        assert_eq!(
            s.url(&s.path("x"), &[("partNumber", "1"), ("uploadId", "a/b")]),
            "https://cache.minio.example:9000/x?partNumber=1&uploadId=a%2Fb"
        );
        for bad in ["s3://", "s3://a b", "s3://b/../x"] {
            assert!(S3::open(bad, &p(&[])).is_err(), "{bad}");
        }
        assert!(S3::open("s3://b", &p(&[("scheme", "ftp")])).is_err());
        assert!(S3::open("s3://b", &p(&[("endpoint", "user:pw@host")])).is_err());
    }

    #[test]
    fn profiles() {
        let ini = "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key=s1\n\n[profile ci]\n# x\naws_access_key_id=AKIDCI\naws_secret_access_key = s2\naws_session_token = t\n";
        let d = static_keys(&ini_section(ini, "default")).unwrap();
        assert_eq!(
            (
                d.access_key.as_str(),
                d.secret_key.as_str(),
                d.session_token
            ),
            ("AKIAIOSFODNN7EXAMPLE", "s1", None)
        );
        let ci = static_keys(&ini_section(ini, "ci")).unwrap();
        assert_eq!(ci.session_token.as_deref(), Some("t"));
        assert!(ini_section(ini, "other").is_empty());
        assert!(!format!("{ci:?}").contains("s2"));
        assert_eq!(
            xml_value("<a><UploadId>x&amp;y</UploadId></a>", "UploadId").as_deref(),
            Some("x&y")
        );
    }
}
