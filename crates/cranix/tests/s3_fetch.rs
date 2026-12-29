//! Downloads of `s3://` URLs by `builtins.fetchurl` and
//! `builtin:fetchurl`, with credentials from each kind of source. Only the
//! example keys of the AWS documentation are used.

#[path = "../../cranix-store/tests/s3_server/mod.rs"]
mod s3_server;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use s3_server::{ACCESS_KEY, S3Server, SECRET_KEY};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("cranix-s3-fetch-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = Command::new("chmod")
            .args(["-R", "u+w"])
            .arg(&self.0)
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs cranix with nothing but `vars` in the environment for S3.
fn cranix(dir: &Dir, vars: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cranix"));
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", &dir.0)
        .env("CRANIX_STORE", dir.0.join("store"))
        .env("NIX_CONF_DIR", &dir.0)
        .env(
            "NIX_CONFIG",
            "substituters =\nfiletransfer-retry-attempts = 1",
        )
        .env("AWS_EC2_METADATA_DISABLED", "true")
        .envs(vars.iter().copied())
        // Where a measurement of the coverage keeps its counters.
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|v| ("LLVM_PROFILE_FILE", v)))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

#[test]
fn credentials_come_from_every_source() {
    let dir = Dir::new("sources");
    let server = S3Server::start("b");
    let mut state = server.state.lock().unwrap();
    state
        .objects
        .insert("k/file one".into(), b"content".to_vec());
    drop(state);
    let origin = format!("http://{}", server.addr);
    let url = format!("s3://b/k/file%20one?endpoint={origin}");
    let expr =
        format!("builtins.readFile (builtins.fetchurl {{ url = \"{url}\"; name = \"f\"; }})");
    let write = |rel: &str, text: String| {
        let file = dir.0.join(rel);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, text).unwrap();
        file.display().to_string()
    };
    let token = write("token", "example-token\n".into());
    // The SHA-1 of `corp`.
    write(
        ".aws/sso/cache/ee0bfd2552fbd840c02cc48b6e823320543c450f.json",
        r#"{"accessToken":"example-token"}"#.into(),
    );
    let sso = write(
        "sso",
        "[profile s]\nsso_session = corp\nsso_account_id = 1\nsso_role_name = r\n\
         [sso-session corp]\nsso_region = r\nsso_start_url = https://sso.example\n"
            .into(),
    );
    let keys = write(
        "keys",
        format!("[p]\naws_access_key_id = {ACCESS_KEY}\naws_secret_access_key = {SECRET_KEY}\n"),
    );
    let container = format!("{origin}/container");
    let role = write(
        "role",
        "[profile a]\nrole_arn = arn:aws:iam::1:role/r\nexternal_id = e/1\nsource_profile = p\n\
         [profile c]\nrole_arn = arn:aws:iam::1:role/r\nexternal_id = e/1\n\
         credential_source = EcsContainer\n\
         [profile i]\nrole_arn = arn:aws:iam::1:role/r\nexternal_id = e/1\n\
         credential_source = Ec2InstanceMetadata\n"
            .into(),
    );
    let assumed = |profile| [("AWS_CONFIG_FILE", role.as_str()), ("AWS_PROFILE", profile)];
    let instance = [
        ("AWS_EC2_METADATA_DISABLED", "false"),
        ("AWS_EC2_METADATA_SERVICE_ENDPOINT", &origin),
    ];
    let sts = [("AWS_ENDPOINT_URL_STS", origin.as_str())];
    let in_container = [
        ("AWS_CONTAINER_CREDENTIALS_FULL_URI", container.as_str()),
        ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "example-token"),
    ];
    let of_profile = [("AWS_SHARED_CREDENTIALS_FILE", keys.as_str())];
    let sources: [&[(&str, &str)]; 9] = [
        &[
            ("AWS_ACCESS_KEY_ID", ACCESS_KEY),
            ("AWS_SECRET_ACCESS_KEY", SECRET_KEY),
        ],
        &[("AWS_SHARED_CREDENTIALS_FILE", &keys), ("AWS_PROFILE", "p")],
        &[
            ("AWS_CONFIG_FILE", &sso),
            ("AWS_PROFILE", "s"),
            ("AWS_ENDPOINT_URL_SSO", &origin),
        ],
        &[
            ("AWS_WEB_IDENTITY_TOKEN_FILE", &token),
            ("AWS_ROLE_ARN", "arn:aws:iam::1:role/r"),
            ("AWS_ENDPOINT_URL_STS", &origin),
        ],
        &[
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", &container),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", &token),
        ],
        &instance,
        &[&assumed("a")[..], &sts, &of_profile].concat(),
        &[&assumed("c")[..], &sts, &in_container].concat(),
        &[&assumed("i")[..], &sts, &instance].concat(),
    ];
    for (i, vars) in sources.into_iter().enumerate() {
        // Each source starts without what the last one downloaded.
        let state = dir.0.join(i.to_string()).display().to_string();
        let fresh = [("NIX_CACHE_HOME", state.as_str()), ("CRANIX_STORE", &state)];
        let vars = [vars, &fresh].concat();
        let o = cranix(&dir, &vars, &["eval", "--impure", "--raw", "--expr", &expr]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(
            String::from_utf8_lossy(&o.stdout).trim_end(),
            "content",
            "{vars:?}: {err}"
        );
        assert!(server.log().last().unwrap().ends_with(" 200"));
    }
    let o = cranix(&dir, &[], &["eval", "--impure", "--expr", &expr]);
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("AWS authentication failed"), "{err}");
    assert!(server.log().last().unwrap().ends_with(" 403"), "{o:?}");

    // The builder downloads such URLs too, here one version of the object.
    let drv = format!(
        "derivation {{ name = \"f\"; system = \"builtin\"; builder = \"builtin:fetchurl\"; \
         url = \"{url}&versionId=v1\"; outputHashAlgo = \"sha256\"; outputHashMode = \"flat\"; \
         outputHash = builtins.hashString \"sha256\" \"content\"; }}"
    );
    let args = [
        "build",
        "--impure",
        "--no-link",
        "--print-out-paths",
        "--expr",
        &drv,
    ];
    let store = dir.0.join("store2").display().to_string();
    let vars = [sources[0], &[("CRANIX_STORE", store.as_str())]].concat();
    let o = cranix(&dir, &vars, &args);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(server.log().last().unwrap().contains("?versionId=v1 200"));
}
