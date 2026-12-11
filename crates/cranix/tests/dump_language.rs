//! `__dump-language` prints the language documentation of Nix 2.35.6.

use std::process::Command;

#[test]
fn documents_builtins_and_constants() {
    let o = Command::new(env!("CARGO_BIN_EXE_cranix"))
        .arg("__dump-language")
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let m = v.as_object().unwrap();
    assert_eq!(m.len(), 116);
    assert_eq!(m["map"]["args"], serde_json::json!(["f", "list"]));
    assert!(
        m["map"]["doc"]
            .as_str()
            .unwrap()
            .starts_with("Apply the function *f*")
    );
    assert_eq!(m["null"]["type"], "null");
    assert!(m["nixVersion"]["doc"].is_string());
}
