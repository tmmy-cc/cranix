//! `external-builders`: helper programs that build derivations for systems
//! this machine cannot run itself, such as a virtual machine.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value, json};

type Result<T> = std::result::Result<T, String>;

/// One entry of the setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalBuilder {
    pub systems: BTreeSet<String>,
    pub program: String,
    pub args: Vec<String>,
}

/// Parses the JSON value of `external-builders`.
pub fn parse(value: &str) -> Result<Vec<ExternalBuilder>> {
    let fail = |e: String| format!("parsing setting 'external-builders': {e}");
    let v: Value = serde_json::from_str(value).map_err(|e| fail(e.to_string()))?;
    list(&v)
        .and_then(|l| l.iter().map(entry).collect())
        .map_err(fail)
}

fn list(v: &Value) -> Result<&Vec<Value>> {
    v.as_array()
        .ok_or_else(|| format!("expected an array, not {v}"))
}

fn string(v: &Value) -> Result<String> {
    v.as_str()
        .map(String::from)
        .ok_or_else(|| format!("expected a string, not {v}"))
}

fn entry(v: &Value) -> Result<ExternalBuilder> {
    let key = |k: &str| {
        v.get(k)
            .ok_or_else(|| format!("expected an object with the key '{k}', not {v}"))
    };
    Ok(ExternalBuilder {
        systems: list(key("systems")?)?
            .iter()
            .map(string)
            .collect::<Result<_>>()?,
        program: string(key("program")?)?,
        args: list(key("args")?)?
            .iter()
            .map(string)
            .collect::<Result<_>>()?,
    })
}

/// The value as `config show` prints it.
pub fn show(builders: &[ExternalBuilder]) -> String {
    builders
        .iter()
        .map(|b| json!({ "args": b.args, "program": b.program, "systems": b.systems }))
        .collect::<Value>()
        .to_string()
}

/// What the program is told about a build.
pub(crate) struct Build<'a> {
    pub builder: &'a str,
    pub args: &'a [String],
    pub env: &'a BTreeMap<String, String>,
    pub top_tmp_dir: &'a str,
    pub tmp_dir: &'a str,
    pub tmp_dir_in_sandbox: &'a str,
    pub store_dir: &'a str,
    pub real_store_dir: &'a str,
    pub system: &'a str,
    pub input_paths: Vec<String>,
    pub outputs: Map<String, Value>,
}

impl Build<'_> {
    /// The JSON document whose path the program gets as its last argument.
    pub fn to_json(&self) -> String {
        json!({
            "version": 1,
            "builder": self.builder,
            "args": self.args,
            "env": self.env,
            "topTmpDir": self.top_tmp_dir,
            "tmpDir": self.tmp_dir,
            "tmpDirInSandbox": self.tmp_dir_in_sandbox,
            "storeDir": self.store_dir,
            "realStoreDir": self.real_store_dir,
            "system": self.system,
            "inputPaths": self.input_paths,
            "outputs": self.outputs,
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_prints_the_setting() {
        assert_eq!(show(&parse("[]").unwrap()), "[]");
        let v = r#"[{"systems":["b","a"],"program":"/x","args":["q"],"other":1}]"#;
        assert_eq!(
            show(&parse(v).unwrap()),
            r#"[{"args":["q"],"program":"/x","systems":["a","b"]}]"#
        );
        for bad in [
            "",
            "nope",
            "{}",
            r#"[{"systems":["a"],"program":"/x"}]"#,
            r#"[{"program":"/x","args":[]}]"#,
            r#"[{"systems":"a","program":"/x","args":[]}]"#,
            r#"[{"systems":["a"],"program":1,"args":[]}]"#,
        ] {
            let e = parse(bad).unwrap_err();
            assert!(
                e.starts_with("parsing setting 'external-builders': "),
                "{e}"
            );
        }
    }

    #[test]
    fn a_listed_system_is_buildable_but_not_native() {
        let mut o = crate::build::BuildOptions {
            system: "aarch64-darwin".into(),
            ..Default::default()
        };
        assert!(!o.can_build_platform("riscv64-linux"));
        o.external_builders =
            parse(r#"[{"systems":["riscv64-linux"],"program":"/x","args":[]}]"#).unwrap();
        assert!(o.can_build_platform("riscv64-linux"));
        assert!(!o.runs_platform("riscv64-linux"));
        assert!(o.runs_platform("aarch64-darwin"));
    }
}
