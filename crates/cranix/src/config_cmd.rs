//! `config show`: the settings in effect.

use cranix_store::settings::{Kind, Settings};
use serde_json::{Map, Value, json};

use crate::{Cli, JsonPretty};

const USAGE: &str = "usage: cranix config show [--json] [--show-secrets] [NAME]";

/// `config show [--json] [--show-secrets] [NAME]`: the settings in effect,
/// as `name = value` lines or as Nix's JSON. Secrets in substituter URLs
/// and access tokens are hidden unless `--show-secrets` is given.
pub fn run(cli: &Cli, args: &[String], pretty: &JsonPretty) -> Result<(), String> {
    if args.first().is_some_and(|a| a == "check") {
        return match args.get(1).filter(|a| !crate::installable::is_verbosity(a)) {
            Some(a) => Err(format!("unexpected argument '{a}'")),
            None => crate::check_cmd::cmd_config_check(cli),
        };
    }
    let (mut json, mut secrets) = (false, false);
    let mut rest = Vec::new();
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            "--show-secrets" => secrets = true,
            // Showing settings never uses the network.
            "--no-net" => {}
            a => rest.push(a),
        }
    }
    let value = |n: &str| match secrets {
        // The commands that take installables are pure unless told otherwise.
        _ if n == "pure-eval" && !cli.settings.pure_eval_given => Some("true".into()),
        true => cli.settings.get(n),
        false => cli.settings.get_shown(n),
    };
    match rest[..] {
        ["show"] if json => crate::print_json(pretty, &all(value)),
        ["show"] => {
            for n in Settings::names() {
                println!("{n} = {}", value(n).unwrap_or_default());
            }
        }
        ["show", name] => {
            let v = value(name).ok_or_else(|| format!("error: could not find setting '{name}'"))?;
            println!("{v}");
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

/// Every setting with what Nix tells about it. The settings of cranix have
/// no description.
fn all(value: impl Fn(&str) -> Option<String>) -> Value {
    let known: Map<String, Value> =
        serde_json::from_str(include_str!("settings.json")).expect("settings.json is valid");
    let default = Settings::default();
    let mut out = Map::new();
    for name in Settings::names() {
        let info = known.get(name);
        let kind = info.and_then(|i| i["type"].as_str()).unwrap_or_else(|| {
            let first = default.get(name).unwrap_or_default();
            match Settings::kind(name) {
                Some(Kind::Bool) => "bool",
                Some(Kind::List) => "list",
                _ if first.parse::<u64>().is_ok() => "int",
                _ => "string",
            }
        });
        let field = |key: &str, other: Value| info.map_or(other, |i| i[key].clone());
        let entry = json!({
            "aliases": field("aliases", json!([])),
            "defaultValue": typed(kind, name, &default.get(name).unwrap_or_default()),
            "description": field("description", json!("")),
            "documentDefault": field("documentDefault", json!(true)),
            "experimentalFeature": field("experimentalFeature", Value::Null),
            "value": typed(kind, name, &value(name).unwrap_or_default()),
        });
        out.insert(name.to_string(), entry);
    }
    Value::Object(out)
}

/// `text`, the value of `name` in `nix.conf`, as JSON.
fn typed(kind: &str, name: &str, text: &str) -> Value {
    let words = || text.split_whitespace();
    match kind {
        "bool" => match text {
            "true" => json!(true),
            "false" => json!(false),
            t => json!(t),
        },
        "int" => text.parse::<u64>().map_or(json!(text), |n| json!(n)),
        "optional" if text.is_empty() => Value::Null,
        "list" if name == "external-builders" => serde_json::from_str(text).unwrap_or(json!([])),
        "list" => json!(words().collect::<Vec<_>>()),
        "map" if name == "sandbox-paths" => words()
            .map(|w| {
                let (w, optional) = w.strip_suffix('?').map_or((w, false), |w| (w, true));
                let (target, source) = w.split_once('=').unwrap_or((w, w));
                let entry = json!({ "source": source, "optional": optional });
                (target.to_string(), entry)
            })
            .collect::<Map<_, _>>()
            .into(),
        "map" => words()
            .filter_map(|w| w.split_once('='))
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect::<Map<_, _>>()
            .into(),
        _ => json!(text),
    }
}
