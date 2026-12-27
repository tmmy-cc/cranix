use crate::{Cli, cwd, new_eval, render_error};

/// Flags of `nix-instantiate` that change nothing about parsing.
const NO_EFFECT: &[&str] = &[
    "--parse",
    "--parse-only",
    "--",
    "--debug",
    "-E",
    "--expr",
    "--strict",
    "--json",
    "--xml",
    "--raw",
    "--no-location",
    "--indirect",
    "--dry-run",
    "--readonly-mode",
    "--read-write-mode",
    "--impure",
    "--repair",
    "--no-gc-warning",
    "--no-build-output",
];

/// `-v`, `-k`, `-K` and `-Q`, also as one word.
fn is_short_flags(arg: &str) -> bool {
    let flags = arg.strip_prefix('-').unwrap_or_default();
    !flags.is_empty() && flags.chars().all(|c| "vkKQ".contains(c))
}

/// `-j4`.
fn is_jobs(arg: &str) -> bool {
    arg.strip_prefix("-j")
        .is_some_and(|n| n.parse::<u32>().is_ok())
}

/// `nix-instantiate --parse`: prints the expressions as they were parsed.
pub fn cmd_parse(cli: &Cli, args: &[String]) -> Result<(), String> {
    let exprs = args.iter().any(|a| a == "-E" || a == "--expr");
    let mut files = Vec::new();
    let mut it = args.iter();
    let mut names_only = false;
    while let Some(a) = it.next() {
        names_only |= a == "--";
        match a.as_str() {
            f if names_only && f != "--" && f.starts_with('-') => {
                return Err(format!("unexpected argument '{f}'"));
            }
            "-A" | "--attr" | "--add-root" | "-j" | "--eval-store" => {
                it.next()
                    .ok_or_else(|| format!("'{a}' requires an argument"))?;
            }
            // Standard input comes first, and once.
            "-" if files.first() == Some(&"-") => {}
            "-" => files.insert(0, "-"),
            f if NO_EFFECT.contains(&f) || is_short_flags(f) || is_jobs(f) => {}
            f if f.starts_with('-') => {
                return Err(format!(
                    "unrecognised flag '{f}'\nTry 'nix-instantiate --help' for more information."
                ));
            }
            f => files.push(f),
        }
    }
    if files.is_empty() && !exprs {
        files.push("./default.nix");
    }
    let ev = new_eval(cli)?;
    let parse = |f: &str| match f {
        "-" => {
            let text = std::io::read_to_string(std::io::stdin())
                .or_else(|e| cranix_eval::eval::err(format!("reading stdin: {e}")))?;
            ev.show_parsed(&text, "«stdin»", &cwd())
        }
        e if exprs => ev.show_parsed(e, "«string»", &cwd()),
        f if f.starts_with('<') && f.ends_with('>') => {
            let found = ev.force(&ev.eval_string(f, &cwd())?)?;
            let path = ev.coerce_to_path(&found, &mut Default::default())?;
            ev.show_parsed_file(&path)
        }
        f if f.starts_with('/') => ev.show_parsed_file(f),
        f => ev.show_parsed_file(&format!("{}/{f}", cwd())),
    };
    for f in files {
        println!("{}", parse(f).map_err(|e| render_error(&ev, cli, &e))?);
    }
    Ok(())
}
