use crate::{Cli, cwd, new_eval, render_error};

/// `nix-instantiate --parse`: prints the expressions as they were parsed.
pub fn cmd_parse(cli: &Cli, args: &[String]) -> Result<(), String> {
    let exprs = args.iter().any(|a| a == "-E" || a == "--expr");
    let mut files = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-A" | "--attr" | "--add-root" | "-j" | "--eval-store" => {
                it.next()
                    .ok_or_else(|| format!("'{a}' requires an argument"))?;
            }
            "-" => files.insert(0, "-"),
            f if f.starts_with('-') && !exprs => {}
            f if f.starts_with("--") || f == "-E" => {}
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
        f if f.starts_with('/') => ev.show_parsed_file(f),
        f => ev.show_parsed_file(&format!("{}/{f}", cwd())),
    };
    for f in files {
        println!("{}", parse(f).map_err(|e| render_error(&ev, cli, &e))?);
    }
    Ok(())
}
