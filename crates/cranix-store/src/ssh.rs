//! What every run of `ssh` shares.

/// The options that `NIX_SSHOPTS` gives.
pub fn options() -> crate::Result<Vec<String>> {
    let Ok(opts) = std::env::var("NIX_SSHOPTS") else {
        return Ok(Vec::new());
    };
    shell_split(&opts).map_err(|e| format!("splitting NIX_SSHOPTS '{opts}': {e}"))
}

/// Splits `s` at blanks as a shell does, with its quotes and backslashes but
/// without any expansion.
fn shell_split(s: &str) -> std::result::Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => words.extend(word.take()),
            '\\' => {
                if let Some(c) = chars.next() {
                    word.get_or_insert_default().push(c);
                }
            }
            '\'' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next().ok_or("unterminated single quote")? {
                        '\'' => break,
                        c => word.push(c),
                    }
                }
            }
            '"' => {
                let word = word.get_or_insert_default();
                loop {
                    match chars.next().ok_or("unterminated double quote")? {
                        '"' => break,
                        '\\' => match chars.next().ok_or("unterminated double quote")? {
                            c @ ('$' | '`' | '"' | '\\') => word.push(c),
                            c => word.extend(['\\', c]),
                        },
                        c => word.push(c),
                    }
                }
            }
            c => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    Ok(words)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_options_are_split_as_by_a_shell() {
        let split = |s| shell_split(s).map(|w| w.join("|"));
        assert_eq!(split("").unwrap(), "");
        assert_eq!(split("  -p 22\t-v ").unwrap(), "-p|22|-v");
        assert_eq!(
            split(r#"-o 'a "b' c"d e"'f' x\ y"#).unwrap(),
            "-o|a \"b|cd ef|x y"
        );
        assert_eq!(split(r#""a\"b\$c\d" '' ''"#).unwrap(), "a\"b$c\\d||");
        assert_eq!(split("\"x").unwrap_err(), "unterminated double quote");
        assert_eq!(split("'x").unwrap_err(), "unterminated single quote");
    }
}
