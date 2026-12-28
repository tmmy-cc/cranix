//! Copying text with some of its characters escaped.

/// Bytes looked at together; the compiler turns the test into vector code.
const STEP: usize = 32;

/// Appends `s` to `out`. `escape` appends what stands for each byte that
/// `special` accepts, which have to be ASCII; the text between them is copied.
pub fn push_escaped(
    out: &mut String,
    s: &str,
    special: impl Fn(u8) -> bool,
    mut escape: impl FnMut(u8, &mut String),
) {
    let b = s.as_bytes();
    let (mut done, mut at) = (0, 0);
    while at < b.len() {
        let end = b.len().min(at + STEP);
        if b[at..end].iter().fold(false, |any, c| any | special(*c)) {
            for (i, c) in b[at..end].iter().enumerate() {
                if special(*c) {
                    out.push_str(&s[done..at + i]);
                    escape(*c, out);
                    done = at + i + 1;
                }
            }
        }
        at = end;
    }
    out.push_str(&s[done..]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn special_bytes_are_replaced_wherever_they_are() {
        for n in 0..70 {
            let s = format!("{}\n{}\n", "é".repeat(n), "x".repeat(70 - n));
            let mut out = String::from(">");
            push_escaped(&mut out, &s, |c| c == b'\n', |_, out| out.push_str("\\n"));
            assert_eq!(out, format!(">{}", s.replace('\n', "\\n")));
        }
        let mut out = String::new();
        push_escaped(&mut out, "", |_| true, |_, _| unreachable!());
        assert!(out.is_empty());
    }
}
