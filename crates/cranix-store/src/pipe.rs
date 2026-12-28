//! Handing a NAR from what writes it to what reads it, a piece at a time.

use std::io::{self, BufWriter, Read, Write};

use crate::Result;

/// Gives `read` what `write` writes. The two run at the same time, and what
/// `read` leaves is thrown away, so that `write` always comes to its end.
pub fn piped<T: Send>(
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
    read: impl FnOnce(&mut dyn Read) -> Result<T> + Send,
) -> Result<T> {
    let (mut from, to) = io::pipe().map_err(|e| format!("creating a pipe: {e}"))?;
    std::thread::scope(|s| {
        let reader = s.spawn(move || {
            let got = read(&mut from);
            let _ = io::copy(&mut from, &mut io::sink());
            got
        });
        let mut to = BufWriter::with_capacity(1 << 16, to);
        let sent =
            write(&mut to).and_then(|()| to.flush().map_err(|e| format!("writing to a pipe: {e}")));
        drop(to);
        let got = reader
            .join()
            .unwrap_or_else(|p| std::panic::resume_unwind(p));
        // Without the end of the input the reader fails too.
        sent.and(got)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(r: &mut dyn Read) -> Result<usize> {
        let mut v = Vec::new();
        r.read_to_end(&mut v).map_err(|e| e.to_string())
    }

    #[test]
    fn the_reader_gets_everything() {
        let data = vec![7; 1 << 20];
        let write = |w: &mut dyn Write| w.write_all(&data).map_err(|e| e.to_string());
        assert_eq!(piped(write, all), Ok(1 << 20));
    }

    #[test]
    fn errors_of_both_sides_are_returned() {
        assert_eq!(
            piped(|_| Err("no input".into()), all),
            Err("no input".into())
        );
        // The writer is not stopped by a reader that gives up.
        let data = vec![7; 1 << 20];
        let write = |w: &mut dyn Write| w.write_all(&data).map_err(|e| e.to_string());
        let give_up = |_: &mut dyn Read| Err::<(), _>("bad input".to_string());
        assert_eq!(piped(write, give_up), Err("bad input".into()));
    }
}
