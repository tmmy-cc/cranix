//! Sizes as Nix prints them: the largest unit that keeps the number at
//! least 1, with one decimal place, as `773.7 MiB`, `2.1 GiB` or `512 B`.

const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];

/// `bytes` with the unit that fits it, as Nix prints sizes: KiB at least,
/// with the whole units deciding which one it is.
pub fn human_size(bytes: u64) -> String {
    let mut whole = bytes;
    let mut power = 0;
    while whole > 1024 {
        whole /= 1024;
        power += 1;
    }
    let power = power.max(1);
    let value = bytes as f64 / 1024f64.powi(power);
    format!("{value:.1} {}iB", b"KMGTPE"[power as usize - 1] as char)
}

/// Two sizes as `773.7 MiB/2.1 GiB`, as the progress display shows a
/// transfer.
pub fn human_size_pair(done: u64, total: u64) -> String {
    let unit = {
        let mut v = total as f64;
        let mut unit = 0;
        while v >= 1024.0 && unit + 1 < UNITS.len() {
            v /= 1024.0;
            unit += 1;
        }
        unit
    };
    let value = |bytes: u64| -> f64 {
        let mut v = bytes as f64;
        for _ in 0..unit {
            v /= 1024.0;
        }
        v
    };
    if unit == 0 {
        format!("{done}/{total} B")
    } else {
        format!("{:.1}/{:.1} {}", value(done), value(total), UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_take_the_unit_that_fits() {
        assert_eq!(human_size(0), "0.0 KiB");
        assert_eq!(human_size(1023), "1.0 KiB");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(5 * 1024 * 1024 / 2), "2.5 MiB");
        assert_eq!(human_size(1024 * 1024), "1024.0 KiB");
        assert_eq!(human_size(1100000000), "1.0 GiB");
        // 773.7 MiB of 2.1 GiB, the example of the release notes: in the
        // unit of the larger size.
        assert_eq!(human_size_pair(811_100_160, 2_254_857_830), "0.8/2.1 GiB");
        assert_eq!(
            human_size_pair(
                172 * 1024 * 1024 + 400 * 1024,
                421 * 1024 * 1024 + 500 * 1024
            ),
            "172.4/421.5 MiB"
        );
    }
}
