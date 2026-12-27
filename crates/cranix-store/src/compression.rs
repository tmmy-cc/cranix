//! The compression methods of binary caches.

use std::io::{self, Read, Write};

use crate::Result;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compression {
    None,
    Xz,
    Zstd,
    Bzip2,
    Gzip,
    Brotli,
    Lz4,
    Lzma,
}

const METHODS: [(Compression, &str, &str); 8] = [
    (Compression::None, "none", ""),
    (Compression::Xz, "xz", ".xz"),
    (Compression::Zstd, "zstd", ".zst"),
    (Compression::Bzip2, "bzip2", ".bz2"),
    (Compression::Gzip, "gzip", ""),
    (Compression::Brotli, "br", ".br"),
    (Compression::Lz4, "lz4", ".lz4"),
    (Compression::Lzma, "lzma", ""),
];

/// The size of brotli's buffers.
const BUFFER: usize = 1 << 16;

/// How hard to compress.
#[derive(Clone, Copy, Debug, Default)]
pub struct Effort {
    /// The preset of the method, or its default.
    pub level: Option<u32>,
    /// Whether to use every core, for the methods that can.
    pub parallel: bool,
}

impl Compression {
    pub fn from_name(s: &str) -> Option<Compression> {
        METHODS.iter().find(|m| m.1 == s).map(|m| m.0)
    }

    pub fn parse(s: &str) -> Result<Compression> {
        match s {
            "" => Ok(Compression::None),
            s => Compression::from_name(s)
                .ok_or_else(|| format!("unsupported compression method '{s}'")),
        }
    }

    pub fn name(self) -> &'static str {
        METHODS[self as usize].1
    }

    /// What Nix adds to the name of a NAR compressed this way.
    pub fn extension(self) -> &'static str {
        METHODS[self as usize].2
    }

    /// Wraps `r` in the matching decompressor.
    pub fn decoder<'a>(self, r: impl Read + 'a) -> io::Result<Box<dyn Read + 'a>> {
        Ok(match self {
            Compression::None => Box::new(r),
            Compression::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(r)),
            Compression::Zstd => Box::new(zstd::stream::read::Decoder::new(r)?),
            Compression::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(r)),
            Compression::Gzip => Box::new(flate2::read::MultiGzDecoder::new(r)),
            Compression::Brotli => Box::new(brotli::Decompressor::new(r, BUFFER)),
            Compression::Lz4 => Box::new(lz4_flex::frame::FrameDecoder::new(r)),
            Compression::Lzma => Box::new(xz2::read::XzDecoder::new_stream(
                r,
                xz2::stream::Stream::new_lzma_decoder(u64::MAX)?,
            )),
        })
    }

    /// `data` compressed.
    pub fn compress(self, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut enc = Encoder::new(self, Effort::default(), Vec::new())?;
        enc.write_all(data)?;
        enc.finish()
    }

    /// `data` decompressed.
    pub fn decompress(self, data: &[u8]) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decoder(data)?.read_to_end(&mut out)?;
        Ok(out)
    }
}

/// A compressor that hands back its output writer when finished.
pub enum Encoder<W: Write> {
    None(W),
    Xz(xz2::write::XzEncoder<W>),
    Zstd(zstd::stream::write::Encoder<'static, W>),
    Bzip2(bzip2::write::BzEncoder<W>),
    Gzip(flate2::write::GzEncoder<W>),
    Brotli(Box<brotli::CompressorWriter<W>>),
    Lz4(Box<lz4_flex::frame::FrameEncoder<W>>),
}

impl<W: Write> Encoder<W> {
    pub fn new(c: Compression, effort: Effort, w: W) -> io::Result<Encoder<W>> {
        let level = |default: u32, max: u32| effort.level.unwrap_or(default).min(max);
        let threads = match effort.parallel {
            true => std::thread::available_parallelism().map_or(1, |n| n.get() as u32),
            false => 1,
        };
        Ok(match c {
            Compression::None => Encoder::None(w),
            Compression::Xz if threads > 1 => {
                let stream = xz2::stream::MtStreamBuilder::new()
                    .preset(level(6, 9))
                    .check(xz2::stream::Check::Crc64)
                    .threads(threads)
                    .encoder()?;
                Encoder::Xz(xz2::write::XzEncoder::new_stream(w, stream))
            }
            Compression::Xz => Encoder::Xz(xz2::write::XzEncoder::new(w, level(6, 9))),
            Compression::Lzma => {
                let options = xz2::stream::LzmaOptions::new_preset(level(6, 9))?;
                let stream = xz2::stream::Stream::new_lzma_encoder(&options)?;
                Encoder::Xz(xz2::write::XzEncoder::new_stream(w, stream))
            }
            Compression::Zstd => {
                let mut e = zstd::stream::write::Encoder::new(w, level(3, 22) as i32)?;
                if threads > 1 {
                    e.multithread(threads)?;
                }
                Encoder::Zstd(e)
            }
            Compression::Bzip2 => {
                let level = bzip2::Compression::new(level(9, 9).max(1));
                Encoder::Bzip2(bzip2::write::BzEncoder::new(w, level))
            }
            Compression::Gzip => {
                let level = flate2::Compression::new(level(6, 9));
                Encoder::Gzip(flate2::write::GzEncoder::new(w, level))
            }
            Compression::Brotli => {
                let e = brotli::CompressorWriter::new(w, BUFFER, level(11, 11), 22);
                Encoder::Brotli(Box::new(e))
            }
            Compression::Lz4 => Encoder::Lz4(Box::new(lz4_flex::frame::FrameEncoder::new(w))),
        })
    }

    pub fn finish(self) -> io::Result<W> {
        match self {
            Encoder::None(w) => Ok(w),
            Encoder::Xz(e) => e.finish(),
            Encoder::Zstd(e) => e.finish(),
            Encoder::Bzip2(e) => e.finish(),
            Encoder::Gzip(e) => e.finish(),
            Encoder::Brotli(e) => Ok(e.into_inner()),
            Encoder::Lz4(e) => e.finish().map_err(io::Error::other),
        }
    }

    fn writer(&mut self) -> &mut dyn Write {
        match self {
            Encoder::None(w) => w,
            Encoder::Xz(e) => e,
            Encoder::Zstd(e) => e,
            Encoder::Bzip2(e) => e,
            Encoder::Gzip(e) => e,
            Encoder::Brotli(e) => e,
            Encoder::Lz4(e) => e,
        }
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.writer().write(b)
    }

    /// Leaves the buffered input to [`Encoder::finish`]: a flush in the
    /// middle makes the output larger, and the lzma format has none.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_method_round_trips() {
        let data: Vec<u8> = (0..300_000u32)
            .flat_map(|i| (i / 7).to_le_bytes())
            .collect();
        for (c, name, _) in METHODS {
            assert_eq!(c.name(), name);
            assert_eq!(Compression::parse(name).unwrap(), c);
            for (level, parallel) in [(None, false), (Some(1), true), (Some(99), false)] {
                let effort = Effort { level, parallel };
                let mut e = Encoder::new(c, effort, Vec::new()).unwrap();
                e.write_all(&data).unwrap();
                e.flush().unwrap();
                let packed = e.finish().unwrap();
                assert!(c == Compression::None || packed.len() < data.len());
                assert!(c.decompress(&packed).unwrap() == data, "{name}");
            }
        }
        assert!(Compression::parse("lzop").is_err());
    }
}
