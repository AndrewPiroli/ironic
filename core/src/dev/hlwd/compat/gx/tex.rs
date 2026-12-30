//! GX textures: the palette memory and format decoding
//!
//! Textures are decoded out of main memory into RGBA8 and handed to the renderer.  Hardware only
//! promises to see new texture data after the guest invalidates the texture cache, so decoded
//! textures are kept until then (or until a frame boundary, to be lenient).

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher, BuildHasherDefault};
use std::sync::Arc;

use fxhash::FxHasher64;

use crate::bus::Bus;
use crate::bus::prim::*;

use super::cp::VtxColorFormat;

/// The part of TMEM that palettes are loaded into, in entries.  Offsets are in units of 256
/// entries, and are 10 bits wide.
const TLUT_ENTRIES: usize = 1024 * 256 + 0x4000;
/// Drop everything once there's this many textures, so that streaming ones don't pile up
const MAX_TEXTURES: usize = 1024;

#[derive(Debug)]
pub struct Texture {
    pub width: u32,
    pub height: u32,
    /// RGBA8, row by row
    pub rgba: Vec<u8>,
    /// Of the raw data this was decoded from
    hash: u64,
}

/// Everything that decides what a texture decodes to
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TexKey {
    pub addr: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    /// The TLUT register, for palette formats
    pub tlut: u32,
}

#[derive(Debug, Clone)]
pub struct TextureCache {
    tlut: Vec<u16>,
    epoch: u64,
    /// Decoded textures, and the epoch they were last checked against memory
    entries: HashMap<TexKey, (u64, Arc<Texture>), BuildHasherDefault<FxHasher64>>,
}
impl Default for TextureCache {
    fn default() -> Self {
        Self { tlut: vec![0; TLUT_ENTRIES], epoch: 0, entries: HashMap::with_hasher(BuildHasherDefault::<FxHasher64>::default()) }
    }
}
impl TextureCache {
    /// Textures may have changed, check them against memory again before the next use
    pub fn invalidate(&mut self) {
        self.epoch += 1;
    }
}

/// Block width, block height and bytes per block
fn block_size(format: u32) -> Option<(u32, u32, u32)> {
    match format {
        0x0 | 0x8 | 0xe => Some((8, 8, 32)), // I4, C4, CMPR
        0x1 | 0x2 | 0x9 => Some((8, 4, 32)), // I8, IA4, C8
        0x3..=0x5 | 0xa => Some((4, 4, 32)), // IA8, RGB565, RGB5A3, C14X2
        0x6 => Some((4, 4, 64)),             // RGBA8
        _ => None,
    }
}

fn expand3(v: u16) -> u8 {
    ((v << 5) | (v << 2) | (v >> 1)) as u8
}
fn expand4(v: u16) -> u8 {
    (v * 0x11) as u8
}
fn expand5(v: u16) -> u8 {
    ((v << 3) | (v >> 2)) as u8
}

fn ia8(v: u16) -> [u8; 4] {
    let i = v as u8;
    [i, i, i, (v >> 8) as u8]
}
fn rgb565(v: u16) -> [u8; 4] {
    VtxColorFormat::Rgb565.decode(&v.to_be_bytes())
}
fn rgb5a3(v: u16) -> [u8; 4] {
    if v & 0x8000 != 0 {
        [expand5((v >> 10) & 0x1f), expand5((v >> 5) & 0x1f), expand5(v & 0x1f), 0xff]
    } else {
        [expand4((v >> 8) & 0xf), expand4((v >> 4) & 0xf), expand4(v & 0xf), expand3((v >> 12) & 7)]
    }
}

/// An 8 byte DXT1-like CMPR sub-block of 4x4 texels
fn cmpr_block(raw: &[u8]) -> [[u8; 4]; 16] {
    let c0 = u16::from_be_bytes([raw[0], raw[1]]);
    let c1 = u16::from_be_bytes([raw[2], raw[3]]);
    let (a, b) = (rgb565(c0), rgb565(c1));
    let mix = |wa: u32, wb: u32| -> [u8; 4] {
        core::array::from_fn(|i| ((a[i] as u32 * wa + b[i] as u32 * wb) / (wa + wb)) as u8)
    };
    let palette = if c0 > c1 {
        // Hardware uses eighths here, not the thirds of DXT1
        [a, b, mix(5, 3), mix(3, 5)]
    } else {
        let [r, g, b2, _] = mix(1, 1);
        [a, b, [r, g, b2, 0xff], [r, g, b2, 0]]
    };
    core::array::from_fn(|i| palette[((raw[4 + i / 4] >> (6 - (i % 4) * 2)) & 3) as usize])
}

/// Decode tiled texture data into RGBA8.  `tlut` is the palette, starting at this texture's offset
/// into it, with its entries in the format given by `tlut_format`.
fn decode(format: u32, width: u32, height: u32, data: &[u8], tlut: &[u16], tlut_format: u32) -> Vec<u8> {
    let Some((block_w, block_h, block_len)) = block_size(format) else {
        return Vec::new();
    };
    let lookup = |index: usize| {
        let v = tlut[index];
        match tlut_format {
            0 => ia8(v),
            1 => rgb565(v),
            _ => rgb5a3(v),
        }
    };

    let mut out = vec![0u8; (width * height * 4) as usize];
    let blocks_x = width.div_ceil(block_w);
    for (n, block) in data.chunks_exact(block_len as usize).enumerate() {
        let (bx, by) = ((n as u32 % blocks_x) * block_w, (n as u32 / blocks_x) * block_h);
        let mut put = |x: u32, y: u32, texel: [u8; 4]| {
            let (x, y) = (bx + x, by + y);
            if x < width && y < height {
                let i = ((y * width + x) * 4) as usize;
                out[i..i + 4].copy_from_slice(&texel);
            }
        };

        if format == 0xe {
            for (s, sub) in block.as_chunks::<8>().0.iter().enumerate() {
                for (i, texel) in cmpr_block(sub).into_iter().enumerate() {
                    put((s as u32 & 1) * 4 + i as u32 % 4, (s as u32 >> 1) * 4 + i as u32 / 4, texel);
                }
            }
            continue;
        }

        for i in 0..(block_w * block_h) as usize {
            let nibble = || ((block[i / 2] >> if i & 1 == 0 { 4 } else { 0 }) & 0xf) as u16;
            let half = || u16::from_be_bytes([block[i * 2], block[i * 2 + 1]]);
            let texel = match format {
                0x0 => [expand4(nibble()); 4],
                0x1 => [block[i]; 4],
                0x2 => {
                    let v = block[i] as u16;
                    let l = expand4(v & 0xf);
                    [l, l, l, expand4(v >> 4)]
                },
                0x3 => ia8(half()),
                0x4 => rgb565(half()),
                0x5 => rgb5a3(half()),
                // Alpha/red for the whole block, then green/blue
                0x6 => [block[i * 2 + 1], block[32 + i * 2], block[32 + i * 2 + 1], block[i * 2]],
                0x8 => lookup(nibble() as usize),
                0x9 => lookup(block[i] as usize),
                _ => lookup((half() & 0x3fff) as usize),
            };
            put(i as u32 % block_w, i as u32 / block_w, texel);
        }
    }
    out
}

/// Tile RGBA8 pixels into the texture that an EFB copy in `format` produces, one row of blocks
/// per line.  Returns nothing for formats we don't know.
pub fn encode_efb_copy(format: u32, width: u32, height: u32, pixel: impl Fn(u32, u32) -> [u8; 4]) -> Vec<Vec<u8>> {
    // Copy formats name the channels they take, the layout is that of a texture format
    let texture_format = match format {
        0x0 => 0x0,
        0x1 | 0x7..=0xa => 0x1,
        0x2 => 0x2,
        0x3 | 0xb | 0xc => 0x3,
        0x4..=0x6 => format,
        _ => return Vec::new(),
    };
    let Some((block_w, block_h, block_len)) = block_size(texture_format) else {
        return Vec::new();
    };

    let blocks_x = width.div_ceil(block_w);
    let mut out = vec![vec![0u8; (blocks_x * block_len) as usize]; height.div_ceil(block_h) as usize];
    for (by, row) in out.iter_mut().enumerate() {
        for (bx, block) in row.chunks_exact_mut(block_len as usize).enumerate() {
            for i in 0..(block_w * block_h) as usize {
                let [r, g, b, a] = pixel(bx as u32 * block_w + i as u32 % block_w, by as u32 * block_h + i as u32 / block_w);
                let mut put = |v: [u8; 2]| block[i * 2..i * 2 + 2].copy_from_slice(&v);
                match format {
                    0x0 => block[i / 2] |= (r >> 4) << if i & 1 == 0 { 4 } else { 0 },
                    0x1 | 0x8 => block[i] = r,
                    0x7 => block[i] = a,
                    0x9 => block[i] = g,
                    0xa => block[i] = b,
                    0x2 => block[i] = (a & 0xf0) | (r >> 4),
                    0x3 => put([a, r]),
                    0xb => put([g, r]),
                    0xc => put([b, g]),
                    0x4 => put((((r as u16 >> 3) << 11) | ((g as u16 >> 2) << 5) | (b as u16 >> 3)).to_be_bytes()),
                    0x5 => {
                        let v = if a >= 0xe0 {
                            0x8000 | ((r as u16 >> 3) << 10) | ((g as u16 >> 3) << 5) | (b as u16 >> 3)
                        } else {
                            ((a as u16 >> 5) << 12) | ((r as u16 >> 4) << 8) | ((g as u16 >> 4) << 4) | (b as u16 >> 4)
                        };
                        put(v.to_be_bytes());
                    },
                    _ => {
                        put([a, r]);
                        block[32 + i * 2..34 + i * 2].copy_from_slice(&[g, b]);
                    },
                }
            }
        }
    }
    out
}

impl Bus {
    /// BP 0x65: copy a palette into TMEM, from the address set up by BP 0x64
    pub fn gx_load_tlut(&mut self) -> anyhow::Result<()> {
        let bp = &self.hlwd.gx.bp;
        let src = bp.read_reg(0x64) << 5;
        let dst = (bp.read_reg(0x65) & 0x3ff) as usize * 256;
        let count = ((bp.read_reg(0x65) >> 10) & 0x7ff) as usize * 16;

        let mut raw = vec![0u8; count.min(TLUT_ENTRIES - dst) * 2];
        self.dma_read(Requester::Soc, src, &mut raw)?;
        for (out, v) in self.hlwd.gx.tex.tlut[dst..].iter_mut().zip(raw.as_chunks::<2>().0) {
            *out = u16::from_be_bytes([v[0], v[1]]);
        }
        Ok(())
    }

    /// Get the decoded texture described by `key`, or `None` if it's in a format we don't know
    pub fn gx_texture(&mut self, key: TexKey) -> anyhow::Result<Option<Arc<Texture>>> {
        let epoch = self.hlwd.gx.tex.epoch;
        if let Some((checked, texture)) = self.hlwd.gx.tex.entries.get(&key)
            && *checked == epoch
        {
            return Ok(Some(texture.clone()));
        }
        let Some((block_w, block_h, block_len)) = block_size(key.format) else {
            return Ok(None);
        };

        let len = key.width.div_ceil(block_w) * key.height.div_ceil(block_h) * block_len;
        let mut data = vec![0u8; len as usize];
        self.dma_read(Requester::Soc, key.addr, &mut data)?;

        let cache = &mut self.hlwd.gx.tex;
        let entries = match key.format {
            0x8 => 16,
            0x9 => 256,
            0xa => 0x4000,
            _ => 0,
        };
        let offset = (key.tlut & 0x3ff) as usize * 256;
        let tlut = &cache.tlut[offset..offset + entries];

        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        tlut.hash(&mut hasher);
        let hash = hasher.finish();

        let texture = match cache.entries.get(&key) {
            Some((_, texture)) if texture.hash == hash => texture.clone(),
            _ => Arc::new(Texture {
                width: key.width,
                height: key.height,
                rgba: decode(key.format, key.width, key.height, &data, tlut, (key.tlut >> 10) & 3),
                hash,
            }),
        };
        if cache.entries.len() >= MAX_TEXTURES {
            cache.entries.clear();
        }
        cache.entries.insert(key, (epoch, texture.clone()));
        Ok(Some(texture))
    }
}
