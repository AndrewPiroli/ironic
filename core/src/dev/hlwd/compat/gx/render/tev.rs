//! Translation of the Texture Environment (TEV) unit, and the alpha compare that follows it, into
//! ARB fragment programs
//!
//! Indirect stages perturb the texture coordinate a TEV stage samples with, using the contents of
//! another texture.  That is done in texels, in fixed point with 7 fraction bits, truncating like
//! hardware does, as software relies on it being exact.
//!
//! TODO: bump alpha

use std::fmt::Write;

use super::super::bp::BlittingProcessor;

const MAX_STAGES: usize = 16;
/// Program environment: PREV, C0, C1, C2, a konst color per stage, the alpha compare references
const ENV_KONST: usize = 4;
const ENV_REF: usize = ENV_KONST + MAX_STAGES;
/// Per stage: the size in texels of its coordinate, then the reciprocal size of its texture
const ENV_SCALE: usize = ENV_REF + 1;
/// The same for each indirect stage
const ENV_IND_SCALE: usize = ENV_SCALE + MAX_STAGES;
/// Two rows for each indirect matrix, with its scale in the last component of the first
const ENV_IND_MTX: usize = ENV_IND_SCALE + 4;
pub const ENV_LEN: usize = ENV_IND_MTX + 6;

/// Width and height of the texture in each texture map that has one bound
pub type MapSizes = [Option<[u32; 2]>; 8];

const IDENTITY_SWAP: [u8; 4] = [0, 1, 2, 3];

/// Where a stage's rasterized color comes from
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Raster {
    Color0,
    /// Passed in the texture coordinate set with this index
    Color1(u8),
    Zero,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct StageKey {
    color_env: u32,
    alpha_env: u32,
    /// Texture map and texture coordinate set
    tex: Option<(u8, u8)>,
    coord: u8,
    /// The stage's indirect register, zero if it doesn't do anything indirect
    indirect: u32,
    raster: Raster,
    tex_swap: [u8; 4],
    raster_swap: [u8; 4],
}

/// The parts of TEV state that the program text depends on
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TevKey {
    stages: Vec<StageKey>,
    /// Texture map and coordinate set of each indirect stage
    ind_stages: Vec<(Option<u8>, u8)>,
    /// The compare functions and logic op of the alpha compare
    alpha_test: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Tev {
    pub key: TevKey,
    pub env: [[f32; 4]; ENV_LEN],
}
impl Tev {
    /// `color1` is the texture coordinate set holding the second color channel, if there's one to
    /// spare
    pub fn new(bp: &BlittingProcessor, textures: &MapSizes, color1: Option<u8>) -> Self {
        // Color channels as R, A in the low register and B, G in the high one, both 11 bits signed
        let color = |ra: u32, bg: u32| {
            let field = |v: u32, shift: u32| ((v << (21 - shift)) as i32 >> 21) as f32 / 255.0;
            [field(ra, 0), field(bg, 12), field(bg, 0), field(ra, 12)]
        };
        let konst = |sel: u32, channel: usize| -> f32 {
            match sel {
                // Constant fractions: 1, 7/8, ... 1/8
                0..=7 => (8 - sel) as f32 / 8.0,
                12.. => {
                    let [ra, bg] = bp.tev_konst[(sel & 3) as usize];
                    let rgba = color(ra, bg);
                    match sel {
                        12..=15 => rgba[channel],
                        _ => rgba[(sel as usize - 16) / 4],
                    }
                },
                _ => 0.0,
            }
        };
        // A swap table is spread over two of the KSEL registers, two channels in each
        let swap = |table: u32| -> [u8; 4] {
            let lo = bp.read_reg(0xf6 + table as u8 * 2);
            let hi = bp.read_reg(0xf7 + table as u8 * 2);
            [lo & 3, (lo >> 2) & 3, hi & 3, (hi >> 2) & 3].map(|v| v as u8)
        };

        let mut env = [[0.0; 4]; ENV_LEN];
        for (i, reg) in env.iter_mut().take(4).enumerate() {
            *reg = color(bp.tev_color[i][0], bp.tev_color[i][1]);
        }

        // The size a coordinate set is scaled to, along with the reciprocal size of a texture map.
        // They're normally equal, and are taken to be if the former was never set.
        let scale = |coord: u8, map: u8, shift: [u32; 2]| -> [f32; 4] {
            let size = textures[map as usize].unwrap_or([1, 1]);
            let su: [f32; 2] = core::array::from_fn(|i| match bp.read_reg(0x30 + coord * 2 + i as u8) {
                0 => size[i] as f32,
                v => ((v & 0xffff) + 1) as f32,
            });
            [su[0] / (1 << shift[0]) as f32, su[1] / (1 << shift[1]) as f32,
             1.0 / size[0] as f32, 1.0 / size[1] as f32]
        };

        let ind_stages: Vec<_> = (0..bp.ind_stages()).map(|i| {
            let (map, coord) = bp.ind_order(i);
            let shift = bp.read_reg(0x25 + i as u8 / 2) >> ((i % 2) * 8);
            env[ENV_IND_SCALE + i] = scale(coord, map, [shift & 0xf, (shift >> 4) & 0xf]);
            (textures[map as usize].map(|_| map), coord)
        }).collect();

        for i in 0..3 {
            let regs: [u32; 3] = core::array::from_fn(|col| bp.read_reg(0x06 + (i * 3 + col) as u8));
            let element = |col: usize, shift: u32| ((regs[col] << (21 - shift)) as i32 >> 21) as f32;
            let exponent = (0..3).map(|col| ((regs[col] >> 22) & 3) << (col * 2)).sum::<u32>() as i32;
            let factor = 2f32.powi(exponent - 17);
            env[ENV_IND_MTX + i * 2] = [element(0, 0), element(1, 0), element(2, 0), factor];
            env[ENV_IND_MTX + i * 2 + 1] = [element(0, 11), element(1, 11), element(2, 11), factor];
        }

        let stages = (0..bp.tev_stages()).map(|i| {
            let order = bp.tev_order(i);
            let ksel = bp.read_reg(0xf6 + i as u8 / 2) >> ((i % 2) * 10);
            let (color_sel, alpha_sel) = ((ksel >> 4) & 0x1f, (ksel >> 9) & 0x1f);
            env[ENV_KONST + i] = core::array::from_fn(|c| konst(if c < 3 { color_sel } else { alpha_sel }, c));

            let alpha_env = bp.read_reg(0xc1 + i as u8 * 2);
            let tex = order.texture.filter(|&(map, _)| textures[map as usize].is_some());
            if let Some((map, coord)) = tex {
                env[ENV_SCALE + i] = scale(coord, map, [0, 0]);
            }
            StageKey {
                color_env: bp.read_reg(0xc0 + i as u8 * 2),
                alpha_env,
                tex,
                coord: order.coord,
                indirect: bp.read_reg(0x10 + i as u8),
                raster: match (order.channel, color1) {
                    (0, _) => Raster::Color0,
                    (1, Some(slot)) => Raster::Color1(slot),
                    // TODO: the alpha bump channels
                    _ => Raster::Zero,
                },
                raster_swap: swap(alpha_env & 3),
                tex_swap: swap((alpha_env >> 2) & 3),
            }
        }).collect();

        let alpha = bp.read_reg(0xf3);
        env[ENV_REF] = [(alpha & 0xff) as f32, ((alpha >> 8) & 0xff) as f32, 0.0, 0.0];

        Self { key: TevKey { stages, ind_stages, alpha_test: alpha >> 16 }, env }
    }
}

const ONE: &str = "{1.0, 1.0, 1.0, 1.0}";
const HALF: &str = "{0.5, 0.5, 0.5, 0.5}";
const ZERO: &str = "{0.0, 0.0, 0.0, 0.0}";

fn swizzle(swap: [u8; 4]) -> String {
    if swap == IDENTITY_SWAP {
        String::new()
    } else {
        std::iter::once('.').chain(swap.map(|c| ['r', 'g', 'b', 'a'][c as usize])).collect()
    }
}

impl StageKey {
    /// Compute the coordinate a stage samples with into `fix{index}`, in texels with 7 fraction
    /// bits
    fn emit_coord(&self, out: &mut String, index: usize, ind_stages: usize) -> std::fmt::Result {
        let coord = self.coord;
        let scale = format!("program.env[{}]", ENV_SCALE + index);
        let reg = self.indirect;
        let (ind, format, bias) = ((reg & 3) as usize, (reg >> 2) & 3, (reg >> 4) & 7);
        let (matrix, kind) = ((reg >> 9) & 3, (reg >> 11) & 3);
        let wrap = [(reg >> 13) & 7, (reg >> 16) & 7];

        writeln!(out, "TEMP fix{index};\nRCP t.x, fragment.texcoord[{coord}].w;")?;
        writeln!(out, "MUL fix{index}, fragment.texcoord[{coord}], t.x;\nMUL fix{index}, fix{index}, {scale}.xyxy;")?;
        writeln!(out, "MUL fix{index}, fix{index}, {{128.0, 128.0, 128.0, 128.0}};\nFLR fix{index}, fix{index};")?;

        // The offset is computed from the coordinate before it gets wrapped
        let offset = matrix != 0 && ind < ind_stages;
        if offset {
            // The indirect coordinates are in the A, B and G channels
            writeln!(out, "MOV u, ind{ind}.abgr;")?;
            // The narrower formats only use the low bits
            if format != 0 {
                let modulus = [256, 32, 16, 8][format as usize];
                writeln!(out, "MUL v, u, {{{r}, {r}, {r}, {r}}};\nFLR v, v;", r = 1.0 / modulus as f32)?;
                writeln!(out, "MAD u, v, {{-{modulus}.0, -{modulus}.0, -{modulus}.0, -{modulus}.0}}, u;")?;
            }
            let amount = if format == 0 { -128.0 } else { 1.0 };
            let [s, t, p] = core::array::from_fn(|i| if bias & (1 << i) != 0 { amount } else { 0.0 });
            writeln!(out, "ADD u, u, {{{s:.1}, {t:.1}, {p:.1}, 0.0}};")?;

            let row = ENV_IND_MTX + (matrix as usize - 1) * 2;
            match kind {
                // Static matrix
                0 => {
                    writeln!(out, "DP3 v.x, u, program.env[{row}];\nDP3 v.y, u, program.env[{}];", row + 1)?;
                    writeln!(out, "MUL v, v, {{0.125, 0.125, 0.125, 0.125}};")?;
                },
                // The offset is the coordinate itself, scaled by one of the indirect components
                _ => {
                    let component = if kind == 1 { "x" } else { "y" };
                    writeln!(out, "MUL v, fix{index}, u.{component};")?;
                    writeln!(out, "MUL v, v, {{0.00390625, 0.00390625, 0.00390625, 0.00390625}};")?;
                },
            }
            // Truncate only once the scale is applied, or a scale above 1 would lose precision
            writeln!(out, "MUL v, v, program.env[{row}].w;\nFLR v, v;")?;
        }

        for (mask, wrap) in [("x", wrap[0]), ("y", wrap[1])] {
            match wrap {
                0 => {},
                1..=5 => {
                    let period = (256 >> (wrap - 1)) * 128;
                    writeln!(out, "MUL t.{mask}, fix{index}, {{{r}, {r}, {r}, {r}}};\nFLR t.{mask}, t;", r = 1.0 / period as f32)?;
                    writeln!(out, "MAD fix{index}.{mask}, t, {{-{period}.0, -{period}.0, -{period}.0, -{period}.0}}, fix{index};")?;
                },
                _ => writeln!(out, "MOV fix{index}.{mask}, {ZERO};")?,
            }
        }
        if offset {
            writeln!(out, "ADD fix{index}.xy, fix{index}, v;")?;
        }
        // Add the previous stage's coordinate
        if reg & (1 << 20) != 0 && index > 0 {
            writeln!(out, "ADD fix{index}.xy, fix{index}, fix{};", index - 1)?;
        }
        Ok(())
    }

    /// Emit one stage: `d +- lerp(a, b, c)`, biased and scaled, or a comparison of `a` and `b`
    fn emit(&self, out: &mut String, index: usize, sample: Option<usize>) -> std::fmt::Result {
        let konst = format!("program.env[{}]", ENV_KONST + index);
        let color_arg = |sel: u32| match sel & 0xf {
            0 => "reg0".to_owned(),
            1 => "reg0.a".to_owned(),
            2 => "reg1".to_owned(),
            3 => "reg1.a".to_owned(),
            4 => "reg2".to_owned(),
            5 => "reg2.a".to_owned(),
            6 => "reg3".to_owned(),
            7 => "reg3.a".to_owned(),
            8 => "tex".to_owned(),
            9 => "tex.a".to_owned(),
            10 => "ras".to_owned(),
            11 => "ras.a".to_owned(),
            12 => ONE.to_owned(),
            13 => HALF.to_owned(),
            14 => konst.clone(),
            _ => ZERO.to_owned(),
        };
        // Only the alpha of these gets written, so no swizzles are needed
        let alpha_arg = |sel: u32| ["reg0", "reg1", "reg2", "reg3", "tex", "ras", konst.as_str(), ZERO][(sel & 7) as usize].to_owned();

        match sample {
            Some(sample) => writeln!(out, "MOV tex, smp{sample}{};", swizzle(self.tex_swap))?,
            None => writeln!(out, "MOV tex, {ONE};")?,
        }
        let ras = match self.raster {
            Raster::Color0 => "fragment.color".to_owned(),
            Raster::Color1(slot) => format!("fragment.texcoord[{slot}]"),
            Raster::Zero => ZERO.to_owned(),
        };
        let ras_swizzle = if self.raster == Raster::Zero { String::new() } else { swizzle(self.raster_swap) };
        writeln!(out, "MOV ras, {ras}{ras_swizzle};")?;

        let (color, alpha) = (self.color_env, self.alpha_env);
        for (i, name) in ["d", "c", "b", "a"].iter().enumerate() {
            let c = color_arg(color >> (i * 4));
            let a = alpha_arg(alpha >> (4 + i * 3));
            writeln!(out, "MOV {name}.rgb, {c};\nMOV {name}.a, {a};")?;
        }
        writeln!(out, "LRP r, c, b, a;")?;

        for (mask, env) in [("rgb", color), ("a", alpha)] {
            let bias = (env >> 16) & 3;
            let sub = env & (1 << 18) != 0;
            let scale = (env >> 20) & 3;
            if bias == 3 {
                // Compare mode, where the scale bits pick what's compared and the sub bit picks
                // equality over greater than.  Everything is compared as integers.
                writeln!(out, "MAD t, a, {{255.0, 255.0, 255.0, 255.0}}, {HALF};\nFLR t, t;")?;
                writeln!(out, "MAD u, b, {{255.0, 255.0, 255.0, 255.0}}, {HALF};\nFLR u, u;")?;
                // R8, GR16 and BGR24 compare the color inputs, even for the alpha channel
                if let Some(weights) = [Some("{1.0, 0.0, 0.0, 0.0}"), Some("{1.0, 256.0, 0.0, 0.0}"),
                                        Some("{1.0, 256.0, 65536.0, 0.0}"), None][scale as usize] {
                    writeln!(out, "DP3 t, t, {weights};\nDP3 u, u, {weights};")?;
                }
                if sub {
                    writeln!(out, "SGE v, t, u;\nSGE t, u, t;\nMUL t, t, v;")?;
                } else {
                    writeln!(out, "SLT t, u, t;")?;
                }
                writeln!(out, "MAD r.{mask}, c, t, d;")?;
            } else {
                writeln!(out, "{} r.{mask}, d, r;", if sub { "SUB" } else { "ADD" })?;
                if bias != 0 {
                    let bias = ["0.0", "0.5", "-0.5"][bias as usize];
                    writeln!(out, "ADD r.{mask}, r, {{{bias}, {bias}, {bias}, {bias}}};")?;
                }
                if scale != 0 {
                    let scale = ["1.0", "2.0", "4.0", "0.5"][scale as usize];
                    writeln!(out, "MUL r.{mask}, r, {{{scale}, {scale}, {scale}, {scale}}};")?;
                }
            }
        }

        for (mask, env) in [("rgb", color), ("a", alpha)] {
            let dest = (env >> 22) & 3;
            if env & (1 << 19) != 0 {
                writeln!(out, "MOV_SAT reg{dest}.{mask}, r;")?;
            } else {
                // Unclamped results keep the range of the 11 bit registers
                writeln!(out, "MIN t, r, {{4.012, 4.012, 4.012, 4.012}};\nMAX reg{dest}.{mask}, t, {{-4.016, -4.016, -4.016, -4.016}};")?;
            }
        }
        Ok(())
    }
}

impl TevKey {
    /// Do all of the texture sampling up front, so the number of stages doesn't run into the limit
    /// on texture indirections.  Returns which sample each stage uses.
    fn emit_samples(&self, out: &mut String) -> Result<Vec<Option<usize>>, std::fmt::Error> {
        for (i, &(map, coord)) in self.ind_stages.iter().enumerate() {
            writeln!(out, "TEMP ind{i};")?;
            let Some(map) = map else {
                writeln!(out, "MOV ind{i}, {ZERO};")?;
                continue;
            };
            let scale = format!("program.env[{}]", ENV_IND_SCALE + i);
            writeln!(out, "MUL t, fragment.texcoord[{coord}], {scale}.xyxy;\nMOV t.zw, fragment.texcoord[{coord}];")?;
            writeln!(out, "MUL t.xy, t, {scale}.zwzw;\nTXP ind{i}, t, texture[{map}], 2D;")?;
            // Back to the integers the texel holds
            writeln!(out, "MAD ind{i}, ind{i}, {{255.0, 255.0, 255.0, 255.0}}, {HALF};\nFLR ind{i}, ind{i};")?;
        }

        // Stages sharing a map and coordinate set can share a sample, unless they're indirect
        let mut direct: Vec<(u8, u8)> = Vec::new();
        let mut samples = Vec::with_capacity(self.stages.len());
        for (i, stage) in self.stages.iter().enumerate() {
            let chained = self.stages.get(i + 1).is_some_and(|next| next.indirect & (1 << 20) != 0);
            let fixed = stage.indirect != 0 || chained;
            if fixed {
                stage.emit_coord(out, i, self.ind_stages.len())?;
            }
            let Some((map, coord)) = stage.tex else {
                samples.push(None);
                continue;
            };
            if !fixed && let Some(first) = direct.iter().position(|&s| s == (map, coord)) {
                samples.push(Some(first));
                continue;
            }
            // Indirect stages get a sample of their own, numbered after all of the direct ones
            let sample = if fixed { MAX_STAGES + i } else { direct.len() };
            let scale = format!("program.env[{}]", ENV_SCALE + i);
            writeln!(out, "TEMP smp{sample};")?;
            if fixed {
                writeln!(out, "ADD t, fix{i}, {HALF};\nMUL t, t, {{0.0078125, 0.0078125, 0.0078125, 0.0078125}};")?;
                writeln!(out, "MUL t.xy, t, {scale}.zwzw;\nTEX smp{sample}, t, texture[{map}], 2D;")?;
            } else {
                direct.push((map, coord));
                writeln!(out, "MUL t, fragment.texcoord[{coord}], {scale}.xyxy;\nMOV t.zw, fragment.texcoord[{coord}];")?;
                writeln!(out, "MUL t.xy, t, {scale}.zwzw;\nTXP smp{sample}, t, texture[{map}], 2D;")?;
            }
            samples.push(Some(sample));
        }
        Ok(samples)
    }

    pub fn stages(&self) -> usize {
        self.stages.len()
    }

    pub fn ind_stages(&self) -> usize {
        self.ind_stages.len()
    }

    pub fn program(&self) -> String {
        let mut out = String::new();
        // Writing to a String can't fail
        let _ = self.emit(&mut out);
        out
    }

    fn emit(&self, out: &mut String) -> std::fmt::Result {
        writeln!(out, "!!ARBfp1.0\nTEMP reg0, reg1, reg2, reg3, tex, ras, a, b, c, d, r, t, u, v;")?;
        let samples = self.emit_samples(out)?;
        for i in 0..4 {
            writeln!(out, "MOV reg{i}, program.env[{i}];")?;
        }
        for (i, stage) in self.stages.iter().enumerate() {
            stage.emit(out, i, samples[i])?;
        }

        // The output comes from wherever the last stage wrote to
        let (color_dest, alpha_dest) = self.stages.last()
            .map_or((0, 0), |s| ((s.color_env >> 22) & 3, (s.alpha_env >> 22) & 3));
        writeln!(out, "MOV_SAT r.rgb, reg{color_dest};\nMOV_SAT r.a, reg{alpha_dest};")?;

        let [func0, func1, op] = [self.alpha_test & 7, (self.alpha_test >> 3) & 7, (self.alpha_test >> 6) & 3];
        // ALWAYS on both sides can't reject anything with AND or OR
        if !(func0 == 7 && func1 == 7 && op <= 1) {
            writeln!(out, "MAD t, r.a, {{255.0, 255.0, 255.0, 255.0}}, {HALF};\nFLR t, t;")?;
            for (dest, func, reference) in [("a", func0, "x"), ("b", func1, "y")] {
                let r = format!("program.env[{ENV_REF}].{reference}");
                match func {
                    0 => writeln!(out, "MOV {dest}, {ZERO};")?,
                    1 => writeln!(out, "SLT {dest}, t, {r};")?,
                    2 => writeln!(out, "SGE u, t, {r};\nSGE v, {r}, t;\nMUL {dest}, u, v;")?,
                    3 => writeln!(out, "SGE {dest}, {r}, t;")?,
                    4 => writeln!(out, "SLT {dest}, {r}, t;")?,
                    5 => writeln!(out, "SLT u, t, {r};\nSLT v, {r}, t;\nADD {dest}, u, v;")?,
                    6 => writeln!(out, "SGE {dest}, t, {r};")?,
                    _ => writeln!(out, "MOV {dest}, {ONE};")?,
                }
            }
            // AND, OR, XOR, XNOR of the two, in terms of how many passed
            writeln!(out, "ADD t, a, b;")?;
            let pass = ["SLT t, {1.5, 1.5, 1.5, 1.5}, t;", "SLT t, {0.5, 0.5, 0.5, 0.5}, t;",
                        "ADD t, t, {-1.0, -1.0, -1.0, -1.0};\nABS t, t;\nSLT t, t, {0.5, 0.5, 0.5, 0.5};",
                        "ADD t, t, {-1.0, -1.0, -1.0, -1.0};\nABS t, t;\nSLT t, {0.5, 0.5, 0.5, 0.5}, t;"];
            writeln!(out, "{}\nSUB t, t, {HALF};\nKIL t;", pass[op as usize])?;
        }
        writeln!(out, "MOV result.color, r;\nEND")
    }
}
