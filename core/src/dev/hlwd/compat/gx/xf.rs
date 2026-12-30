/// GX Transform Unit (XF)

#[derive(Debug, Clone)]
pub struct TransformUnit {
    /// Internal register file, indexed by XF register address
    pub regs: [u32; 0x1058],
}
impl Default for TransformUnit {
    fn default() -> Self {
        Self { regs: [0; 0x1058] }
    }
}
impl TransformUnit {
    pub fn read_reg(&self, addr: u16) -> u32 {
        self.regs[addr as usize]
    }
    pub fn write_reg(&mut self, addr: u16, val: u32) {
        self.regs[addr as usize] = val;
    }

    /// The light reaching a vertex (RGBA), as selected by a channel control register.  `eye` and
    /// `normal` are in eye space.
    pub fn light(&self, ctrl: u32, ambient: [u8; 4], eye: [f32; 3], normal: [f32; 3]) -> [u8; 4] {
        let mask = ((ctrl >> 2) & 0xf) | (((ctrl >> 11) & 0xf) << 4);
        let diffuse_fn = (ctrl >> 7) & 3;
        // 1 is specular, 3 spotlight, anything else doesn't attenuate
        let attn_fn = (ctrl >> 9) & 3;

        let mut sum = ambient.map(|v| v as f32);
        for i in (0..8).filter(|i| mask & (1 << i) != 0) {
            let base = 0x600 + i * 0x10;
            let vec3 = |offset: u16| core::array::from_fn(|i| f32::from_bits(self.read_reg(base + offset + i as u16)));
            let (cos_attn, dist_attn, pos, dir): ([f32; 3], [f32; 3], [f32; 3], [f32; 3]) = (vec3(4), vec3(7), vec3(10), vec3(13));
            let to_light: [f32; 3] = core::array::from_fn(|i| pos[i] - eye[i]);

            let quadratic = |k: [f32; 3], x: f32| k[0] + k[1] * x + k[2] * x * x;
            let (ldir, attn) = match attn_fn {
                1 => {
                    let a = if dot(normal, normalize(pos)) >= 0.0 { dot(normal, dir).max(0.0) } else { 0.0 };
                    (normalize(pos), quadratic(cos_attn, a).max(0.0) / quadratic(dist_attn, a))
                },
                3 => {
                    let dist = dot(to_light, to_light).sqrt();
                    let ldir = normalize(to_light);
                    let cos = dot(ldir, dir).max(0.0);
                    (ldir, quadratic(cos_attn, cos).max(0.0) / quadratic(dist_attn, dist))
                },
                _ => (normalize(to_light), 1.0),
            };
            let diffuse = match diffuse_fn {
                1 => dot(ldir, normal),
                2 => dot(ldir, normal).max(0.0),
                _ => 1.0,
            };
            let color = self.read_reg(base + 3).to_be_bytes();
            for (sum, c) in sum.iter_mut().zip(color) {
                *sum += attn * diffuse * c as f32;
            }
        }
        // NaN from degenerate attenuation ends up as zero
        sum.map(|v| v.round().clamp(0.0, 255.0) as u8)
    }
}

pub fn normalize(v: [f32; 3]) -> [f32; 3] {
    let len = dot(v, v).sqrt();
    if len == 0.0 { v } else { v.map(|v| v / len) }
}
fn dot(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}
