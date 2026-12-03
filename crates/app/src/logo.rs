//! The Magellan mark: a compass-rose star (two-tone faceted, brass) with a lock-dial pivot at its
//! heart, inside a deep ink-teal tile. The same geometry is used by the vector painter (in-app
//! hero/nav) and by a tiny software rasteriser (window icon, tray icon, .ico generation).

use crate::theme;
use eframe::egui::{self, Color32, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};

// Unit space: tile spans [-1, 1] on both axes.
const TILE_R: f32 = 0.44;
const RING_R: f32 = 0.70;
const ARM_LONG: f32 = 0.80;
const ARM_SHORT: f32 = 0.58;
const INNER: f32 = 0.135;
const PIVOT_R: f32 = 0.105;

const TILE: [u8; 3] = [0x0f, 0x2b, 0x31];
const TILE_HI: [u8; 3] = [0x15, 0x3d, 0x44];
const LIGHT: [u8; 3] = [0xf4, 0xd2, 0x8c];
const DARK: [u8; 3] = [0xc0, 0x8e, 0x3c];

fn c32(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

/// The eight facets: (apex, inner vertex, shade). Each arm has a light and a dark half.
fn facets() -> [([f32; 2], [f32; 2], bool); 8] {
    let (l, s, i) = (ARM_LONG, ARM_SHORT, INNER);
    [
        ([0.0, -l], [-i, -i], true),
        ([0.0, -l], [i, -i], false),
        ([s, 0.0], [i, -i], true),
        ([s, 0.0], [i, i], false),
        ([0.0, l], [i, i], true),
        ([0.0, l], [-i, i], false),
        ([-s, 0.0], [-i, i], true),
        ([-s, 0.0], [-i, -i], false),
    ]
}

/// Paint the mark into `rect` (square). `detail` adds the ring and pivot on larger sizes.
pub fn paint(painter: &Painter, rect: Rect) {
    let size = rect.width().min(rect.height());
    let c = rect.center();
    let h = size / 2.0;
    let at = |x: f32, y: f32| c + Vec2::new(x, y) * h;
    painter.rect_filled(Rect::from_center_size(c, Vec2::splat(size)), TILE_R * h, c32(TILE));
    // soft top-left sheen
    if size >= 40.0 {
        let sheen = Rect::from_min_max(at(-1.0, -1.0), at(0.15, 0.15));
        painter.rect_filled(
            sheen.shrink(0.0),
            egui::CornerRadius { nw: (TILE_R * h) as u8, ne: 0, sw: 0, se: (0.5 * h) as u8 },
            Color32::from_rgba_unmultiplied(TILE_HI[0], TILE_HI[1], TILE_HI[2], 90),
        );
    }
    painter.rect_stroke(
        Rect::from_center_size(c, Vec2::splat(size)).shrink((0.02 * h).max(0.5)),
        TILE_R * h,
        Stroke::new((0.035 * h).max(1.0), Color32::from_rgba_unmultiplied(LIGHT[0], LIGHT[1], LIGHT[2], 70)),
        StrokeKind::Inside,
    );
    if size >= 44.0 {
        painter.circle_stroke(c, RING_R * h, Stroke::new((0.04 * h).max(1.0), Color32::from_rgba_unmultiplied(LIGHT[0], LIGHT[1], LIGHT[2], 95)));
    }
    if size >= 60.0 {
        for k in 0..4 {
            let a = std::f32::consts::FRAC_PI_4 + k as f32 * std::f32::consts::FRAC_PI_2;
            painter.circle_filled(at(RING_R * a.cos(), RING_R * a.sin()), 0.035 * h, c32(LIGHT));
        }
    }
    for (apex, inner, light) in facets() {
        let tri = vec![c, at(apex[0], apex[1]), at(inner[0], inner[1])];
        painter.add(Shape::convex_polygon(tri, c32(if light { LIGHT } else { DARK }), Stroke::NONE));
    }
    if size >= 30.0 {
        painter.circle_filled(c, PIVOT_R * h, c32(TILE));
        painter.circle_filled(c, PIVOT_R * 0.46 * h, c32(LIGHT));
    }
}

/// Allocate a square and paint the mark.
pub fn show(ui: &mut egui::Ui, size: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint(ui.painter(), rect);
    }
    resp
}

/// Spaced upper-case wordmark, drawn glyph by glyph. Returns the width used.
pub fn wordmark(painter: &Painter, left_center: Pos2, size: f32, color: Color32) -> f32 {
    let font = theme::font_semi(size);
    let tracking = size * 0.22;
    let mut x = left_center.x;
    for ch in "MAGELLAN".chars() {
        let g = painter.layout_no_wrap(ch.to_string(), font.clone(), color);
        painter.galley(Pos2::new(x, left_center.y - g.size().y / 2.0), g.clone(), color);
        x += g.size().x + tracking;
    }
    x - tracking - left_center.x
}

pub fn wordmark_width(painter: &Painter, size: f32) -> f32 {
    let font = theme::font_semi(size);
    let tracking = size * 0.22;
    let w: f32 = "MAGELLAN".chars().map(|ch| painter.layout_no_wrap(ch.to_string(), font.clone(), Color32::WHITE).size().x).sum();
    w + tracking * 7.0
}

/// Nav-header lockup: mark + wordmark, left-aligned.
pub fn lockup(ui: &mut egui::Ui, mark: f32, text: f32) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, mark), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        let m = Rect::from_min_size(rect.min, Vec2::splat(mark));
        paint(ui.painter(), m);
        wordmark(ui.painter(), Pos2::new(m.right() + 10.0, rect.center().y), text, theme::pal().text);
    }
}

/// Centered hero: large mark, wordmark and tagline.
pub fn hero(ui: &mut egui::Ui, mark: f32) {
    ui.vertical_centered(|ui| {
        show(ui, mark);
        ui.add_space(theme::S12);
        let size = 20.0;
        let w = wordmark_width(ui.painter(), size);
        let (rect, _) = ui.allocate_exact_size(Vec2::new(w, size + 6.0), egui::Sense::hover());
        wordmark(ui.painter(), Pos2::new(rect.left(), rect.center().y), size, theme::pal().text);
        ui.add_space(2.0);
        ui.label(theme::caption("Quantum-safe, local-first password vault"));
    });
}

// ---------------------------------------------------------------------------------------------
// Software rasteriser (window icon, tray icon, .ico source)
// ---------------------------------------------------------------------------------------------

fn tri_contains(p: [f32; 2], a: [f32; 2], b: [f32; 2], c: [f32; 2]) -> bool {
    let s = |p1: [f32; 2], p2: [f32; 2], p3: [f32; 2]| (p1[0] - p3[0]) * (p2[1] - p3[1]) - (p2[0] - p3[0]) * (p1[1] - p3[1]);
    let (d1, d2, d3) = (s(p, a, b), s(p, b, c), s(p, c, a));
    let neg = d1 < 0.0 || d2 < 0.0 || d3 < 0.0;
    let pos = d1 > 0.0 || d2 > 0.0 || d3 > 0.0;
    !(neg && pos)
}

fn blend(dst: &mut [f32; 4], src: [u8; 3], a: f32) {
    // dst is straight-alpha RGBA in 0..1 accumulated as premultiplied
    let inv = 1.0 - a;
    for i in 0..3 {
        dst[i] = src[i] as f32 / 255.0 * a + dst[i] * inv;
    }
    dst[3] = a + dst[3] * inv;
}

/// Colour of the mark at a unit-space point (premultiplied RGBA).
fn sample(x: f32, y: f32, detail: bool) -> [f32; 4] {
    let mut out = [0.0f32; 4];
    // rounded-square SDF
    let (qx, qy) = (x.abs() - (1.0 - TILE_R), y.abs() - (1.0 - TILE_R));
    let d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - TILE_R;
    if d > 0.0 {
        return out;
    }
    blend(&mut out, TILE, 1.0);
    if x + y < -0.2 {
        blend(&mut out, TILE_HI, 0.35);
    }
    if d > -0.035 {
        blend(&mut out, LIGHT, 0.27);
    }
    let r = (x * x + y * y).sqrt();
    if detail && (r - RING_R).abs() < 0.02 {
        blend(&mut out, LIGHT, 0.37);
    }
    for (apex, inner, light) in facets() {
        if tri_contains([x, y], [0.0, 0.0], apex, inner) {
            blend(&mut out, if light { LIGHT } else { DARK }, 1.0);
        }
    }
    if detail {
        if r < PIVOT_R {
            blend(&mut out, TILE, 1.0);
        }
        if r < PIVOT_R * 0.46 {
            blend(&mut out, LIGHT, 1.0);
        }
    }
    out
}

/// Straight (non-premultiplied) RGBA pixels, `px` x `px`, supersampled.
pub fn rasterize(px: usize) -> Vec<u8> {
    rasterize_detail(px, px >= 28)
}

/// `detail` adds the ring and the pivot (dropped for the tiny tray icon, where they would turn to mud).
pub fn rasterize_detail(px: usize, detail: bool) -> Vec<u8> {
    let ss = if px >= 128 { 3 } else { 4 };
    let mut out = vec![0u8; px * px * 4];
    for py in 0..px {
        for pxl in 0..px {
            let mut acc = [0.0f32; 4];
            for sy in 0..ss {
                for sx in 0..ss {
                    let u = (pxl as f32 + (sx as f32 + 0.5) / ss as f32) / px as f32 * 2.0 - 1.0;
                    let v = (py as f32 + (sy as f32 + 0.5) / ss as f32) / px as f32 * 2.0 - 1.0;
                    let s = sample(u, v, detail);
                    for i in 0..4 {
                        acc[i] += s[i];
                    }
                }
            }
            let n = (ss * ss) as f32;
            let a = acc[3] / n;
            let o = (py * px + pxl) * 4;
            if a > 0.0 {
                for i in 0..3 {
                    out[o + i] = ((acc[i] / n / a).clamp(0.0, 1.0) * 255.0).round() as u8;
                }
            }
            out[o + 3] = (a * 255.0).round() as u8;
        }
    }
    out
}

pub fn icon_data(px: usize) -> egui::IconData {
    egui::IconData { rgba: rasterize(px), width: px as u32, height: px as u32 }
}

#[cfg(test)]
mod tests {
    #[test]
    fn rasterizes_opaque_center() {
        let px = super::rasterize(64);
        assert_eq!(px.len(), 64 * 64 * 4);
        assert!(px[(32 * 64 + 32) * 4 + 3] > 0);
    }

    /// Writes the raw RGBA rasters used to build `crates/app/assets/magellan.ico`:
    /// `MAGELLAN_LOGO_OUT=<dir> cargo test -p magellan -- --ignored dump_logo`.
    #[test]
    #[ignore]
    fn dump_logo() {
        let dir = std::env::var("MAGELLAN_LOGO_OUT").expect("set MAGELLAN_LOGO_OUT");
        for px in [16usize, 24, 32, 48, 64, 128, 256] {
            std::fs::write(format!("{dir}/logo{px}.rgba"), super::rasterize(px)).unwrap();
        }
    }
}
