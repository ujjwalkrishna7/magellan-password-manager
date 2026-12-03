//! The Magellan mark: a 16x16 pixel-art crest. A vault dial with a keyhole, crowned by two small
//! horns (a nod to the warden the app is named after), white on a black tile, with the keyhole
//! as the one green pixel group. The same bitmap is drawn as crisp squares (nav, icons), as a
//! dot-matrix display (hero), and by a tiny rasteriser (window, tray and extension icons).

use crate::pixel;
use crate::theme;
use eframe::egui::{self, Color32, Painter, Pos2, Rect, Stroke, StrokeKind, Vec2};

/// `h` horn, `#` dial, `k` keyhole.
const BITMAP: [&str; 16] = [
    ".h............h.",
    ".hh..........hh.",
    "..hh........hh..",
    "..hhh......hhh..",
    "...##########...",
    "...##......##...",
    "..##........##..",
    "..#..........#..",
    ".##....kk....##.",
    ".#....kkkk....#.",
    ".#....kkkk....#.",
    ".##....kk....##.",
    "..#....kk....#..",
    "..##...kk...##..",
    "...##......##...",
    ".....######.....",
];
const N: usize = 16;
/// Tile size in bitmap cells (two cells of margin round the art).
const TILE_CELLS: f32 = 20.0;

const TILE: [u8; 3] = [0x05, 0x05, 0x05];
const RIM: [u8; 3] = [0x4a, 0x4a, 0x4a];
const HORN: [u8; 3] = [0xff, 0xff, 0xff];
const DIAL: [u8; 3] = [0xc4, 0xc4, 0xc4];
const KEY: [u8; 3] = [0x4d, 0xff, 0x88];

fn c32(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

fn cell(x: usize, y: usize) -> Option<[u8; 3]> {
    match BITMAP[y].as_bytes()[x] {
        b'h' => Some(HORN),
        b'#' => Some(DIAL),
        b'k' => Some(KEY),
        _ => None,
    }
}

/// Crisp pixel-art mark inside a black tile.
pub fn paint(painter: &Painter, rect: Rect) {
    let size = rect.width().min(rect.height());
    let tile = Rect::from_center_size(rect.center(), Vec2::splat(size));
    painter.rect_filled(tile, (size * 0.08) as u8, c32(TILE));
    painter.rect_stroke(tile, (size * 0.08) as u8, Stroke::new(1.0, c32(RIM)), StrokeKind::Inside);
    let ppp = painter.pixels_per_point();
    let px = ((size / TILE_CELLS) * ppp).floor().max(1.0) / ppp;
    let art = px * N as f32;
    let o = Pos2::new(((tile.center().x - art / 2.0) * ppp).round() / ppp, ((tile.center().y - art / 2.0) * ppp).round() / ppp);
    for y in 0..N {
        for x in 0..N {
            if let Some(c) = cell(x, y) {
                painter.rect_filled(Rect::from_min_size(o + Vec2::new(x as f32 * px, y as f32 * px), Vec2::splat(px)), 0.0, c32(c));
            }
        }
    }
}

/// Dot-matrix rendering for large sizes: a 20x20 LED panel with the crest lit, unlit LEDs
/// faintly visible, a scan line that sweeps down (stepped) and the keyhole pulsing green.
pub fn paint_matrix(painter: &Painter, rect: Rect, frame: u64) {
    let size = rect.width().min(rect.height());
    let pitch = size / TILE_CELLS;
    let origin = rect.center() - Vec2::splat(size / 2.0) + Vec2::splat(pitch / 2.0);
    let scan = (frame % 40) as i32 - 10; // row of the scan line (off-panel part of the time)
    let pulse = 0.6 + 0.4 * ((frame % 24) as f32 / 24.0 * std::f32::consts::TAU).sin();
    let r = pitch * 0.34;
    for gy in 0..TILE_CELLS as i32 {
        for gx in 0..TILE_CELLS as i32 {
            let c = origin + Vec2::new(gx as f32, gy as f32) * pitch;
            let (bx, by) = (gx - 2, gy - 2);
            let lit = if (0..N as i32).contains(&bx) && (0..N as i32).contains(&by) { cell(bx as usize, by as usize) } else { None };
            let near_scan = (gy - scan).abs() <= 0;
            match lit {
                Some(col) => {
                    let mut color = c32(col);
                    if col == KEY {
                        theme::glow(painter, Rect::from_center_size(c, Vec2::splat(pitch)), 2.0, theme::alpha(color, (110.0 * pulse) as u8), pitch * 1.6);
                        color = theme::mix(theme::mix(color, Color32::BLACK, 0.35), color, pulse);
                    }
                    if near_scan {
                        theme::glow(painter, Rect::from_center_size(c, Vec2::splat(pitch * 0.8)), 2.0, Color32::from_white_alpha(90), pitch);
                    }
                    painter.circle_filled(c, r * if near_scan { 1.2 } else { 1.0 }, color);
                }
                None => {
                    painter.circle_filled(c, r * 0.8, Color32::from_white_alpha(if near_scan { 46 } else { 16 }));
                }
            }
        }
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

/// Blocky pixel wordmark. Returns the width used.
pub fn wordmark(painter: &Painter, left_center: Pos2, scale: f32, color: Color32) -> f32 {
    let scale = pixel::snap_scale(painter, scale);
    let m = pixel::measure("MAGELLAN", scale);
    pixel::paint(painter, Pos2::new(left_center.x, left_center.y - m.y / 2.0), "MAGELLAN", scale, color);
    m.x
}

/// Nav-header lockup: mark, blocky wordmark and a barcode underline.
pub fn lockup(ui: &mut egui::Ui, mark: f32, scale: f32) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, mark), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        let p = theme::pal();
        let m = Rect::from_min_size(rect.min, Vec2::splat(mark));
        paint(ui.painter(), m);
        let x = m.right() + 10.0;
        let ww = wordmark(ui.painter(), Pos2::new(x, rect.top() + mark * 0.36), scale, p.text);
        theme::barcode(ui.painter(), Rect::from_min_size(Pos2::new(x, rect.top() + mark * 0.68), Vec2::new(ww, 4.0)), 0x0a6e11a, p.faint);
    }
}

// ---------------------------------------------------------------------------------------------
// Software rasteriser (window icon, tray icon, .ico and extension icon source)
// ---------------------------------------------------------------------------------------------

/// Straight (non-premultiplied) RGBA pixels, `px` x `px`. The crest is drawn with nearest-
/// neighbour cells so it stays pixel-art at every size; at 16 px it fills the tile 1:1.
pub fn rasterize(px: usize) -> Vec<u8> {
    rasterize_detail(px, px >= 40)
}

/// `detail` keeps the margin and rim (dropped for tiny icons, where every pixel counts).
pub fn rasterize_detail(px: usize, detail: bool) -> Vec<u8> {
    let mut out = vec![0u8; px * px * 4];
    let cells = if detail { TILE_CELLS } else { N as f32 };
    let cell_px = (px as f32 / cells).floor().max(1.0);
    let art = cell_px * N as f32;
    let off = ((px as f32 - art) / 2.0).floor();
    let radius = if detail { px as f32 * 0.08 } else { 0.0 };
    for y in 0..px {
        for x in 0..px {
            // rounded-square tile with a 1 px rim
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let (qx, qy) = ((fx - px as f32 / 2.0).abs() - (px as f32 / 2.0 - radius), (fy - px as f32 / 2.0).abs() - (px as f32 / 2.0 - radius));
            let d = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - radius;
            if d > 0.0 {
                continue;
            }
            let a = (-d).clamp(0.0, 1.0);
            let mut col = if detail && d > -1.0 { RIM } else { TILE };
            let (cx, cy) = (((x as f32 - off) / cell_px).floor(), ((y as f32 - off) / cell_px).floor());
            if cx >= 0.0 && cy >= 0.0 && (cx as usize) < N && (cy as usize) < N {
                if let Some(c) = cell(cx as usize, cy as usize) {
                    col = c;
                }
            }
            let o = (y * px + x) * 4;
            out[o..o + 3].copy_from_slice(&col);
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

    #[test]
    fn bitmap_is_square() {
        assert!(super::BITMAP.iter().all(|r| r.len() == super::N));
    }

    /// Writes the raw RGBA rasters used to build `crates/app/assets/magellan.ico` and the
    /// extension icons: `MAGELLAN_LOGO_OUT=<dir> cargo test -p magellan -- --ignored dump_logo`.
    #[test]
    #[ignore]
    fn dump_logo() {
        let dir = std::env::var("MAGELLAN_LOGO_OUT").expect("set MAGELLAN_LOGO_OUT");
        for px in [16usize, 24, 32, 48, 64, 128, 256] {
            std::fs::write(format!("{dir}/logo{px}.rgba"), super::rasterize(px)).unwrap();
        }
    }
}
