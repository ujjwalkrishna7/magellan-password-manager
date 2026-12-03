//! Pixel-art layer: a hand-drawn 5x7 bitmap font drawn as blocky squares (display type, codes)
//! or round LEDs (dot-matrix readouts), lens glints, a stepped block spinner and the animated
//! dot-matrix noise field. Pixels snap to the physical grid so they stay crisp at any scale.

use crate::theme;
use eframe::egui::{Color32, Painter, Pos2, Rect, Sense, Stroke, Ui, Vec2};

/// Rows of a glyph, top to bottom; bit 4 is the leftmost column.
type Glyph = [u8; 7];

const fn g(rows: [&str; 7]) -> Glyph {
    let mut out = [0u8; 7];
    let mut r = 0;
    while r < 7 {
        let b = rows[r].as_bytes();
        let mut c = 0;
        while c < 5 {
            if b[c] == b'#' {
                out[r] |= 1 << (4 - c);
            }
            c += 1;
        }
        r += 1;
    }
    out
}

fn glyph(c: char) -> Glyph {
    const A: Glyph = g([".###.", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"]);
    const B: Glyph = g(["####.", "#...#", "#...#", "####.", "#...#", "#...#", "####."]);
    const C: Glyph = g([".###.", "#...#", "#....", "#....", "#....", "#...#", ".###."]);
    const D: Glyph = g(["####.", "#...#", "#...#", "#...#", "#...#", "#...#", "####."]);
    const E: Glyph = g(["#####", "#....", "#....", "####.", "#....", "#....", "#####"]);
    const F: Glyph = g(["#####", "#....", "#....", "####.", "#....", "#....", "#...."]);
    const G: Glyph = g([".###.", "#...#", "#....", "#.###", "#...#", "#...#", ".####"]);
    const H: Glyph = g(["#...#", "#...#", "#...#", "#####", "#...#", "#...#", "#...#"]);
    const I: Glyph = g([".###.", "..#..", "..#..", "..#..", "..#..", "..#..", ".###."]);
    const J: Glyph = g(["..###", "...#.", "...#.", "...#.", "#..#.", "#..#.", ".##.."]);
    const K: Glyph = g(["#...#", "#..#.", "#.#..", "##...", "#.#..", "#..#.", "#...#"]);
    const L: Glyph = g(["#....", "#....", "#....", "#....", "#....", "#....", "#####"]);
    const M: Glyph = g(["#...#", "##.##", "#.#.#", "#.#.#", "#...#", "#...#", "#...#"]);
    const N: Glyph = g(["#...#", "#...#", "##..#", "#.#.#", "#..##", "#...#", "#...#"]);
    const O: Glyph = g([".###.", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."]);
    const P: Glyph = g(["####.", "#...#", "#...#", "####.", "#....", "#....", "#...."]);
    const Q: Glyph = g([".###.", "#...#", "#...#", "#...#", "#.#.#", "#..#.", ".##.#"]);
    const R: Glyph = g(["####.", "#...#", "#...#", "####.", "#.#..", "#..#.", "#...#"]);
    const S: Glyph = g([".####", "#....", "#....", ".###.", "....#", "....#", "####."]);
    const T: Glyph = g(["#####", "..#..", "..#..", "..#..", "..#..", "..#..", "..#.."]);
    const U: Glyph = g(["#...#", "#...#", "#...#", "#...#", "#...#", "#...#", ".###."]);
    const V: Glyph = g(["#...#", "#...#", "#...#", "#...#", "#...#", ".#.#.", "..#.."]);
    const W: Glyph = g(["#...#", "#...#", "#...#", "#.#.#", "#.#.#", "#.#.#", ".#.#."]);
    const X: Glyph = g(["#...#", "#...#", ".#.#.", "..#..", ".#.#.", "#...#", "#...#"]);
    const Y: Glyph = g(["#...#", "#...#", ".#.#.", "..#..", "..#..", "..#..", "..#.."]);
    const Z: Glyph = g(["#####", "....#", "...#.", "..#..", ".#...", "#....", "#####"]);
    const D0: Glyph = g([".###.", "#...#", "#..##", "#.#.#", "##..#", "#...#", ".###."]);
    const D1: Glyph = g(["..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."]);
    const D2: Glyph = g([".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"]);
    const D3: Glyph = g(["#####", "...#.", "..#..", "...#.", "....#", "#...#", ".###."]);
    const D4: Glyph = g(["...#.", "..##.", ".#.#.", "#..#.", "#####", "...#.", "...#."]);
    const D5: Glyph = g(["#####", "#....", "####.", "....#", "....#", "#...#", ".###."]);
    const D6: Glyph = g(["..##.", ".#...", "#....", "####.", "#...#", "#...#", ".###."]);
    const D7: Glyph = g(["#####", "....#", "...#.", "..#..", ".#...", ".#...", ".#..."]);
    const D8: Glyph = g([".###.", "#...#", "#...#", ".###.", "#...#", "#...#", ".###."]);
    const D9: Glyph = g([".###.", "#...#", "#...#", ".####", "....#", "...#.", ".##.."]);
    const SP: Glyph = g([".....", ".....", ".....", ".....", ".....", ".....", "....."]);
    const DASH: Glyph = g([".....", ".....", ".....", ".###.", ".....", ".....", "....."]);
    const DOT: Glyph = g([".....", ".....", ".....", ".....", ".....", ".##..", ".##.."]);
    const SLASH: Glyph = g(["....#", "....#", "...#.", "..#..", ".#...", "#....", "#...."]);
    const COLON: Glyph = g([".....", ".##..", ".##..", ".....", ".##..", ".##..", "....."]);
    const UNDER: Glyph = g([".....", ".....", ".....", ".....", ".....", ".....", "#####"]);
    const GT: Glyph = g([".#...", "..#..", "...#.", "....#", "...#.", "..#..", ".#..."]);
    const LT: Glyph = g(["...#.", "..#..", ".#...", "#....", ".#...", "..#..", "...#."]);
    const BANG: Glyph = g(["..#..", "..#..", "..#..", "..#..", "..#..", ".....", "..#.."]);
    const QUEST: Glyph = g([".###.", "#...#", "....#", "...#.", "..#..", ".....", "..#.."]);
    const PLUS: Glyph = g([".....", "..#..", "..#..", "#####", "..#..", "..#..", "....."]);
    const HASH: Glyph = g([".#.#.", ".#.#.", "#####", ".#.#.", "#####", ".#.#.", ".#.#."]);
    const PCT: Glyph = g(["##..#", "##..#", "...#.", "..#..", ".#...", "#..##", "#..##"]);
    const STAR: Glyph = g([".....", "..#..", "#.#.#", ".###.", "#.#.#", "..#..", "....."]);
    match c.to_ascii_uppercase() {
        'A' => A,
        'B' => B,
        'C' => C,
        'D' => D,
        'E' => E,
        'F' => F,
        'G' => G,
        'H' => H,
        'I' => I,
        'J' => J,
        'K' => K,
        'L' => L,
        'M' => M,
        'N' => N,
        'O' => O,
        'P' => P,
        'Q' => Q,
        'R' => R,
        'S' => S,
        'T' => T,
        'U' => U,
        'V' => V,
        'W' => W,
        'X' => X,
        'Y' => Y,
        'Z' => Z,
        '0' => D0,
        '1' => D1,
        '2' => D2,
        '3' => D3,
        '4' => D4,
        '5' => D5,
        '6' => D6,
        '7' => D7,
        '8' => D8,
        '9' => D9,
        ' ' => SP,
        '-' => DASH,
        '.' => DOT,
        '/' => SLASH,
        ':' => COLON,
        '_' => UNDER,
        '>' => GT,
        '<' => LT,
        '!' => BANG,
        '+' => PLUS,
        '#' => HASH,
        '%' => PCT,
        '*' => STAR,
        _ => QUEST,
    }
}

/// Size of `text` at `scale` (one font pixel = `scale` points).
pub fn measure(text: &str, scale: f32) -> Vec2 {
    let n = text.chars().count() as f32;
    Vec2::new((n * 6.0 - 1.0).max(0.0) * scale, 7.0 * scale)
}

/// The nearest scale at which one font pixel covers a whole number of physical pixels.
pub fn crisp(ppp: f32, scale: f32) -> f32 {
    (scale * ppp).round().max(1.0) / ppp
}

/// `scale` snapped so each font pixel is a whole number of physical pixels for this painter.
pub fn snap_scale(painter: &Painter, scale: f32) -> f32 {
    crisp(painter.pixels_per_point(), scale)
}

/// Snap to the physical pixel grid so squares never blur.
fn snap(painter: &Painter, v: f32) -> f32 {
    let ppp = painter.pixels_per_point();
    (v * ppp).round() / ppp
}

/// Visit every lit font pixel of `text` laid out at `pos`: (column, row, top-left).
fn each_pixel(painter: &Painter, pos: Pos2, text: &str, scale: f32, mut f: impl FnMut(usize, usize, Pos2)) {
    let (x0, y0) = (snap(painter, pos.x), snap(painter, pos.y));
    for (i, ch) in text.chars().enumerate() {
        let gl = glyph(ch);
        for (row, bits) in gl.iter().enumerate() {
            for col in 0..5 {
                if bits & (1 << (4 - col)) != 0 {
                    f(i * 6 + col, row, Pos2::new(x0 + (i * 6 + col) as f32 * scale, y0 + row as f32 * scale));
                }
            }
        }
    }
}

/// Blocky pixel lettering (square pixels; horizontal runs merged so there are no seams).
pub fn paint(painter: &Painter, pos: Pos2, text: &str, scale: f32, color: Color32) {
    let (x0, y0) = (snap(painter, pos.x), snap(painter, pos.y));
    for (i, ch) in text.chars().enumerate() {
        let gl = glyph(ch);
        let gx = x0 + i as f32 * 6.0 * scale;
        for (row, bits) in gl.iter().enumerate() {
            let mut col = 0;
            while col < 5 {
                if bits & (1 << (4 - col)) != 0 {
                    let start = col;
                    while col < 5 && bits & (1 << (4 - col)) != 0 {
                        col += 1;
                    }
                    let r = Rect::from_min_size(Pos2::new(gx + start as f32 * scale, y0 + row as f32 * scale), Vec2::new((col - start) as f32 * scale, scale));
                    painter.rect_filled(r, 0.0, color);
                } else {
                    col += 1;
                }
            }
        }
    }
}

/// Dot-matrix lettering: every font pixel is a round LED. With `unlit`, the whole 5x7 cell of
/// each character is drawn first in that colour, like a real dot-matrix display.
pub fn paint_dots(painter: &Painter, pos: Pos2, text: &str, scale: f32, color: Color32, unlit: Option<Color32>) {
    let r = (scale * 0.36).max(0.6);
    let half = Vec2::splat(scale / 2.0);
    if let Some(u) = unlit {
        let (x0, y0) = (snap(painter, pos.x), snap(painter, pos.y));
        for i in 0..text.chars().count() {
            for row in 0..7 {
                for col in 0..5 {
                    painter.circle_filled(Pos2::new(x0 + (i * 6 + col) as f32 * scale, y0 + row as f32 * scale) + half, r, u);
                }
            }
        }
    }
    each_pixel(painter, pos, text, scale, |_, _, p| {
        painter.circle_filled(p + half, r, color);
    });
}

// ---------------------------------------------------------------------------------------------
// Sprites
// ---------------------------------------------------------------------------------------------

/// A lens-flare glint: a bright point with bloom and a thin cross flare. `phase` 0..=3 pulses it
/// (0 = resting dot, 2 = full flare).
pub fn glint(painter: &Painter, center: Pos2, size: f32, phase: u64, color: Color32) {
    let k = [0.25, 0.6, 1.0, 0.6][(phase % 4) as usize];
    theme::glow(painter, Rect::from_center_size(center, Vec2::splat(size * 0.5 * k)), (size * 0.25) as u8, theme::alpha(color, (120.0 * k) as u8), size * 0.6 * k);
    let arm = size * k;
    let line = Stroke::new(1.0, theme::alpha(color, (200.0 * k) as u8));
    painter.line_segment([center - Vec2::new(arm, 0.0), center + Vec2::new(arm, 0.0)], line);
    painter.line_segment([center - Vec2::new(0.0, arm * 0.6), center + Vec2::new(0.0, arm * 0.6)], line);
    painter.circle_filled(center, (size * 0.09).max(1.2), Color32::WHITE);
}

/// Eight blocks chasing round a square: a stepped, pixel-art spinner (~12 fps).
pub fn block_spinner(ui: &mut Ui, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let frame = theme::pixel_frame(ui.ctx(), 12.0);
    let b = (size / 4.0).floor().max(2.0);
    let gap = (size - 3.0 * b) / 2.0;
    let cell = |i: usize| -> Pos2 {
        let (cx, cy) = [(0, 0), (1, 0), (2, 0), (2, 1), (2, 2), (1, 2), (0, 2), (0, 1)][i];
        Pos2::new(rect.left() + cx as f32 * (b + gap), rect.top() + cy as f32 * (b + gap))
    };
    let head = (frame % 8) as i32;
    for i in 0..8 {
        let age = (head - i).rem_euclid(8);
        let a = match age {
            0 => 255,
            1 => 160,
            2 => 90,
            _ => 30,
        };
        ui.painter().rect_filled(Rect::from_min_size(cell(i as usize), Vec2::splat(b)), 0.0, theme::alpha(color, a));
    }
    if !theme::motion() {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
    }
}

/// A dot-matrix field over `rect`: LEDs on a `step` grid whose brightness follows a slowly
/// drifting noise field, multiplied by `mask` (0..1 per point; 0 hides the dot).
pub fn noise_field(painter: &Painter, rect: Rect, step: f32, t: f32, color: Color32, mask: impl Fn(Pos2) -> f32) {
    let x0 = (rect.left() / step).ceil() * step;
    let y0 = (rect.top() / step).ceil() * step;
    let mut y = y0;
    while y < rect.bottom() {
        let mut x = x0;
        while x < rect.right() {
            let p = Pos2::new(x, y);
            let m = mask(p);
            if m > 0.0 {
                let n = theme::noise(x / 90.0 + t * 0.12, y / 90.0 - t * 0.07);
                // contour bands give the topographic "blob" look of the reference renders
                let band = ((n * 7.0).fract() - 0.5).abs() * 2.0;
                let v = (0.15 + 0.85 * band.powf(2.2)) * m;
                if v > 0.04 {
                    painter.circle_filled(p, step * (0.18 + 0.16 * v), theme::alpha(color, (v * 255.0) as u8));
                }
            }
            x += step;
        }
        y += step;
    }
}
