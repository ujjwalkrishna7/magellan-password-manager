//! Vector icon set, drawn with egui's painter on a 24x24 grid (so they scale crisply and need no
//! font glyphs). Stroke style: round caps, round joins, ~1.7 units wide.

use eframe::egui::{self, Color32, Painter, Pos2, Rect, Shape, Stroke, StrokeKind, Vec2};
use std::f32::consts::{PI, TAU};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Icon {
    Grid,
    Star,
    StarFill,
    Key,
    Card,
    Identity,
    Note,
    Folder,
    Trash,
    Dice,
    ShieldCheck,
    Sync,
    Import,
    Export,
    Gear,
    Lock,
    Copy,
    Eye,
    EyeOff,
    Plus,
    Search,
    Check,
    Close,
    External,
    Passkey,
    Globe,
    Puzzle,
    ChevronRight,
    ChevronDown,
    ChevronUp,
    Edit,
    Info,
    Warning,
    Refresh,
    ArrowLeft,
    Keyboard,
    Folder2,
    Clock,
    Palette,
    Pin,
}

struct Pen<'a> {
    p: &'a Painter,
    o: Pos2,
    k: f32,
    col: Color32,
    w: f32,
}

impl<'a> Pen<'a> {
    fn pt(&self, x: f32, y: f32) -> Pos2 {
        self.o + Vec2::new(x, y) * self.k
    }
    fn pts(&self, v: &[(f32, f32)]) -> Vec<Pos2> {
        v.iter().map(|&(x, y)| self.pt(x, y)).collect()
    }
    fn stroke_path(&self, pts: Vec<Pos2>, closed: bool) {
        if pts.len() < 2 {
            return;
        }
        if closed {
            self.p.add(Shape::closed_line(pts, Stroke::new(self.w, self.col)));
        } else {
            self.p.add(Shape::line(pts.clone(), Stroke::new(self.w, self.col)));
            // round caps
            for e in [pts[0], pts[pts.len() - 1]] {
                self.p.circle_filled(e, self.w * 0.5, self.col);
            }
        }
    }
    fn line(&self, v: &[(f32, f32)]) {
        self.stroke_path(self.pts(v), false);
    }
    /// Polyline with rounded corners (radius in icon units).
    fn rpath(&self, v: &[(f32, f32)], r: f32, closed: bool) {
        let n = v.len();
        let mut out: Vec<Pos2> = vec![];
        let get = |i: usize| Vec2::new(v[i].0, v[i].1);
        #[allow(clippy::needless_range_loop)] // the neighbours (i-1, i+1) are needed too
        for i in 0..n {
            let corner = (closed || (i > 0 && i + 1 < n)) && n > 2;
            if !corner {
                out.push(self.pt(v[i].0, v[i].1));
                continue;
            }
            let prev = get((i + n - 1) % n);
            let cur = get(i);
            let next = get((i + 1) % n);
            let d1 = (prev - cur).normalized();
            let d2 = (next - cur).normalized();
            let rr = r.min((prev - cur).length() * 0.5).min((next - cur).length() * 0.5);
            let a = cur + d1 * rr;
            let b = cur + d2 * rr;
            for s in 0..=6 {
                let t = s as f32 / 6.0;
                // quadratic bezier a -> cur -> b
                let q = a * (1.0 - t) * (1.0 - t) + cur * (2.0 * (1.0 - t) * t) + b * (t * t);
                out.push(self.pt(q.x, q.y));
            }
        }
        self.stroke_path(out, closed);
    }
    fn circle(&self, cx: f32, cy: f32, r: f32) {
        self.p.circle_stroke(self.pt(cx, cy), r * self.k, Stroke::new(self.w, self.col));
    }
    fn dot(&self, cx: f32, cy: f32, r: f32) {
        self.p.circle_filled(self.pt(cx, cy), r * self.k, self.col);
    }
    fn rrect(&self, x: f32, y: f32, w: f32, h: f32, r: f32) {
        let rect = Rect::from_min_size(self.pt(x, y), Vec2::new(w, h) * self.k);
        self.p.rect_stroke(rect, r * self.k, Stroke::new(self.w, self.col), StrokeKind::Middle);
    }
    fn arc_pts(&self, cx: f32, cy: f32, r: f32, a0: f32, a1: f32) -> Vec<(f32, f32)> {
        let n = ((a1 - a0).abs() / TAU * 40.0).ceil().max(6.0) as usize;
        (0..=n)
            .map(|i| {
                let a = a0 + (a1 - a0) * i as f32 / n as f32;
                (cx + r * a.cos(), cy + r * a.sin())
            })
            .collect()
    }
    fn arc(&self, cx: f32, cy: f32, r: f32, a0: f32, a1: f32) {
        let pts = self.arc_pts(cx, cy, r, a0, a1);
        self.line(&pts);
    }
    /// Arrow head at the end of a clockwise arc.
    fn arc_head(&self, cx: f32, cy: f32, r: f32, a: f32) {
        let end = (cx + r * a.cos(), cy + r * a.sin());
        let t = (-a.sin(), a.cos()); // clockwise tangent
        let n = (a.cos(), a.sin()); // outward normal
        let back = |s: f32| (end.0 - t.0 * 4.2 + n.0 * s, end.1 - t.1 * 4.2 + n.1 * s);
        self.line(&[back(3.2), end, back(-3.2)]);
    }
}

pub fn paint(painter: &Painter, rect: Rect, icon: Icon, col: Color32) {
    let size = rect.width().min(rect.height());
    let k = size / 24.0;
    let o = rect.center() - Vec2::splat(size / 2.0);
    let w = (1.75 * k).clamp(1.25, 3.2);
    let p = Pen { p: painter, o, k, col, w };
    match icon {
        Icon::Grid => {
            for (x, y) in [(3.5, 3.5), (13.5, 3.5), (3.5, 13.5), (13.5, 13.5)] {
                p.rrect(x, y, 7.0, 7.0, 2.2);
            }
        }
        Icon::Star | Icon::StarFill => {
            let pts: Vec<(f32, f32)> = (0..10)
                .map(|i| {
                    let a = -PI / 2.0 + i as f32 * PI / 5.0;
                    let r = if i % 2 == 0 { 9.6 } else { 4.4 };
                    (12.0 + r * a.cos(), 12.9 + r * a.sin())
                })
                .collect();
            if icon == Icon::StarFill {
                // concave polygon: fill as triangle fan from centre
                let c = p.pt(12.0, 12.9);
                let ps = p.pts(&pts);
                let mut mesh = egui::Mesh::default();
                mesh.colored_vertex(c, col);
                for q in &ps {
                    mesh.colored_vertex(*q, col);
                }
                for i in 0..10u32 {
                    mesh.add_triangle(0, 1 + i, 1 + (i + 1) % 10);
                }
                painter.add(Shape::mesh(mesh));
            }
            p.rpath(&pts, 1.0, true);
        }
        Icon::Key => {
            p.circle(7.6, 16.2, 4.3);
            p.line(&[(10.8, 13.0), (20.5, 3.5)]);
            p.line(&[(16.2, 7.6), (19.4, 10.8)]);
            p.line(&[(13.4, 10.4), (15.8, 12.8)]);
        }
        Icon::Card => {
            p.rrect(2.8, 5.0, 18.4, 14.0, 2.8);
            p.line(&[(2.8, 10.0), (21.2, 10.0)]);
            p.line(&[(6.5, 15.2), (10.5, 15.2)]);
        }
        Icon::Identity => {
            p.circle(12.0, 8.0, 3.8);
            p.arc(12.0, 21.0, 7.8, PI, TAU);
        }
        Icon::Note => {
            p.rrect(4.8, 3.2, 14.4, 17.6, 2.6);
            p.line(&[(8.5, 8.2), (15.5, 8.2)]);
            p.line(&[(8.5, 12.0), (15.5, 12.0)]);
            p.line(&[(8.5, 15.8), (12.5, 15.8)]);
        }
        Icon::Folder | Icon::Folder2 => {
            p.rpath(&[(3.0, 18.0), (3.0, 5.8), (9.2, 5.8), (11.4, 8.4), (21.0, 8.4), (21.0, 18.0)], 1.8, true);
            if icon == Icon::Folder2 {
                p.line(&[(12.0, 11.8), (12.0, 15.6)]);
                p.line(&[(10.0, 13.7), (14.0, 13.7)]);
            }
        }
        Icon::Trash => {
            p.line(&[(4.0, 6.6), (20.0, 6.6)]);
            p.rpath(&[(9.0, 6.6), (9.0, 3.8), (15.0, 3.8), (15.0, 6.6)], 1.0, false);
            p.rpath(&[(6.0, 6.6), (6.9, 19.4), (17.1, 19.4), (18.0, 6.6)], 1.6, false);
            p.line(&[(10.2, 10.6), (10.2, 15.6)]);
            p.line(&[(13.8, 10.6), (13.8, 15.6)]);
        }
        Icon::Dice => {
            p.rrect(3.6, 3.6, 16.8, 16.8, 4.2);
            for (x, y) in [(8.6, 8.6), (15.4, 8.6), (12.0, 12.0), (8.6, 15.4), (15.4, 15.4)] {
                p.dot(x, y, 1.25);
            }
        }
        Icon::ShieldCheck => {
            p.rpath(&[(12.0, 2.8), (19.6, 5.6), (19.6, 11.6), (12.0, 21.2), (4.4, 11.6), (4.4, 5.6)], 2.4, true);
            p.line(&[(8.4, 11.8), (11.1, 14.5), (15.8, 9.0)]);
        }
        Icon::Sync => {
            p.arc(12.0, 12.0, 7.6, -2.75, -0.45);
            p.arc_head(12.0, 12.0, 7.6, -0.45);
            p.arc(12.0, 12.0, 7.6, 0.39, 2.69);
            p.arc_head(12.0, 12.0, 7.6, 2.69);
        }
        Icon::Refresh => {
            p.arc(12.0, 12.0, 7.6, -1.2, 4.0);
            p.arc_head(12.0, 12.0, 7.6, 4.0);
        }
        Icon::Import | Icon::Export => {
            p.rpath(&[(4.0, 14.5), (4.0, 19.0), (20.0, 19.0), (20.0, 14.5)], 1.6, false);
            if icon == Icon::Import {
                p.line(&[(12.0, 3.8), (12.0, 14.8)]);
                p.line(&[(7.8, 10.8), (12.0, 15.0), (16.2, 10.8)]);
            } else {
                p.line(&[(12.0, 15.0), (12.0, 4.0)]);
                p.line(&[(7.8, 8.2), (12.0, 4.0), (16.2, 8.2)]);
            }
        }
        Icon::Gear => {
            let mut pts = vec![];
            for i in 0..8 {
                let base = i as f32 * PI / 4.0;
                for (da, r) in [(-0.30, 7.4), (-0.17, 9.7), (0.17, 9.7), (0.30, 7.4)] {
                    let a = base + da;
                    pts.push((12.0 + r * a.cos(), 12.0 + r * a.sin()));
                }
            }
            p.rpath(&pts, 0.9, true);
            p.circle(12.0, 12.0, 3.1);
        }
        Icon::Lock => {
            p.rrect(4.8, 10.6, 14.4, 10.2, 2.8);
            let mut v = vec![(7.8, 10.6), (7.8, 8.2)];
            v.extend(p.arc_pts(12.0, 8.2, 4.2, PI, TAU));
            v.push((16.2, 10.6));
            p.line(&v);
            p.dot(12.0, 15.5, 1.3);
        }
        Icon::Copy => {
            p.rrect(8.6, 8.6, 12.0, 12.0, 2.6);
            p.rpath(&[(8.6, 15.4), (3.6, 15.4), (3.6, 3.6), (15.4, 3.6), (15.4, 8.6)], 2.4, false);
        }
        Icon::Eye | Icon::EyeOff => {
            let top: Vec<(f32, f32)> = (0..=16)
                .map(|i| {
                    let t = i as f32 / 16.0;
                    let (x0, y0, cx, cy, x1, y1) = (2.2, 12.0, 12.0, 2.6, 21.8, 12.0);
                    (x0 * (1.0 - t) * (1.0 - t) + cx * 2.0 * (1.0 - t) * t + x1 * t * t, y0 * (1.0 - t) * (1.0 - t) + cy * 2.0 * (1.0 - t) * t + y1 * t * t)
                })
                .collect();
            let bottom: Vec<(f32, f32)> = top.iter().map(|&(x, y)| (x, 24.0 - y)).collect();
            p.line(&top);
            p.line(&bottom);
            p.circle(12.0, 12.0, 3.0);
            if icon == Icon::EyeOff {
                p.line(&[(4.0, 4.0), (20.0, 20.0)]);
            }
        }
        Icon::Plus => {
            p.line(&[(12.0, 5.0), (12.0, 19.0)]);
            p.line(&[(5.0, 12.0), (19.0, 12.0)]);
        }
        Icon::Search => {
            p.circle(10.6, 10.6, 6.4);
            p.line(&[(15.4, 15.4), (20.4, 20.4)]);
        }
        Icon::Check => p.line(&[(4.6, 12.6), (9.8, 17.6), (19.4, 7.0)]),
        Icon::Close => {
            p.line(&[(6.0, 6.0), (18.0, 18.0)]);
            p.line(&[(18.0, 6.0), (6.0, 18.0)]);
        }
        Icon::External => {
            p.line(&[(14.6, 3.6), (20.4, 3.6), (20.4, 9.4)]);
            p.line(&[(10.6, 13.4), (20.4, 3.6)]);
            p.rpath(&[(11.0, 5.0), (4.6, 5.0), (4.6, 19.4), (19.0, 19.4), (19.0, 13.0)], 2.2, false);
        }
        Icon::Passkey => {
            // fingerprint-ish arches
            for (r, down) in [(3.0, 3.5), (6.2, 4.5), (9.4, 3.0)] {
                let mut v = vec![(12.0 - r, 13.0 + down)];
                v.extend(p.arc_pts(12.0, 13.0, r, PI, TAU));
                v.push((12.0 + r, 13.0 + down));
                p.line(&v);
            }
            p.line(&[(12.0, 13.0), (12.0, 20.5)]);
        }
        Icon::Globe => {
            p.circle(12.0, 12.0, 9.0);
            p.line(&[(3.0, 12.0), (21.0, 12.0)]);
            let ell: Vec<(f32, f32)> = (0..=32)
                .map(|i| {
                    let a = i as f32 / 32.0 * TAU;
                    (12.0 + 4.2 * a.cos(), 12.0 + 9.0 * a.sin())
                })
                .collect();
            p.stroke_path(p.pts(&ell), true);
        }
        Icon::Puzzle => {
            let mut v = vec![(3.6, 9.0), (7.0, 9.0)];
            v.extend(p.arc_pts(9.6, 9.0, 2.6, PI, TAU));
            v.extend([(12.2, 9.0), (20.4, 9.0)]);
            v.extend([(20.4, 20.4), (3.6, 20.4)]);
            // right knob drawn as a separate arc on the right edge of a smaller body
            p.stroke_path(p.pts(&v), true);
        }
        Icon::ChevronRight => p.line(&[(9.0, 5.5), (15.5, 12.0), (9.0, 18.5)]),
        Icon::ChevronDown => p.line(&[(5.5, 9.0), (12.0, 15.5), (18.5, 9.0)]),
        Icon::ChevronUp => p.line(&[(5.5, 15.0), (12.0, 8.5), (18.5, 15.0)]),
        Icon::ArrowLeft => {
            p.line(&[(19.0, 12.0), (5.0, 12.0)]);
            p.line(&[(11.0, 6.0), (5.0, 12.0), (11.0, 18.0)]);
        }
        Icon::Edit => {
            p.rpath(&[(4.4, 19.6), (5.4, 14.6), (15.6, 4.4), (19.6, 8.4), (9.4, 18.6)], 1.0, true);
            p.line(&[(13.0, 7.0), (17.0, 11.0)]);
        }
        Icon::Info => {
            p.circle(12.0, 12.0, 9.0);
            p.line(&[(12.0, 11.0), (12.0, 16.6)]);
            p.dot(12.0, 7.7, 1.15);
        }
        Icon::Warning => {
            p.rpath(&[(12.0, 3.6), (21.0, 19.6), (3.0, 19.6)], 2.2, true);
            p.line(&[(12.0, 9.6), (12.0, 14.0)]);
            p.dot(12.0, 16.9, 1.1);
        }
        Icon::Keyboard => {
            p.rrect(2.4, 6.0, 19.2, 12.0, 2.8);
            for x in [6.4, 10.0, 13.6, 17.2] {
                p.dot(x, 10.0, 0.9);
            }
            p.line(&[(7.0, 14.4), (17.0, 14.4)]);
        }
        Icon::Clock => {
            p.circle(12.0, 12.0, 9.0);
            p.line(&[(12.0, 6.6), (12.0, 12.0), (15.6, 14.0)]);
        }
        Icon::Pin => {
            p.rpath(&[(8.0, 2.8), (16.0, 2.8), (16.0, 6.4), (15.0, 7.4), (15.0, 11.2), (18.6, 14.2), (18.6, 16.6), (5.4, 16.6), (5.4, 14.2), (9.0, 11.2), (9.0, 7.4), (8.0, 6.4)], 1.2, true);
            p.line(&[(12.0, 16.6), (12.0, 21.8)]);
        }
        Icon::Palette => {
            p.circle(12.0, 12.0, 9.0);
            p.dot(8.4, 10.4, 1.2);
            p.dot(12.0, 7.8, 1.2);
            p.dot(15.8, 10.4, 1.2);
            p.dot(15.4, 14.6, 1.2);
        }
    }
}

/// Allocate a square, paint an icon in it.
pub fn show(ui: &mut egui::Ui, icon: Icon, size: f32, col: Color32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint(ui.painter(), rect, icon, col);
    }
    resp
}
