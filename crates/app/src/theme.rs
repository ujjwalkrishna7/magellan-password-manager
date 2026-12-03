//! Visual system ("Warden HUD"): a monochrome instrument-panel look. Black and white with
//! greys, hard chamfered edges, inverted tags, hazard stripes, barcodes, tick rulers and
//! dot-matrix fields, with one green signal colour used sparingly. Also: motion helpers, the
//! type scale, egui visuals and the embedded fonts (Inter for UI, JetBrains Mono for codes and
//! labels; display text uses `pixel`).

use eframe::egui::{self, epaint::Shadow, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2, Rect, RichText, Stroke, TextStyle, Theme, Vec2};
use magellan_core::generator::Strength;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

// ---------------------------------------------------------------------------------------------
// Spacing + radii scale (the HUD is square-cornered; radii stay for the few soft elements)
// ---------------------------------------------------------------------------------------------

pub const S4: f32 = 4.0;
pub const S8: f32 = 8.0;
pub const S12: f32 = 12.0;
pub const S16: f32 = 16.0;
pub const S24: f32 = 24.0;
pub const R_MD: u8 = 0;
/// Size of the cut corner on chamfered shapes (buttons, tags, dialogs).
pub const CUT: f32 = 7.0;

// ---------------------------------------------------------------------------------------------
// Appearance setting
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemeMode {
    pub const ALL: [ThemeMode; 3] = [ThemeMode::System, ThemeMode::Dark, ThemeMode::Light];
    pub fn label(&self) -> &'static str {
        match self {
            ThemeMode::System => "System",
            ThemeMode::Dark => "Dark",
            ThemeMode::Light => "Light",
        }
    }
    fn pref(&self) -> egui::ThemePreference {
        match self {
            ThemeMode::System => egui::ThemePreference::System,
            ThemeMode::Dark => egui::ThemePreference::Dark,
            ThemeMode::Light => egui::ThemePreference::Light,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Palette. Dark is a black instrument panel; light is the same panel printed on paper. `accent`
// is the ink colour of interactive elements (white / black); `venom` is the one green signal.
// ---------------------------------------------------------------------------------------------

pub struct Pal {
    pub dark: bool,
    /// Navigation rail (deepest layer).
    pub panel: Color32,
    /// Main content background.
    pub bg: Color32,
    /// Cards.
    pub surface: Color32,
    /// Raised / hovered surfaces.
    pub surface_hi: Color32,
    /// Inset fields.
    pub input: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub faint: Color32,
    pub accent: Color32,
    pub accent_hi: Color32,
    /// Ink on a filled accent shape.
    pub on_accent: Color32,
    pub accent_soft: Color32,
    /// The green signal: live states, the keyhole, good news.
    pub venom: Color32,
    pub venom_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub ok: Color32,
    pub ok_soft: Color32,
    pub shadow: Color32,
}

pub fn rgb(hex: u32) -> Color32 {
    Color32::from_rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}
fn rgba(hex: u32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied((hex >> 16) as u8, (hex >> 8) as u8, hex as u8, a)
}

fn pals() -> &'static (Pal, Pal) {
    static P: OnceLock<(Pal, Pal)> = OnceLock::new();
    P.get_or_init(|| {
        let dark = Pal {
            dark: true,
            panel: rgb(0x050505),
            bg: rgb(0x0a0a0a),
            surface: rgb(0x0f0f0f),
            surface_hi: rgb(0x1a1a1a),
            input: rgb(0x060606),
            border: rgb(0x262626),
            border_strong: rgb(0x454545),
            text: rgb(0xf0f0f0),
            muted: rgb(0x8f8f8f),
            faint: rgb(0x595959),
            accent: rgb(0xf0f0f0),
            accent_hi: rgb(0xffffff),
            on_accent: rgb(0x050505),
            accent_soft: rgba(0xffffff, 22),
            venom: rgb(0x4dff88),
            venom_soft: rgba(0x4dff88, 26),
            danger: rgb(0xff4747),
            danger_soft: rgba(0xff4747, 30),
            warn: rgb(0xffb02e),
            warn_soft: rgba(0xffb02e, 28),
            ok: rgb(0x4dff88),
            ok_soft: rgba(0x4dff88, 26),
            shadow: Color32::from_black_alpha(200),
        };
        let light = Pal {
            dark: false,
            panel: rgb(0xe4e4e0),
            bg: rgb(0xefefeb),
            surface: rgb(0xf7f7f4),
            surface_hi: rgb(0xe0e0db),
            input: rgb(0xfbfbf9),
            border: rgb(0xcbcbc5),
            border_strong: rgb(0x8f8f88),
            text: rgb(0x0d0d0d),
            muted: rgb(0x5a5a55),
            faint: rgb(0x8d8d87),
            accent: rgb(0x0d0d0d),
            accent_hi: rgb(0x000000),
            on_accent: rgb(0xf7f7f4),
            accent_soft: rgba(0x000000, 18),
            venom: rgb(0x0a8f3f),
            venom_soft: rgba(0x0a8f3f, 26),
            danger: rgb(0xd11f1f),
            danger_soft: rgba(0xd11f1f, 24),
            warn: rgb(0xa35a00),
            warn_soft: rgba(0xa35a00, 26),
            ok: rgb(0x0a8f3f),
            ok_soft: rgba(0x0a8f3f, 26),
            shadow: Color32::from_black_alpha(40),
        };
        (dark, light)
    })
}

static DARK: AtomicBool = AtomicBool::new(true);

/// The active palette. Cheap; call freely.
pub fn pal() -> &'static Pal {
    let p = pals();
    if DARK.load(Ordering::Relaxed) {
        &p.0
    } else {
        &p.1
    }
}

pub fn alpha(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Blend `b` over `a` by `t` (0..1).
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

/// Call at the top of every frame: keeps the palette in step with egui's resolved theme.
pub fn sync(ctx: &egui::Context) {
    let dark = ctx.theme() == Theme::Dark;
    if DARK.swap(dark, Ordering::Relaxed) != dark {
        ctx.request_repaint();
    }
}

pub fn set_mode(ctx: &egui::Context, mode: ThemeMode) {
    ctx.set_theme(mode.pref());
    // Resolve immediately so the very first frame already uses the right palette.
    let dark = match mode {
        ThemeMode::Dark => true,
        ThemeMode::Light => false,
        ThemeMode::System => ctx.system_theme().map(|t| t == Theme::Dark).unwrap_or(true),
    };
    DARK.store(dark, Ordering::Relaxed);
}

// ---------------------------------------------------------------------------------------------
// Motion. Transitions use egui's animation clock (which repaints only while something moves);
// ambient pixel animations are stepped (a few frames per second) and pause while the window is
// unfocused, so an idle or tray-hidden window stays cheap. "Reduce motion" turns both off.
// ---------------------------------------------------------------------------------------------

static REDUCE_MOTION: AtomicBool = AtomicBool::new(false);

pub fn set_reduce_motion(on: bool) {
    REDUCE_MOTION.store(on, Ordering::Relaxed);
}

/// Whether animations are on.
pub fn motion() -> bool {
    !REDUCE_MOTION.load(Ordering::Relaxed)
}

/// Animated 0..1 towards `on` over `secs` (instant when motion is reduced).
pub fn anim(ctx: &egui::Context, id: egui::Id, on: bool, secs: f32) -> f32 {
    ctx.animate_bool_with_time_and_easing(id, on, if motion() { secs } else { 0.0 }, egui::emath::easing::cubic_out)
}

/// Animated value towards `target` over `secs`.
pub fn anim_to(ctx: &egui::Context, id: egui::Id, target: f32, secs: f32) -> f32 {
    ctx.animate_value_with_time(id, target, if motion() { secs } else { 0.0 })
}

/// Whether the window has keyboard focus (ambient animations pause otherwise).
pub fn focused(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().focused.unwrap_or(true))
}

/// Seconds on the app clock (for ambient animations).
pub fn time(ctx: &egui::Context) -> f64 {
    ctx.input(|i| i.time)
}

/// Current frame of a stepped (pixel-art) animation at `fps`, scheduling the next step.
/// Always 0 when motion is reduced; frozen while the window is unfocused.
pub fn pixel_frame(ctx: &egui::Context, fps: f32) -> u64 {
    if !motion() {
        return 0;
    }
    let t = time(ctx);
    if !focused(ctx) {
        return (t * fps as f64) as u64;
    }
    let step = 1.0 / fps as f64;
    let next = step - t.rem_euclid(step);
    ctx.request_repaint_after(std::time::Duration::from_secs_f64(next.max(0.004)));
    (t / step) as u64
}

/// Entrance progress 0..1 for something keyed by `id`: restarts whenever it was not drawn on the
/// previous frame, so dialogs, pages and rows animate in every time they appear.
pub fn appear(ctx: &egui::Context, id: egui::Id, secs: f32) -> f32 {
    if !motion() {
        return 1.0;
    }
    let now = time(ctx);
    let frame = ctx.cumulative_frame_nr();
    let (start, last): (f64, u64) = ctx.data(|d| d.get_temp(id)).unwrap_or((now, frame));
    let start = if frame > last + 1 { now } else { start };
    ctx.data_mut(|d| d.insert_temp(id, (start, frame)));
    let t = ((now - start) as f32 / secs).clamp(0.0, 1.0);
    if t < 1.0 {
        ctx.request_repaint();
    }
    t
}

pub fn ease_out_cubic(t: f32) -> f32 {
    1.0 - (1.0 - t.clamp(0.0, 1.0)).powi(3)
}

/// Overshooting ease (toasts).
pub fn ease_out_back(t: f32) -> f32 {
    let (c1, c3) = (1.40158, 2.40158);
    1.0 + c3 * (t - 1.0).powi(3) + c1 * (t - 1.0).powi(2)
}

/// The "decode" effect: characters resolve left to right out of glyph noise as `t` goes 0..1.
/// Spaces stay spaces so the word shapes are readable from the first frame.
pub fn scramble(text: &str, t: f32, seed: u64) -> String {
    if t >= 1.0 {
        return text.to_owned();
    }
    const NOISE: &[u8] = b"#%&@$*+=/<>0123456789ABCDEFXZ";
    let n = text.chars().count().max(1) as f32;
    let tick = (t * 24.0) as u64;
    text.chars()
        .enumerate()
        .map(|(i, c)| {
            if c.is_whitespace() || (i as f32) < t * n * 1.15 {
                c
            } else {
                let h = (i as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seed ^ tick.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                NOISE[(h >> 33) as usize % NOISE.len()] as char
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------
// HUD primitives
// ---------------------------------------------------------------------------------------------

/// Outline of `rect` with its top-left and bottom-right corners cut at 45 degrees.
pub fn chamfer(rect: Rect, cut: f32) -> Vec<Pos2> {
    let c = cut.min(rect.height() / 2.0).min(rect.width() / 2.0);
    vec![
        Pos2::new(rect.left() + c, rect.top()),
        rect.right_top(),
        Pos2::new(rect.right(), rect.bottom() - c),
        Pos2::new(rect.right() - c, rect.bottom()),
        rect.left_bottom(),
        Pos2::new(rect.left(), rect.top() + c),
    ]
}

/// Fill and/or stroke a chamfered rect.
pub fn chamfer_rect(painter: &egui::Painter, rect: Rect, cut: f32, fill: Color32, stroke: Stroke) {
    let pts = chamfer(rect, cut);
    if fill.a() > 0 {
        painter.add(egui::Shape::convex_polygon(pts.clone(), fill, Stroke::NONE));
    }
    if stroke.width > 0.0 && stroke.color.a() > 0 {
        painter.add(egui::Shape::closed_line(pts, stroke));
    }
}

/// L-shaped corner brackets on all four corners of `rect`.
pub fn brackets(painter: &egui::Painter, rect: Rect, len: f32, stroke: Stroke) {
    for (c, dx, dy) in [(rect.left_top(), 1.0, 1.0), (rect.right_top(), -1.0, 1.0), (rect.left_bottom(), 1.0, -1.0), (rect.right_bottom(), -1.0, -1.0)] {
        painter.line_segment([c, c + Vec2::new(dx * len, 0.0)], stroke);
        painter.line_segment([c, c + Vec2::new(0.0, dy * len)], stroke);
    }
}

/// Diagonal hazard stripes clipped to `rect`.
pub fn hazard(painter: &egui::Painter, rect: Rect, color: Color32, step: f32, offset: f32) {
    let clip = painter.with_clip_rect(rect.intersect(painter.clip_rect()));
    let w = step * 0.5;
    let mut x = rect.left() - rect.height() - step + offset.rem_euclid(step);
    while x < rect.right() + step {
        let pts = vec![Pos2::new(x, rect.bottom()), Pos2::new(x + rect.height(), rect.top()), Pos2::new(x + rect.height() + w, rect.top()), Pos2::new(x + w, rect.bottom())];
        clip.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        x += step;
    }
}

/// A barcode strip whose bars are derived from `seed` (decorative identity marks).
pub fn barcode(painter: &egui::Painter, rect: Rect, seed: u32, color: Color32) {
    let ppp = painter.pixels_per_point();
    let unit = (1.0 * ppp).round().max(1.0) / ppp;
    let mut x = rect.left();
    let mut s = seed.wrapping_mul(2654435761).wrapping_add(1);
    let mut bar = true;
    while x < rect.right() {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        let w = unit * (1 + s % 3) as f32;
        if bar {
            painter.rect_filled(Rect::from_min_max(Pos2::new(x, rect.top()), Pos2::new((x + w).min(rect.right()), rect.bottom())), 0.0, color);
        }
        x += w;
        bar = !bar;
    }
}

/// Tick ruler along the bottom edge of `rect`: a mark every `step`, a long one every fifth.
pub fn ruler(painter: &egui::Painter, rect: Rect, step: f32, color: Color32) {
    let mut i = 0;
    let mut x = rect.left();
    while x <= rect.right() {
        let h = if i % 5 == 0 { rect.height() } else { rect.height() * 0.45 };
        painter.line_segment([Pos2::new(x, rect.bottom()), Pos2::new(x, rect.bottom() - h)], Stroke::new(1.0, color));
        x += step;
        i += 1;
    }
}

/// Dotted straight line from `a` to `b` (one-point dots every `gap`).
pub fn dotted(painter: &egui::Painter, a: Pos2, b: Pos2, gap: f32, color: Color32) {
    let d = b - a;
    let n = (d.length() / gap).floor() as i32;
    for i in 0..=n {
        let p = a + d * (i as f32 / n.max(1) as f32);
        painter.rect_filled(Rect::from_center_size(p, Vec2::splat(1.0)), 0.0, color);
    }
}

/// Soft bloom behind `rect` (LED and lens glows).
pub fn glow(painter: &egui::Painter, rect: Rect, cr: impl Into<CornerRadius>, color: Color32, blur: f32) {
    if blur <= 0.0 || color.a() == 0 {
        return;
    }
    painter.add(egui::epaint::RectShape::filled(rect, cr, color).with_blur_width(blur));
}

/// Dot-matrix backdrop, aligned to absolute coordinates so it never swims.
pub fn dot_grid(painter: &egui::Painter, rect: Rect, step: f32, color: Color32) {
    let x0 = (rect.left() / step).ceil() * step;
    let y0 = (rect.top() / step).ceil() * step;
    let mut y = y0;
    while y < rect.bottom() {
        let mut x = x0;
        while x < rect.right() {
            painter.rect_filled(Rect::from_min_size(Pos2::new(x, y), Vec2::new(1.0, 1.0)), 0.0, color);
            x += step;
        }
        y += step;
    }
}

/// Smooth 2-D value noise in 0..1 (two octaves), for dot-matrix fields.
pub fn noise(x: f32, y: f32) -> f32 {
    fn h(ix: i32, iy: i32) -> f32 {
        let mut n = (ix as u32).wrapping_mul(374761393) ^ (iy as u32).wrapping_mul(668265263);
        n = (n ^ (n >> 13)).wrapping_mul(1274126177);
        ((n ^ (n >> 16)) & 0xffff) as f32 / 65535.0
    }
    fn v(x: f32, y: f32) -> f32 {
        let (ix, iy) = (x.floor() as i32, y.floor() as i32);
        let (fx, fy) = (x - x.floor(), y - y.floor());
        let (sx, sy) = (fx * fx * (3.0 - 2.0 * fx), fy * fy * (3.0 - 2.0 * fy));
        let a = h(ix, iy) + (h(ix + 1, iy) - h(ix, iy)) * sx;
        let b = h(ix, iy + 1) + (h(ix + 1, iy + 1) - h(ix, iy + 1)) * sx;
        a + (b - a) * sy
    }
    (v(x, y) * 0.65 + v(x * 2.1 + 17.0, y * 2.1 - 9.0) * 0.35).clamp(0.0, 1.0)
}

// ---------------------------------------------------------------------------------------------
// Fonts + type scale
// ---------------------------------------------------------------------------------------------

const INTER_REGULAR: &[u8] = include_bytes!("../assets/fonts/Inter-Regular.ttf");
const INTER_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/Inter-SemiBold.ttf");
const JB_MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

pub fn semibold_family() -> FontFamily {
    FontFamily::Name("semibold".into())
}

pub const FS_CAPTION: f32 = 12.0;
pub const FS_BODY: f32 = 13.5;
pub const FS_SUB: f32 = 15.0;
pub const FS_HEADING: f32 = 19.0;
pub const FS_TITLE: f32 = 25.0;
pub const FS_MONO: f32 = 13.0;
/// Micro-labels (codes, section tags).
pub const FS_MICRO: f32 = 10.0;

fn install_fonts(ctx: &egui::Context) {
    let mut fd = FontDefinitions::default();
    for (name, bytes) in [("inter", INTER_REGULAR), ("inter-semibold", INTER_SEMIBOLD), ("jb-mono", JB_MONO)] {
        fd.font_data.insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
    }
    let fallback: Vec<String> = fd.families.get(&FontFamily::Proportional).cloned().unwrap_or_default();
    let mut semi = vec!["inter-semibold".to_owned(), "inter".to_owned()];
    semi.extend(fallback.iter().cloned());
    fd.families.insert(semibold_family(), semi);
    fd.families.entry(FontFamily::Proportional).or_default().insert(0, "inter".to_owned());
    fd.families.entry(FontFamily::Monospace).or_default().insert(0, "jb-mono".to_owned());
    ctx.set_fonts(fd);
}

/// Semibold body text.
pub fn semi(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).family(semibold_family()).size(FS_BODY)
}
pub fn title(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).family(semibold_family()).size(FS_TITLE)
}
pub fn heading(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).family(semibold_family()).size(FS_HEADING)
}
pub fn subheading(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).family(semibold_family()).size(FS_SUB)
}
pub fn muted(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).color(pal().muted)
}
pub fn caption(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).size(FS_CAPTION).color(pal().muted)
}
/// Upper-case monospace micro-label ("VAULT", "TOOLS").
pub fn overline(t: &str) -> RichText {
    RichText::new(t.to_uppercase()).family(FontFamily::Monospace).size(FS_MICRO).extra_letter_spacing(1.4).color(pal().faint)
}
pub fn mono(t: impl Into<String>) -> RichText {
    RichText::new(t.into()).family(FontFamily::Monospace).size(FS_MONO)
}
pub fn font_semi(size: f32) -> FontId {
    FontId::new(size, semibold_family())
}
pub fn font_body(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}
pub fn font_mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Upper-case monospace galley with HUD letter-spacing.
pub fn micro_job(text: &str, size: f32, color: Color32) -> egui::text::LayoutJob {
    egui::text::LayoutJob::single_section(text.to_uppercase(), egui::TextFormat { font_id: font_mono(size), color, extra_letter_spacing: size * 0.14, ..Default::default() })
}

// ---------------------------------------------------------------------------------------------
// egui style
// ---------------------------------------------------------------------------------------------

pub fn install(ctx: &egui::Context, mode: ThemeMode) {
    install_fonts(ctx);
    for (theme, p) in [(Theme::Dark, &pals().0), (Theme::Light, &pals().1)] {
        ctx.style_mut_of(theme, |s| build_style(s, p));
    }
    set_mode(ctx, mode);
}

fn build_style(s: &mut egui::Style, p: &Pal) {
    let mut v = if p.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.input;
    v.text_edit_bg_color = Some(p.input);
    v.faint_bg_color = p.surface;
    v.override_text_color = None;
    v.weak_text_color = Some(p.muted);
    v.window_stroke = Stroke::new(1.0, p.border_strong);
    v.window_corner_radius = CornerRadius::ZERO;
    v.menu_corner_radius = CornerRadius::ZERO;
    v.window_shadow = Shadow { offset: [0, 12], blur: 30, spread: 0, color: p.shadow };
    v.popup_shadow = Shadow { offset: [0, 8], blur: 18, spread: 0, color: p.shadow };
    v.selection.bg_fill = alpha(p.accent, if p.dark { 60 } else { 46 });
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.hyperlink_color = p.text;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.danger;
    v.slider_trailing_fill = true;
    v.handle_shape = egui::style::HandleShape::Rect { aspect_ratio: 0.5 };
    v.text_cursor.stroke = Stroke::new(2.0, p.venom);
    v.indent_has_left_vline = false;
    v.interact_cursor = None;

    let r = CornerRadius::ZERO;
    v.widgets.noninteractive.bg_fill = p.surface;
    v.widgets.noninteractive.weak_bg_fill = p.surface;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.corner_radius = r;

    v.widgets.inactive.bg_fill = p.surface_hi;
    v.widgets.inactive.weak_bg_fill = p.input;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border_strong);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.corner_radius = r;

    v.widgets.hovered.bg_fill = mix(p.surface_hi, p.text, 0.08);
    v.widgets.hovered.weak_bg_fill = p.surface_hi;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.muted);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.corner_radius = r;
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = p.accent_soft;
    v.widgets.active.weak_bg_fill = mix(p.surface_hi, p.text, 0.12);
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.corner_radius = r;
    v.widgets.active.expansion = 0.0;

    v.widgets.open.bg_fill = p.surface_hi;
    v.widgets.open.weak_bg_fill = p.surface_hi;
    v.widgets.open.bg_stroke = Stroke::new(1.0, p.text);
    v.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.open.corner_radius = r;
    s.visuals = v;

    s.spacing.item_spacing = egui::vec2(S8, S8);
    s.spacing.button_padding = egui::vec2(S12, 6.0);
    s.spacing.interact_size = egui::vec2(32.0, 30.0);
    s.spacing.window_margin = Margin::same(20);
    s.spacing.menu_margin = Margin::same(4);
    s.spacing.icon_width = 18.0;
    s.spacing.icon_width_inner = 10.0;
    s.spacing.slider_width = 200.0;
    s.spacing.combo_width = 120.0;
    s.spacing.indent = 18.0;
    s.spacing.tooltip_width = 360.0;
    s.interaction.tooltip_delay = 0.35;
    s.interaction.selectable_labels = false;
    s.spacing.scroll.bar_width = 6.0;
    s.spacing.scroll.floating_width = 3.0;
    s.spacing.scroll.foreground_color = false;

    s.text_styles.insert(TextStyle::Heading, FontId::new(FS_HEADING, semibold_family()));
    s.text_styles.insert(TextStyle::Body, FontId::new(FS_BODY, FontFamily::Proportional));
    s.text_styles.insert(TextStyle::Button, FontId::new(FS_BODY, semibold_family()));
    s.text_styles.insert(TextStyle::Small, FontId::new(FS_CAPTION, FontFamily::Proportional));
    s.text_styles.insert(TextStyle::Monospace, FontId::new(FS_MONO, FontFamily::Monospace));
}

// ---------------------------------------------------------------------------------------------
// Containers and colour helpers
// ---------------------------------------------------------------------------------------------

/// Cards: the standard grouped-content container (square, hairline border; widgets add brackets).
pub fn card() -> egui::Frame {
    let p = pal();
    egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::ZERO).inner_margin(Margin::same(S16 as i8))
}

/// An inset container for code-like content: generated passwords, secret keys.
pub fn well() -> egui::Frame {
    let p = pal();
    egui::Frame::new().fill(p.input).stroke(Stroke::new(1.0, p.border_strong)).corner_radius(CornerRadius::ZERO).inner_margin(Margin::symmetric(S12 as i8, S12 as i8))
}

/// Avatar tile (background, ink, pattern) derived from a name: monochrome, told apart by tone and
/// a dot pattern rather than hue. Same hash as the browser extension.
pub fn avatar_style(name: &str) -> (Color32, Color32, u32) {
    let h = name.bytes().fold(5381u32, |a, b| a.wrapping_mul(33) ^ b as u32);
    let p = pal();
    let tones: [f32; 4] = [0.04, 0.08, 0.12, 0.16];
    let bg = mix(p.surface, p.text, tones[(h % 4) as usize]);
    (bg, p.text, (h / 4) % 4)
}

pub fn strength_color(s: Strength) -> Color32 {
    let p = pal();
    match s {
        Strength::VeryWeak => p.danger,
        Strength::Weak => mix(p.danger, p.warn, 0.5),
        Strength::Fair => p.warn,
        Strength::Good => p.text,
        Strength::Excellent => p.venom,
    }
}
