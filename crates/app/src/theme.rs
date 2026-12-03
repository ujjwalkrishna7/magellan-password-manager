//! Visual system: palette (dark "ink and brass" + light "parchment"), type scale, spacing scale,
//! egui visuals, and the embedded fonts (Inter for UI, JetBrains Mono for secrets).

use eframe::egui::{self, epaint::Shadow, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, RichText, Stroke, TextStyle, Theme};
use magellan_core::generator::Strength;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

// ---------------------------------------------------------------------------------------------
// Spacing + radii scale
// ---------------------------------------------------------------------------------------------

pub const S4: f32 = 4.0;
pub const S8: f32 = 8.0;
pub const S12: f32 = 12.0;
pub const S16: f32 = 16.0;
pub const S24: f32 = 24.0;
pub const R_SM: u8 = 6;
pub const R_MD: u8 = 8;
pub const R_LG: u8 = 12;
pub const R_XL: u8 = 18;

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
// Palette
// ---------------------------------------------------------------------------------------------

pub struct Pal {
    pub dark: bool,
    /// Navigation rail (deepest layer in dark mode).
    pub panel: Color32,
    /// Main content background.
    pub bg: Color32,
    /// Cards.
    pub surface: Color32,
    /// Raised / hovered surfaces and secondary buttons.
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
    pub accent_lo: Color32,
    pub on_accent: Color32,
    /// Translucent accent used for selection fills.
    pub accent_soft: Color32,
    pub brass: Color32,
    pub brass_soft: Color32,
    pub danger: Color32,
    pub danger_soft: Color32,
    pub warn: Color32,
    pub warn_soft: Color32,
    pub ok: Color32,
    pub ok_soft: Color32,
    /// Text colour that sits on top of avatar tiles and filled accent chips.
    pub shadow: Color32,
}

fn rgb(hex: u32) -> Color32 {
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
            panel: rgb(0x0a1317),
            bg: rgb(0x0e181d),
            surface: rgb(0x15232a),
            surface_hi: rgb(0x1d2d35),
            input: rgb(0x0a1317),
            border: rgb(0x243741),
            border_strong: rgb(0x34505c),
            text: rgb(0xece9df),
            muted: rgb(0x98a8ae),
            faint: rgb(0x65777e),
            accent: rgb(0x3fbaa5),
            accent_hi: rgb(0x58cdb9),
            accent_lo: rgb(0x2f9a89),
            on_accent: rgb(0x04201c),
            accent_soft: rgba(0x3fbaa5, 38),
            brass: rgb(0xe3b865),
            brass_soft: rgba(0xe3b865, 34),
            danger: rgb(0xf2766a),
            danger_soft: rgba(0xf2766a, 36),
            warn: rgb(0xf0aa4c),
            warn_soft: rgba(0xf0aa4c, 34),
            ok: rgb(0x86d395),
            ok_soft: rgba(0x86d395, 34),
            shadow: Color32::from_black_alpha(140),
        };
        let light = Pal {
            dark: false,
            panel: rgb(0xe7e3d7),
            bg: rgb(0xf4f1e9),
            surface: rgb(0xfdfcf8),
            surface_hi: rgb(0xeeeadf),
            input: rgb(0xffffff),
            border: rgb(0xd9d3c3),
            border_strong: rgb(0xbfb7a2),
            text: rgb(0x172a30),
            muted: rgb(0x566a71),
            faint: rgb(0x8a999e),
            accent: rgb(0x14806f),
            accent_hi: rgb(0x1a9886),
            accent_lo: rgb(0x0f6557),
            on_accent: rgb(0xf3fffc),
            accent_soft: rgba(0x14806f, 30),
            brass: rgb(0xa8761f),
            brass_soft: rgba(0xa8761f, 36),
            danger: rgb(0xc03f2e),
            danger_soft: rgba(0xc03f2e, 28),
            warn: rgb(0xb06a0a),
            warn_soft: rgba(0xb06a0a, 30),
            ok: rgb(0x2b8747),
            ok_soft: rgba(0x2b8747, 28),
            shadow: Color32::from_black_alpha(46),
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

pub fn is_dark() -> bool {
    DARK.load(Ordering::Relaxed)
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
/// Upper-case section label ("VAULT", "TOOLS").
pub fn overline(t: &str) -> RichText {
    RichText::new(t.to_uppercase()).family(semibold_family()).size(11.0).color(pal().faint)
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
    v.window_corner_radius = CornerRadius::same(R_LG + 2);
    v.menu_corner_radius = CornerRadius::same(R_MD + 2);
    v.window_shadow = Shadow { offset: [0, 10], blur: 32, spread: 0, color: p.shadow };
    v.popup_shadow = Shadow { offset: [0, 6], blur: 20, spread: 0, color: p.shadow };
    v.selection.bg_fill = alpha(p.accent, if p.dark { 70 } else { 60 });
    v.selection.stroke = Stroke::new(1.5, p.accent);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.danger;
    v.slider_trailing_fill = true;
    v.handle_shape = egui::style::HandleShape::Circle;
    v.text_cursor.stroke = Stroke::new(1.5, p.accent);
    v.indent_has_left_vline = false;
    v.interact_cursor = None;

    let r = CornerRadius::same(R_MD);
    v.widgets.noninteractive.bg_fill = p.surface;
    v.widgets.noninteractive.weak_bg_fill = p.surface;
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.corner_radius = r;

    v.widgets.inactive.bg_fill = p.surface_hi;
    v.widgets.inactive.weak_bg_fill = p.surface_hi;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.border);
    v.widgets.inactive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.inactive.corner_radius = r;

    let hov = mix(p.surface_hi, p.text, if p.dark { 0.06 } else { 0.07 });
    v.widgets.hovered.bg_fill = hov;
    v.widgets.hovered.weak_bg_fill = hov;
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    v.widgets.hovered.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.hovered.corner_radius = r;
    v.widgets.hovered.expansion = 0.0;

    v.widgets.active.bg_fill = p.accent_soft;
    v.widgets.active.weak_bg_fill = mix(p.surface_hi, p.text, 0.12);
    v.widgets.active.bg_stroke = Stroke::new(1.0, p.accent);
    v.widgets.active.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.active.corner_radius = r;
    v.widgets.active.expansion = 0.0;

    v.widgets.open.bg_fill = p.surface_hi;
    v.widgets.open.weak_bg_fill = p.surface_hi;
    v.widgets.open.bg_stroke = Stroke::new(1.0, p.border_strong);
    v.widgets.open.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.open.corner_radius = r;
    s.visuals = v;

    s.spacing.item_spacing = egui::vec2(S8, S8);
    s.spacing.button_padding = egui::vec2(S12, 6.0);
    s.spacing.interact_size = egui::vec2(32.0, 30.0);
    s.spacing.window_margin = Margin::same(20);
    s.spacing.menu_margin = Margin::same(6);
    s.spacing.icon_width = 18.0;
    s.spacing.icon_width_inner = 10.0;
    s.spacing.slider_width = 200.0;
    s.spacing.combo_width = 120.0;
    s.spacing.indent = 18.0;
    s.spacing.tooltip_width = 360.0;
    s.interaction.tooltip_delay = 0.35;
    s.interaction.selectable_labels = false;
    s.spacing.scroll.bar_width = 8.0;
    s.spacing.scroll.floating_width = 4.0;
    s.spacing.scroll.foreground_color = false;

    s.text_styles.insert(TextStyle::Heading, FontId::new(FS_HEADING, semibold_family()));
    s.text_styles.insert(TextStyle::Body, FontId::new(FS_BODY, FontFamily::Proportional));
    s.text_styles.insert(TextStyle::Button, FontId::new(FS_BODY, semibold_family()));
    s.text_styles.insert(TextStyle::Small, FontId::new(FS_CAPTION, FontFamily::Proportional));
    s.text_styles.insert(TextStyle::Monospace, FontId::new(FS_MONO, FontFamily::Monospace));
}

// ---------------------------------------------------------------------------------------------
// Misc colour helpers
// ---------------------------------------------------------------------------------------------

/// Cards: the standard grouped-content container.
pub fn card() -> egui::Frame {
    let p = pal();
    egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(R_LG)).inner_margin(Margin::same(S16 as i8))
}

/// An inset (darker) container for code-like content: generated passwords, secret keys.
pub fn well() -> egui::Frame {
    let p = pal();
    egui::Frame::new().fill(p.input).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::same(R_MD)).inner_margin(Margin::symmetric(S12 as i8, S12 as i8))
}

/// Tile colour pair (background, foreground) derived from a name: stable, muted, never neon.
pub fn avatar_colors(name: &str) -> (Color32, Color32) {
    let h = name.bytes().fold(5381u32, |a, b| a.wrapping_mul(33) ^ b as u32);
    // Hues chosen around the ink/teal/brass palette; saturation kept low.
    const DARK: [(u32, u32); 8] = [
        (0x1d4a46, 0x7fe0cd), // teal
        (0x4a3a1b, 0xf0c777), // brass
        (0x2a3f5c, 0x8fbaf2), // slate blue
        (0x4d2c34, 0xf2a0ae), // rose
        (0x35464a, 0xb8d3d9), // fog
        (0x3d3a1c, 0xd9d57a), // olive
        (0x4b3022, 0xf2b08a), // clay
        (0x2f3b55, 0xb1b9f2), // periwinkle
    ];
    const LIGHT: [(u32, u32); 8] =
        [(0xcfe9e3, 0x0f6557), (0xf1e2bd, 0x7a5410), (0xd3e1f3, 0x24508a), (0xf3d6db, 0x8a2f43), (0xdde6e8, 0x35545c), (0xe8e6c3, 0x5d5a10), (0xf2dccd, 0x8a4520), (0xdcdff3, 0x3a3f86)];
    let (b, f) = if is_dark() { DARK } else { LIGHT }[(h % 8) as usize];
    (rgb(b), rgb(f))
}

pub fn strength_color(s: Strength) -> Color32 {
    let p = pal();
    match s {
        Strength::VeryWeak => p.danger,
        Strength::Weak => {
            if p.dark {
                rgb(0xf29a52)
            } else {
                rgb(0xc2601a)
            }
        }
        Strength::Fair => p.warn,
        Strength::Good => {
            if p.dark {
                rgb(0xb4d36a)
            } else {
                rgb(0x62861a)
            }
        }
        Strength::Excellent => p.ok,
    }
}
