//! Reusable UI components built on the theme: buttons, fields, toggles, chips, banners, modals,
//! gauges, avatars, empty states. All colours come from `theme::pal()`.

use crate::icons::{self, Icon};
use crate::theme::{self, pal};
use eframe::egui::{self, Align2, Color32, CornerRadius, CursorIcon, Margin, Pos2, Rect, Response, RichText, Sense, Shape, Stroke, StrokeKind, Ui, Vec2};
use magellan_core::generator;
use magellan_core::model::ItemKind;

// ---------------------------------------------------------------------------------------------
// Tones
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Accent,
    Brass,
    Ok,
    Warn,
    Danger,
}

impl Tone {
    /// (foreground, soft background)
    pub fn colors(self) -> (Color32, Color32) {
        let p = pal();
        match self {
            Tone::Neutral => (p.muted, p.surface_hi),
            Tone::Accent => (p.accent, p.accent_soft),
            Tone::Brass => (p.brass, p.brass_soft),
            Tone::Ok => (p.ok, p.ok_soft),
            Tone::Warn => (p.warn, p.warn_soft),
            Tone::Danger => (p.danger, p.danger_soft),
        }
    }
}

pub fn kind_icon(k: ItemKind) -> Icon {
    match k {
        ItemKind::Login => Icon::Key,
        ItemKind::Card => Icon::Card,
        ItemKind::Identity => Icon::Identity,
        ItemKind::Note => Icon::Note,
    }
}

// ---------------------------------------------------------------------------------------------
// Buttons
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BtnKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
    DangerSolid,
}

pub struct Btn<'a> {
    text: &'a str,
    icon: Option<Icon>,
    kind: BtnKind,
    small: bool,
    full: bool,
    min_w: f32,
    enabled: bool,
}

impl<'a> Btn<'a> {
    pub fn new(text: &'a str) -> Self {
        Btn { text, icon: None, kind: BtnKind::Secondary, small: false, full: false, min_w: 0.0, enabled: true }
    }
    pub fn primary(text: &'a str) -> Self {
        Self::new(text).kind(BtnKind::Primary)
    }
    pub fn ghost(text: &'a str) -> Self {
        Self::new(text).kind(BtnKind::Ghost)
    }
    pub fn danger(text: &'a str) -> Self {
        Self::new(text).kind(BtnKind::Danger)
    }
    pub fn kind(mut self, k: BtnKind) -> Self {
        self.kind = k;
        self
    }
    pub fn icon(mut self, i: Icon) -> Self {
        self.icon = Some(i);
        self
    }
    pub fn small(mut self) -> Self {
        self.small = true;
        self
    }
    pub fn full(mut self) -> Self {
        self.full = true;
        self
    }
    pub fn min_w(mut self, w: f32) -> Self {
        self.min_w = w;
        self
    }
    pub fn enabled(mut self, e: bool) -> Self {
        self.enabled = e;
        self
    }

    pub fn show(self, ui: &mut Ui) -> Response {
        let p = pal();
        let h = if self.small { 28.0 } else { 36.0 };
        let fs = if self.small { 12.5 } else { theme::FS_BODY };
        let isz = if self.small { 14.0 } else { 16.0 };
        let pad = if self.small { 10.0 } else { 14.0 };
        let galley = ui.painter().layout_no_wrap(self.text.to_owned(), theme::font_semi(fs), Color32::WHITE);
        let mut w = pad * 2.0 + galley.size().x + if self.icon.is_some() { isz + if self.text.is_empty() { 0.0 } else { 7.0 } } else { 0.0 };
        w = w.max(self.min_w);
        if self.full {
            w = ui.available_width();
        }
        let sense = if self.enabled { Sense::click() } else { Sense::hover() };
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), sense);
        if ui.is_rect_visible(rect) {
            let down = resp.is_pointer_button_down_on() && self.enabled;
            let hov = resp.hovered() && self.enabled;
            let (fill, stroke, fg) = match self.kind {
                BtnKind::Primary => (
                    if down {
                        p.accent_lo
                    } else if hov {
                        p.accent_hi
                    } else {
                        p.accent
                    },
                    Stroke::NONE,
                    p.on_accent,
                ),
                BtnKind::Secondary => (
                    if down {
                        theme::mix(p.surface_hi, p.text, 0.14)
                    } else if hov {
                        theme::mix(p.surface_hi, p.text, 0.07)
                    } else {
                        p.surface_hi
                    },
                    Stroke::new(1.0, if hov { p.border_strong } else { p.border }),
                    p.text,
                ),
                BtnKind::Ghost => (
                    if down {
                        theme::mix(p.surface_hi, p.text, 0.10)
                    } else if hov {
                        p.surface_hi
                    } else {
                        Color32::TRANSPARENT
                    },
                    Stroke::NONE,
                    if hov { p.text } else { p.muted },
                ),
                BtnKind::Danger => (if down || hov { theme::alpha(p.danger, 60) } else { p.danger_soft }, Stroke::new(1.0, theme::alpha(p.danger, if hov { 150 } else { 90 })), p.danger),
                BtnKind::DangerSolid => (
                    if down {
                        theme::mix(p.danger, Color32::BLACK, 0.2)
                    } else if hov {
                        theme::mix(p.danger, Color32::WHITE, 0.12)
                    } else {
                        p.danger
                    },
                    Stroke::NONE,
                    Color32::from_rgb(0x2a, 0x08, 0x05),
                ),
            };
            let (fill, stroke, fg) =
                if self.enabled { (fill, stroke, fg) } else { (theme::mix(p.surface_hi, p.bg, 0.35), if self.kind == BtnKind::Ghost { Stroke::NONE } else { Stroke::new(1.0, p.border) }, p.faint) };
            let fade = |c: Color32| c;
            ui.painter().rect(rect, CornerRadius::same(theme::R_MD), fade(fill), Stroke::new(stroke.width, fade(stroke.color)), StrokeKind::Inside);
            let content_w = galley.size().x + if self.icon.is_some() { isz + if self.text.is_empty() { 0.0 } else { 7.0 } } else { 0.0 };
            let mut x = rect.center().x - content_w / 2.0;
            if let Some(ic) = self.icon {
                icons::paint(ui.painter(), Rect::from_min_size(Pos2::new(x, rect.center().y - isz / 2.0), Vec2::splat(isz)), ic, fade(fg));
                x += isz + if self.text.is_empty() { 0.0 } else { 7.0 };
            }
            if !self.text.is_empty() {
                let g = ui.painter().layout_no_wrap(self.text.to_owned(), theme::font_semi(fs), fade(fg));
                ui.painter().galley(Pos2::new(x, rect.center().y - g.size().y / 2.0), g, fade(fg));
            }
            if resp.has_focus() {
                ui.painter().rect_stroke(rect.expand(2.0), CornerRadius::same(theme::R_MD + 2), Stroke::new(2.0, theme::alpha(p.accent, 200)), StrokeKind::Outside);
            }
        }
        if self.enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        }
    }
}

/// Square icon-only button with hover background. `active` tints the glyph (e.g. a lit favourite).
pub fn icon_btn(ui: &mut Ui, icon: Icon, tip: &str) -> Response {
    icon_btn_c(ui, icon, tip, None, 30.0)
}

pub fn icon_btn_c(ui: &mut Ui, icon: Icon, tip: &str, tint: Option<Color32>, size: f32) -> Response {
    let p = pal();
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    if ui.is_rect_visible(rect) {
        let down = resp.is_pointer_button_down_on();
        if down || resp.hovered() {
            ui.painter().rect_filled(rect, CornerRadius::same(theme::R_SM + 1), if down { theme::mix(p.surface_hi, p.text, 0.12) } else { p.surface_hi });
        }
        let col = tint.unwrap_or(if resp.hovered() { p.text } else { p.muted });
        let isz = (size * 0.56).round();
        icons::paint(ui.painter(), Rect::from_center_size(rect.center(), Vec2::splat(isz)), icon, col);
        if resp.has_focus() {
            ui.painter().rect_stroke(rect.expand(1.0), CornerRadius::same(theme::R_MD), Stroke::new(2.0, theme::alpha(p.accent, 200)), StrokeKind::Outside);
        }
    }
    let r = resp.on_hover_cursor(CursorIcon::PointingHand);
    if tip.is_empty() {
        r
    } else {
        r.on_hover_text(tip)
    }
}

// ---------------------------------------------------------------------------------------------
// Fields
// ---------------------------------------------------------------------------------------------

pub fn field(ui: &mut Ui, text: &mut String, hint: &str) -> Response {
    ui.add(egui::TextEdit::singleline(text).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 9)))
}

pub fn field_secret(ui: &mut Ui, text: &mut String, hint: &str, show: bool) -> Response {
    ui.add(egui::TextEdit::singleline(text).password(!show).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 9)))
}

/// Password field with an eye toggle inside its right edge.
pub fn field_password(ui: &mut Ui, text: &mut String, hint: &str, show: &mut bool) -> Response {
    let r = ui.add(egui::TextEdit::singleline(text).password(!*show).hint_text(hint).desired_width(f32::INFINITY).margin(Margin { left: 12, right: 40, top: 9, bottom: 9 }));
    let btn = Rect::from_center_size(Pos2::new(r.rect.right() - 20.0, r.rect.center().y), Vec2::splat(28.0));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(btn));
    if icon_btn(&mut child, if *show { Icon::EyeOff } else { Icon::Eye }, if *show { "Hide" } else { "Show" }).clicked() {
        *show = !*show;
    }
    r
}

pub fn field_search(ui: &mut Ui, text: &mut String, hint: &str) -> Response {
    let right = if text.is_empty() { 12 } else { 34 };
    let r = ui.add(egui::TextEdit::singleline(text).hint_text(hint).desired_width(f32::INFINITY).margin(Margin { left: 34, right, top: 9, bottom: 9 }));
    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(r.rect.left() + 18.0, r.rect.center().y), Vec2::splat(15.0)), Icon::Search, pal().faint);
    if !text.is_empty() {
        let btn = Rect::from_center_size(Pos2::new(r.rect.right() - 18.0, r.rect.center().y), Vec2::splat(24.0));
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(btn));
        if icon_btn_c(&mut child, Icon::Close, "Clear", None, 24.0).clicked() {
            text.clear();
            return {
                let mut r = r;
                r.mark_changed();
                r
            };
        }
    }
    r
}

/// Caption above a control.
pub fn labeled<R>(ui: &mut Ui, label: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.label(theme::caption(label));
    ui.add_space(-2.0);
    add(ui)
}

pub fn labeled_field(ui: &mut Ui, label: &str, text: &mut String, hint: &str) -> Response {
    labeled(ui, label, |ui| field(ui, text, hint))
}

// ---------------------------------------------------------------------------------------------
// Toggle / chips / segmented
// ---------------------------------------------------------------------------------------------

pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let p = pal();
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(38.0, 22.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let (bg, stroke) = if *on { (p.accent, Stroke::NONE) } else { (p.surface_hi, Stroke::new(1.0, if resp.hovered() { p.border_strong } else { p.border })) };
        ui.painter().rect(rect, CornerRadius::same(11), bg, stroke, StrokeKind::Inside);
        let kx = if *on { rect.right() - 11.0 } else { rect.left() + 11.0 };
        ui.painter().circle_filled(
            Pos2::new(kx, rect.center().y),
            8.0,
            if *on {
                p.on_accent
            } else if p.dark {
                theme::mix(p.muted, p.text, 0.3)
            } else {
                Color32::WHITE
            },
        );
        if !*on && !p.dark {
            ui.painter().circle_stroke(Pos2::new(kx, rect.center().y), 8.0, Stroke::new(1.0, p.border_strong));
        }
        if resp.has_focus() {
            ui.painter().rect_stroke(rect.expand(2.0), CornerRadius::same(13), Stroke::new(2.0, theme::alpha(p.accent, 200)), StrokeKind::Outside);
        }
    }
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// A settings row: title + description on the left, `control` on the right. Returns control's value.
pub fn pref_row<R>(ui: &mut Ui, title: &str, desc: &str, control: impl FnOnce(&mut Ui) -> R) -> R {
    let mut out = None;
    egui::Sides::new().shrink_left().spacing(theme::S16).height(if desc.is_empty() { 30.0 } else { 38.0 }).show(
        ui,
        |ui| {
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                if desc.is_empty() {
                    ui.add(egui::Label::new(theme::semi(title)).wrap());
                } else {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(theme::semi(title));
                        ui.add(egui::Label::new(theme::caption(desc)).wrap());
                    });
                }
            });
        },
        |ui| {
            out = Some(control(ui));
        },
    );
    out.unwrap()
}

pub fn pref_toggle(ui: &mut Ui, title: &str, desc: &str, on: &mut bool) -> bool {
    pref_row(ui, title, desc, |ui| toggle(ui, on).changed())
}

pub fn divider(ui: &mut Ui) {
    ui.add_space(theme::S4);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, pal().border);
    ui.add_space(theme::S4);
}

pub fn chip(ui: &mut Ui, text: &str, selected: bool) -> Response {
    let p = pal();
    let g = ui.painter().layout_no_wrap(text.to_owned(), theme::font_semi(12.5), Color32::WHITE);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 24.0, 28.0), Sense::click());
    let (bg, st, fg) = if selected {
        (p.accent_soft, Stroke::new(1.0, theme::alpha(p.accent, 160)), p.accent)
    } else {
        (if resp.hovered() { theme::mix(p.surface_hi, p.text, 0.07) } else { p.surface_hi }, Stroke::new(1.0, p.border), p.muted)
    };
    ui.painter().rect(rect, CornerRadius::same(14), bg, st, StrokeKind::Inside);
    let g = ui.painter().layout_no_wrap(text.to_owned(), theme::font_semi(12.5), fg);
    ui.painter().galley(Pos2::new(rect.center().x - g.size().x / 2.0, rect.center().y - g.size().y / 2.0), g, fg);
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// Segmented control; returns true when the selection changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let p = pal();
    let mut changed = false;
    let font = theme::font_semi(12.5);
    let widths: Vec<f32> = options.iter().map(|(_, l)| ui.painter().layout_no_wrap((*l).to_owned(), font.clone(), Color32::WHITE).size().x + 28.0).collect();
    let total: f32 = widths.iter().sum::<f32>() + 6.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(total, 34.0), Sense::hover());
    ui.painter().rect(rect, CornerRadius::same(10), p.input, Stroke::new(1.0, p.border), StrokeKind::Inside);
    let mut x = rect.left() + 3.0;
    for (i, (v, label)) in options.iter().enumerate() {
        let seg = Rect::from_min_size(Pos2::new(x, rect.top() + 3.0), Vec2::new(widths[i], 28.0));
        let resp = ui.interact(seg, ui.scope_id().with(("seg", i, *label)), Sense::click());
        let sel = *value == *v;
        if sel {
            ui.painter().rect(seg, CornerRadius::same(8), p.accent_soft, Stroke::new(1.0, theme::alpha(p.accent, 140)), StrokeKind::Inside);
        } else if resp.hovered() {
            ui.painter().rect_filled(seg, CornerRadius::same(8), p.surface_hi);
        }
        let col = if sel {
            p.accent
        } else if resp.hovered() {
            p.text
        } else {
            p.muted
        };
        let g = ui.painter().layout_no_wrap((*label).to_owned(), font.clone(), col);
        ui.painter().galley(Pos2::new(seg.center().x - g.size().x / 2.0, seg.center().y - g.size().y / 2.0), g, col);
        if resp.clicked() && !sel {
            *value = *v;
            changed = true;
        }
        resp.on_hover_cursor(CursorIcon::PointingHand);
        x += widths[i];
    }
    changed
}

pub fn badge(ui: &mut Ui, text: &str, tone: Tone) {
    let (fg, bg) = tone.colors();
    let g = ui.painter().layout_no_wrap(text.to_owned(), theme::font_semi(11.0), fg);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(g.size().x + 14.0, 20.0), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(10), bg);
    ui.painter().galley(Pos2::new(rect.center().x - g.size().x / 2.0, rect.center().y - g.size().y / 2.0), g, fg);
}

pub fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}

// ---------------------------------------------------------------------------------------------
// Cards, headers, banners, empty states
// ---------------------------------------------------------------------------------------------

/// Full-width card.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let r = theme::card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui)
    });
    r.inner
}

pub fn card_titled<R>(ui: &mut Ui, icon: Option<Icon>, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            if let Some(i) = icon {
                icons::show(ui, i, 18.0, pal().brass);
            }
            ui.label(theme::subheading(title));
        });
        ui.add_space(theme::S4);
        add(ui)
    })
}

/// Rounded tile with an icon (used in page headers and empty states).
pub fn icon_tile(ui: &mut Ui, icon: Icon, size: f32, tone: Tone) {
    let (fg, bg) = tone.colors();
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same((size * 0.28) as u8), bg);
    icons::paint(ui.painter(), Rect::from_center_size(rect.center(), Vec2::splat(size * 0.5)), icon, fg);
}

pub fn page_header(ui: &mut Ui, icon: Icon, title: &str, sub: &str) {
    ui.horizontal(|ui| {
        icon_tile(ui, icon, 44.0, Tone::Accent);
        ui.add_space(theme::S4);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(theme::title(title));
            if !sub.is_empty() {
                ui.add(egui::Label::new(theme::muted(sub)).wrap());
            }
        });
    });
    ui.add_space(theme::S16);
}

/// Tinted full-width message. `actions` is laid out right-aligned.
pub fn banner(ui: &mut Ui, tone: Tone, icon: Icon, body: impl FnOnce(&mut Ui), actions: impl FnOnce(&mut Ui)) {
    let (fg, bg) = tone.colors();
    egui::Frame::new().fill(bg).stroke(Stroke::new(1.0, theme::alpha(fg, 70))).corner_radius(CornerRadius::same(theme::R_MD + 2)).inner_margin(Margin::symmetric(14, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Sides::new().shrink_left().spacing(theme::S12).show(
            ui,
            |ui| {
                ui.horizontal(|ui| {
                    icons::show(ui, icon, 18.0, fg);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        body(ui)
                    });
                });
            },
            actions,
        );
    });
}

pub fn inline_message(ui: &mut Ui, tone: Tone, text: &str) {
    let (fg, bg) = tone.colors();
    let icon = match tone {
        Tone::Ok => Icon::Check,
        Tone::Warn => Icon::Warning,
        Tone::Danger => Icon::Warning,
        _ => Icon::Info,
    };
    egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(theme::R_MD)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            ui.add_space(0.0);
            icons::show(ui, icon, 16.0, fg);
            ui.add(egui::Label::new(RichText::new(text).color(fg)).wrap());
        });
    });
}

/// Centered illustration + title + body; `actions` rendered underneath.
pub fn empty_state(ui: &mut Ui, icon: Icon, title: &str, body: &str, actions: impl FnOnce(&mut Ui)) {
    ui.vertical_centered(|ui| {
        let w = ui.available_width().min(380.0);
        ui.set_max_width(w);
        icon_tile(ui, icon, 64.0, Tone::Neutral);
        ui.add_space(theme::S8);
        ui.label(theme::heading(title));
        ui.add(egui::Label::new(theme::muted(body)).halign(egui::Align::Center));
        ui.add_space(theme::S8);
        actions(ui);
    });
}

// ---------------------------------------------------------------------------------------------
// Avatars
// ---------------------------------------------------------------------------------------------

pub fn paint_avatar(painter: &egui::Painter, rect: Rect, name: &str, kind: ItemKind) {
    let (bg, fg) = theme::avatar_colors(name);
    let s = rect.width();
    painter.rect_filled(rect, CornerRadius::same((s * 0.27) as u8), bg);
    match kind {
        ItemKind::Login => {
            let l = name.chars().find(|c| c.is_alphanumeric()).map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
            painter.text(rect.center() + Vec2::new(0.0, s * 0.02), Align2::CENTER_CENTER, l, theme::font_semi(s * 0.46), fg);
        }
        k => icons::paint(painter, Rect::from_center_size(rect.center(), Vec2::splat(s * 0.52)), kind_icon(k), fg),
    }
}

pub fn avatar(ui: &mut Ui, name: &str, kind: ItemKind, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_avatar(ui.painter(), rect, name, kind);
}

// ---------------------------------------------------------------------------------------------
// Meters
// ---------------------------------------------------------------------------------------------

/// Five-segment password strength meter with its label.
pub fn strength_bar(ui: &mut Ui, pw: &str) {
    if pw.is_empty() {
        return;
    }
    let s = generator::strength(pw);
    let bits = generator::estimate_bits(pw);
    let col = theme::strength_color(s);
    let lit = match s {
        generator::Strength::VeryWeak => 1,
        generator::Strength::Weak => 2,
        generator::Strength::Fair => 3,
        generator::Strength::Good => 4,
        generator::Strength::Excellent => 5,
    };
    ui.horizontal(|ui| {
        let (rect, _) = ui.allocate_exact_size(Vec2::new((ui.available_width() - 150.0).max(60.0), 6.0), Sense::hover());
        let gap = 4.0;
        let w = (rect.width() - gap * 4.0) / 5.0;
        for i in 0..5 {
            let r = Rect::from_min_size(Pos2::new(rect.left() + i as f32 * (w + gap), rect.top()), Vec2::new(w, 6.0));
            ui.painter().rect_filled(r, CornerRadius::same(3), if i < lit { col } else { pal().surface_hi });
        }
        ui.label(RichText::new(format!("{}  \u{b7}  {:.0} bits", s.label(), bits)).size(12.0).color(col));
    });
}

/// Circular countdown ring with a centred label (TOTP).
pub fn ring(ui: &mut Ui, frac: f32, size: f32, color: Color32, label: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    let r = size / 2.0 - 3.0;
    let p = ui.painter();
    p.circle_stroke(c, r, Stroke::new(3.0, pal().surface_hi));
    let n = 48usize;
    let a0 = -std::f32::consts::FRAC_PI_2;
    let sweep = std::f32::consts::TAU * frac.clamp(0.0, 1.0);
    let pts: Vec<Pos2> = (0..=n)
        .map(|i| {
            let a = a0 + sweep * i as f32 / n as f32;
            c + Vec2::new(a.cos(), a.sin()) * r
        })
        .collect();
    if pts.len() > 1 && sweep > 0.01 {
        p.add(Shape::line(pts.clone(), Stroke::new(3.0, color)));
        p.circle_filled(pts[0], 1.5, color);
        p.circle_filled(pts[pts.len() - 1], 1.5, color);
    }
    p.text(c, Align2::CENTER_CENTER, label, theme::font_semi(size * 0.34), color);
}

/// Score gauge: 270 degree arc with the number in the middle.
pub fn gauge(ui: &mut Ui, score: u32, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    let w = size * 0.085;
    let r = size / 2.0 - w;
    let a0 = std::f32::consts::PI * 0.75;
    let total = std::f32::consts::PI * 1.5;
    let arc = |frac: f32| -> Vec<Pos2> {
        let n = 64usize;
        (0..=n)
            .map(|i| {
                let a = a0 + total * frac * i as f32 / n as f32;
                c + Vec2::new(a.cos(), a.sin()) * r
            })
            .collect()
    };
    let p = ui.painter();
    let track = arc(1.0);
    p.add(Shape::line(track.clone(), Stroke::new(w, pal().surface_hi)));
    for e in [track[0], track[track.len() - 1]] {
        p.circle_filled(e, w / 2.0, pal().surface_hi);
    }
    let f = (score as f32 / 100.0).clamp(0.0, 1.0);
    if f > 0.0 {
        let v = arc(f);
        p.add(Shape::line(v.clone(), Stroke::new(w, color)));
        p.circle_filled(v[0], w / 2.0, color);
        p.circle_filled(v[v.len() - 1], w / 2.0, color);
    }
    p.text(c + Vec2::new(0.0, -size * 0.03), Align2::CENTER_CENTER, score.to_string(), theme::font_semi(size * 0.34), pal().text);
    p.text(c + Vec2::new(0.0, size * 0.20), Align2::CENTER_CENTER, "of 100", theme::font_body(size * 0.1), pal().muted);
}

// ---------------------------------------------------------------------------------------------
// Modal dialogs
// ---------------------------------------------------------------------------------------------

/// A centred dialog over a dimmed backdrop. Returns the closure's result.
pub fn modal<R>(ctx: &egui::Context, id: &str, icon: Icon, tone: Tone, title: &str, width: f32, body: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    let p = pal();
    let screen = ctx.content_rect();
    egui::Area::new(egui::Id::unique((id, "dim"))).order(egui::Order::Middle).fixed_pos(screen.min).show(ctx, |ui| {
        let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
        ui.painter().rect_filled(rect, 0.0, Color32::from_black_alpha(if p.dark { 150 } else { 90 }));
    });
    let frame = egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border_strong))
        .corner_radius(CornerRadius::same(theme::R_XL))
        .inner_margin(Margin::same(theme::S24 as i8))
        .shadow(egui::epaint::Shadow { offset: [0, 14], blur: 40, spread: 0, color: p.shadow });
    let r = egui::Window::new(title)
        .id(egui::Id::unique((id, "win")))
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .order(egui::Order::Foreground)
        .frame(frame)
        .show(ctx, |ui| {
            ui.set_width(width);
            ui.horizontal(|ui| {
                icon_tile(ui, icon, 36.0, tone);
                ui.add_space(theme::S4);
                ui.label(theme::heading(title));
            });
            ui.add_space(theme::S8);
            body(ui)
        });
    r.and_then(|r| r.inner)
}

/// Toast pill at the bottom centre.
pub fn toast(ctx: &egui::Context, msg: &str, is_err: bool) {
    let p = pal();
    egui::Area::new(egui::Id::unique("toast")).anchor(Align2::CENTER_BOTTOM, [0.0, -24.0]).order(egui::Order::Tooltip).interactable(false).show(ctx, |ui| {
        let (fg, bg) = if is_err { (p.danger, theme::mix(p.surface, p.danger, 0.18)) } else { (p.ok, theme::mix(p.surface, p.ok, 0.12)) };
        egui::Frame::new()
            .fill(bg)
            .stroke(Stroke::new(1.0, theme::alpha(fg, 120)))
            .corner_radius(CornerRadius::same(20))
            .inner_margin(Margin::symmetric(16, 10))
            .shadow(egui::epaint::Shadow { offset: [0, 8], blur: 24, spread: 0, color: p.shadow })
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    icons::show(ui, if is_err { Icon::Warning } else { Icon::Check }, 16.0, fg);
                    ui.label(RichText::new(msg).color(p.text));
                });
            });
    });
}

/// Stepped spinner: ten fading dots that advance once every `step_ms`. Unlike egui's own spinner
/// it schedules a repaint only at that cadence instead of every frame.
pub fn spinner(ui: &mut Ui, size: f32, color: Color32, step_ms: u64) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let t = (ui.input(|i| i.time) * 1000.0) as u64;
    let head = ((t / step_ms.max(1)) % 10) as i32;
    let c = rect.center();
    let r = size * 0.36;
    for k in 0..10i32 {
        let a = k as f32 / 10.0 * std::f32::consts::TAU - std::f32::consts::FRAC_PI_2;
        let age = (head - k).rem_euclid(10) as f32;
        let alpha = (255.0 * (1.0 - age / 10.0).powf(1.6)).clamp(28.0, 255.0) as u8;
        ui.painter().circle_filled(c + Vec2::new(a.cos(), a.sin()) * r, size * 0.085 + (1.0 - age / 10.0) * size * 0.03, theme::alpha(color, alpha));
    }
    ui.ctx().request_repaint_after(std::time::Duration::from_millis(step_ms));
}
