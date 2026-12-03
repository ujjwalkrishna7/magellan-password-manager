//! Reusable UI components in the "Warden HUD" language: chamfered buttons with monospace
//! labels, inverted tags, corner brackets, square toggles, LED meters, dot-matrix readouts.
//! All colours come from `theme::pal()`; every state change (hover, press, focus, on/off,
//! selection) is animated through `theme::anim`.

use crate::icons::{self, Icon};
use crate::pixel;
use crate::theme::{self, pal};
use eframe::egui::{self, Align2, Color32, CornerRadius, CursorIcon, Margin, Pos2, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};
use magellan_core::generator;
use magellan_core::model::ItemKind;

// ---------------------------------------------------------------------------------------------
// Tones
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Accent,
    Venom,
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
            Tone::Venom => (p.venom, p.venom_soft),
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

/// Animated focus indicator: corner brackets that close in on the control.
fn focus_ring(ui: &Ui, rect: Rect, id: egui::Id, focused: bool) {
    let t = theme::anim(ui.ctx(), id.with("focus"), focused, 0.18);
    if t > 0.0 {
        let p = pal();
        let r = rect.expand(2.0 + 5.0 * (1.0 - t));
        theme::brackets(ui.painter(), r, 6.0, Stroke::new(1.5, theme::alpha(p.text, (255.0 * t) as u8)));
    }
}

/// Monospace label galley that keeps its case (chips such as "a-z" vs "A-Z").
fn mono_label(ui: &Ui, text: &str, size: f32, color: Color32) -> std::sync::Arc<egui::Galley> {
    ui.painter().layout_job(egui::text::LayoutJob::single_section(text.to_owned(), egui::TextFormat { font_id: theme::font_mono(size), color, extra_letter_spacing: size * 0.1, ..Default::default() }))
}

/// Upper-case monospace label galley.
fn micro(ui: &Ui, text: &str, size: f32, color: Color32) -> std::sync::Arc<egui::Galley> {
    ui.painter().layout_job(theme::micro_job(text, size, color))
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
        let h = if self.small { 26.0 } else { 34.0 };
        let fs = if self.small { 10.5 } else { 11.5 };
        let isz = if self.small { 13.0 } else { 15.0 };
        let pad = if self.small { 11.0 } else { 16.0 };
        let galley = micro(ui, self.text, fs, Color32::WHITE);
        let gap = if self.text.is_empty() { 0.0 } else { 8.0 };
        let content_w = galley.size().x + if self.icon.is_some() { isz + gap } else { 0.0 };
        let mut w = (pad * 2.0 + content_w).max(self.min_w);
        if self.full {
            w = ui.available_width();
        }
        let sense = if self.enabled { Sense::click() } else { Sense::hover() };
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, h), sense);
        if ui.is_rect_visible(rect) {
            let ctx = ui.ctx();
            let hov = theme::anim(ctx, resp.id.with("hov"), resp.hovered() && self.enabled, 0.16);
            let down = theme::anim(ctx, resp.id.with("down"), resp.is_pointer_button_down_on() && self.enabled, 0.07);
            let r = rect.translate(Vec2::new(0.0, down));
            let cut = if self.small { 5.0 } else { theme::CUT };
            let painter = ui.painter();
            let fg;
            if !self.enabled {
                if self.kind != BtnKind::Ghost {
                    let dash = theme::alpha(p.faint, 160);
                    for (a, b) in [(r.left_top(), r.right_top()), (r.right_top(), r.right_bottom()), (r.right_bottom(), r.left_bottom()), (r.left_bottom(), r.left_top())] {
                        theme::dotted(painter, a, b, 3.0, dash);
                    }
                }
                fg = p.faint;
            } else {
                match self.kind {
                    BtnKind::Primary => {
                        // a ghost outline offsets out on hover: the "registration" echo
                        if hov > 0.0 {
                            theme::chamfer_rect(
                                painter,
                                r.expand(2.0 * hov).translate(Vec2::new(3.0 * hov, 3.0 * hov)),
                                cut,
                                Color32::TRANSPARENT,
                                Stroke::new(1.0, theme::alpha(p.accent, (140.0 * hov) as u8)),
                            );
                        }
                        theme::chamfer_rect(painter, r, cut, theme::mix(p.accent, p.accent_hi, hov), Stroke::NONE);
                        fg = p.on_accent;
                    }
                    BtnKind::Secondary => {
                        theme::chamfer_rect(painter, r, cut, theme::alpha(p.surface_hi, (255.0 * hov.max(down)) as u8), Stroke::new(1.0, theme::mix(p.border_strong, p.text, hov)));
                        fg = p.text;
                    }
                    BtnKind::Ghost => {
                        if hov > 0.0 {
                            painter.rect_filled(r, 0.0, theme::alpha(p.surface_hi, (255.0 * hov) as u8));
                            let y = r.bottom() - 1.0;
                            let x0 = r.left() + pad * 0.6;
                            painter.line_segment([Pos2::new(x0, y), Pos2::new(egui::lerp(x0..=(r.right() - pad * 0.6), hov), y)], Stroke::new(1.0, p.text));
                        }
                        fg = theme::mix(p.muted, p.text, hov);
                    }
                    BtnKind::Danger => {
                        theme::chamfer_rect(painter, r, cut, theme::alpha(p.danger, (20.0 + 24.0 * hov) as u8), Stroke::new(1.0, theme::alpha(p.danger, (150.0 + 100.0 * hov) as u8)));
                        if hov > 0.0 {
                            let t = (theme::time(ctx) as f32 * 14.0) % 10.0;
                            theme::hazard(painter, r.shrink(1.0), theme::alpha(p.danger, (40.0 * hov) as u8), 10.0, t);
                            ctx.request_repaint();
                        }
                        fg = p.danger;
                    }
                    BtnKind::DangerSolid => {
                        theme::chamfer_rect(painter, r, cut, theme::mix(p.danger, Color32::WHITE, 0.12 * hov), Stroke::NONE);
                        fg = Color32::from_rgb(0x0a, 0x0a, 0x0a);
                    }
                }
            }
            let mut x = r.center().x - content_w / 2.0;
            if let Some(ic) = self.icon {
                icons::paint(painter, Rect::from_min_size(Pos2::new(x, r.center().y - isz / 2.0), Vec2::splat(isz)), ic, fg);
                x += isz + gap;
            }
            if !self.text.is_empty() {
                let g = micro(ui, self.text, fs, fg);
                painter.galley(Pos2::new(x, r.center().y - g.size().y / 2.0), g, fg);
            }
            focus_ring(ui, rect, resp.id, resp.has_focus());
        }
        if self.enabled {
            resp.on_hover_cursor(CursorIcon::PointingHand)
        } else {
            resp
        }
    }
}

/// Square icon-only button. `tint` overrides the glyph colour (e.g. a lit favourite).
pub fn icon_btn(ui: &mut Ui, icon: Icon, tip: &str) -> Response {
    icon_btn_c(ui, icon, tip, None, 30.0)
}

pub fn icon_btn_c(ui: &mut Ui, icon: Icon, tip: &str, tint: Option<Color32>, size: f32) -> Response {
    let p = pal();
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::click());
    if ui.is_rect_visible(rect) {
        let hov = theme::anim(ui.ctx(), resp.id.with("hov"), resp.hovered(), 0.14);
        let down = theme::anim(ui.ctx(), resp.id.with("down"), resp.is_pointer_button_down_on(), 0.07);
        if hov > 0.0 {
            ui.painter().rect_filled(rect, 0.0, theme::alpha(p.surface_hi, (255.0 * hov) as u8));
            theme::brackets(ui.painter(), rect, 4.0 * hov, Stroke::new(1.0, theme::alpha(p.text, (220.0 * hov) as u8)));
        }
        let col = tint.unwrap_or(theme::mix(p.muted, p.text, hov));
        let isz = (size * 0.54).round() * (1.0 - 0.08 * down);
        icons::paint(ui.painter(), Rect::from_center_size(rect.center(), Vec2::splat(isz)), icon, col);
        focus_ring(ui, rect, resp.id, resp.has_focus());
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

/// Brackets close in while a text field has focus (egui draws the base field and green caret).
fn field_focus(ui: &Ui, r: &Response) {
    focus_ring(ui, r.rect, r.id, r.has_focus());
}

pub fn field(ui: &mut Ui, text: &mut String, hint: &str) -> Response {
    let r = ui.add(egui::TextEdit::singleline(text).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 9)));
    field_focus(ui, &r);
    r
}

pub fn field_secret(ui: &mut Ui, text: &mut String, hint: &str, show: bool) -> Response {
    let r = ui.add(egui::TextEdit::singleline(text).password(!show).hint_text(hint).desired_width(f32::INFINITY).margin(Margin::symmetric(12, 9)));
    field_focus(ui, &r);
    r
}

/// Password field with an eye toggle inside its right edge.
pub fn field_password(ui: &mut Ui, text: &mut String, hint: &str, show: &mut bool) -> Response {
    let r = ui.add(egui::TextEdit::singleline(text).password(!*show).hint_text(hint).desired_width(f32::INFINITY).margin(Margin { left: 12, right: 40, top: 9, bottom: 9 }));
    field_focus(ui, &r);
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
    field_focus(ui, &r);
    let p = pal();
    let foc = theme::anim(ui.ctx(), r.id.with("focus"), r.has_focus(), 0.16);
    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(r.rect.left() + 18.0, r.rect.center().y), Vec2::splat(15.0)), Icon::Search, theme::mix(p.faint, p.text, foc));
    if !text.is_empty() {
        let btn = Rect::from_center_size(Pos2::new(r.rect.right() - 18.0, r.rect.center().y), Vec2::splat(24.0));
        let mut child = ui.new_child(egui::UiBuilder::new().max_rect(btn));
        if icon_btn_c(&mut child, Icon::Close, "Clear", None, 24.0).clicked() {
            text.clear();
            let mut r = r;
            r.mark_changed();
            return r;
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

/// Square switch: the block slides across and the track fills with ink; a green LED marks "on".
pub fn toggle(ui: &mut Ui, on: &mut bool) -> Response {
    let p = pal();
    let (rect, mut resp) = ui.allocate_exact_size(Vec2::new(40.0, 20.0), Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    if ui.is_rect_visible(rect) {
        let t = theme::anim(ui.ctx(), resp.id.with("on"), *on, 0.2);
        let hov = theme::anim(ui.ctx(), resp.id.with("hov"), resp.hovered(), 0.14);
        let painter = ui.painter();
        painter.rect(rect, 0.0, theme::mix(p.input, p.accent, t), Stroke::new(1.0, theme::mix(theme::mix(p.border_strong, p.text, hov), p.accent, t)), StrokeKind::Inside);
        let kx = egui::lerp((rect.left() + 10.0)..=(rect.right() - 10.0), t);
        let knob = Rect::from_center_size(Pos2::new(kx, rect.center().y), Vec2::splat(12.0));
        painter.rect_filled(knob, 0.0, theme::mix(theme::mix(p.muted, p.text, hov), p.on_accent, t));
        if t > 0.0 {
            painter.rect_filled(
                Rect::from_center_size(Pos2::new(rect.left() + 9.0, rect.center().y), Vec2::splat(4.0)),
                0.0,
                theme::alpha(if p.dark { theme::mix(p.venom, Color32::BLACK, 0.2) } else { p.venom }, (255.0 * t) as u8),
            );
        }
        focus_ring(ui, rect, resp.id, resp.has_focus());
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

/// Dotted rule.
pub fn divider(ui: &mut Ui) {
    ui.add_space(theme::S4);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    hairline(ui.painter(), rect);
    ui.add_space(theme::S4);
}

pub fn hairline(painter: &egui::Painter, rect: Rect) {
    theme::dotted(painter, rect.left_center(), rect.right_center(), 3.0, pal().border_strong);
}

pub fn chip(ui: &mut Ui, text: &str, selected: bool) -> Response {
    let p = pal();
    let g = mono_label(ui, text, 12.0, Color32::WHITE);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 22.0, 26.0), Sense::click());
    let sel = theme::anim(ui.ctx(), resp.id.with("sel"), selected, 0.16);
    let hov = theme::anim(ui.ctx(), resp.id.with("hov"), resp.hovered(), 0.14);
    let fill = theme::mix(theme::alpha(p.surface_hi, (255.0 * hov) as u8), p.accent, sel);
    ui.painter().rect(rect, 0.0, fill, Stroke::new(1.0, theme::mix(theme::mix(p.border_strong, p.text, hov), p.accent, sel)), StrokeKind::Inside);
    let fg = theme::mix(theme::mix(p.muted, p.text, hov), p.on_accent, sel);
    let g = mono_label(ui, text, 12.0, fg);
    ui.painter().galley(Pos2::new(rect.center().x - g.size().x / 2.0, rect.center().y - g.size().y / 2.0), g, fg);
    focus_ring(ui, rect, resp.id, resp.has_focus());
    resp.on_hover_cursor(CursorIcon::PointingHand)
}

/// Segmented control with a sliding ink block; returns true when the selection changed.
pub fn segmented<T: PartialEq + Copy>(ui: &mut Ui, value: &mut T, options: &[(T, &str)]) -> bool {
    let p = pal();
    let mut changed = false;
    let widths: Vec<f32> = options.iter().map(|(_, l)| micro(ui, l, 11.0, Color32::WHITE).size().x + 26.0).collect();
    let total: f32 = widths.iter().sum::<f32>() + 4.0;
    let (rect, bg_resp) = ui.allocate_exact_size(Vec2::new(total, 30.0), Sense::hover());
    ui.painter().rect(rect, 0.0, p.input, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
    let sel_idx = options.iter().position(|(v, _)| *v == *value).unwrap_or(0);
    let sel_x: f32 = widths[..sel_idx].iter().sum::<f32>();
    let tx = theme::anim_to(ui.ctx(), bg_resp.id.with("thumb-x"), sel_x, 0.22);
    let tw = theme::anim_to(ui.ctx(), bg_resp.id.with("thumb-w"), widths[sel_idx], 0.22);
    let thumb = Rect::from_min_size(Pos2::new(rect.left() + 2.0 + tx, rect.top() + 2.0), Vec2::new(tw, 26.0));
    ui.painter().rect_filled(thumb, 0.0, p.accent);
    let mut x = rect.left() + 2.0;
    for (i, (v, label)) in options.iter().enumerate() {
        let seg = Rect::from_min_size(Pos2::new(x, rect.top() + 2.0), Vec2::new(widths[i], 26.0));
        let resp = ui.interact(seg, ui.scope_id().with(("seg", i, *label)), Sense::click());
        let sel = *value == *v;
        let hov = theme::anim(ui.ctx(), resp.id.with("hov"), resp.hovered() && !sel, 0.14);
        // ink flips where the sliding block covers the label
        let cover = ((thumb.right().min(seg.right()) - thumb.left().max(seg.left())) / seg.width()).clamp(0.0, 1.0);
        let col = theme::mix(theme::mix(p.muted, p.text, hov), p.on_accent, cover);
        let g = micro(ui, label, 11.0, col);
        ui.painter().galley(Pos2::new(seg.center().x - g.size().x / 2.0, seg.center().y - g.size().y / 2.0), g, col);
        if resp.clicked() && !sel {
            *value = *v;
            changed = true;
        }
        focus_ring(ui, seg, resp.id, resp.has_focus());
        resp.on_hover_cursor(CursorIcon::PointingHand);
        x += widths[i];
    }
    changed
}

/// Inverted tag: solid tone block with dark monospace text ("LOGIN", "NEEDS ATTENTION").
/// Neutral tags are outlined instead.
pub fn badge(ui: &mut Ui, text: &str, tone: Tone) {
    let p = pal();
    let (fg, _) = tone.colors();
    let probe = micro(ui, text, 9.5, p.bg);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(probe.size().x + 12.0, 18.0), Sense::hover());
    let (ink, text_col) = if tone == Tone::Neutral {
        ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
        (p.text, p.muted)
    } else {
        theme::chamfer_rect(ui.painter(), rect, 4.0, fg, Stroke::NONE);
        (p.bg, p.bg)
    };
    let g = micro(ui, text, 9.5, text_col);
    ui.painter().galley(Pos2::new(rect.center().x - g.size().x / 2.0, rect.center().y - g.size().y / 2.0), g, ink);
}

/// Status LED with a soft bloom.
pub fn status_dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    led(ui.painter(), rect.center(), color);
}

pub fn led(painter: &egui::Painter, c: Pos2, color: Color32) {
    theme::glow(painter, Rect::from_center_size(c, Vec2::splat(4.0)), 2, theme::alpha(color, color.a() / 2), 8.0);
    painter.rect_filled(Rect::from_center_size(c, Vec2::splat(5.0)), 0.0, color);
}

// ---------------------------------------------------------------------------------------------
// Cards, headers, banners, empty states
// ---------------------------------------------------------------------------------------------

/// Corner brackets that mark a panel.
pub fn panel_marks(painter: &egui::Painter, rect: Rect) {
    let p = pal();
    theme::brackets(painter, rect, 8.0, Stroke::new(1.5, if p.dark { p.muted } else { p.text }));
}

/// Full-width card with corner brackets.
pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    let r = theme::card().show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui)
    });
    panel_marks(ui.painter(), r.response.rect);
    r.inner
}

pub fn card_titled<R>(ui: &mut Ui, icon: Option<Icon>, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    card(ui, |ui| {
        ui.horizontal(|ui| {
            if let Some(i) = icon {
                icons::show(ui, i, 16.0, pal().muted);
            }
            let r = ui.label(theme::subheading(title));
            // dotted leader to the right edge
            let y = r.rect.center().y + 1.0;
            let x0 = r.rect.right() + 10.0;
            let x1 = ui.max_rect().right();
            if x1 > x0 + 20.0 {
                theme::dotted(ui.painter(), Pos2::new(x0, y), Pos2::new(x1, y), 4.0, pal().border_strong);
            }
        });
        ui.add_space(theme::S4);
        add(ui)
    })
}

/// Square icon tile. Accent tiles are solid ink; other tones are outlined.
pub fn icon_tile(ui: &mut Ui, icon: Icon, size: f32, tone: Tone) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_icon_tile(ui.painter(), rect, icon, tone);
}

pub fn paint_icon_tile(painter: &egui::Painter, rect: Rect, icon: Icon, tone: Tone) {
    let p = pal();
    let (fg, bg) = tone.colors();
    let size = rect.width();
    if tone == Tone::Accent {
        theme::chamfer_rect(painter, rect, (size * 0.18).round(), p.accent, Stroke::NONE);
        icons::paint(painter, Rect::from_center_size(rect.center(), Vec2::splat(size * 0.48)), icon, p.on_accent);
    } else {
        painter.rect(rect, 0.0, bg, Stroke::new(1.0, theme::alpha(fg, 150)), StrokeKind::Inside);
        icons::paint(painter, Rect::from_center_size(rect.center(), Vec2::splat(size * 0.48)), icon, fg);
    }
}

/// Page header: a code line with a blinking caret, the title (which decodes out of glyph noise
/// when the page appears), the description and a tick ruler that draws itself in.
pub fn page_header(ui: &mut Ui, icon: Icon, title: &str, sub: &str) {
    let p = pal();
    let t = theme::appear(ui.ctx(), egui::Id::unique(("hdr", title)), 0.5);
    let seed = title.bytes().fold(7u64, |a, b| a.wrapping_mul(31).wrapping_add(b as u64));
    ui.horizontal(|ui| {
        icon_tile(ui, icon, 44.0, Tone::Accent);
        ui.add_space(theme::S8);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            let frame = theme::pixel_frame(ui.ctx(), 2.0);
            let code = format!("MGLN/{:02X} \u{2014} {}{}", (seed % 251) as u8, title.to_uppercase(), if frame.is_multiple_of(2) { " _" } else { "  " });
            ui.label(RichText::new(code).family(egui::FontFamily::Monospace).size(theme::FS_MICRO).extra_letter_spacing(1.2).color(p.faint));
            ui.label(theme::title(theme::scramble(title, theme::ease_out_cubic(t), seed)));
            if !sub.is_empty() {
                ui.add(egui::Label::new(theme::muted(sub)).wrap());
            }
        });
    });
    ui.add_space(theme::S8);
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 6.0), Sense::hover());
    let reveal = Rect::from_min_size(r.min, Vec2::new(r.width() * theme::ease_out_cubic(t), r.height()));
    theme::ruler(&ui.painter().with_clip_rect(reveal), r, 8.0, p.border_strong);
    ui.add_space(theme::S12);
}

/// Outlined full-width message with a solid tone block holding the icon. `actions` is laid out right-aligned.
pub fn banner(ui: &mut Ui, tone: Tone, icon: Icon, body: impl FnOnce(&mut Ui), actions: impl FnOnce(&mut Ui)) {
    let p = pal();
    let (fg, _) = tone.colors();
    let ink = if tone == Tone::Neutral { p.text } else { fg };
    let r = egui::Frame::new().fill(theme::mix(p.bg, ink, 0.04)).stroke(Stroke::new(1.0, theme::alpha(ink, 150))).inner_margin(Margin { left: 50, right: 12, top: 9, bottom: 9 }).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::Sides::new().shrink_left().spacing(theme::S12).show(
            ui,
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    body(ui)
                });
            },
            actions,
        );
    });
    let rect = r.response.rect;
    let block = Rect::from_min_size(rect.min, Vec2::new(38.0, rect.height()));
    ui.painter().rect_filled(block, 0.0, ink);
    if tone == Tone::Danger || tone == Tone::Warn {
        theme::hazard(ui.painter(), Rect::from_min_max(Pos2::new(block.left(), block.bottom() - 6.0), block.right_bottom()), Color32::from_black_alpha(90), 6.0, 0.0);
    }
    icons::paint(ui.painter(), Rect::from_center_size(block.center() - Vec2::new(0.0, if rect.height() > 40.0 { 2.0 } else { 0.0 }), Vec2::splat(18.0)), icon, p.bg);
}

pub fn inline_message(ui: &mut Ui, tone: Tone, text: &str) {
    let (fg, bg) = tone.colors();
    let icon = match tone {
        Tone::Ok => Icon::Check,
        Tone::Warn => Icon::Warning,
        Tone::Danger => Icon::Warning,
        _ => Icon::Info,
    };
    let r = egui::Frame::new().fill(bg).stroke(Stroke::new(1.0, theme::alpha(fg, 110))).inner_margin(Margin { left: 14, right: 12, top: 8, bottom: 8 }).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            icons::show(ui, icon, 16.0, fg);
            ui.add(egui::Label::new(RichText::new(text).color(fg)).wrap());
        });
    });
    let rr = r.response.rect;
    ui.painter().rect_filled(Rect::from_min_size(rr.min, Vec2::new(3.0, rr.height())), 0.0, fg);
}

/// Centered dot-matrix "signal" (a drifting noise blob) + title + body; `actions` underneath.
pub fn empty_state(ui: &mut Ui, icon: Icon, title: &str, body: &str, actions: impl FnOnce(&mut Ui)) {
    let p = pal();
    ui.vertical_centered(|ui| {
        let w = ui.available_width().min(380.0);
        ui.set_max_width(w);
        let (slot, _) = ui.allocate_exact_size(Vec2::new(w, 104.0), Sense::hover());
        let frame = theme::pixel_frame(ui.ctx(), 10.0);
        let t = frame as f32 / 10.0;
        let c = slot.center();
        let (rx, ry) = (96.0f32, 46.0f32);
        pixel::noise_field(ui.painter(), Rect::from_center_size(c, Vec2::new(rx * 2.0, ry * 2.0)), 7.0, t, p.text, |q| {
            let d = ((q.x - c.x) / rx).powi(2) + ((q.y - c.y) / ry).powi(2);
            ((1.0 - d) * 2.2).clamp(0.0, 1.0) * if p.dark { 0.7 } else { 0.85 }
        });
        let tile = Rect::from_center_size(c, Vec2::splat(44.0));
        ui.painter().rect_filled(tile, 0.0, p.bg);
        theme::brackets(ui.painter(), tile, 7.0, Stroke::new(1.5, p.text));
        icons::paint(ui.painter(), Rect::from_center_size(c, Vec2::splat(22.0)), icon, p.text);
        theme::dotted(ui.painter(), Pos2::new(c.x - rx - 14.0, c.y), Pos2::new(tile.left() - 6.0, c.y), 4.0, p.faint);
        theme::dotted(ui.painter(), Pos2::new(tile.right() + 6.0, c.y), Pos2::new(c.x + rx + 14.0, c.y), 4.0, p.faint);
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

/// Monochrome tile told apart by tone and a small pattern, with the first letter or kind icon.
pub fn paint_avatar(painter: &egui::Painter, rect: Rect, name: &str, kind: ItemKind) {
    let p = pal();
    let (bg, fg, pattern) = theme::avatar_style(name);
    let s = rect.width();
    painter.rect(rect, 0.0, bg, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
    let mark = theme::alpha(fg, if p.dark { 90 } else { 110 });
    match pattern {
        1 => {
            for i in 0..3 {
                for j in 0..3 {
                    painter.rect_filled(Rect::from_min_size(rect.right_top() + Vec2::new(-5.0 - i as f32 * 3.0, 3.0 + j as f32 * 3.0), Vec2::splat(1.0)), 0.0, mark);
                }
            }
        }
        2 => theme::hazard(painter, Rect::from_min_max(Pos2::new(rect.left() + 1.0, rect.bottom() - 5.0), Pos2::new(rect.right() - 1.0, rect.bottom() - 1.0)), mark, 4.0, 0.0),
        3 => {
            painter.rect_filled(Rect::from_min_size(rect.left_top() + Vec2::splat(1.0), Vec2::new((s * 0.3).round(), 2.0)), 0.0, mark);
        }
        _ => {}
    }
    match kind {
        ItemKind::Login => {
            let l = name.chars().find(|c| c.is_alphanumeric()).map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
            painter.text(rect.center() + Vec2::new(0.0, s * 0.02), Align2::CENTER_CENTER, l, theme::font_semi(s * 0.44), fg);
        }
        k => icons::paint(painter, Rect::from_center_size(rect.center(), Vec2::splat(s * 0.5)), kind_icon(k), fg),
    }
}

pub fn avatar(ui: &mut Ui, name: &str, kind: ItemKind, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_avatar(ui.painter(), rect, name, kind);
}

// ---------------------------------------------------------------------------------------------
// Meters
// ---------------------------------------------------------------------------------------------

/// LED strength meter (a row of dots that light up smoothly) with its label.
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
        let (rect, resp) = ui.allocate_exact_size(Vec2::new((ui.available_width() - 170.0).max(60.0), 8.0), Sense::hover());
        led_bar(ui, resp.id, rect, lit as f32 / 5.0, col);
        ui.label(RichText::new(format!("{}  //  {:.0} BITS", s.label().to_uppercase(), bits)).family(egui::FontFamily::Monospace).size(11.0).color(col));
    });
}

/// A row of square LED cells lit up to `frac` (animated).
pub fn led_bar(ui: &Ui, id: egui::Id, rect: Rect, frac: f32, col: Color32) {
    let p = pal();
    let pitch = 6.0;
    let n = ((rect.width() + 2.0) / pitch).floor().max(1.0) as usize;
    let f = theme::anim_to(ui.ctx(), id.with("led"), frac.clamp(0.0, 1.0), 0.35) * n as f32;
    for i in 0..n {
        let cell = Rect::from_min_size(Pos2::new(rect.left() + i as f32 * pitch, rect.center().y - 3.0), Vec2::new(4.0, 6.0));
        let on = (f - i as f32).clamp(0.0, 1.0);
        ui.painter().rect_filled(cell, 0.0, theme::mix(p.surface_hi, col, on));
    }
}

/// Dots along an arc, lit up to `lit` (0..1).
#[allow(clippy::too_many_arguments)]
fn arc_dots(painter: &egui::Painter, c: Pos2, r: f32, a0: f32, sweep: f32, n: usize, lit: f32, dot: f32, on: Color32, off: Color32) {
    for i in 0..n {
        let f = if n > 1 { i as f32 / (n - 1) as f32 } else { 0.0 };
        let a = a0 + sweep * f;
        let pos = c + Vec2::angled(a) * r;
        let l = (lit * n as f32 - i as f32).clamp(0.0, 1.0);
        painter.circle_filled(pos, dot, theme::mix(off, on, l));
    }
}

/// Dot-matrix readout: unlit LED cells behind lit digits.
pub fn lcd(ui: &mut Ui, text: &str, scale: f32, color: Color32) {
    let p = pal();
    let scale = pixel::snap_scale(ui.painter(), scale);
    let size = pixel::measure(text, scale);
    let (rect, _) = ui.allocate_exact_size(size + Vec2::new(0.0, scale), Sense::hover());
    if !ui.is_rect_visible(rect) {
        return;
    }
    if p.dark {
        theme::glow(ui.painter(), Rect::from_min_size(rect.min, size), 2, theme::alpha(color, 22), scale * 4.0);
    }
    pixel::paint_dots(ui.painter(), rect.min, text, scale, color, Some(theme::alpha(p.text, if p.dark { 18 } else { 22 })));
}

/// TOTP countdown: a ring of LED dots that drain, with the seconds in blocky pixel digits.
pub fn ring(ui: &mut Ui, frac: f32, size: f32, color: Color32, label: &str) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    let p = pal();
    arc_dots(ui.painter(), c, size / 2.0 - 3.0, -std::f32::consts::FRAC_PI_2, std::f32::consts::TAU * (29.0 / 30.0), 30, frac.clamp(0.0, 1.0), 1.6, color, p.surface_hi);
    let scale = pixel::snap_scale(ui.painter(), (size / 32.0).max(1.0));
    let m = pixel::measure(label, scale);
    pixel::paint(ui.painter(), c - m / 2.0, label, scale, color);
}

/// Score gauge: a 270 degree arc of LED dots with the number in blocky pixel digits; the score
/// counts up when it changes.
pub fn gauge(ui: &mut Ui, score: u32, size: f32, color: Color32) {
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let c = rect.center();
    let p = pal();
    let f = theme::anim_to(ui.ctx(), resp.id.with("score"), (score as f32 / 100.0).clamp(0.0, 1.0), 0.8);
    let r = size / 2.0 - 6.0;
    arc_dots(ui.painter(), c, r, std::f32::consts::PI * 0.75, std::f32::consts::PI * 1.5, 44, f, (size * 0.016).max(1.6), color, p.surface_hi);
    arc_dots(ui.painter(), c, r - 8.0, std::f32::consts::PI * 0.75, std::f32::consts::PI * 1.5, 30, 1.0, 0.8, p.faint, p.faint);
    let txt = format!("{:02}", (f * 100.0).round() as u32);
    let scale = pixel::snap_scale(ui.painter(), (size / 34.0).floor().max(2.0));
    let m = pixel::measure(&txt, scale);
    pixel::paint(ui.painter(), c - m / 2.0 - Vec2::new(0.0, size * 0.05), &txt, scale, p.text);
    let g = micro(ui, "of 100", 9.5, p.muted);
    ui.painter().galley(Pos2::new(c.x - g.size().x / 2.0, c.y + size * 0.13), g, p.muted);
}

// ---------------------------------------------------------------------------------------------
// Modal dialogs
// ---------------------------------------------------------------------------------------------

/// A centred dialog over a dimmed, scanlined backdrop. It rises and fades in while its corner
/// brackets close in. Returns the closure's result.
pub fn modal<R>(ctx: &egui::Context, id: &str, icon: Icon, tone: Tone, title: &str, width: f32, body: impl FnOnce(&mut Ui) -> R) -> Option<R> {
    let p = pal();
    let screen = ctx.content_rect();
    let t = theme::ease_out_cubic(theme::appear(ctx, egui::Id::unique((id, "appear")), 0.24));
    egui::Area::new(egui::Id::unique((id, "dim"))).order(egui::Order::Middle).fixed_pos(screen.min).show(ctx, |ui| {
        let (rect, _) = ui.allocate_exact_size(screen.size(), Sense::click_and_drag());
        ui.painter().rect_filled(rect, 0.0, Color32::from_black_alpha(((if p.dark { 180.0 } else { 100.0 }) * t) as u8));
        let mut y = rect.top();
        while y < rect.bottom() {
            ui.painter().rect_filled(Rect::from_min_size(Pos2::new(rect.left(), y), Vec2::new(rect.width(), 1.0)), 0.0, Color32::from_black_alpha((36.0 * t) as u8));
            y += 3.0;
        }
    });
    let frame = egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border_strong))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::same(theme::S24 as i8))
        .shadow(egui::epaint::Shadow { offset: [0, 16], blur: 40, spread: 0, color: p.shadow });
    let r = egui::Window::new(title)
        .id(egui::Id::unique((id, "win")))
        .title_bar(false)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, (1.0 - t) * 16.0])
        .order(egui::Order::Foreground)
        .frame(frame)
        .show(ctx, |ui| {
            ui.multiply_opacity(t);
            ui.set_width(width);
            let code = format!("PROMPT // {}", id.to_uppercase());
            ui.label(RichText::new(code).family(egui::FontFamily::Monospace).size(theme::FS_MICRO).extra_letter_spacing(1.2).color(p.faint));
            ui.add_space(2.0);
            ui.horizontal(|ui| {
                icon_tile(ui, icon, 34.0, if tone == Tone::Accent || tone == Tone::Neutral { Tone::Accent } else { tone });
                ui.add_space(theme::S4);
                ui.label(theme::heading(title));
            });
            ui.add_space(theme::S8);
            body(ui)
        });
    if let Some(r) = &r {
        let rect = r.response.rect;
        theme::brackets(&ctx.layer_painter(r.response.layer_id), rect.expand(4.0 + 10.0 * (1.0 - t)), 12.0, Stroke::new(2.0, theme::alpha(p.text, (255.0 * t) as u8)));
    }
    r.and_then(|r| r.inner)
}

/// Toast at the bottom centre: rises in, sinks away before it expires, and shows its remaining
/// life as a draining row of dots. `age`/`life` are in seconds.
pub fn toast(ctx: &egui::Context, msg: &str, is_err: bool, age: f32, life: f32) {
    let p = pal();
    let (t_in, t_out) = if theme::motion() { ((age / 0.3).clamp(0.0, 1.0), ((life - age) / 0.22).clamp(0.0, 1.0)) } else { (1.0, 1.0) };
    let rise = theme::ease_out_back(t_in) * theme::ease_out_cubic(t_out);
    let vis = t_in.min(t_out);
    egui::Area::new(egui::Id::unique("toast")).anchor(Align2::CENTER_BOTTOM, [0.0, -24.0 + (1.0 - rise) * 40.0]).order(egui::Order::Tooltip).interactable(false).show(ctx, |ui| {
        ui.multiply_opacity(vis);
        let fg = if is_err { p.danger } else { p.venom };
        let r = egui::Frame::new()
            .fill(p.surface)
            .stroke(Stroke::new(1.0, p.border_strong))
            .inner_margin(Margin { left: 44, right: 16, top: 10, bottom: 12 })
            .shadow(egui::epaint::Shadow { offset: [0, 10], blur: 24, spread: 0, color: p.shadow })
            .show(ui, |ui| {
                ui.label(RichText::new(msg).color(p.text));
            });
        let rr = r.response.rect;
        let block = Rect::from_min_size(rr.min, Vec2::new(32.0, rr.height()));
        ui.painter().rect_filled(block, 0.0, fg);
        icons::paint(ui.painter(), Rect::from_center_size(block.center(), Vec2::splat(15.0)), if is_err { Icon::Warning } else { Icon::Check }, p.bg);
        theme::brackets(ui.painter(), rr, 6.0, Stroke::new(1.5, p.text));
        let left = (1.0 - age / life).clamp(0.0, 1.0);
        let n = ((rr.width() - 60.0) / 5.0).max(0.0) as usize;
        for i in 0..n {
            let on = (i as f32 / n as f32) < left;
            ui.painter().rect_filled(
                Rect::from_min_size(Pos2::new(rr.left() + 44.0 + i as f32 * 5.0, rr.bottom() - 5.0), Vec2::new(3.0, 2.0)),
                0.0,
                if on { theme::alpha(p.text, 170) } else { theme::alpha(p.text, 30) },
            );
        }
    });
    if theme::motion() {
        let busy = t_in < 1.0 || t_out < 1.0;
        ctx.request_repaint_after(std::time::Duration::from_millis(if busy { 0 } else { 100 }));
    }
}

/// Pixel block spinner (fixed ~12 fps cadence for the pixel look; `_step_ms` is kept for callers).
pub fn spinner(ui: &mut Ui, size: f32, color: Color32, _step_ms: u64) {
    pixel::block_spinner(ui, size, color);
}
