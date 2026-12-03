//! Welcome / create / unlock / emergency-kit screens. Two columns: a brand panel with the
//! "chart" backdrop on the left, the form on the right.

use crate::app::*;
use crate::config::KdfLevel;
use crate::icons::{self, Icon};
use crate::logo;
use crate::pixel;
use crate::platform;
use crate::theme::{self, pal};
use crate::widgets::{self as w, Btn, Tone};
use eframe::egui::{self, Align2, Color32, Margin, Pos2, Rect, Sense, Stroke, Vec2};
use magellan_core::vault::peek_header;

pub use crate::widgets::strength_bar;

fn enter_pressed(ui: &egui::Ui, r: &egui::Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

/// Tiny lowercase monospace HUD label.
fn hud_label(painter: &egui::Painter, pos: Pos2, align: Align2, text: &str, color: Color32) {
    painter.text(pos, align, text, theme::font_mono(10.0), color);
}

/// The brand panel scene (a dot-matrix render): a drifting noise "dome" behind the crest, a
/// dotted crosshair through it, a lens that magnifies the field with a chromatic fringe, small
/// HUD read-outs and a few lens glints. Stepped at 8 fps; frozen with reduced motion or when
/// the window is unfocused.
fn paint_backdrop(painter: &egui::Painter, ctx: &egui::Context, rect: Rect, center: Pos2, mark: f32) {
    let p = pal();
    let frame = theme::pixel_frame(ctx, 8.0);
    let t = frame as f32 / 8.0;
    let ink = p.text;
    let faint = p.faint;
    // dome of noise dots
    let rad = (mark * 1.4).min(rect.width() * 0.44);
    let dome = Rect::from_center_size(center, Vec2::splat(rad * 2.0));
    pixel::noise_field(painter, dome, 6.0, t, ink, |q| {
        let d = (q - center).length() / rad;
        let edge = ((1.0 - d) * 4.0).clamp(0.0, 1.0);
        // keep the crest area quiet
        let hole = (((q - center).length() - mark * 0.62) / 14.0).clamp(0.0, 1.0);
        edge * hole * if p.dark { 0.75 } else { 0.9 }
    });
    // dotted crosshair through the crest
    theme::dotted(painter, Pos2::new(rect.left() + 24.0, center.y), Pos2::new(center.x - mark * 0.62, center.y), 4.0, faint);
    theme::dotted(painter, Pos2::new(center.x + mark * 0.62, center.y), Pos2::new(rect.right() - 24.0, center.y), 4.0, faint);
    theme::dotted(painter, Pos2::new(center.x, rect.top() + 24.0), Pos2::new(center.x, center.y - mark * 0.62), 4.0, faint);
    theme::dotted(painter, Pos2::new(center.x, center.y + mark * 0.62), Pos2::new(center.x, (center.y + rad + 10.0).min(rect.bottom())), 4.0, faint);
    for k in [-2.0f32, -1.0, 1.0, 2.0] {
        let x = center.x + k * rad * 0.5;
        painter.line_segment([Pos2::new(x, center.y - 3.0), Pos2::new(x, center.y + 3.0)], Stroke::new(1.0, faint));
    }
    // the lens: drifts slowly round the dome, magnifying the field inside it
    let a = -0.7 + if theme::motion() { (t * 0.05).sin() * 0.5 } else { 0.0 };
    let lc = center + Vec2::angled(a) * rad * 0.78;
    let lr = (mark * 0.36).max(26.0);
    pixel::noise_field(painter, Rect::from_center_size(lc, Vec2::splat(lr * 2.0)), 4.0, t, ink, |q| {
        let d = (q - lc).length() / lr;
        if d < 0.92 {
            0.95
        } else {
            0.0
        }
    });
    let fringe = if p.dark { 150 } else { 120 };
    painter.circle_stroke(lc + Vec2::new(-1.5, 0.0), lr, Stroke::new(1.0, theme::alpha(theme::rgb(0xff3b3b), fringe)));
    painter.circle_stroke(lc + Vec2::new(1.5, 0.0), lr, Stroke::new(1.0, theme::alpha(theme::rgb(0x3bd8ff), fringe)));
    painter.circle_stroke(lc, lr, Stroke::new(1.0, ink));
    painter.line_segment([lc + Vec2::new(-5.0, 0.0), lc + Vec2::new(5.0, 0.0)], Stroke::new(1.0, ink));
    painter.line_segment([lc + Vec2::new(0.0, -5.0), lc + Vec2::new(0.0, 5.0)], Stroke::new(1.0, ink));
    let leader = lc + Vec2::new(lr * 0.75, -lr * 0.75);
    painter.line_segment([leader, leader + Vec2::new(14.0, -14.0)], Stroke::new(1.0, faint));
    hud_label(painter, leader + Vec2::new(18.0, -14.0), Align2::LEFT_CENTER, &format!("x{:.1} zoom", 1.5 + 0.1 * (frame % 5) as f32), p.muted);
    // read-outs
    hud_label(painter, Pos2::new(center.x + 8.0, center.y - rad - 2.0), Align2::LEFT_BOTTOM, "lvl 06", p.muted);
    hud_label(painter, Pos2::new(center.x - rad, center.y - 8.0), Align2::LEFT_BOTTOM, "cell 07", p.muted);
    hud_label(painter, Pos2::new(center.x + rad, center.y + 8.0), Align2::RIGHT_TOP, &format!("pass {}/2", 1 + (frame / 16) % 2), p.muted);
    // glints
    for (i, (dx, dy)) in [(-0.62f32, -0.55f32), (0.5, 0.62), (0.86, -0.18)].into_iter().enumerate() {
        let gp = center + Vec2::new(dx, dy) * rad;
        pixel::glint(painter, gp, 9.0, frame / 2 + i as u64 * 3, if p.dark { Color32::WHITE } else { p.text });
    }
    // one green pixel accent
    let gx = center + Vec2::new(-rad * 0.95, rad * 0.38);
    painter.rect_filled(Rect::from_center_size(gx, Vec2::splat(4.0)), 0.0, p.venom);
    hud_label(painter, gx + Vec2::new(8.0, 0.0), Align2::LEFT_CENTER, "key", p.venom);
    // panel frame: corner brackets and an ID strip
    let inner = rect.shrink(14.0);
    theme::brackets(painter, inner, 12.0, Stroke::new(1.5, p.muted));
    hud_label(painter, inner.left_top() + Vec2::new(18.0, 8.0), Align2::LEFT_TOP, "MGLN // WARDEN SYSTEM", faint);
    theme::barcode(painter, Rect::from_min_size(Pos2::new(inner.right() - 70.0, inner.top() + 9.0), Vec2::new(52.0, 9.0)), 0x0a6e11a, faint);
}

fn feature(ui: &mut egui::Ui, icon: Icon, title: &str, body: &str) {
    ui.horizontal_top(|ui| {
        w::icon_tile(ui, icon, 34.0, Tone::Neutral);
        ui.add_space(theme::S4);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(theme::semi(title));
            ui.add(egui::Label::new(theme::caption(body)).wrap());
        });
    });
}

/// Big clickable option row: chamfered outline; hover wipes a fill in from the left, the corner
/// brackets close in and the arrow block nudges forward.
fn choice(ui: &mut egui::Ui, icon: Icon, title: &str, body: &str, primary: bool) -> egui::Response {
    let p = pal();
    let h = 74.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
    let hov = theme::anim(ui.ctx(), resp.id.with("hov"), resp.hovered(), 0.18);
    let painter = ui.painter();
    theme::chamfer_rect(painter, rect, 10.0, p.surface, Stroke::new(1.0, if primary { theme::mix(p.muted, p.text, hov) } else { theme::mix(p.border_strong, p.text, hov) }));
    if hov > 0.0 {
        let wipe = Rect::from_min_size(rect.min, Vec2::new(rect.width() * theme::ease_out_cubic(hov), rect.height())).shrink(1.0);
        theme::chamfer_rect(&painter.with_clip_rect(wipe), rect.shrink(1.0), 9.0, p.surface_hi, Stroke::NONE);
        theme::brackets(painter, rect.expand(3.0 + 4.0 * (1.0 - hov)), 8.0, Stroke::new(1.5, theme::alpha(p.text, (255.0 * hov) as u8)));
    }
    let tile = Rect::from_min_size(rect.left_top() + Vec2::new(16.0, (h - 40.0) / 2.0), Vec2::splat(40.0));
    w::paint_icon_tile(painter, tile, icon, if primary { Tone::Accent } else { Tone::Neutral });
    let tx = tile.right() + 14.0 + 3.0 * hov;
    painter.text(Pos2::new(tx, rect.center().y - 9.0), Align2::LEFT_CENTER, title, theme::font_semi(theme::FS_SUB), p.text);
    painter.text(Pos2::new(tx, rect.center().y + 11.0), Align2::LEFT_CENTER, body, theme::font_body(12.0), p.muted);
    let arrow = Rect::from_center_size(Pos2::new(rect.right() - 26.0 + 4.0 * hov, rect.center().y), Vec2::splat(22.0));
    painter.rect_filled(arrow, 0.0, theme::alpha(p.accent, (255.0 * hov) as u8));
    icons::paint(painter, Rect::from_center_size(arrow.center(), Vec2::splat(14.0)), Icon::ChevronRight, theme::mix(p.faint, p.on_accent, hov));
    if resp.has_focus() {
        theme::brackets(painter, rect.expand(3.0), 8.0, Stroke::new(2.0, p.text));
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

impl App {
    pub fn lock_ui(&mut self, root: &mut egui::Ui) {
        let p = pal();
        let total_w = root.available_width();
        let brand_w = (total_w * 0.42).clamp(340.0, 480.0);
        let compact = root.available_height() < 640.0;
        egui::Panel::left("brand").exact_size(brand_w).show_separator_line(false).frame(egui::Frame::new().fill(p.panel).inner_margin(Margin::same(32))).show(root, |ui| {
            let rect = ui.max_rect().expand(32.0);
            let mark = if compact { 76.0 } else { 104.0 };
            let hero_y = rect.top() + rect.height() * if compact { 0.30 } else { 0.32 };
            paint_backdrop(&ui.painter().with_clip_rect(rect), ui.ctx(), rect, Pos2::new(rect.center().x, hero_y), mark);
            ui.painter().rect_filled(Rect::from_min_size(Pos2::new(rect.right() - 1.0, rect.top()), Vec2::new(1.0, rect.height())), 0.0, p.border);
            ui.add_space((hero_y - ui.max_rect().top() - mark / 2.0).max(0.0));
            let (crest, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), mark), Sense::hover());
            let sq = Rect::from_center_size(Pos2::new(rect.center().x, crest.center().y), Vec2::splat(mark));
            ui.painter().rect_filled(sq.expand(6.0), 0.0, theme::rgb(0x050505));
            theme::brackets(ui.painter(), sq.expand(10.0), 8.0, Stroke::new(1.5, p.text));
            logo::paint_matrix(ui.painter(), sq, theme::pixel_frame(ui.ctx(), 8.0));
            ui.add_space(if compact { 16.0 } else { 24.0 });
            let (wm, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::hover());
            let scale = pixel::snap_scale(ui.painter(), if compact { 2.4 } else { 3.0 });
            let ww = pixel::measure("MAGELLAN", scale).x;
            let x0 = rect.center().x - ww / 2.0;
            ui.painter().rect_filled(Rect::from_min_size(Pos2::new(x0 - 8.0, wm.top() - 4.0), Vec2::new(ww + 16.0, 30.0)), 0.0, p.panel);
            logo::wordmark(ui.painter(), Pos2::new(x0, wm.top() + 7.0 * scale / 2.0), scale, p.text);
            theme::barcode(ui.painter(), Rect::from_min_size(Pos2::new(x0, wm.top() + 7.0 * scale + 4.0), Vec2::new(ww, 5.0)), 0x0a6e11a, p.faint);
            ui.add_space(if compact { 22.0 } else { 40.0 });
            if !compact || ui.available_height() > 190.0 {
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 14.0;
                    feature(ui, Icon::Lock, "Encrypted on this PC", "One vault file. No servers, no account, no telemetry.");
                    feature(ui, Icon::ShieldCheck, "Quantum-safe by design", "AES-256 and XChaCha20 in a cascade, Argon2id and a Secret Key.");
                    feature(ui, Icon::Key, "Autofill and passkeys", "Chrome, Edge and Brave over a private local bridge.");
                });
            }
            let ver = format!("V{}", env!("CARGO_PKG_VERSION"));
            let vs = pixel::snap_scale(ui.painter(), 1.4);
            pixel::paint(ui.painter(), Pos2::new(ui.max_rect().left(), ui.max_rect().bottom() - pixel::measure(&ver, vs).y), &ver, vs, p.faint);
        });
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(Margin::symmetric(32, 20))).show(root, |ui| {
            theme::dot_grid(ui.painter(), ui.clip_rect(), 24.0, theme::alpha(p.border_strong, if p.dark { 60 } else { 100 }));
            // each screen rises in when it appears
            let t = theme::ease_out_cubic(theme::appear(ui.ctx(), egui::Id::unique(("lock-screen", self.screen as u8)), 0.3));
            ui.multiply_opacity(0.1 + 0.9 * t);
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let avail = ui.available_size();
                let id = ui.scope_id().with(("lock-col", self.screen as u8));
                let prev: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(avail.y * 0.8);
                let top = ((avail.y - prev) / 2.0).max(0.0) + (1.0 - t) * 14.0;
                ui.add_space(top);
                let col_w = (avail.x - 8.0).min(404.0);
                ui.horizontal(|ui| {
                    ui.add_space(((avail.x - col_w) / 2.0).max(0.0));
                    let r = ui.vertical(|ui| {
                        ui.set_width(col_w);
                        match self.screen {
                            Screen::Welcome => self.welcome(ui),
                            Screen::Create => self.create(ui),
                            Screen::Unlock => self.unlock(ui),
                            Screen::Kit => self.kit_ui(ui),
                            Screen::Main => {}
                        }
                    });
                    let h = r.response.rect.height();
                    if (h - prev).abs() > 1.0 {
                        ui.data_mut(|d| d.insert_temp(id, h));
                        ui.ctx().request_repaint();
                    }
                });
            });
        });
    }

    fn busy(&self, ui: &mut egui::Ui) -> bool {
        if let Some(t) = &self.task {
            ui.add_space(theme::S4);
            ui.horizontal(|ui| {
                w::spinner(ui, 16.0, pal().venom, 50);
                ui.label(theme::muted(t.label));
            });
            true
        } else {
            false
        }
    }

    fn screen_header(ui: &mut egui::Ui, over: &str, title: &str, sub: &str) {
        let t = theme::appear(ui.ctx(), egui::Id::unique(("scr-hdr", title)), 0.5);
        let seed = title.bytes().fold(11u64, |a, b| a.wrapping_mul(31).wrapping_add(b as u64));
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(Vec2::splat(6.0), Sense::hover());
            ui.painter().rect_filled(r, 0.0, pal().venom);
            ui.label(theme::overline(over).color(pal().venom));
        });
        ui.add_space(2.0);
        ui.label(theme::title(theme::scramble(title, theme::ease_out_cubic(t), seed)));
        if !sub.is_empty() {
            ui.add_space(2.0);
            ui.add(egui::Label::new(theme::muted(sub)).wrap());
        }
        ui.add_space(theme::S16);
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(ui, "Welcome", "Meet the warden of your secrets", "Your passwords live in one encrypted file on this PC. Nothing is uploaded, ever.");
        ui.spacing_mut().item_spacing.y = theme::S12;
        if choice(ui, Icon::Plus, "Create a new vault", "Start fresh. Takes about a minute.", true).clicked() {
            self.form.error = None;
            self.screen = Screen::Create;
        }
        if choice(ui, Icon::Import, "Open a vault from another PC", "Use a .mgv dump from Google Drive or a USB stick.", false).clicked() {
            self.open_dump();
        }
        ui.add_space(theme::S4);
        ui.horizontal(|ui| {
            icons::show(ui, Icon::Info, 14.0, pal().faint);
            ui.add(egui::Label::new(theme::caption("Coming from Bitwarden? Create a vault first, then use Import / Export.")).wrap());
        });
        if let Some(e) = self.form.error.clone() {
            w::inline_message(ui, Tone::Danger, &e);
        }
    }

    fn open_dump(&mut self) {
        let Some(path) = rfd::FileDialog::new().add_filter("Magellan vault", &["mgv"]).set_title("Choose the vault dump").pick_file() else { return };
        let res = std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| peek_header(&b).map(|_| b).map_err(|e| e.to_string()));
        match res {
            Ok(bytes) => {
                let dest = self.cfg.vault_file();
                if dest.exists() {
                    let _ = std::fs::copy(&dest, dest.with_extension("mgv.bak"));
                }
                match magellan_core::vault::write_atomic(&dest, &bytes) {
                    Ok(()) => {
                        self.cfg.vault_path = Some(dest);
                        self.cfg.sync_path = Some(path); // keep syncing with the same file
                        self.cfg.last_sync_ms = 0;
                        let _ = self.cfg.save();
                        self.form.error = None;
                        self.screen = Screen::Unlock;
                    }
                    Err(e) => self.form.error = Some(format!("Could not copy the dump: {e}")),
                }
            }
            Err(e) => self.form.error = Some(format!("Not a valid Magellan vault: {e}")),
        }
    }

    fn back_link(&mut self, ui: &mut egui::Ui) {
        if Btn::ghost("Back").icon(Icon::ArrowLeft).small().show(ui).clicked() {
            self.form.error = None;
            self.screen = if self.cfg.vault_file().exists() { Screen::Unlock } else { Screen::Welcome };
        }
        ui.add_space(theme::S4);
    }

    fn create(&mut self, ui: &mut egui::Ui) {
        self.back_link(ui);
        Self::screen_header(ui, "New vault", "Create your vault", "Three secrets protect it: your username, a master password and a generated Secret Key.");
        ui.spacing_mut().item_spacing.y = theme::S8;
        w::labeled_field(ui, "Username", &mut self.form.username, "e.g. magellan");
        let show = ui.data(|d| d.get_temp::<bool>(egui::Id::unique("show_master"))).unwrap_or(false);
        let mut show_m = show;
        w::labeled(ui, "Master password", |ui| w::field_password(ui, &mut self.form.password, "At least 12 characters", &mut show_m));
        strength_bar(ui, &self.form.password);
        let mut r = None;
        w::labeled(ui, "Confirm master password", |ui| r = Some(w::field_secret(ui, &mut self.form.confirm, "Type it again", show_m)));
        let r = r.unwrap();
        if show_m != show {
            ui.data_mut(|d| d.insert_temp(egui::Id::unique("show_master"), show_m));
        }
        ui.add_space(2.0);
        ui.horizontal(|ui| {
            ui.label(theme::caption("Key stretching"));
            ui.add_space(4.0);
            w::segmented(ui, &mut self.cfg.kdf, &[(KdfLevel::Strong, "Strong"), (KdfLevel::Paranoid, "Paranoid")]);
        });
        ui.label(theme::caption(self.cfg.kdf.label()));
        ui.add_space(2.0);
        w::labeled(ui, "Auto-lock", |ui| {
            let text = self.form.autolock.map(crate::config::autolock_label).unwrap_or_else(|| "Choose...".into());
            egui::ComboBox::from_id_salt("create_autolock").selected_text(text).width(170.0).show_ui(ui, |ui| {
                for m in crate::config::AUTOLOCK_MINUTES {
                    ui.selectable_value(&mut self.form.autolock, Some(m), crate::config::autolock_label(m));
                }
            });
        });
        match self.form.autolock {
            Some(m) => ui.label(theme::caption(crate::config::autolock_hint(m))),
            None => ui.label(theme::caption("Choose one. You can change it later in Settings.")),
        };
        if platform::can_remember_secret_key() {
            ui.add_space(2.0);
            w::pref_toggle(ui, "Remember the Secret Key on this PC", "Protected by Windows. You can still use the Emergency Kit elsewhere.", &mut self.form.remember);
        }
        ui.add_space(2.0);
        w::inline_message(ui, Tone::Warn, "There is no password recovery. If you lose both the master password and the Secret Key, the data is gone.");
        if let Some(e) = self.form.error.clone() {
            w::inline_message(ui, Tone::Danger, &e);
        }
        ui.add_space(theme::S4);
        if !self.busy(ui) {
            let go = Btn::primary("Create vault").icon(Icon::Lock).full().show(ui).clicked() || enter_pressed(ui, &r);
            if go {
                self.start_create();
            }
        }
    }

    fn unlock(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(ui, "Locked", "Welcome back", "Enter your master password to unlock your vault.");
        ui.spacing_mut().item_spacing.y = theme::S8;
        let have_key = self.stored_secret_key().is_some();
        w::labeled_field(ui, "Username", &mut self.form.username, "Username");
        let mut show_m = ui.data(|d| d.get_temp::<bool>(egui::Id::unique("show_unlock"))).unwrap_or(false);
        let was = show_m;
        let mut r = None;
        w::labeled(ui, "Master password", |ui| r = Some(w::field_password(ui, &mut self.form.password, "Master password", &mut show_m)));
        let r = r.unwrap();
        if was != show_m {
            ui.data_mut(|d| d.insert_temp(egui::Id::unique("show_unlock"), show_m));
        }
        if !have_key {
            w::labeled_field(ui, "Secret Key", &mut self.form.secret_key, "MGLN-XXXXX-XXXXX-...");
            if platform::can_remember_secret_key() {
                w::pref_toggle(ui, "Remember the Secret Key on this PC", "", &mut self.form.remember);
            }
            ui.horizontal(|ui| {
                icons::show(ui, Icon::Info, 14.0, pal().faint);
                ui.add(egui::Label::new(theme::caption("First time on this PC? Your Secret Key is in your Emergency Kit.")).wrap());
            });
        }
        let waiting = self.locked_until.map(|t| t.saturating_duration_since(std::time::Instant::now())).filter(|d| !d.is_zero());
        if let Some(e) = self.form.error.clone() {
            w::inline_message(ui, Tone::Danger, &e);
        }
        if let Some(d) = waiting {
            w::banner(
                ui,
                Tone::Warn,
                Icon::Clock,
                |ui| {
                    ui.label(theme::semi(format!("Try again in {} s", d.as_secs() + 1)));
                    ui.label(theme::caption(format!("{} failed attempt{} so far. Each wrong guess makes the next wait longer.", self.fails, if self.fails == 1 { "" } else { "s" })));
                },
                |_| {},
            );
        }
        ui.add_space(theme::S4);
        if !self.busy(ui) {
            let enabled = waiting.is_none();
            let go = Btn::primary("Unlock").icon(Icon::Lock).full().enabled(enabled).show(ui).clicked() || (enabled && enter_pressed(ui, &r));
            if go {
                self.start_unlock();
            }
            ui.add_space(theme::S4);
            ui.horizontal(|ui| {
                if Btn::ghost("Open a different dump").small().show(ui).clicked() {
                    self.open_dump();
                }
                if Btn::ghost("Create a new vault").small().show(ui).clicked() {
                    self.form.error = None;
                    self.screen = Screen::Create;
                }
            });
        }
    }

    fn kit_ui(&mut self, ui: &mut egui::Ui) {
        let Some((username, key)) = self.kit.clone() else {
            self.screen = Screen::Main;
            return;
        };
        let p = pal();
        Self::screen_header(
            ui,
            "One last step",
            "Save your Emergency Kit",
            "This Secret Key, together with your master password, opens your vault on any other device or from a Google Drive dump. It is shown only now.",
        );
        ui.spacing_mut().item_spacing.y = theme::S8;
        theme::well().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                icons::show(ui, Icon::Identity, 14.0, p.faint);
                ui.label(theme::caption(format!("Username  {username}")));
            });
            ui.add_space(2.0);
            ui.add(egui::Label::new(egui::RichText::new(key.as_str()).family(egui::FontFamily::Monospace).size(15.0).color(p.venom)).wrap());
        });
        ui.horizontal(|ui| {
            if Btn::new("Copy Secret Key").icon(Icon::Copy).show(ui).clicked() {
                self.copy(key.as_str(), "Secret Key");
            }
            if Btn::new("Save kit file").icon(Icon::Import).show(ui).clicked() {
                if let Some(path) = rfd::FileDialog::new().set_file_name("Magellan-Emergency-Kit.txt").save_file() {
                    let body = format!(
                        "MAGELLAN EMERGENCY KIT\n======================\n\nUsername:   {username}\nSecret Key: {}\nMaster password: ______________________ (write it here BY HAND, never type it into this file)\n\nKeep this printed page somewhere safe (e.g. a safe or lockbox).\nYou need the master password AND the Secret Key to open the vault on a new device\nor from a vault dump. There is no recovery if both are lost.\n",
                        key.as_str()
                    );
                    match std::fs::write(&path, body) {
                        Ok(()) => self.toast("Emergency Kit saved - print it, then delete the file", false),
                        Err(e) => self.toast(format!("Could not save: {e}"), true),
                    }
                }
            }
        });
        ui.add_space(theme::S4);
        w::pref_toggle(ui, "I have stored my Secret Key somewhere safe", "", &mut self.form.kit_ack);
        ui.add_space(theme::S4);
        let ack = self.form.kit_ack;
        if Btn::primary("Continue to my vault").icon(Icon::ChevronRight).full().enabled(ack).show(ui).clicked() {
            self.finish_kit(false);
        }
        if Btn::new("Set up my browser").icon(Icon::Globe).full().enabled(ack).show(ui).clicked() {
            self.finish_kit(true);
        }
    }

    fn finish_kit(&mut self, browser: bool) {
        self.kit = None;
        self.screen = Screen::Main;
        if let Some(s) = self.session.as_mut() {
            s.dirty = true;
            if browser {
                s.nav = Nav::Browser;
            }
        }
    }
}
