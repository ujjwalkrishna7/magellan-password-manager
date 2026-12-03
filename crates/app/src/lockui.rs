//! Welcome / create / unlock / emergency-kit screens. Two columns: a brand panel with the
//! "chart" backdrop on the left, the form on the right.

use crate::app::*;
use crate::config::KdfLevel;
use crate::icons::{self, Icon};
use crate::logo;
use crate::platform;
use crate::theme::{self, pal};
use crate::widgets::{self as w, Btn, Tone};
use eframe::egui::{self, Align2, CornerRadius, Margin, Pos2, Rect, Sense, Stroke, StrokeKind, Vec2};
use magellan_core::vault::peek_header;

pub use crate::widgets::strength_bar;

fn enter_pressed(ui: &egui::Ui, r: &egui::Response) -> bool {
    r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

/// Faint nautical-chart backdrop: concentric rings, bearing lines and a few stars.
fn paint_chart(painter: &egui::Painter, rect: Rect, center: Pos2) {
    let p = pal();
    let line = |a: u8| Stroke::new(1.0, theme::alpha(p.brass, a));
    for (r, a) in [(64.0, 34), (112.0, 26), (176.0, 20), (260.0, 16), (370.0, 12), (500.0, 9)] {
        painter.circle_stroke(center, r, line(a));
    }
    for k in 0..24 {
        let a = k as f32 * std::f32::consts::TAU / 24.0;
        let (r0, r1) = if k % 6 == 0 {
            (64.0, 560.0)
        } else if k % 2 == 0 {
            (112.0, 420.0)
        } else {
            (176.0, 300.0)
        };
        let d = Vec2::new(a.cos(), a.sin());
        painter.line_segment([center + d * r0, center + d * r1], Stroke::new(1.0, theme::alpha(p.brass, if k % 6 == 0 { 20 } else { 10 })));
    }
    // tick ring
    for k in 0..120 {
        let a = k as f32 * std::f32::consts::TAU / 120.0;
        let d = Vec2::new(a.cos(), a.sin());
        let len = if k % 5 == 0 { 7.0 } else { 3.5 };
        painter.line_segment([center + d * 176.0, center + d * (176.0 + len)], Stroke::new(1.0, theme::alpha(p.brass, 26)));
    }
    // little four-point stars
    let seed = [(0.12, 0.10, 5.0), (0.86, 0.16, 4.0), (0.22, 0.82, 4.5), (0.78, 0.74, 6.0), (0.5, 0.93, 3.5), (0.92, 0.46, 3.5)];
    for (fx, fy, r) in seed {
        let c = Pos2::new(rect.left() + rect.width() * fx, rect.top() + rect.height() * fy);
        let col = theme::alpha(p.brass, 70);
        painter.line_segment([c - Vec2::new(r, 0.0), c + Vec2::new(r, 0.0)], Stroke::new(1.0, col));
        painter.line_segment([c - Vec2::new(0.0, r), c + Vec2::new(0.0, r)], Stroke::new(1.0, col));
        painter.circle_filled(c, 1.2, col);
    }
}

fn feature(ui: &mut egui::Ui, icon: Icon, title: &str, body: &str) {
    ui.horizontal_top(|ui| {
        w::icon_tile(ui, icon, 34.0, Tone::Brass);
        ui.add_space(theme::S4);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(theme::semi(title));
            ui.add(egui::Label::new(theme::caption(body)).wrap());
        });
    });
}

/// Big clickable option row.
fn choice(ui: &mut egui::Ui, icon: Icon, title: &str, body: &str, primary: bool) -> egui::Response {
    let p = pal();
    let h = 74.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), h), Sense::click());
    let hov = resp.hovered();
    let (fill, stroke) = if primary {
        (if hov { theme::mix(p.surface, p.accent, 0.20) } else { theme::mix(p.surface, p.accent, 0.12) }, Stroke::new(1.0, theme::alpha(p.accent, if hov { 200 } else { 120 })))
    } else {
        (if hov { p.surface_hi } else { p.surface }, Stroke::new(1.0, if hov { p.border_strong } else { p.border }))
    };
    ui.painter().rect(rect, CornerRadius::same(theme::R_LG), fill, stroke, StrokeKind::Inside);
    let tile = Rect::from_min_size(rect.left_top() + Vec2::new(16.0, (h - 40.0) / 2.0), Vec2::splat(40.0));
    ui.painter().rect_filled(tile, CornerRadius::same(11), if primary { p.accent } else { p.surface_hi });
    icons::paint(ui.painter(), Rect::from_center_size(tile.center(), Vec2::splat(20.0)), icon, if primary { p.on_accent } else { p.text });
    let tx = tile.right() + 14.0;
    ui.painter().text(Pos2::new(tx, rect.center().y - 9.0), Align2::LEFT_CENTER, title, theme::font_semi(theme::FS_SUB), p.text);
    ui.painter().text(Pos2::new(tx, rect.center().y + 11.0), Align2::LEFT_CENTER, body, theme::font_body(12.0), p.muted);
    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.right() - 22.0, rect.center().y), Vec2::splat(14.0)), Icon::ChevronRight, p.faint);
    if resp.has_focus() {
        ui.painter().rect_stroke(rect.expand(2.0), CornerRadius::same(theme::R_LG + 2), Stroke::new(2.0, theme::alpha(p.accent, 200)), StrokeKind::Outside);
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

impl App {
    pub fn lock_ui(&mut self, root: &mut egui::Ui) {
        let p = pal();
        let total_w = root.available_width();
        let brand_w = (total_w * 0.42).clamp(340.0, 480.0);
        let compact = root.available_height() < 640.0;
        egui::Panel::left("brand").exact_size(brand_w).frame(egui::Frame::new().fill(p.panel).inner_margin(Margin::same(32))).show(root, |ui| {
            let rect = ui.max_rect().expand(32.0);
            let hero_y = rect.top() + rect.height() * if compact { 0.30 } else { 0.34 };
            paint_chart(&ui.painter().with_clip_rect(rect), rect, Pos2::new(rect.center().x, hero_y));
            ui.add_space((hero_y - ui.max_rect().top() - if compact { 52.0 } else { 70.0 }).max(0.0));
            logo::hero(ui, if compact { 76.0 } else { 104.0 });
            ui.add_space(if compact { 22.0 } else { 40.0 });
            if !compact || ui.available_height() > 190.0 {
                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 14.0;
                    feature(ui, Icon::Lock, "Encrypted on this PC", "One vault file. No servers, no account, no telemetry.");
                    feature(ui, Icon::ShieldCheck, "Quantum-safe by design", "AES-256 and XChaCha20 in a cascade, Argon2id and a Secret Key.");
                    feature(ui, Icon::Key, "Autofill and passkeys", "Chrome, Edge and Brave over a private local bridge.");
                });
            }
            ui.painter().text(Pos2::new(ui.max_rect().left(), ui.max_rect().bottom()), Align2::LEFT_BOTTOM, format!("Version {}", env!("CARGO_PKG_VERSION")), theme::font_body(11.5), p.faint);
        });
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(Margin::symmetric(32, 20))).show(root, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                let avail = ui.available_size();
                let id = ui.scope_id().with(("lock-col", self.screen as u8));
                let prev: f32 = ui.data(|d| d.get_temp(id)).unwrap_or(avail.y * 0.8);
                let top = ((avail.y - prev) / 2.0).max(0.0);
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
                w::spinner(ui, 18.0, pal().accent, 50);
                ui.label(theme::muted(t.label));
            });
            true
        } else {
            false
        }
    }

    fn screen_header(ui: &mut egui::Ui, over: &str, title: &str, sub: &str) {
        ui.label(theme::overline(over).color(pal().brass));
        ui.add_space(2.0);
        ui.label(theme::title(title));
        if !sub.is_empty() {
            ui.add_space(2.0);
            ui.add(egui::Label::new(theme::muted(sub)).wrap());
        }
        ui.add_space(theme::S16);
    }

    fn welcome(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(ui, "Welcome", "Set sail with Magellan", "Your passwords live in one encrypted file on this PC. Nothing is uploaded, ever.");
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
            ui.add(egui::Label::new(egui::RichText::new(key.as_str()).family(egui::FontFamily::Monospace).size(15.0).color(p.brass)).wrap());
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
