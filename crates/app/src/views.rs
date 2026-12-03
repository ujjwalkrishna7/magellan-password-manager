//! Main vault UI: navigation, item list, item detail, editor, modals.

use crate::app::*;
use crate::icons::{self, Icon};
use crate::logo;
use crate::pixel;
use crate::theme::{self, pal};
use crate::widgets::{self as w, strength_bar, Btn, BtnKind, Tone};
use eframe::egui::{self, text::LayoutJob, Align, Align2, Color32, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, TextFormat, Vec2};
use magellan_core::model::*;
use zeroize::Zeroizing;

/// UTC `YYYY-MM-DD HH:MM` from epoch milliseconds (Hinnant's civil-from-days).
pub fn fmt_ts(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", rem / 3600, (rem % 3600) / 60)
}

/// Navigation row: icon, label, optional count (pixel digits) and status LED. Hover slides a
/// cursor caret in; selection wipes a solid ink block across the row (inverted text).
fn nav_item(ui: &mut egui::Ui, icon: Icon, text: &str, count: Option<usize>, selected: bool, dot: Option<Color32>) -> egui::Response {
    let p = pal();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 30.0), Sense::click());
    if ui.is_rect_visible(rect) {
        let ctx = ui.ctx();
        let hov = theme::anim(ctx, resp.id.with("hov"), resp.hovered() && !selected, 0.14);
        let sel = theme::anim(ctx, resp.id.with("sel"), selected, 0.22);
        if hov > 0.0 {
            ui.painter().rect_filled(rect, 0.0, theme::alpha(p.surface_hi, (255.0 * hov) as u8));
        }
        if sel > 0.0 {
            let wipe = Rect::from_min_size(rect.min, Vec2::new(rect.width() * theme::ease_out_cubic(sel), rect.height()));
            theme::chamfer_rect(ui.painter(), wipe, 6.0, p.accent, Stroke::NONE);
        }
        // caret column: ">" while hovered, a solid pixel block when selected
        let caret_x = rect.left() + 8.0;
        if hov > 0.0 {
            let g = ui.painter().layout_job(theme::micro_job(">", 11.0, theme::alpha(p.text, (255.0 * hov) as u8)));
            ui.painter().galley(Pos2::new(caret_x - 3.0 + 2.0 * hov, rect.center().y - g.size().y / 2.0), g, p.text);
        }
        let shift = 6.0 * hov.max(sel);
        let ic = theme::mix(theme::mix(p.muted, p.text, hov), p.on_accent, sel);
        let tc = theme::mix(theme::mix(theme::mix(p.muted, p.text, 0.6), p.text, hov), p.on_accent, sel);
        icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 20.0 + shift, rect.center().y), Vec2::splat(16.0)), icon, ic);
        ui.painter().text(
            Pos2::new(rect.left() + 38.0 + shift, rect.center().y),
            Align2::LEFT_CENTER,
            text,
            if selected { theme::font_semi(theme::FS_BODY) } else { theme::font_body(theme::FS_BODY) },
            tc,
        );
        if let Some(c) = count {
            let s = format!("{c:02}");
            let scale = pixel::crisp(ui.ctx().pixels_per_point(), 1.2);
            let m = pixel::measure(&s, scale);
            let col = theme::mix(p.faint, p.on_accent, sel);
            pixel::paint(ui.painter(), Pos2::new(rect.right() - 10.0 - m.x, rect.center().y - m.y / 2.0), &s, scale, col);
        }
        if let Some(c) = dot {
            w::led(ui.painter(), Pos2::new(rect.right() - 12.0, rect.center().y), c);
        }
        if resp.has_focus() {
            theme::brackets(ui.painter(), rect.expand(1.0), 5.0, Stroke::new(1.5, p.text));
        }
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

fn menu_item(ui: &mut egui::Ui, icon: Icon, text: &str) -> egui::Response {
    let p = pal();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width().max(160.0), 32.0), Sense::click());
    let hov = theme::anim(ui.ctx(), resp.id.with("hov"), resp.hovered(), 0.12);
    if hov > 0.0 {
        ui.painter().rect_filled(Rect::from_min_size(rect.min, Vec2::new(rect.width() * theme::ease_out_cubic(hov), rect.height())), 0.0, p.accent);
    }
    icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 18.0 + 2.0 * hov, rect.center().y), Vec2::splat(16.0)), icon, theme::mix(p.muted, p.on_accent, hov));
    ui.painter().text(Pos2::new(rect.left() + 36.0, rect.center().y), Align2::LEFT_CENTER, text, theme::font_body(theme::FS_BODY), theme::mix(p.text, p.on_accent, hov));
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

enum NavAct {
    Go(Nav),
    AddFolder,
    CommitRename,
    CancelRename,
    StartRename(String, String),
    AskDeleteFolder(String),
    Lock,
}

enum ItemAct {
    Edit,
    Fav,
    Trash,
    Restore,
    AskPurge,
    Move(Option<String>),
    Open(String),
    Copy(Zeroizing<String>, &'static str),
    Unreprompt,
    AskDeletePasskey(String),
    NewLogin,
    GoImport,
}

/// Counts rows inside a card so separators go between them.
#[derive(Default)]
struct Rows(usize);

impl Rows {
    fn begin(&mut self, ui: &mut egui::Ui) {
        if self.0 > 0 {
            let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
            w::hairline(ui.painter(), rect);
        }
        self.0 += 1;
        ui.add_space(theme::S12 - 2.0);
    }
    fn end(&self, ui: &mut egui::Ui) {
        ui.add_space(theme::S12 - 2.0);
    }
}

/// A card whose rows manage their own padding.
fn rows_card(ui: &mut egui::Ui, f: impl FnOnce(&mut egui::Ui, &mut Rows)) {
    let p = pal();
    let r = egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).inner_margin(Margin::symmetric(16, 0)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut rows = Rows::default();
        f(ui, &mut rows);
    });
    w::panel_marks(ui.painter(), r.response.rect);
    ui.add_space(theme::S12);
}

/// Stable string for a nav target (page-transition keys).
fn nav_key(n: &Nav) -> String {
    match n {
        Nav::All => "all".into(),
        Nav::Favorites => "fav".into(),
        Nav::Kind(k) => format!("kind-{}", k.label()),
        Nav::Folder(f) => format!("folder-{f}"),
        Nav::Trash => "trash".into(),
        Nav::Generator => "gen".into(),
        Nav::Health => "health".into(),
        Nav::Sync => "sync".into(),
        Nav::ImportExport => "io".into(),
        Nav::Browser => "browser".into(),
        Nav::Settings => "settings".into(),
    }
}

/// Faint dot-matrix behind a panel's content (the HUD grid).
fn hud_grid(ui: &egui::Ui) {
    let p = pal();
    theme::dot_grid(ui.painter(), ui.clip_rect(), 24.0, theme::alpha(p.border_strong, if p.dark { 60 } else { 100 }));
}

/// The navigation rail's right edge: a hairline with tick marks every 24 px and a block that
/// steps down it slowly (a scan marker).
fn rail_edge(ui: &egui::Ui) {
    let p = pal();
    let r = ui.clip_rect();
    let x = r.right() - 1.0;
    ui.painter().rect_filled(Rect::from_min_size(Pos2::new(x, r.top()), Vec2::new(1.0, r.height())), 0.0, p.border);
    let mut y = r.top() + 24.0;
    while y < r.bottom() {
        ui.painter().rect_filled(Rect::from_min_size(Pos2::new(x - 4.0, y), Vec2::new(4.0, 1.0)), 0.0, p.border_strong);
        y += 24.0;
    }
    let steps = ((r.height() / 24.0).floor() as u64).max(1);
    let k = theme::pixel_frame(ui.ctx(), 2.0) % steps;
    ui.painter().rect_filled(Rect::from_min_size(Pos2::new(x - 1.0, r.top() + 24.0 * k as f32), Vec2::new(3.0, 24.0)), 0.0, p.text);
}

fn password_job(pw: &str) -> LayoutJob {
    let p = pal();
    let mut job = LayoutJob::default();
    for ch in pw.chars() {
        let color = if ch.is_ascii_digit() {
            p.venom
        } else if ch.is_alphabetic() {
            p.text
        } else {
            p.muted
        };
        job.append(&ch.to_string(), 0.0, TextFormat { font_id: theme::font_mono(14.5), color, ..Default::default() });
    }
    job
}

#[derive(Clone, Copy, PartialEq)]
enum Val {
    Plain,
    Mono,
    /// Password-like: coloured characters when shown.
    Secret,
}

/// Label + value row with optional reveal toggle and a copy button.
#[allow(clippy::too_many_arguments)]
fn kv(ui: &mut egui::Ui, rows: &mut Rows, label: &str, value: &str, style: Val, reveal: Option<&mut bool>, copy_label: &'static str, acts: &mut Vec<ItemAct>) -> bool {
    if value.is_empty() && reveal.is_none() {
        return false;
    }
    rows.begin(ui);
    let hidden = matches!(&reveal, Some(r) if !**r);
    egui::Sides::new().shrink_left().spacing(theme::S8).height(34.0).show(
        ui,
        |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(theme::caption(label));
                if value.is_empty() {
                    ui.label(RichText::new("Not set").color(pal().faint));
                } else if hidden {
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(12.0 * 10.0, 20.0), Sense::hover());
                    for i in 0..12 {
                        let c = Pos2::new(rect.left() + 5.0 + i as f32 * 10.0, rect.center().y + 1.0);
                        ui.painter().rect_filled(Rect::from_center_size(c, Vec2::splat(5.0)), 1.0, theme::mix(pal().muted, pal().accent, (i as f32 / 11.0) * 0.6));
                    }
                } else if style == Val::Secret {
                    ui.add(egui::Label::new(password_job(value)).selectable(false).wrap());
                } else if style == Val::Mono {
                    ui.add(egui::Label::new(theme::mono(value).size(14.0)).selectable(false).wrap());
                } else {
                    ui.add(egui::Label::new(RichText::new(value)).selectable(false).wrap());
                }
            });
        },
        |ui| {
            if !value.is_empty() && w::icon_btn(ui, Icon::Copy, &format!("Copy {}", copy_label.to_lowercase())).clicked() {
                acts.push(ItemAct::Copy(Zeroizing::new(value.to_string()), copy_label));
            }
            if let Some(r) = reveal {
                if w::icon_btn(ui, if *r { Icon::EyeOff } else { Icon::Eye }, if *r { "Hide" } else { "Show" }).clicked() {
                    *r = !*r;
                }
            }
        },
    );
    rows.end(ui);
    true
}

impl App {
    pub fn main_ui(&mut self, root: &mut egui::Ui) {
        let p = pal();
        self.pending_banner(root);
        self.browser_prompt(root);
        self.extension_update_banner(root);
        let narrow = root.ctx().content_rect().width() < 1000.0;
        let (nav_w, list_w, pad) = if narrow { (208.0, 272.0, 20) } else { (236.0, 336.0, 28) };
        egui::Panel::left("nav").exact_size(nav_w).show_separator_line(false).frame(egui::Frame::new().fill(p.panel).inner_margin(Margin { left: 12, right: 12, top: 16, bottom: 12 })).show(
            root,
            |ui| {
                rail_edge(ui);
                self.nav_ui(ui)
            },
        );
        let item_view = self.session.as_ref().map(|s| s.nav.is_item_view()).unwrap_or(false);
        if item_view {
            egui::Panel::left("list").exact_size(list_w).show_separator_line(false).frame(egui::Frame::new().fill(p.bg).inner_margin(Margin { left: 12, right: 12, top: 16, bottom: 8 })).show(
                root,
                |ui| {
                    hud_grid(ui);
                    let edge = ui.clip_rect();
                    ui.painter().rect_filled(Rect::from_min_size(Pos2::new(edge.right() - 1.0, edge.top()), Vec2::new(1.0, edge.height())), 0.0, p.border);
                    self.list_ui(ui)
                },
            );
        }
        // Page key: a change of page, item or editor replays the entrance transition.
        let page_key = self.session.as_ref().map(|s| egui::Id::unique(("page", format!("{:?}", nav_key(&s.nav)), s.selected.clone(), s.edit.as_ref().map(|e| e.is_new))));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(p.bg).inner_margin(Margin { left: pad, right: pad, top: 20, bottom: 16 })).show(root, |ui| {
            hud_grid(ui);
            if let Some(key) = page_key {
                let t = theme::ease_out_cubic(theme::appear(ui.ctx(), key, 0.28));
                ui.multiply_opacity(0.15 + 0.85 * t);
                ui.add_space((1.0 - t) * 12.0);
            }
            if item_view {
                self.detail_ui(ui);
            } else {
                self.tool_ui(ui);
            }
        });
        let ctx = root.ctx().clone();
        self.modal_ui(&ctx);
        self.passkey_prompt(&ctx);
    }

    // ---------------------------------------------------------------------------------------
    // Banners (pending save, browser setup prompt)
    // ---------------------------------------------------------------------------------------

    fn pending_banner(&mut self, root: &mut egui::Ui) {
        let pending = self.pending_snapshot();
        if pending.is_empty() {
            return;
        }
        let mut accept: Option<(usize, bool)> = None;
        let mut dismiss: Option<usize> = None;
        egui::Panel::top("pending").frame(egui::Frame::new().fill(pal().bg).inner_margin(Margin { left: 16, right: 16, top: 10, bottom: 2 })).show_separator_line(false).show(root, |ui| {
            ui.spacing_mut().item_spacing.y = 6.0;
            for (i, p) in pending.iter().enumerate() {
                let host = magellan_core::uri::display_host(&p.url);
                let update = p.existing_id.is_some();
                w::banner(
                    ui,
                    Tone::Accent,
                    Icon::Key,
                    |ui| {
                        ui.label(theme::semi(format!("{} {host}?", if update { "Update the saved password for" } else { "Save this login for" })));
                        ui.label(theme::caption(if p.username.is_empty() { "No username detected".to_string() } else { format!("Username: {}", p.username) }));
                    },
                    |ui| {
                        if Btn::ghost("Dismiss").small().show(ui).clicked() {
                            dismiss = Some(i);
                        }
                        if update {
                            if Btn::primary("Update").small().show(ui).clicked() {
                                accept = Some((i, true));
                            }
                            if Btn::new("Save as new").small().show(ui).clicked() {
                                accept = Some((i, false));
                            }
                        } else if Btn::primary("Save").small().show(ui).clicked() {
                            accept = Some((i, false));
                        }
                    },
                );
            }
        });
        if let Some((i, u)) = accept {
            self.accept_pending(i, u);
        } else if let Some(i) = dismiss {
            self.dismiss_pending(i);
        }
    }

    /// "Connect your browser" card, shown until a browser has talked to the app (or it is dismissed).
    fn browser_prompt(&mut self, root: &mut egui::Ui) {
        let on_page = self.session.as_ref().map(|s| s.nav == Nav::Browser).unwrap_or(true);
        if self.cfg.browser_connected || self.cfg.browser_prompt_dismissed || on_page || !self.pending_snapshot().is_empty() {
            return;
        }
        let mut go = false;
        let mut dismiss = false;
        egui::Panel::top("browser_prompt").frame(egui::Frame::new().fill(pal().bg).inner_margin(Margin { left: 16, right: 16, top: 10, bottom: 2 })).show_separator_line(false).show(root, |ui| {
            w::banner(
                ui,
                Tone::Venom,
                Icon::Globe,
                |ui| {
                    ui.label(theme::semi("Fill logins in your browser"));
                    ui.label(theme::caption("Connect Chrome, Edge or Brave in about two minutes. Autofill, 2FA codes, save prompts and passkeys."));
                },
                |ui| {
                    if w::icon_btn(ui, Icon::Close, "Hide this").clicked() {
                        dismiss = true;
                    }
                    if Btn::primary("Set up browser").small().icon(Icon::Globe).show(ui).clicked() {
                        go = true;
                    }
                },
            );
        });
        if dismiss {
            self.cfg.browser_prompt_dismissed = true;
            let _ = self.cfg.save();
        }
        if go {
            self.go_nav(Nav::Browser);
        }
    }

    /// Alert shown when the browser still runs an older Magellan extension than this app bundles.
    /// Chrome never updates unpacked extensions by itself, so the user has to press reload once.
    fn extension_update_banner(&mut self, root: &mut egui::Ui) {
        let Some(running) = self.shared.outdated_extension() else { return };
        if self.ext_update_hidden.as_deref() == Some(running.as_str()) || !self.pending_snapshot().is_empty() {
            return;
        }
        let mut update = false;
        let mut hide = false;
        egui::Panel::top("extension_update").frame(egui::Frame::new().fill(pal().bg).inner_margin(Margin { left: 16, right: 16, top: 10, bottom: 2 })).show_separator_line(false).show(root, |ui| {
            w::banner(
                ui,
                Tone::Warn,
                Icon::Refresh,
                |ui| {
                    ui.label(theme::semi("Browser extension update available"));
                    ui.label(theme::caption(format!(
                        "Your browser runs extension v{running}; this app includes v{}. Click the Magellan toolbar icon and press Reload extension.",
                        env!("CARGO_PKG_VERSION")
                    )));
                },
                |ui| {
                    if w::icon_btn(ui, Icon::Close, "Remind me later").clicked() {
                        hide = true;
                    }
                    if Btn::primary("Update extension").small().icon(Icon::Refresh).show(ui).clicked() {
                        update = true;
                    }
                },
            );
        });
        if hide {
            self.ext_update_hidden = Some(running);
        }
        if update {
            match crate::platform::install_extension_files().and_then(|_| crate::platform::open_extensions_page(self.cfg.browser).map_err(std::io::Error::other)) {
                Ok(()) => self.toast("Extension files refreshed. Press reload on Magellan in the extensions page (or use the toolbar popup).", false),
                Err(e) => self.toast(format!("Could not open the extensions page: {e}"), true),
            }
        }
    }

    pub fn go_nav(&mut self, n: Nav) {
        let Some(s) = self.session.as_mut() else { return };
        s.nav = n;
        s.dirty = true;
        s.edit = None;
        let health = matches!(s.nav, Nav::Health);
        if health {
            self.run_health();
        }
        self.select(None);
    }

    // ---------------------------------------------------------------------------------------
    // Navigation
    // ---------------------------------------------------------------------------------------

    fn nav_ui(&mut self, ui: &mut egui::Ui) {
        let mut act: Option<NavAct> = None;
        let sync_on = self.cfg.sync_path.is_some();
        let browser_state = if self.cfg.browser_connected { None } else { Some(pal().venom) };
        let Some(s) = self.session.as_mut() else { return };
        let p = pal();
        logo::lockup(ui, 32.0, 2.0);
        ui.add_space(theme::S12);
        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            if Btn::new("Lock now").icon(Icon::Lock).full().show(ui).clicked() {
                act = Some(NavAct::Lock);
            }
            ui.add_space(theme::S8);
            for (icon, label, nav) in [
                (Icon::Gear, "Settings", Nav::Settings),
                (Icon::Import, "Import / Export", Nav::ImportExport),
                (Icon::Globe, "Browser setup", Nav::Browser),
                (Icon::Sync, "Sync", Nav::Sync),
                (Icon::ShieldCheck, "Vault health", Nav::Health),
                (Icon::Dice, "Password generator", Nav::Generator),
            ] {
                let dot = match nav {
                    Nav::Sync if sync_on => Some(p.ok),
                    Nav::Browser => browser_state,
                    _ => None,
                };
                if nav_item(ui, icon, label, None, s.nav == nav, dot).clicked() {
                    act = Some(NavAct::Go(nav));
                }
            }
            ui.add_space(theme::S4);
            ui.label(theme::overline("Tools"));
            ui.add_space(theme::S4);
            {
                let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(r, 0.0, p.border);
                ui.add_space(theme::S4);
            }
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(theme::overline("Vault"));
                    ui.add_space(theme::S4);
                    let c = &s.counts;
                    for (icon, label, count, nav) in [
                        (Icon::Grid, "All items", c.total, Nav::All),
                        (Icon::Star, "Favorites", c.favorites, Nav::Favorites),
                        (Icon::Key, "Logins", c.logins, Nav::Kind(ItemKind::Login)),
                        (Icon::Card, "Cards", c.cards, Nav::Kind(ItemKind::Card)),
                        (Icon::Identity, "Identities", c.identities, Nav::Kind(ItemKind::Identity)),
                        (Icon::Note, "Secure notes", c.notes, Nav::Kind(ItemKind::Note)),
                    ] {
                        if nav_item(ui, icon, label, Some(count), s.nav == nav, None).clicked() {
                            act = Some(NavAct::Go(nav));
                        }
                    }
                    ui.add_space(theme::S12);
                    ui.horizontal(|ui| {
                        ui.label(theme::overline("Folders"));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if w::icon_btn_c(ui, Icon::Plus, "New folder", None, 22.0).clicked() {
                                s.adding_folder = !s.adding_folder;
                            }
                        });
                    });
                    ui.add_space(2.0);
                    if s.adding_folder {
                        let r = ui.add(egui::TextEdit::singleline(&mut s.new_folder).hint_text("Folder name").desired_width(f32::INFINITY).margin(Margin::symmetric(10, 7)));
                        r.request_focus();
                        if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            act = Some(NavAct::AddFolder);
                            s.adding_folder = false;
                        } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                            s.adding_folder = false;
                            s.new_folder.clear();
                        }
                    }
                    if s.folders.is_empty() && !s.adding_folder {
                        ui.label(theme::caption("No folders yet"));
                    }
                    for (id, name) in s.folders.clone() {
                        if s.rename.as_ref().map(|(rid, _)| rid == &id).unwrap_or(false) {
                            let buf = &mut s.rename.as_mut().unwrap().1;
                            let r = ui.add(egui::TextEdit::singleline(buf).desired_width(f32::INFINITY).margin(Margin::symmetric(10, 7)));
                            r.request_focus();
                            if ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                act = Some(NavAct::CommitRename);
                            } else if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                                act = Some(NavAct::CancelRename);
                            }
                            continue;
                        }
                        let sel = s.nav == Nav::Folder(id.clone());
                        let r = nav_item(ui, Icon::Folder, &name, None, sel, None);
                        if r.clicked() {
                            act = Some(NavAct::Go(Nav::Folder(id.clone())));
                        }
                        r.context_menu(|ui| {
                            if menu_item(ui, Icon::Edit, "Rename").clicked() {
                                act = Some(NavAct::StartRename(id.clone(), name.clone()));
                                ui.close();
                            }
                            if menu_item(ui, Icon::Trash, "Delete folder").clicked() {
                                act = Some(NavAct::AskDeleteFolder(id.clone()));
                                ui.close();
                            }
                        });
                    }
                    ui.add_space(theme::S8);
                    if nav_item(ui, Icon::Trash, "Trash", Some(s.counts.trashed), s.nav == Nav::Trash, None).clicked() {
                        act = Some(NavAct::Go(Nav::Trash));
                    }
                });
            });
        });
        match act {
            Some(NavAct::Go(n)) => self.go_nav(n),
            Some(NavAct::AddFolder) => {
                let name = std::mem::take(&mut self.session.as_mut().unwrap().new_folder);
                if !name.trim().is_empty() {
                    self.mutate(|v| v.add_folder(&name));
                }
            }
            Some(NavAct::StartRename(id, name)) => self.session.as_mut().unwrap().rename = Some((id, name)),
            Some(NavAct::CancelRename) => self.session.as_mut().unwrap().rename = None,
            Some(NavAct::CommitRename) => {
                if let Some((id, name)) = self.session.as_mut().unwrap().rename.take() {
                    self.mutate(|v| v.rename_folder(&id, &name));
                }
            }
            Some(NavAct::AskDeleteFolder(id)) => {
                self.session.as_mut().unwrap().modal =
                    Some(Modal::Ask { title: "Delete folder?".into(), body: "Items inside are kept and become unfiled.".into(), action: ConfirmAction::DeleteFolder(id) });
            }
            Some(NavAct::Lock) => self.lock(),
            None => {}
        }
    }

    // ---------------------------------------------------------------------------------------
    // Item list
    // ---------------------------------------------------------------------------------------

    fn list_ui(&mut self, ui: &mut egui::Ui) {
        let mut new_kind: Option<ItemKind> = None;
        let mut clicked: Option<String> = None;
        let mut empty_trash = false;
        let Some(s) = self.session.as_mut() else { return };
        let p = pal();
        let title = match &s.nav {
            Nav::All => "All items".to_string(),
            Nav::Favorites => "Favorites".into(),
            Nav::Kind(k) => match k {
                ItemKind::Login => "Logins".into(),
                ItemKind::Card => "Cards".into(),
                ItemKind::Identity => "Identities".into(),
                ItemKind::Note => "Secure notes".into(),
            },
            Nav::Folder(id) => s.folders.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone()).unwrap_or_default(),
            Nav::Trash => "Trash".into(),
            _ => String::new(),
        };
        let shown = s.rows.len();
        egui::Sides::new().height(34.0).show(
            ui,
            |ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 0.0;
                    ui.label(theme::heading(title));
                    ui.label(theme::caption(format!("{shown} item{}", if shown == 1 { "" } else { "s" })));
                });
            },
            |ui| {
                if s.nav == Nav::Trash {
                    if Btn::danger("Empty").small().enabled(s.counts.trashed > 0).show(ui).clicked() {
                        empty_trash = true;
                    }
                } else {
                    let r = Btn::primary("New").icon(Icon::Plus).small().show(ui);
                    egui::Popup::menu(&r).align(egui::RectAlign::BOTTOM_END).show(|ui| {
                        ui.set_min_width(170.0);
                        for (k, label) in [(ItemKind::Login, "Login"), (ItemKind::Note, "Secure note"), (ItemKind::Card, "Card"), (ItemKind::Identity, "Identity")] {
                            if menu_item(ui, w::kind_icon(k), label).clicked() {
                                new_kind = Some(k);
                                ui.close();
                            }
                        }
                    });
                }
            },
        );
        ui.add_space(theme::S4);
        if w::field_search(ui, &mut s.search, "Search your vault").changed() {
            s.dirty = true;
        }
        ui.add_space(theme::S4);
        if s.rows.is_empty() {
            ui.add_space(40.0);
            let searching = !s.search.is_empty();
            w::empty_state(
                ui,
                if searching {
                    Icon::Search
                } else if s.nav == Nav::Trash {
                    Icon::Trash
                } else {
                    Icon::Grid
                },
                if searching {
                    "No matches"
                } else if s.nav == Nav::Trash {
                    "Trash is empty"
                } else {
                    "Nothing here yet"
                },
                if searching {
                    "Try a different word, or search by website."
                } else if s.nav == Nav::Trash {
                    "Deleted items wait here before they are erased for good."
                } else {
                    "Items you add will show up in this list."
                },
                |_| {},
            );
        }
        let selected = s.selected.clone();
        let rows = &s.rows;
        // rows cascade in whenever the list changes (page, folder or search)
        let list_t = theme::appear(ui.ctx(), egui::Id::unique(("list-appear", nav_key(&s.nav), s.search.clone())), 0.6);
        ui.spacing_mut().item_spacing.y = 2.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 56.0, rows.len(), |ui, range| {
            let first = range.start;
            for i in range {
                let r = &rows[i];
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 56.0), Sense::click());
                let sel_now = selected.as_deref() == Some(r.id.as_str());
                let ctx = ui.ctx().clone();
                let hov = theme::anim(&ctx, resp.id.with("hov"), resp.hovered() && !sel_now, 0.14);
                let sel = theme::anim(&ctx, resp.id.with("sel"), sel_now, 0.2);
                let k = (i - first) as f32;
                let e = theme::ease_out_cubic(((list_t * 0.6 - k * 0.035) / 0.24).clamp(0.0, 1.0));
                let mut painter = ui.painter().clone();
                painter.set_opacity(e);
                let rect = rect.translate(Vec2::new((1.0 - e) * 14.0, 0.0));
                if hov > 0.0 {
                    painter.rect_filled(rect, 0.0, theme::alpha(p.surface_hi, (255.0 * hov) as u8));
                }
                if sel > 0.0 {
                    painter.rect(rect, 0.0, theme::alpha(p.surface, (255.0 * sel) as u8), Stroke::new(1.0, theme::alpha(p.border_strong, (255.0 * sel) as u8)), StrokeKind::Inside);
                    theme::brackets(&painter, rect, 6.0 * sel, Stroke::new(1.5, theme::alpha(p.text, (255.0 * sel) as u8)));
                    painter.rect_filled(Rect::from_center_size(Pos2::new(rect.left() + 2.0, rect.center().y), Vec2::new(3.0, 22.0 * sel)), 0.0, p.venom);
                }
                let av = Rect::from_min_size(rect.left_top() + Vec2::new(12.0 + 2.0 * hov, 9.0), Vec2::splat(38.0));
                w::paint_avatar(&painter, av, &r.name, r.kind);
                let tx = av.right() + 12.0;
                let mut right = rect.right() - 14.0;
                if r.favorite {
                    icons::paint(&painter, Rect::from_center_size(Pos2::new(right - 6.0, rect.center().y), Vec2::splat(14.0)), Icon::StarFill, p.venom);
                    right -= 22.0;
                }
                if r.has_passkey {
                    icons::paint(&painter, Rect::from_center_size(Pos2::new(right - 7.0, rect.center().y), Vec2::splat(15.0)), Icon::Passkey, p.faint);
                    right -= 24.0;
                }
                let clip = painter.with_clip_rect(Rect::from_min_max(Pos2::new(tx, rect.top()), Pos2::new(right, rect.bottom())).intersect(ui.clip_rect()));
                clip.text(Pos2::new(tx, rect.center().y - 9.0), Align2::LEFT_CENTER, &r.name, theme::font_semi(theme::FS_BODY), p.text);
                clip.text(Pos2::new(tx, rect.center().y + 10.0), Align2::LEFT_CENTER, &r.sub, theme::font_body(12.0), theme::mix(p.muted, p.text, hov * 0.4));
                if resp.has_focus() {
                    theme::brackets(&painter, rect.expand(1.0), 5.0, Stroke::new(1.5, p.text));
                }
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    clicked = Some(r.id.clone());
                }
            }
        });
        if let Some(id) = clicked {
            self.select(Some(id));
        }
        if let Some(k) = new_kind {
            self.start_new(k);
        }
        if empty_trash {
            self.session.as_mut().unwrap().modal = Some(Modal::Ask { title: "Empty trash?".into(), body: "Everything in the trash is erased permanently.".into(), action: ConfirmAction::EmptyTrash });
        }
    }

    fn start_new(&mut self, kind: ItemKind) {
        let mode = self.cfg.default_uri_match;
        let Some(s) = self.session.as_mut() else { return };
        let mut it = Item::new(kind, "");
        match kind {
            ItemKind::Card => it.secrets.card = Some(Card::default()),
            ItemKind::Identity => it.secrets.identity = Some(Identity::default()),
            ItemKind::Login => it.meta.uris.push(LoginUri { uri: String::new(), mode }),
            ItemKind::Note => {}
        }
        if let Nav::Folder(f) = &s.nav {
            it.meta.folder = Some(f.clone());
        }
        s.item = None;
        s.selected = None;
        s.totp = None;
        s.edit = Some(EditState { item: it, is_new: true, show_pw: false, show_gen: false, error: None });
    }

    // ---------------------------------------------------------------------------------------
    // Detail / viewer
    // ---------------------------------------------------------------------------------------

    fn detail_ui(&mut self, ui: &mut egui::Ui) {
        let has_edit = self.session.as_ref().map(|s| s.edit.is_some()).unwrap_or(false);
        if has_edit {
            self.editor_ui(ui);
            return;
        }
        let has_item = self.session.as_ref().map(|s| s.item.is_some()).unwrap_or(false);
        if !has_item {
            self.detail_empty(ui);
            return;
        }
        let mut acts: Vec<ItemAct> = vec![];
        let trashed;
        {
            let s = self.session.as_mut().unwrap();
            let item = s.item.as_ref().unwrap();
            trashed = item.meta.deleted_ms.is_some();
            let locked = item.meta.reprompt && !s.unlocked_items.contains(&item.meta.id);
            let p = pal();
            // Header (fixed)
            egui::Sides::new().height(60.0).spacing(theme::S12).shrink_left().show(
                ui,
                |ui| {
                    ui.horizontal(|ui| {
                        w::avatar(ui, &item.meta.name, item.meta.kind, 56.0);
                        ui.add_space(theme::S4);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.add(egui::Label::new(theme::title(if item.meta.name.is_empty() { "(unnamed)" } else { &item.meta.name })).truncate());
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                w::badge(ui, item.meta.kind.label(), Tone::Neutral);
                                if let Some(f) = item.meta.folder.as_ref().and_then(|f| s.folders.iter().find(|(i, _)| i == f)) {
                                    icons::show(ui, Icon::Folder, 13.0, p.faint);
                                    ui.label(theme::caption(&f.1));
                                }
                                if trashed {
                                    w::badge(ui, "In trash", Tone::Warn);
                                }
                            });
                        });
                    });
                },
                |ui| {
                    if trashed {
                        if Btn::danger("Delete forever").show(ui).clicked() {
                            acts.push(ItemAct::AskPurge);
                        }
                        if Btn::primary("Restore").show(ui).clicked() {
                            acts.push(ItemAct::Restore);
                        }
                    } else {
                        if w::icon_btn_c(ui, Icon::Trash, "Move to trash", None, 34.0).clicked() {
                            acts.push(ItemAct::Trash);
                        }
                        let fav = item.meta.favorite;
                        if w::icon_btn_c(
                            ui,
                            if fav { Icon::StarFill } else { Icon::Star },
                            if fav { "Remove from favorites" } else { "Add to favorites" },
                            if fav { Some(p.venom) } else { None },
                            34.0,
                        )
                        .clicked()
                        {
                            acts.push(ItemAct::Fav);
                        }
                        // A protected item cannot be opened in the editor (which shows every secret)
                        // until the master password has been re-entered for it.
                        if !locked && Btn::primary("Edit").icon(Icon::Edit).show(ui).clicked() {
                            acts.push(ItemAct::Edit);
                        }
                    }
                },
            );
            ui.add_space(theme::S12);
            if locked {
                w::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        w::icon_tile(ui, Icon::Lock, 36.0, Tone::Venom);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(theme::semi("Protected item"));
                            ui.label(theme::caption("Enter your master password to view this item."));
                        });
                    });
                    ui.add_space(theme::S8);
                    let mut shown = false;
                    let r = w::field_password(ui, &mut s.reprompt_pw, "Master password", &mut shown);
                    if let Some(e) = &s.reprompt_err {
                        w::inline_message(ui, Tone::Danger, e);
                    }
                    ui.add_space(theme::S4);
                    if Btn::primary("Unlock item").icon(Icon::Lock).show(ui).clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                        acts.push(ItemAct::Unreprompt);
                    }
                });
                self.apply_item_acts(acts);
                return;
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            #[allow(unused_mut)]
            let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
            #[cfg(debug_assertions)]
            if let Some(o) = crate::debug::scroll_offset() {
                area = area.vertical_scroll_offset(o);
            }
            area.show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(680.0));
                match item.meta.kind {
                    ItemKind::Login => {
                        rows_card(ui, |ui, rows| {
                            kv(ui, rows, "Username", &item.meta.username, Val::Plain, None, "Username", &mut acts);
                            kv(ui, rows, "Password", &item.secrets.password, Val::Secret, Some(&mut s.reveal), "Password", &mut acts);
                            if s.reveal && !item.secrets.password.is_empty() {
                                ui.add_space(2.0);
                                strength_bar(ui, &item.secrets.password);
                                ui.add_space(theme::S8);
                            }
                            if let Some(t) = &s.totp {
                                rows.begin(ui);
                                let code = t.code_at(now);
                                let rem = t.seconds_remaining(now);
                                let shown = if code.len() == 6 { format!("{} {}", &code[..3], &code[3..]) } else { code.clone() };
                                let col = if rem <= 5 { p.warn } else { p.accent };
                                egui::Sides::new().height(44.0).spacing(theme::S8).show(
                                    ui,
                                    |ui| {
                                        ui.horizontal(|ui| {
                                            w::ring(ui, rem as f32 / t.period as f32, 42.0, col, &rem.to_string());
                                            ui.add_space(theme::S4);
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 0.0;
                                                ui.label(theme::caption("Authenticator code"));
                                                ui.add_space(5.0);
                                                w::lcd(ui, &shown, 3.0, col);
                                            });
                                        });
                                    },
                                    |ui| {
                                        if w::icon_btn(ui, Icon::Copy, "Copy code").clicked() {
                                            acts.push(ItemAct::Copy(Zeroizing::new(code.clone()), "Authenticator code"));
                                        }
                                    },
                                );
                                rows.end(ui);
                            } else if !item.secrets.totp.trim().is_empty() {
                                rows.begin(ui);
                                w::inline_message(ui, Tone::Warn, "The stored authenticator key is not valid. Edit this item to fix it.");
                                rows.end(ui);
                            }
                        });
                        if !item.meta.uris.is_empty() {
                            rows_card(ui, |ui, rows| {
                                for u in &item.meta.uris {
                                    rows.begin(ui);
                                    egui::Sides::new().shrink_left().height(34.0).spacing(theme::S8).show(
                                        ui,
                                        |ui| {
                                            ui.vertical(|ui| {
                                                ui.spacing_mut().item_spacing.y = 2.0;
                                                ui.label(theme::caption(format!("Website  \u{b7}  match: {}", u.mode.label().to_lowercase())));
                                                ui.add(egui::Label::new(&u.uri).selectable(false).truncate());
                                            });
                                        },
                                        |ui| {
                                            let ok = u.uri.starts_with("https://") || u.uri.starts_with("http://") || !u.uri.contains("://");
                                            if ok && w::icon_btn(ui, Icon::External, "Open in browser").clicked() {
                                                acts.push(ItemAct::Open(if u.uri.contains("://") { u.uri.clone() } else { format!("https://{}", u.uri) }));
                                            }
                                        },
                                    );
                                    rows.end(ui);
                                }
                            });
                        }
                    }
                    ItemKind::Card => {
                        if let Some(c) = &item.secrets.card {
                            rows_card(ui, |ui, rows| {
                                kv(ui, rows, "Cardholder", &c.holder, Val::Plain, None, "Cardholder", &mut acts);
                                kv(ui, rows, "Brand", &c.brand, Val::Plain, None, "Brand", &mut acts);
                                kv(ui, rows, "Number", &c.number, Val::Mono, Some(&mut s.reveal), "Card number", &mut acts);
                                kv(ui, rows, "Expires", &format!("{}/{}", c.exp_month, c.exp_year), Val::Plain, None, "Expiry", &mut acts);
                                let mut rv = s.reveal_fields.contains(&9000);
                                kv(ui, rows, "Security code", &c.code, Val::Mono, Some(&mut rv), "Security code", &mut acts);
                                if rv {
                                    s.reveal_fields.insert(9000);
                                } else {
                                    s.reveal_fields.remove(&9000);
                                }
                            });
                        }
                    }
                    ItemKind::Identity => {
                        if let Some(i) = &item.secrets.identity {
                            rows_card(ui, |ui, rows| {
                                let name = [i.title.as_str(), &i.first_name, &i.middle_name, &i.last_name].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" ");
                                let addr = [i.address1.as_str(), &i.address2, &i.address3, &i.city, &i.state, &i.postal_code, &i.country]
                                    .iter()
                                    .filter(|s| !s.is_empty())
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                for (label, val) in
                                    [("Name", name), ("Company", i.company.clone()), ("Email", i.email.clone()), ("Phone", i.phone.clone()), ("Username", i.username.clone()), ("Address", addr)]
                                {
                                    kv(ui, rows, label, &val, Val::Plain, None, label, &mut acts);
                                }
                                for (idx, (label, val)) in [("SSN", &i.ssn), ("Passport", &i.passport_number), ("License", &i.license_number)].into_iter().enumerate() {
                                    if !val.is_empty() {
                                        let key = 9100 + idx;
                                        let mut rv = s.reveal_fields.contains(&key);
                                        kv(ui, rows, label, val, Val::Mono, Some(&mut rv), label, &mut acts);
                                        if rv {
                                            s.reveal_fields.insert(key);
                                        } else {
                                            s.reveal_fields.remove(&key);
                                        }
                                    }
                                }
                            });
                        }
                    }
                    ItemKind::Note => {}
                }
                if !item.secrets.notes.is_empty() {
                    rows_card(ui, |ui, rows| {
                        rows.begin(ui);
                        egui::Sides::new().height(20.0).show(
                            ui,
                            |ui| {
                                ui.label(theme::caption("Notes"));
                            },
                            |ui| {
                                if w::icon_btn_c(ui, Icon::Copy, "Copy notes", None, 24.0).clicked() {
                                    acts.push(ItemAct::Copy(Zeroizing::new(item.secrets.notes.clone()), "Notes"));
                                }
                            },
                        );
                        ui.add_space(2.0);
                        ui.add(egui::Label::new(&item.secrets.notes).selectable(true).wrap());
                        rows.end(ui);
                    });
                }
                if !item.secrets.passkeys.is_empty() {
                    rows_card(ui, |ui, rows| {
                        for pk in &item.secrets.passkeys {
                            rows.begin(ui);
                            egui::Sides::new().shrink_left().height(40.0).spacing(theme::S8).show(
                                ui,
                                |ui| {
                                    ui.horizontal(|ui| {
                                        w::icon_tile(ui, Icon::Passkey, 36.0, Tone::Venom);
                                        ui.add_space(theme::S4);
                                        ui.vertical(|ui| {
                                            ui.spacing_mut().item_spacing.y = 1.0;
                                            ui.add(egui::Label::new(theme::semi(if pk.user_name.is_empty() { pk.rp_id.clone() } else { format!("{} \u{b7} {}", pk.rp_id, pk.user_name) })).truncate());
                                            ui.label(theme::caption(format!("Passkey  \u{b7}  created {}", fmt_ts(pk.created_ms))));
                                        });
                                    });
                                },
                                |ui| {
                                    if w::icon_btn(ui, Icon::Trash, "Delete passkey").clicked() {
                                        acts.push(ItemAct::AskDeletePasskey(pk.credential_id.clone()));
                                    }
                                },
                            );
                            rows.end(ui);
                        }
                    });
                }
                if !item.secrets.fields.is_empty() {
                    rows_card(ui, |ui, rows| {
                        for (i, f) in item.secrets.fields.iter().enumerate() {
                            let mut rv = s.reveal_fields.contains(&i);
                            match f.kind {
                                FieldKind::Hidden => {
                                    kv(ui, rows, &f.name, &f.value, Val::Mono, Some(&mut rv), "Field", &mut acts);
                                }
                                FieldKind::Boolean => {
                                    rows.begin(ui);
                                    ui.horizontal(|ui| {
                                        icons::show(ui, if f.value == "true" { Icon::Check } else { Icon::Close }, 15.0, if f.value == "true" { p.ok } else { p.faint });
                                        ui.label(&f.name);
                                    });
                                    rows.end(ui);
                                }
                                FieldKind::Text => {
                                    kv(ui, rows, &f.name, &f.value, Val::Plain, None, "Field", &mut acts);
                                }
                            }
                            if rv {
                                s.reveal_fields.insert(i);
                            } else {
                                s.reveal_fields.remove(&i);
                            }
                        }
                    });
                }
                if !item.secrets.history.is_empty() {
                    let id = ui.make_persistent_id("pw-history");
                    let mut open: bool = ui.data(|d| d.get_temp(id)).unwrap_or(false);
                    rows_card(ui, |ui, rows| {
                        rows.begin(ui);
                        let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.0), Sense::click());
                        icons::paint(
                            ui.painter(),
                            Rect::from_center_size(Pos2::new(rect.left() + 8.0, rect.center().y), Vec2::splat(14.0)),
                            if open { Icon::ChevronDown } else { Icon::ChevronRight },
                            p.muted,
                        );
                        ui.painter().text(
                            Pos2::new(rect.left() + 24.0, rect.center().y),
                            Align2::LEFT_CENTER,
                            format!("Password history ({})", item.secrets.history.len()),
                            theme::font_semi(theme::FS_BODY),
                            p.text,
                        );
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            open = !open;
                        }
                        rows.end(ui);
                        if open {
                            for (i, h) in item.secrets.history.iter().enumerate() {
                                let mut rv = s.reveal_history.contains(&i);
                                kv(ui, rows, &fmt_ts(h.changed_ms), &h.password, Val::Secret, Some(&mut rv), "Old password", &mut acts);
                                if rv {
                                    s.reveal_history.insert(i);
                                } else {
                                    s.reveal_history.remove(&i);
                                }
                            }
                        }
                    });
                    ui.data_mut(|d| d.insert_temp(id, open));
                }
                if !trashed {
                    rows_card(ui, |ui, rows| {
                        rows.begin(ui);
                        w::pref_row(ui, "Folder", "", |ui| {
                            let cur = item.meta.folder.as_ref().and_then(|f| s.folders.iter().find(|(i, _)| i == f)).map(|(_, n)| n.clone()).unwrap_or_else(|| "No folder".into());
                            egui::ComboBox::from_id_salt("move").selected_text(cur).width(170.0).show_ui(ui, |ui| {
                                if ui.selectable_label(item.meta.folder.is_none(), "No folder").clicked() {
                                    acts.push(ItemAct::Move(None));
                                }
                                for (id, name) in &s.folders {
                                    if ui.selectable_label(item.meta.folder.as_deref() == Some(id.as_str()), name).clicked() {
                                        acts.push(ItemAct::Move(Some(id.clone())));
                                    }
                                }
                            });
                        });
                        rows.end(ui);
                    });
                }
                ui.add_space(2.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!(
                            "Created {}   \u{b7}   Updated {}   \u{b7}   Password changed {}",
                            fmt_ts(item.meta.created_ms),
                            fmt_ts(item.meta.updated_ms),
                            fmt_ts(item.meta.password_changed_ms)
                        ))
                        .size(11.5)
                        .color(p.faint),
                    )
                    .wrap(),
                );
                ui.add_space(theme::S16);
            });
        }
        self.apply_item_acts(acts);
    }

    fn detail_empty(&mut self, ui: &mut egui::Ui) {
        let mut acts: Vec<ItemAct> = vec![];
        let (vault_empty, trash_nav) =
            self.session.as_ref().map(|s| (s.counts.total == 0 && s.counts.trashed == 0 && s.nav == Nav::All && s.search.is_empty(), s.nav == Nav::Trash)).unwrap_or((false, false));
        ui.add_space(ui.available_height() * if vault_empty { 0.16 } else { 0.28 });
        if vault_empty {
            ui.vertical_centered(|ui| {
                logo::show(ui, 72.0);
                ui.add_space(theme::S12);
                ui.label(theme::heading("Your vault is empty"));
                ui.add_space(2.0);
                ui.add(egui::Label::new(theme::muted("Add your first login, or bring your passwords over from another manager.")).halign(Align::Center));
                ui.add_space(theme::S16);
                ui.horizontal(|ui| {
                    let bw = 190.0 + 210.0 + theme::S8;
                    ui.add_space(((ui.available_width() - bw) / 2.0).max(0.0));
                    if Btn::primary("Add your first login").icon(Icon::Plus).min_w(190.0).show(ui).clicked() {
                        acts.push(ItemAct::NewLogin);
                    }
                    if Btn::new("Import from Bitwarden").icon(Icon::Import).min_w(210.0).show(ui).clicked() {
                        acts.push(ItemAct::GoImport);
                    }
                });
            });
        } else {
            w::empty_state(
                ui,
                if trash_nav { Icon::Trash } else { Icon::Key },
                if trash_nav { "Select a deleted item" } else { "Select an item" },
                if trash_nav { "Restore it, or erase it for good." } else { "Pick something from the list to see its details, or press New to add one." },
                |_| {},
            );
        }
        self.apply_item_acts(acts);
    }

    fn apply_item_acts(&mut self, acts: Vec<ItemAct>) {
        for a in acts {
            let id = self.session.as_ref().and_then(|s| s.selected.clone());
            // Defence in depth: nothing that reveals a protected item's secrets runs until the
            // master password has been re-entered for it, whatever UI path queued the action.
            let protected = self.session.as_ref().and_then(|s| s.item.as_ref().map(|i| i.meta.reprompt && !s.unlocked_items.contains(&i.meta.id))).unwrap_or(false);
            if protected && matches!(a, ItemAct::Copy(..) | ItemAct::Edit) {
                continue;
            }
            match a {
                ItemAct::Copy(t, l) => self.copy(&t, l),
                ItemAct::NewLogin => self.start_new(ItemKind::Login),
                ItemAct::GoImport => self.go_nav(Nav::ImportExport),
                ItemAct::Open(u) => {
                    if let Some(c) = self.shared.repaint.lock().ok().and_then(|g| g.clone()) {
                        c.open_url(egui::OpenUrl::new_tab(u));
                    }
                }
                ItemAct::Edit => {
                    if let Some(s) = self.session.as_mut() {
                        if let Some(it) = s.item.clone() {
                            s.edit = Some(EditState { item: it, is_new: false, show_pw: false, show_gen: false, error: None });
                        }
                    }
                }
                ItemAct::Fav => {
                    if let (Some(id), Some(fav)) = (id, self.session.as_ref().and_then(|s| s.item.as_ref().map(|i| i.meta.favorite))) {
                        self.mutate(|v| v.set_favorite(&id, !fav));
                        self.reload_selected();
                    }
                }
                ItemAct::Trash => {
                    if let Some(id) = id {
                        if self.mutate(|v| v.trash(&id)).is_some() {
                            self.select(None);
                            self.toast("Moved to trash", false);
                        }
                    }
                }
                ItemAct::Restore => {
                    if let Some(id) = id {
                        if self.mutate(|v| v.restore(&id)).is_some() {
                            self.select(None);
                            self.toast("Restored", false);
                        }
                    }
                }
                ItemAct::AskPurge => {
                    if let (Some(id), Some(s)) = (id, self.session.as_mut()) {
                        s.modal =
                            Some(Modal::Ask { title: "Delete forever?".into(), body: "This cannot be undone and the deletion syncs to your other devices.".into(), action: ConfirmAction::Purge(id) });
                    }
                }
                ItemAct::Move(f) => {
                    if let Some(id) = id {
                        self.mutate(|v| v.move_to_folder(&id, f.as_deref()));
                        self.reload_selected();
                    }
                }
                ItemAct::AskDeletePasskey(cred) => {
                    if let (Some(id), Some(s)) = (id, self.session.as_mut()) {
                        s.modal = Some(Modal::Ask {
                            title: "Delete this passkey?".into(),
                            body: "You will not be able to sign in with it any more. If the website still lists it, remove it there too. The deletion syncs to your other devices.".into(),
                            action: ConfirmAction::DeletePasskey(id, cred),
                        });
                    }
                }
                ItemAct::Unreprompt => {
                    let pw = self.session.as_ref().map(|s| s.reprompt_pw.clone()).unwrap_or_default();
                    let ok = self.verify_password(&pw);
                    if let (Some(s), Some(id)) = (self.session.as_mut(), id) {
                        if ok {
                            s.unlocked_items.insert(id);
                            s.reprompt_pw.clear();
                            s.reprompt_err = None;
                        } else {
                            s.reprompt_err = Some("Incorrect master password".into());
                        }
                    }
                }
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Editor
    // ---------------------------------------------------------------------------------------

    fn editor_ui(&mut self, ui: &mut egui::Ui) {
        let mut save = false;
        let mut cancel = false;
        {
            let s = self.session.as_mut().unwrap();
            let folders = s.folders.clone();
            let gen = &mut s.gen;
            let e = s.edit.as_mut().unwrap();
            let kind = e.item.meta.kind;
            let p = pal();
            egui::Sides::new().height(44.0).show(
                ui,
                |ui| {
                    ui.horizontal(|ui| {
                        w::avatar(ui, if e.item.meta.name.is_empty() { "?" } else { &e.item.meta.name }, kind, 44.0);
                        ui.add_space(theme::S4);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 0.0;
                            ui.label(theme::caption(if e.is_new { "New" } else { "Editing" }));
                            ui.label(theme::heading(kind.label()));
                        });
                    });
                },
                |ui| {
                    if Btn::primary("Save").icon(Icon::Check).show(ui).clicked() {
                        save = true;
                    }
                    if Btn::new("Cancel").show(ui).clicked() {
                        cancel = true;
                    }
                },
            );
            ui.add_space(theme::S8);
            if let Some(err) = &e.error {
                w::inline_message(ui, Tone::Danger, err);
                ui.add_space(theme::S8);
            }
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.set_max_width(ui.available_width().min(680.0));
                ui.spacing_mut().item_spacing.y = theme::S8;
                w::card_titled(ui, Some(w::kind_icon(kind)), "Details", |ui| {
                    ui.spacing_mut().item_spacing.y = theme::S8;
                    w::labeled_field(ui, "Name", &mut e.item.meta.name, "e.g. GitHub");
                    if kind == ItemKind::Login {
                        w::labeled_field(ui, "Username", &mut e.item.meta.username, "Email or username");
                        ui.label(theme::caption("Password"));
                        ui.add_space(-2.0);
                        let mut show = e.show_pw;
                        w::field_password(ui, &mut e.item.secrets.password, "Password", &mut show);
                        e.show_pw = show;
                        strength_bar(ui, &e.item.secrets.password);
                        if Btn::new(if e.show_gen { "Hide generator" } else { "Generate a password" }).icon(Icon::Dice).small().show(ui).clicked() {
                            e.show_gen = !e.show_gen;
                            if e.show_gen {
                                gen.regenerate();
                            }
                        }
                        if e.show_gen {
                            theme::well().show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = theme::S8;
                                ui.add(egui::Label::new(password_job(gen.out.as_str())).selectable(false).wrap());
                                gen_controls(ui, gen);
                                ui.horizontal(|ui| {
                                    if Btn::primary("Use this password").small().show(ui).clicked() {
                                        e.item.secrets.password = gen.out.to_string();
                                        e.show_pw = true;
                                        e.show_gen = false;
                                    }
                                    if Btn::new("Regenerate").icon(Icon::Refresh).small().show(ui).clicked() {
                                        gen.regenerate();
                                    }
                                });
                            });
                        }
                    }
                    if kind == ItemKind::Card {
                        let c = e.item.secrets.card.get_or_insert_with(Card::default);
                        w::labeled_field(ui, "Cardholder name", &mut c.holder, "Name on card");
                        w::labeled_field(ui, "Brand", &mut c.brand, "Visa, Mastercard...");
                        w::labeled(ui, "Number", |ui| w::field_secret(ui, &mut c.number, "Card number", false));
                        ui.horizontal(|ui| {
                            let half = (ui.available_width() - theme::S8) / 2.0;
                            ui.vertical(|ui| {
                                ui.set_width(half);
                                w::labeled_field(ui, "Expiry month", &mut c.exp_month, "MM");
                            });
                            ui.vertical(|ui| {
                                ui.set_width(half);
                                w::labeled_field(ui, "Expiry year", &mut c.exp_year, "YYYY");
                            });
                        });
                        w::labeled(ui, "Security code", |ui| w::field_secret(ui, &mut c.code, "CVV", false));
                    }
                    if kind == ItemKind::Identity {
                        let i = e.item.secrets.identity.get_or_insert_with(Identity::default);
                        for (label, val) in [
                            ("Title", &mut i.title),
                            ("First name", &mut i.first_name),
                            ("Middle name", &mut i.middle_name),
                            ("Last name", &mut i.last_name),
                            ("Username", &mut i.username),
                            ("Company", &mut i.company),
                            ("Email", &mut i.email),
                            ("Phone", &mut i.phone),
                            ("Address 1", &mut i.address1),
                            ("Address 2", &mut i.address2),
                            ("City", &mut i.city),
                            ("State / Province", &mut i.state),
                            ("Postal code", &mut i.postal_code),
                            ("Country", &mut i.country),
                            ("SSN", &mut i.ssn),
                            ("Passport number", &mut i.passport_number),
                            ("License number", &mut i.license_number),
                        ] {
                            w::labeled_field(ui, label, val, "");
                        }
                    }
                });
                if kind == ItemKind::Login {
                    w::card_titled(ui, Some(Icon::Clock), "Two-factor code", |ui| {
                        ui.label(theme::caption("Paste the setup key or an otpauth:// link from the website."));
                        w::field(ui, &mut e.item.secrets.totp, "JBSWY3DPEHPK3PXP  or  otpauth://totp/...");
                    });
                    w::card_titled(ui, Some(Icon::Globe), "Websites", |ui| {
                        ui.label(theme::caption("Where Magellan offers this login. The match rule decides how strictly the address must fit."));
                        let mut remove: Option<usize> = None;
                        for (i, u) in e.item.meta.uris.iter_mut().enumerate() {
                            ui.horizontal(|ui| {
                                let avail = ui.available_width();
                                ui.add(egui::TextEdit::singleline(&mut u.uri).hint_text("https://example.com").desired_width(avail - 168.0).margin(Margin::symmetric(12, 9)));
                                egui::ComboBox::from_id_salt(("urimode", i)).selected_text(u.mode.label()).width(100.0).show_ui(ui, |ui| {
                                    for m in UriMatch::ALL {
                                        ui.selectable_value(&mut u.mode, m, m.label());
                                    }
                                });
                                if w::icon_btn(ui, Icon::Close, "Remove").clicked() {
                                    remove = Some(i);
                                }
                            });
                        }
                        if let Some(i) = remove {
                            e.item.meta.uris.remove(i);
                        }
                        if Btn::ghost("Add website").icon(Icon::Plus).small().show(ui).clicked() {
                            e.item.meta.uris.push(LoginUri::new(""));
                        }
                    });
                }
                w::card_titled(ui, Some(Icon::Note), "Notes", |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut e.item.secrets.notes).desired_rows(4).desired_width(f32::INFINITY).hint_text("Anything else worth remembering").margin(Margin::symmetric(12, 9)),
                    );
                });
                w::card_titled(ui, Some(Icon::Grid), "Custom fields", |ui| {
                    let mut remove: Option<usize> = None;
                    for (i, f) in e.item.secrets.fields.iter_mut().enumerate() {
                        ui.horizontal(|ui| {
                            let avail = ui.available_width();
                            ui.add(egui::TextEdit::singleline(&mut f.name).hint_text("Name").desired_width(120.0).margin(Margin::symmetric(12, 9)));
                            ui.add(
                                egui::TextEdit::singleline(&mut f.value)
                                    .password(f.kind == FieldKind::Hidden)
                                    .hint_text("Value")
                                    .desired_width((avail - 120.0 - 100.0 - 40.0 - 24.0).max(60.0))
                                    .margin(Margin::symmetric(12, 9)),
                            );
                            egui::ComboBox::from_id_salt(("fkind", i))
                                .selected_text(match f.kind {
                                    FieldKind::Text => "Text",
                                    FieldKind::Hidden => "Hidden",
                                    FieldKind::Boolean => "Yes/No",
                                })
                                .width(70.0)
                                .show_ui(ui, |ui| {
                                    ui.selectable_value(&mut f.kind, FieldKind::Text, "Text");
                                    ui.selectable_value(&mut f.kind, FieldKind::Hidden, "Hidden");
                                    ui.selectable_value(&mut f.kind, FieldKind::Boolean, "Yes/No");
                                });
                            if w::icon_btn(ui, Icon::Close, "Remove").clicked() {
                                remove = Some(i);
                            }
                        });
                    }
                    if let Some(i) = remove {
                        e.item.secrets.fields.remove(i);
                    }
                    if Btn::ghost("Add field").icon(Icon::Plus).small().show(ui).clicked() {
                        e.item.secrets.fields.push(CustomField::default());
                    }
                });
                w::card_titled(ui, Some(Icon::Folder), "Organize", |ui| {
                    w::pref_row(ui, "Folder", "", |ui| {
                        let cur = e.item.meta.folder.as_ref().and_then(|f| folders.iter().find(|(i, _)| i == f)).map(|(_, n)| n.clone()).unwrap_or_else(|| "No folder".into());
                        egui::ComboBox::from_id_salt("efolder").selected_text(cur).width(170.0).show_ui(ui, |ui| {
                            ui.selectable_value(&mut e.item.meta.folder, None, "No folder");
                            for (id, name) in &folders {
                                ui.selectable_value(&mut e.item.meta.folder, Some(id.clone()), name);
                            }
                        });
                    });
                    w::divider(ui);
                    w::pref_toggle(ui, "Favorite", "Pin it to the Favorites list.", &mut e.item.meta.favorite);
                    w::divider(ui);
                    w::pref_toggle(ui, "Ask for the master password", "Required before showing or filling this item.", &mut e.item.meta.reprompt);
                });
                let _ = p;
                ui.add_space(theme::S16);
            });
        }
        if cancel {
            let sel = self.session.as_ref().and_then(|s| s.selected.clone());
            self.session.as_mut().unwrap().edit = None;
            self.select(sel);
        }
        if save {
            let item = self.session.as_ref().and_then(|s| s.edit.as_ref().map(|e| e.item.clone())).unwrap();
            let res = self.with_vault(|v| v.put(item));
            match res {
                Some(Ok(id)) => {
                    self.persist();
                    if let Some(s) = self.session.as_mut() {
                        s.dirty = true;
                        s.edit = None;
                    }
                    self.select(Some(id));
                    self.toast("Saved", false);
                }
                Some(Err(e)) => {
                    if let Some(ed) = self.session.as_mut().and_then(|s| s.edit.as_mut()) {
                        ed.error = Some(e.to_string());
                    }
                }
                None => {}
            }
        }
    }

    // ---------------------------------------------------------------------------------------
    // Modals
    // ---------------------------------------------------------------------------------------

    fn modal_ui(&mut self, ctx: &egui::Context) {
        let Some(mut modal) = self.session.as_mut().and_then(|s| s.modal.take()) else { return };
        let mut keep = true;
        let mut confirmed_pw: Option<(Purpose, String)> = None;
        let mut run: Option<ConfirmAction> = None;
        match &mut modal {
            Modal::Confirm { purpose, pw, err } => {
                w::modal(ctx, "m-confirm", Icon::Lock, Tone::Venom, "Confirm master password", 380.0, |ui| {
                    ui.label(theme::muted("For your protection, enter your master password to continue."));
                    ui.add_space(theme::S8);
                    let mut show = false;
                    let r = w::field_password(ui, pw, "Master password", &mut show);
                    r.request_focus();
                    if let Some(e) = err {
                        ui.add_space(theme::S4);
                        w::inline_message(ui, Tone::Danger, e.as_str());
                    }
                    ui.add_space(theme::S16);
                    ui.horizontal(|ui| {
                        if Btn::primary("Confirm").show(ui).clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                            confirmed_pw = Some((purpose.clone(), pw.clone()));
                        }
                        if Btn::new("Cancel").show(ui).clicked() {
                            keep = false;
                        }
                    });
                });
            }
            Modal::ShowKey(key) => {
                w::modal(ctx, "m-key", Icon::Key, Tone::Venom, "Your Secret Key", 480.0, |ui| {
                    theme::well().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.add(egui::Label::new(RichText::new(key.as_str()).family(egui::FontFamily::Monospace).size(15.0).color(pal().venom)).wrap());
                    });
                    ui.add_space(theme::S8);
                    ui.label(theme::muted("Anyone with this key AND your master password can open your vault."));
                    ui.add_space(theme::S16);
                    ui.horizontal(|ui| {
                        if Btn::new("Copy").icon(Icon::Copy).show(ui).clicked() {
                            let k = key.clone();
                            self.copy(&k, "Secret Key");
                        }
                        if Btn::primary("Close").show(ui).clicked() {
                            keep = false;
                        }
                    });
                });
            }
            Modal::Ask { title, body, action } => {
                let danger = !matches!(action, ConfirmAction::DeleteFolder(_));
                w::modal(ctx, "m-ask", Icon::Warning, if danger { Tone::Danger } else { Tone::Warn }, title.as_str(), 400.0, |ui| {
                    ui.add(egui::Label::new(theme::muted(body.as_str())).wrap());
                    ui.add_space(theme::S16);
                    ui.horizontal(|ui| {
                        if Btn::new("Cancel").show(ui).clicked() {
                            keep = false;
                        }
                        if Btn::new("Yes, continue").kind(if danger { BtnKind::DangerSolid } else { BtnKind::Primary }).show(ui).clicked() {
                            run = Some(action.clone());
                            keep = false;
                        }
                    });
                });
            }
            Modal::Info { title, body } => {
                w::modal(ctx, "m-info", Icon::Info, Tone::Accent, title.as_str(), 440.0, |ui| {
                    ui.add(egui::Label::new(theme::muted(body.as_str())).wrap());
                    ui.add_space(theme::S16);
                    if Btn::primary("OK").min_w(90.0).show(ui).clicked() {
                        keep = false;
                    }
                });
            }
        }
        if let Some((purpose, pw)) = confirmed_pw {
            if self.verify_password(&pw) {
                keep = false;
                self.run_purpose(purpose);
            } else if let Modal::Confirm { err, pw, .. } = &mut modal {
                *err = Some("Incorrect master password".into());
                pw.clear();
            }
        }
        if let Some(a) = run {
            self.run_confirm(a);
        }
        if keep {
            if let Some(s) = self.session.as_mut() {
                if s.modal.is_none() {
                    s.modal = Some(modal);
                }
            }
        }
    }

    fn run_purpose(&mut self, p: Purpose) {
        match p {
            Purpose::ShowKey => {
                if let Some(s) = self.session.as_mut() {
                    s.modal = Some(Modal::ShowKey(s.secret_key.to_display()));
                }
            }
            Purpose::ExportPlain => self.export_plain(),
        }
    }

    fn run_confirm(&mut self, a: ConfirmAction) {
        match a {
            ConfirmAction::Purge(id) => {
                if self.mutate(|v| v.purge(&id)).is_some() {
                    self.select(None);
                    self.toast("Deleted permanently", false);
                }
            }
            ConfirmAction::DeletePasskey(item, cred) => {
                if self.mutate(|v| v.remove_passkey(&item, &cred)).is_some() {
                    self.reload_selected();
                    self.toast("Passkey deleted", false);
                }
            }
            ConfirmAction::EmptyTrash => {
                if let Some(n) = self.mutate(|v| v.empty_trash()) {
                    self.select(None);
                    self.toast(format!("{n} item(s) deleted"), false);
                }
            }
            ConfirmAction::DeleteFolder(id) => {
                self.mutate(|v| v.delete_folder(&id));
                if let Some(s) = self.session.as_mut() {
                    if s.nav == Nav::Folder(id) {
                        s.nav = Nav::All;
                    }
                }
            }
            ConfirmAction::DeleteLocalVault => {
                let p = self.cfg.vault_file();
                self.lock();
                let _ = std::fs::remove_file(&p);
                let _ = std::fs::remove_file(p.with_extension("mgv.bak"));
                self.cfg.secret_key_blob = None;
                self.cfg.sync_path = None;
                self.cfg.last_sync_ms = 0;
                let _ = self.cfg.save();
                self.screen = Screen::Welcome;
            }
        }
    }

    pub fn run_health(&mut self) {
        let days = self.cfg.old_password_days as u64;
        let r = self.with_vault(|v| magellan_core::health::analyze(v, now_ms(), days));
        if let (Some(Ok(rep)), Some(s)) = (r, self.session.as_mut()) {
            s.health = Some(rep);
        }
        let names = self.with_vault(|v| v.live().into_iter().map(|m| (m.id.clone(), m.name.clone())).collect::<Vec<_>>()).unwrap_or_default();
        if let Some(s) = self.session.as_mut() {
            s.health_names = names;
        }
    }

    pub fn ask_password(&mut self, p: Purpose) {
        if let Some(s) = self.session.as_mut() {
            s.modal = Some(Modal::Confirm { purpose: p, pw: String::new(), err: None });
        }
    }
}

/// Shared generator option controls (used by the editor popup and the Generator tool).
pub fn gen_controls(ui: &mut egui::Ui, g: &mut GenState) {
    let mut mode_changed = false;
    let mut pass = g.passphrase;
    if w::segmented(ui, &mut pass, &[(false, "Password"), (true, "Passphrase")]) {
        mode_changed = true;
    }
    if mode_changed {
        g.passphrase = pass;
        g.regenerate();
    }
    let mut changed = false;
    if g.passphrase {
        changed |= w::pref_row(ui, "Words", "", |ui| ui.add(egui::Slider::new(&mut g.pp.words, 3..=12)).changed());
        ui.horizontal(|ui| {
            ui.label(theme::caption("Separator"));
            changed |= ui.add(egui::TextEdit::singleline(&mut g.pp.separator).desired_width(40.0).margin(Margin::symmetric(8, 6))).changed();
            if w::chip(ui, "Capitalize", g.pp.capitalize).clicked() {
                g.pp.capitalize = !g.pp.capitalize;
                changed = true;
            }
            if w::chip(ui, "Number", g.pp.include_number).clicked() {
                g.pp.include_number = !g.pp.include_number;
                changed = true;
            }
        });
    } else {
        changed |= w::pref_row(ui, "Length", "", |ui| ui.add(egui::Slider::new(&mut g.pw.length, 8..=128)).changed());
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
            for (label, flag) in [("a-z", &mut g.pw.lowercase), ("A-Z", &mut g.pw.uppercase), ("0-9", &mut g.pw.digits), ("!@#$", &mut g.pw.symbols), ("No look-alikes", &mut g.pw.avoid_ambiguous)] {
                if w::chip(ui, label, *flag).clicked() {
                    *flag = !*flag;
                    changed = true;
                }
            }
        });
    }
    if changed {
        g.regenerate();
    }
}
