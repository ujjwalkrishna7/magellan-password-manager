//! Tool screens: generator, vault health, sync, import/export, browser setup, settings.

use crate::app::*;
use crate::config::{BrowserKind, KdfLevel};
use crate::icons::{self, Icon};
use crate::platform;
use crate::theme::{self, pal, ThemeMode};
use crate::views::{fmt_ts, gen_controls};
use crate::widgets::{self as w, strength_bar, Btn, BtnKind, Tone};
use eframe::egui::{self, Align2, Color32, CornerRadius, Margin, Pos2, Rect, RichText, Sense, Stroke, StrokeKind, Vec2};
use magellan_core::generator;
use magellan_core::model::*;
use magellan_core::secretkey::SecretKey;
use magellan_core::vault::{write_atomic, Credentials, MergeReport};
use zeroize::Zeroizing;

fn stat_tile(ui: &mut egui::Ui, n: usize, label: &str, color: Color32) {
    let p = pal();
    egui::Frame::new().fill(p.input).stroke(Stroke::new(1.0, p.border)).corner_radius(CornerRadius::ZERO).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
        ui.set_min_width(92.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        ui.label(RichText::new(n.to_string()).family(theme::semibold_family()).size(22.0).color(color));
        ui.label(theme::caption(label));
    });
}

fn report_ui(ui: &mut egui::Ui, r: &MergeReport) {
    let p = pal();
    if r.is_in_sync() {
        w::inline_message(ui, Tone::Ok, "Everything is already in sync.");
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::splat(theme::S8);
        stat_tile(ui, r.pulled_new, "new from file", p.accent);
        stat_tile(ui, r.pulled_updated, "updated from file", p.accent);
        stat_tile(ui, r.pushed_new, "new to file", p.ok);
        stat_tile(ui, r.pushed_updated, "updated to file", p.ok);
        stat_tile(ui, r.folders_pulled + r.folders_pushed, "folders", p.muted);
        stat_tile(ui, r.conflicts.len(), "conflicts", if r.conflicts.is_empty() { p.muted } else { p.warn });
    });
    if !r.conflicts.is_empty() {
        ui.add_space(theme::S8);
        w::inline_message(ui, Tone::Warn, "Edited on both devices. The newer edit won; the older one was kept as a '(conflict copy)':");
        for c in &r.conflicts {
            ui.label(theme::muted(format!("   \u{2022}  {c}")));
        }
    }
    if r.remote_credentials_newer {
        ui.add_space(theme::S8);
        w::inline_message(ui, Tone::Warn, "The other device changed the master password / Secret Key. Use the new ones next time you unlock.");
    }
}

impl App {
    pub fn tool_ui(&mut self, ui: &mut egui::Ui) {
        let nav = self.session.as_ref().map(|s| s.nav.clone());
        #[allow(unused_mut)]
        let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
        #[cfg(debug_assertions)]
        if let Some(o) = crate::debug::scroll_offset() {
            area = area.vertical_scroll_offset(o);
        }
        area.show(ui, |ui| {
            ui.set_max_width(ui.available_width().min(740.0));
            ui.spacing_mut().item_spacing.y = theme::S12;
            match nav {
                Some(Nav::Generator) => self.generator_page(ui),
                Some(Nav::Health) => self.health_page(ui),
                Some(Nav::Sync) => self.sync_page(ui),
                Some(Nav::ImportExport) => self.import_export_page(ui),
                Some(Nav::Browser) => self.browser_page(ui),
                Some(Nav::Settings) => self.settings_page(ui),
                _ => {}
            }
            ui.add_space(theme::S16);
        });
    }

    // ---------------------------------------------------------------------------------------

    fn generator_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(ui, Icon::Dice, "Password generator", "Cryptographically secure randomness from the operating system.");
        let mut copy: Option<String> = None;
        let s = self.session.as_mut().unwrap();
        w::card(ui, |ui| {
            let out = s.gen.out.clone();
            theme::well().show(ui, |ui| {
                ui.set_width(ui.available_width());
                let mut job = egui::text::LayoutJob::default();
                let p = pal();
                for ch in out.chars() {
                    let color = if ch.is_ascii_digit() {
                        p.accent
                    } else if ch.is_alphabetic() {
                        p.text
                    } else {
                        p.venom
                    };
                    job.append(&ch.to_string(), 0.0, egui::TextFormat { font_id: theme::font_mono(19.0), color, ..Default::default() });
                }
                ui.add(egui::Label::new(job).wrap().selectable(false));
            });
            ui.add_space(theme::S4);
            strength_bar(ui, &out);
            ui.label(theme::caption(format!("Theoretical entropy: {:.0} bits", s.gen.bits())));
            ui.add_space(theme::S4);
            ui.horizontal(|ui| {
                if Btn::primary("Copy password").icon(Icon::Copy).show(ui).clicked() {
                    copy = Some(out.to_string());
                }
                if Btn::new("Regenerate").icon(Icon::Refresh).show(ui).clicked() {
                    s.gen.regenerate();
                }
            });
        });
        w::card_titled(ui, Some(Icon::Gear), "Options", |ui| {
            ui.spacing_mut().item_spacing.y = theme::S12;
            gen_controls(ui, &mut s.gen);
        });
        if let Some(c) = copy {
            self.copy(&c, "Password");
        }
    }

    fn health_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(ui, Icon::ShieldCheck, "Vault health", "Strength, reuse, age and 2FA are checked locally. Nothing leaves this PC unless you press the breach check below.");
        self.poll_breach(ui.ctx());
        let mut jump: Option<String> = None;
        let mut rerun = false;
        let p = pal();
        {
            let s = self.session.as_ref().unwrap();
            if let Some(h) = &s.health {
                let score = h.score();
                let (col, verdict, tone) = if score >= 85 {
                    (p.ok, "Looking strong", Tone::Ok)
                } else if score >= 60 {
                    (p.warn, "Room to improve", Tone::Warn)
                } else {
                    (p.danger, "Needs attention", Tone::Danger)
                };
                let issues = h.weak.len() + h.reused.iter().map(|g| g.len()).sum::<usize>() + h.empty_password.len() + h.insecure_uri.len() + h.old.len();
                w::card(ui, |ui| {
                    ui.horizontal(|ui| {
                        w::gauge(ui, score as u32, 132.0, col);
                        ui.add_space(theme::S12);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.add_space(theme::S8);
                            w::badge(ui, verdict, tone);
                            ui.label(theme::heading("Security score"));
                            ui.label(theme::muted(format!(
                                "{} login{} checked, {} issue{} found",
                                h.logins_checked,
                                if h.logins_checked == 1 { "" } else { "s" },
                                issues,
                                if issues == 1 { "" } else { "s" }
                            )));
                            ui.add_space(theme::S4);
                            if Btn::new("Re-run check").icon(Icon::Refresh).small().show(ui).clicked() {
                                rerun = true;
                            }
                        });
                    });
                });
            }
        }
        self.breach_card(ui);
        let s = self.session.as_ref().unwrap();
        let Some(h) = &s.health else { return };
        let names = &s.health_names;
        let name_of = |id: &str| names.iter().find(|(i, _)| i == id).map(|(_, n)| n.clone()).unwrap_or_else(|| id.to_string());
        let score = h.score();
        let mut section = |ui: &mut egui::Ui, icon: Icon, title: &str, hint: &str, ids: &[String], tone: Tone| {
            if ids.is_empty() {
                return;
            }
            let id = ui.make_persistent_id(("health", title));
            let mut open: bool = ui.data(|d| d.get_temp(id)).unwrap_or(false);
            let (fg, _) = tone.colors();
            w::card(ui, |ui| {
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 40.0), Sense::click());
                if resp.hovered() {
                    ui.painter().rect_filled(rect.expand2(Vec2::new(8.0, 4.0)), CornerRadius::ZERO, theme::alpha(p.text, 8));
                }
                let tile = Rect::from_min_size(rect.left_top() + Vec2::new(0.0, 2.0), Vec2::splat(36.0));
                w::paint_icon_tile(ui.painter(), tile, icon, tone);
                ui.painter().text(Pos2::new(tile.right() + 12.0, rect.center().y - 8.0), Align2::LEFT_CENTER, title, theme::font_semi(theme::FS_BODY), p.text);
                ui.painter().text(Pos2::new(tile.right() + 12.0, rect.center().y + 9.0), Align2::LEFT_CENTER, hint, theme::font_body(11.5), p.muted);
                let cx = rect.right() - 16.0;
                icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(cx, rect.center().y), Vec2::splat(14.0)), if open { Icon::ChevronUp } else { Icon::ChevronDown }, p.muted);
                let cnt = format!("{:02}", ids.len());
                let sc = crate::pixel::snap_scale(ui.painter(), 2.0);
                let m = crate::pixel::measure(&cnt, sc);
                let br = Rect::from_center_size(Pos2::new(cx - 24.0 - (m.x + 12.0) / 2.0, rect.center().y), Vec2::new(m.x + 12.0, m.y + 10.0));
                ui.painter().rect_stroke(br, 0.0, Stroke::new(1.0, theme::alpha(fg, 170)), StrokeKind::Inside);
                crate::pixel::paint(ui.painter(), br.center() - m / 2.0, &cnt, sc, fg);
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    open = !open;
                }
                if open {
                    ui.add_space(theme::S8);
                    for item_id in ids {
                        let (r, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.0), Sense::click());
                        if resp.hovered() {
                            ui.painter().rect_filled(r, CornerRadius::ZERO, p.surface_hi);
                        }
                        let nm = name_of(item_id);
                        w::paint_avatar(ui.painter(), Rect::from_min_size(r.left_top() + Vec2::new(4.0, 4.0), Vec2::splat(24.0)), &nm, ItemKind::Login);
                        ui.painter().text(Pos2::new(r.left() + 38.0, r.center().y), Align2::LEFT_CENTER, &nm, theme::font_body(theme::FS_BODY), p.text);
                        icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(r.right() - 14.0, r.center().y), Vec2::splat(13.0)), Icon::ChevronRight, p.faint);
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            jump = Some(item_id.clone());
                        }
                    }
                }
            });
            ui.data_mut(|d| d.insert_temp(id, open));
        };
        let breached: Vec<String> = s.breach.found.iter().flatten().map(|(id, _)| id.clone()).collect();
        section(ui, Icon::Warning, "Found in data breaches", "Public breach lists contain these passwords. Change them everywhere.", &breached, Tone::Danger);
        section(ui, Icon::Warning, "Weak passwords", "Easy to guess. Replace them with generated ones.", &h.weak, Tone::Danger);
        let reused: Vec<String> = h.reused.iter().flatten().cloned().collect();
        section(ui, Icon::Copy, "Reused passwords", "One breach would expose every account that shares one.", &reused, Tone::Danger);
        section(ui, Icon::Key, "Missing passwords", "These logins have an empty password.", &h.empty_password, Tone::Warn);
        section(ui, Icon::Globe, "Unsecured websites (http://)", "Never autofilled. Credentials travel unencrypted.", &h.insecure_uri, Tone::Warn);
        section(ui, Icon::Clock, "Old passwords", &format!("Unchanged for over {} days.", self.cfg.old_password_days), &h.old, Tone::Warn);
        section(ui, Icon::Lock, "No two-factor code stored", "Enable 2FA and keep the authenticator key here.", &h.no_totp, Tone::Neutral);
        if score == 100 {
            w::inline_message(ui, Tone::Ok, "No problems found. Nicely done.");
        }
        if rerun {
            self.run_health();
        }
        if let Some(id) = jump {
            if let Some(s) = self.session.as_mut() {
                s.nav = Nav::All;
                s.search.clear();
                s.dirty = true;
            }
            self.rebuild_rows();
            self.select(Some(id));
        }
    }

    // ---------------------------------------------------------------------------------------

    fn poll_breach(&mut self, ctx: &egui::Context) {
        let Some(s) = self.session.as_mut() else { return };
        let Some(rx) = &s.breach.rx else { return };
        let mut done = false;
        while let Ok(m) = rx.try_recv() {
            match m {
                BreachMsg::Progress(d, t) => s.breach.progress = (d, t),
                BreachMsg::Done(f) => {
                    s.breach.found = Some(f);
                    done = true;
                }
                BreachMsg::Failed(e) => {
                    s.breach.error = Some(e);
                    done = true;
                }
            }
        }
        if done {
            s.breach.rx = None;
        } else {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
    }

    fn breach_card(&mut self, ui: &mut egui::Ui) {
        let mut start = false;
        if let Some(s) = self.session.as_ref() {
            w::card_titled(ui, Some(Icon::Globe), "Breached-password check (online, optional)", |ui| {
                ui.add(egui::Label::new(theme::muted("Uses Have I Been Pwned's k-anonymity API: only the first 5 characters of each password's SHA-1 hash are sent (padded, over encrypted TLS). Your passwords, usernames and sites never leave this PC.")).wrap());
                ui.add_space(theme::S4);
                if s.breach.rx.is_some() {
                    let (d, t) = s.breach.progress;
                    ui.horizontal(|ui| {
                        w::spinner(ui, 18.0, pal().accent, 100);
                        ui.label(format!("Checking... {d}/{t}"));
                    });
                } else if Btn::new("Check for breached passwords").icon(Icon::ShieldCheck).show(ui).clicked() {
                    start = true;
                }
                if let Some(e) = &s.breach.error {
                    ui.add_space(theme::S4);
                    w::inline_message(ui, Tone::Danger, &format!("Could not complete the check: {e}"));
                }
                if let Some(f) = &s.breach.found {
                    ui.add_space(theme::S4);
                    if f.is_empty() {
                        w::inline_message(ui, Tone::Ok, "None of your passwords were found in known breaches.");
                    } else {
                        w::inline_message(ui, Tone::Danger, &format!("{} password(s) found in known breaches (see below).", f.len()));
                    }
                }
            });
        }
        if start {
            self.start_breach_check();
        }
    }

    pub fn start_breach_check(&mut self) {
        let items = self.with_vault(|v| v.all_items());
        let Some(Ok(items)) = items else { return };
        let pws: Vec<(String, Zeroizing<String>)> = items
            .into_iter()
            .filter(|i| i.meta.kind == ItemKind::Login && i.meta.deleted_ms.is_none() && !i.meta.purged && !i.secrets.password.is_empty())
            .map(|i| (i.meta.id.clone(), Zeroizing::new(i.secrets.password.to_string())))
            .collect();
        let (tx, rx) = std::sync::mpsc::channel();
        let Some(s) = self.session.as_mut() else { return };
        s.breach.rx = Some(rx);
        s.breach.progress = (0, 0);
        s.breach.error = None;
        s.breach.found = None;
        std::thread::spawn(move || {
            let mut fetcher = crate::net::HttpsFetcher::new();
            let txp = tx.clone();
            let r = magellan_core::breach::check_all(&pws, &mut fetcher, |d, t| {
                let _ = txp.send(BreachMsg::Progress(d, t));
            });
            let _ = tx.send(match r {
                Ok(f) => BreachMsg::Done(f),
                Err(e) => BreachMsg::Failed(e.to_string()),
            });
        });
    }

    // ---------------------------------------------------------------------------------------

    fn sync_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(ui, Icon::Sync, "Sync between devices", "Two-way merge through a single encrypted file. Put it in Google Drive (or any folder) and point Magellan on every PC at it.");
        let mut do_sync = false;
        let mut do_preview = false;
        let mut pick_existing = false;
        let mut create_new = false;
        let mut stop = false;
        let mut merge_other = false;
        let mut export_dump = false;
        let sync_path = self.cfg.sync_path.clone();
        let last = self.cfg.last_sync_ms;
        let p = pal();
        w::card(ui, |ui| match &sync_path {
            Some(path) => {
                ui.horizontal(|ui| {
                    w::icon_tile(ui, Icon::Sync, 40.0, Tone::Ok);
                    ui.add_space(theme::S4);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.horizontal(|ui| {
                            ui.label(theme::subheading("Syncing is on"));
                            w::badge(ui, "Active", Tone::Ok);
                        });
                        ui.add(egui::Label::new(theme::mono(path.display().to_string()).size(11.5).color(p.muted)).truncate());
                        ui.label(theme::caption(if last == 0 { "Never synced".to_string() } else { format!("Last synced {}", fmt_ts(last)) }));
                    });
                });
                ui.add_space(theme::S8);
                ui.horizontal_wrapped(|ui| {
                    if Btn::primary("Sync now").icon(Icon::Sync).show(ui).clicked() {
                        do_sync = true;
                    }
                    if Btn::new("Preview changes").show(ui).clicked() {
                        do_preview = true;
                    }
                    if Btn::new("Change file").show(ui).clicked() {
                        pick_existing = true;
                    }
                    if Btn::danger("Stop syncing").show(ui).clicked() {
                        stop = true;
                    }
                });
                w::divider(ui);
                w::pref_toggle(ui, "Sync automatically", "On unlock, after every change, and when the file changes.", &mut self.cfg.auto_sync);
            }
            None => {
                w::empty_state(ui, Icon::Sync, "Not syncing yet", "On your first PC, create a sync file inside your Google Drive folder. On other PCs, choose that same file.", |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(((ui.available_width() - 360.0) / 2.0).max(0.0));
                        if Btn::primary("Create sync file").icon(Icon::Plus).show(ui).clicked() {
                            create_new = true;
                        }
                        if Btn::new("Use an existing file").show(ui).clicked() {
                            pick_existing = true;
                        }
                    });
                });
            }
        });
        let mut adopt = false;
        if let Some(s) = self.session.as_mut().filter(|s| s.sync.needs_creds) {
            w::card_titled(ui, Some(Icon::Key), "Credentials changed on another device", |ui| {
                ui.spacing_mut().item_spacing.y = theme::S8;
                ui.add(
                    egui::Label::new(theme::muted(
                        "The sync file was re-encrypted with a new master password or Secret Key. Enter the NEW credentials to keep syncing. This vault is then re-encrypted with them too.",
                    ))
                    .wrap(),
                );
                w::inline_message(
                    ui,
                    Tone::Warn,
                    "Only continue if you changed them yourself. If you did not, someone else may have access to your sync folder: stop syncing and change your credentials.",
                );
                w::labeled_field(ui, "Username", &mut s.sync.adopt_user, "Username");
                let mut show = false;
                w::labeled(ui, "New master password", |ui| w::field_password(ui, &mut s.sync.adopt_pw, "New master password", &mut show));
                w::labeled(ui, "New Secret Key", |ui| w::field_secret(ui, &mut s.sync.adopt_sk, "Leave empty if only the password changed", false));
                if let Some(e) = &s.sync.adopt_err {
                    w::inline_message(ui, Tone::Danger, e);
                }
                if Btn::primary("Use the new credentials").icon(Icon::Check).show(ui).clicked() {
                    adopt = true;
                }
            });
        }
        if adopt {
            self.adopt_remote_credentials();
        }
        let s = self.session.as_ref().unwrap();
        if let Some(e) = &s.sync.error {
            w::inline_message(ui, Tone::Danger, e);
        }
        if let Some(r) = &s.sync.preview {
            w::card_titled(ui, Some(Icon::Search), "Preview - nothing applied yet", |ui| report_ui(ui, r));
        } else if let Some(r) = &s.sync.last_report {
            w::card_titled(ui, Some(Icon::Check), "Last sync result", |ui| report_ui(ui, r));
        }
        w::card_titled(ui, Some(Icon::Export), "One-off tools", |ui| {
            ui.horizontal_wrapped(|ui| {
                if Btn::new("Export a standalone dump").icon(Icon::Export).show(ui).on_hover_text("An encrypted copy of this vault to carry to another PC").clicked() {
                    export_dump = true;
                }
                if Btn::new("Merge another dump").icon(Icon::Import).show(ui).on_hover_text("Merge changes from a dump file into this vault").clicked() {
                    merge_other = true;
                }
            });
        });
        w::card_titled(ui, Some(Icon::ShieldCheck), "How the dump is protected", |ui| {
            ui.spacing_mut().item_spacing.y = theme::S8;
            for (icon, t) in [
                (Icon::Lock, "Two independent ciphers in a cascade: AES-256-GCM-SIV inside XChaCha20-Poly1305. Both are 256-bit symmetric ciphers, which stay secure against quantum computers."),
                (
                    Icon::Key,
                    "Keys come from Argon2id (memory-hard) over your username, master password AND a 256-bit Secret Key that is never stored in the cloud. A stolen dump cannot be brute-forced.",
                ),
                (Icon::Note, "Names, URLs, timestamps and item counts are all inside the encryption; the file is padded to hide its size."),
                (Icon::Sync, "Merging is per item, newest change wins. If both PCs edited the same item, the older edit is kept as a copy. Deletions sync too."),
            ] {
                ui.horizontal_top(|ui| {
                    icons::show(ui, icon, 16.0, pal().venom);
                    ui.add(egui::Label::new(theme::muted(t)).wrap());
                });
            }
        });

        if pick_existing {
            if let Some(p) = rfd::FileDialog::new().add_filter("Magellan vault", &["mgv"]).set_title("Choose the sync file").pick_file() {
                self.cfg.sync_path = Some(p);
                self.cfg.last_sync_ms = 0;
                let _ = self.cfg.save();
                self.finish_sync(true);
            }
        }
        if create_new {
            if let Some(p) =
                rfd::FileDialog::new().add_filter("Magellan vault", &["mgv"]).set_file_name("magellan-sync.mgv").set_title("Create the sync file (e.g. in your Google Drive folder)").save_file()
            {
                self.cfg.sync_path = Some(p);
                self.cfg.last_sync_ms = 0;
                let _ = self.cfg.save();
                self.finish_sync(true);
            }
        }
        if stop {
            self.cfg.sync_path = None;
            let _ = self.cfg.save();
        }
        if do_sync {
            self.finish_sync(true);
        }
        if do_preview {
            self.finish_sync(false);
        }
        if export_dump {
            if let Some(p) = rfd::FileDialog::new().add_filter("Magellan vault", &["mgv"]).set_file_name("magellan-dump.mgv").save_file() {
                match self.with_vault(|v| v.save()) {
                    Some(Ok(bytes)) => match write_atomic(&p, &bytes) {
                        Ok(()) => self.toast("Dump exported. Open it on the other PC with your master password + Secret Key.", false),
                        Err(e) => self.toast(format!("Export failed: {e}"), true),
                    },
                    _ => self.toast("Export failed", true),
                }
            }
        }
        if merge_other {
            if let Some(p) = rfd::FileDialog::new().add_filter("Magellan vault", &["mgv"]).pick_file() {
                match std::fs::read(&p) {
                    Ok(bytes) => match self.with_vault(|v| v.merge_from_bytes(&bytes, 0, true)) {
                        Some(Ok(r)) => {
                            self.persist();
                            if let Some(s) = self.session.as_mut() {
                                s.dirty = true;
                                s.sync.last_report = Some(r.clone());
                                s.sync.error = None;
                            }
                            self.select(None);
                            self.toast(format!("Merged: {} new, {} updated, {} conflicts", r.pulled_new, r.pulled_updated, r.conflicts.len()), false);
                        }
                        Some(Err(e)) => self.toast(format!("Merge failed: {e}"), true),
                        None => {}
                    },
                    Err(e) => self.toast(format!("Cannot read file: {e}"), true),
                }
            }
        }
    }

    /// The sync file was re-keyed elsewhere: adopt its key with the new credentials, re-encrypt the
    /// local vault under them, then sync normally.
    fn adopt_remote_credentials(&mut self) {
        let Some(path) = self.cfg.sync_path.clone() else { return };
        let Some((user, pw, sk_text, old_sk)) = self.session.as_ref().map(|s| (s.sync.adopt_user.trim().to_string(), s.sync.adopt_pw.clone(), s.sync.adopt_sk.clone(), s.secret_key.clone())) else {
            return;
        };
        let set_err = |app: &mut App, m: String| {
            if let Some(s) = app.session.as_mut() {
                s.sync.adopt_err = Some(m);
            }
        };
        if let Some(t) = self.locked_until {
            if std::time::Instant::now() < t {
                return set_err(self, "Wait a moment before trying again.".into());
            }
        }
        if user.is_empty() || pw.is_empty() {
            return set_err(self, "Enter the username and the new master password.".into());
        }
        let sk = if sk_text.trim().is_empty() {
            old_sk
        } else {
            match SecretKey::parse(&sk_text) {
                Ok(k) => k,
                Err(e) => return set_err(self, e.to_string()),
            }
        };
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) => return set_err(self, format!("Cannot read sync file: {e}")),
        };
        let res = self.with_vault(|v| v.adopt_remote_credentials(&bytes, &Credentials { username: &user, password: &pw, secret_key: &sk }));
        match res {
            Some(Ok(())) => {
                self.fails = 0;
                let rotated_key = self.session.as_ref().map(|s| s.secret_key.as_bytes() != sk.as_bytes()).unwrap_or(false);
                if rotated_key && self.cfg.secret_key_blob.is_some() {
                    self.remember_secret_key(&sk, true);
                }
                self.cfg.username = user.clone();
                let _ = self.cfg.save();
                if let Some(s) = self.session.as_mut() {
                    s.username = user;
                    s.secret_key = sk;
                    s.sync.needs_creds = false;
                    s.sync.adopt_err = None;
                    s.sync.adopt_pw = Zeroizing::new(String::new());
                    s.sync.adopt_sk = Zeroizing::new(String::new());
                    s.sync.error = None;
                }
                // Write the re-keyed local vault, then merge with the file.
                self.persist();
                if !self.cfg.auto_sync {
                    self.finish_sync(true);
                }
                self.toast("New credentials adopted", false);
            }
            Some(Err(e)) => {
                self.fails += 1;
                let delay = (1u64 << self.fails.min(5)).min(30);
                self.locked_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(delay));
                let msg = match e {
                    magellan_core::error::Error::Auth => format!("Those credentials do not open the sync file.  (next attempt in {delay}s)"),
                    other => other.to_string(),
                };
                set_err(self, msg);
            }
            None => {}
        }
    }

    fn finish_sync(&mut self, apply: bool) {
        match self.sync_run(apply) {
            Ok(r) => {
                if apply {
                    self.toast(
                        if r.is_in_sync() { "Already in sync".to_string() } else { format!("Synced: {} from file, {} to file", r.pulled_new + r.pulled_updated, r.pushed_new + r.pushed_updated) },
                        false,
                    );
                } else if let Some(s) = self.session.as_mut() {
                    s.sync.preview = Some(r);
                    s.sync.error = None;
                }
            }
            Err(e) => {
                if let Some(s) = self.session.as_mut() {
                    s.sync.error = Some(e.clone());
                }
                self.toast(format!("Sync failed: {e}"), true);
            }
        }
    }

    // ---------------------------------------------------------------------------------------

    fn import_export_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(ui, Icon::Import, "Import / Export", "Bring your passwords in from another manager, or take an encrypted copy out.");
        let mut pick = false;
        let mut do_import = false;
        let mut decrypt_now = false;
        let mut export_enc = false;
        let mut export_plain = false;
        {
            let s = self.session.as_mut().unwrap();
            w::card_titled(ui, Some(Icon::Import), "Import from Bitwarden (or another manager)", |ui| {
                ui.add(egui::Label::new(theme::muted("In Bitwarden: Tools > Export vault > File format '.json' (or 'JSON (Encrypted)' with a password) > Export. CSV files from Bitwarden, Chrome, Edge, Firefox and LastPass also work.")).wrap());
                ui.add_space(theme::S4);
                if Btn::primary("Choose export file").icon(Icon::Import).show(ui).clicked() {
                    pick = true;
                }
                if let Some(e) = &s.import.error {
                    ui.add_space(theme::S4);
                    w::inline_message(ui, Tone::Danger, e);
                }
                if s.import.locked_file.is_some() {
                    w::divider(ui);
                    ui.horizontal(|ui| {
                        icons::show(ui, Icon::Lock, 16.0, pal().venom);
                        ui.label("This export is password-protected. Enter the export password you chose in Bitwarden.");
                    });
                    let mut show = false;
                    let r = w::field_password(ui, &mut s.import.export_pw, "Export password", &mut show);
                    let go = Btn::primary("Decrypt").show(ui).clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                    if go {
                        decrypt_now = true;
                    }
                }
                if let Some(p) = &s.import.parsed {
                    w::divider(ui);
                    let n = |k: ItemKind| p.items.iter().filter(|i| i.meta.kind == k).count();
                    ui.label(theme::semi(format!("{} export found", p.source)));
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::splat(theme::S8);
                        stat_tile(ui, n(ItemKind::Login), "logins", pal().accent);
                        stat_tile(ui, n(ItemKind::Note), "notes", pal().accent);
                        stat_tile(ui, n(ItemKind::Card), "cards", pal().accent);
                        stat_tile(ui, n(ItemKind::Identity), "identities", pal().accent);
                    });
                    let totp = p.items.iter().filter(|i| !i.secrets.totp.trim().is_empty()).count();
                    ui.label(theme::caption(format!("{totp} item(s) include an authenticator (2FA) key")));
                    for wmsg in p.warnings.iter().take(5) {
                        w::inline_message(ui, Tone::Warn, wmsg);
                    }
                    w::pref_toggle(ui, "Skip items that are already in the vault", "", &mut s.import.skip_dupes);
                    w::pref_toggle(ui, "Securely erase the export file afterwards", "It contains all your passwords in plain text.", &mut s.import.secure_delete);
                    ui.add_space(theme::S4);
                    if Btn::primary(&format!("Import {} items", p.items.len())).icon(Icon::Check).show(ui).clicked() {
                        do_import = true;
                    }
                }
                if let Some(sm) = &s.import.summary {
                    w::divider(ui);
                    w::inline_message(ui, Tone::Ok, &format!("Imported {} items ({} duplicates skipped, {} folders created)", sm.added, sm.skipped_duplicates, sm.folders_created));
                    for wmsg in &sm.warnings {
                        w::inline_message(ui, Tone::Warn, wmsg);
                    }
                }
            });
            w::card_titled(ui, Some(Icon::Export), "Export", |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(theme::semi("Encrypted dump (.mgv)"));
                        ui.label(theme::caption("Safe to store anywhere. Needs master password + Secret Key to open."));
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if Btn::new("Export dump").icon(Icon::Export).show(ui).clicked() {
                            export_enc = true;
                        }
                    });
                });
                w::divider(ui);
                w::inline_message(ui, Tone::Danger, "Plain-text export (Bitwarden JSON) writes every password unencrypted. Only use it to migrate, then erase the file.");
                ui.add_space(theme::S4);
                if Btn::danger("Plain-text export").icon(Icon::Warning).show(ui).clicked() {
                    export_plain = true;
                }
            });
        }
        if pick {
            self.pick_import();
        }
        if decrypt_now {
            self.decrypt_import();
        }
        if do_import {
            self.run_import();
        }
        if export_enc {
            if let Some(p) = rfd::FileDialog::new().add_filter("Magellan vault", &["mgv"]).set_file_name("magellan-dump.mgv").save_file() {
                match self.with_vault(|v| v.save()) {
                    Some(Ok(b)) => match write_atomic(&p, &b) {
                        Ok(()) => self.toast("Encrypted dump exported", false),
                        Err(e) => self.toast(format!("Export failed: {e}"), true),
                    },
                    _ => self.toast("Export failed", true),
                }
            }
        }
        if export_plain {
            self.ask_password(Purpose::ExportPlain);
        }
    }

    fn pick_import(&mut self) {
        let Some(p) = rfd::FileDialog::new().add_filter("Bitwarden / CSV export", &["json", "csv"]).set_title("Choose your export file").pick_file() else { return };
        let bytes = std::fs::read(&p);
        let Some(s) = self.session.as_mut() else { return };
        s.import.summary = None;
        s.import.parsed = None;
        s.import.locked_file = None;
        s.import.export_pw = Zeroizing::new(String::new());
        let bytes = match bytes {
            Ok(b) => b,
            Err(e) => {
                s.import.error = Some(e.to_string());
                return;
            }
        };
        let res = match magellan_core::bwexport::detect(&bytes) {
            magellan_core::bwexport::Kind::PasswordProtected => {
                s.import.locked_file = Some(bytes);
                s.import.path = Some(p);
                s.import.secure_delete = true;
                s.import.error = None;
                return;
            }
            magellan_core::bwexport::Kind::AccountRestricted => Err(magellan_core::bwexport::decrypt(&bytes, "").err().map(|e| e.to_string()).unwrap_or_default()),
            magellan_core::bwexport::Kind::Plain => magellan_core::import::parse(&bytes).map_err(|e| e.to_string()),
        };
        match res {
            Ok(parsed) => {
                s.import.error = None;
                s.import.parsed = Some(parsed);
                s.import.path = Some(p);
                s.import.secure_delete = true;
            }
            Err(e) => s.import.error = Some(e),
        }
    }

    fn decrypt_import(&mut self) {
        let Some(s) = self.session.as_mut() else { return };
        let Some(bytes) = s.import.locked_file.as_ref() else { return };
        match magellan_core::import::parse_encrypted(bytes, &s.import.export_pw) {
            Ok(parsed) => {
                s.import.parsed = Some(parsed);
                s.import.locked_file = None;
                s.import.export_pw = Zeroizing::new(String::new());
                s.import.error = None;
            }
            Err(e) => s.import.error = Some(e.to_string()),
        }
    }

    fn run_import(&mut self) {
        let (parsed, skip, wipe, path) = {
            let s = self.session.as_mut().unwrap();
            (s.import.parsed.take(), s.import.skip_dupes, s.import.secure_delete, s.import.path.take())
        };
        let Some(parsed) = parsed else { return };
        let mut warnings = parsed.warnings.clone();
        if let Some(mut sm) = self.mutate(|v| v.import_items(parsed.items, skip)) {
            warnings.append(&mut sm.warnings);
            sm.warnings = warnings;
            let mut msg = format!("Imported {} items", sm.added);
            if wipe {
                if let Some(p) = path {
                    match platform::secure_delete(&p) {
                        Ok(()) => msg.push_str(" - export file erased"),
                        Err(e) => {
                            self.toast(format!("Imported, but could not erase the file: {e}"), true);
                            msg.clear();
                        }
                    }
                }
            }
            if let Some(s) = self.session.as_mut() {
                s.import.summary = Some(sm);
            }
            if !msg.is_empty() {
                self.toast(msg, false);
            }
        }
    }

    pub fn export_plain(&mut self) {
        let Some(p) = rfd::FileDialog::new().add_filter("Bitwarden JSON", &["json"]).set_file_name("magellan-plaintext-export.json").save_file() else { return };
        let data = self.with_vault(|v| v.all_items().map(|items| (items, v.folders().into_iter().cloned().collect::<Vec<_>>())));
        match data {
            Some(Ok((items, folders))) => match magellan_core::import::export_bitwarden_json(&items, &folders) {
                Ok(json) => match std::fs::write(&p, &*json) {
                    Ok(()) => {
                        if let Some(s) = self.session.as_mut() {
                            s.modal = Some(Modal::Info {
                                title: "Plain-text export written".into(),
                                body: format!("{}\n\nThis file contains ALL your passwords unencrypted. Delete it as soon as you have imported it elsewhere.", p.display()),
                            });
                        }
                    }
                    Err(e) => self.toast(format!("Export failed: {e}"), true),
                },
                Err(e) => self.toast(format!("Export failed: {e}"), true),
            },
            _ => self.toast("Export failed", true),
        }
    }

    // ---------------------------------------------------------------------------------------
    // Browser setup wizard
    // ---------------------------------------------------------------------------------------

    fn browser_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(ui, Icon::Globe, "Browser setup", "Connect Chrome, Edge or Brave so Magellan can fill logins, 2FA codes and passkeys.");
        let p = pal();
        let ext_id = if platform::valid_extension_id(&self.cfg.extension_id) { self.cfg.extension_id.clone() } else { platform::DEFAULT_EXTENSION_ID.to_string() };
        let ago = self.shared.host_seen_ago();
        let connected = ago.map(|a| a < 60).unwrap_or(false);
        let files_ok = platform::extension_files_present();
        let registered = platform::host_registered(&ext_id);
        let dir = platform::extension_dir();
        let mut install_files = false;
        let mut open_page = false;
        let mut open_dir = false;
        let mut copy_dir = false;
        let mut connect = false;
        let mut disconnect = false;
        let mut apply_id: Option<String> = None;
        let mut reset_id = false;

        // Live status banner
        w::card(ui, |ui| {
            ui.horizontal(|ui| {
                if connected {
                    w::icon_tile(ui, Icon::Check, 40.0, Tone::Ok);
                } else {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
                    ui.painter().rect_filled(rect, CornerRadius::ZERO, p.surface_hi);
                    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_center_size(rect.center(), Vec2::splat(22.0))));
                    w::spinner(&mut child, 22.0, p.venom, 250);
                }
                ui.add_space(theme::S4);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if connected {
                        ui.label(RichText::new("Connected").family(theme::semibold_family()).size(theme::FS_SUB).color(p.ok));
                        ui.label(theme::caption(format!("Your browser talked to Magellan {} s ago. Keep Magellan running (the tray is fine) and unlocked.", ago.unwrap_or(0))));
                    } else if registered {
                        ui.label(theme::subheading("Waiting for the browser..."));
                        ui.label(theme::caption("Open any web page in the browser. This updates by itself."));
                    } else {
                        ui.label(theme::subheading("Not connected yet"));
                        ui.label(theme::caption("Follow the three steps below. It takes about two minutes."));
                    }
                });
            });
        });

        // Explainer
        {
            let id = ui.make_persistent_id("why-ext");
            let mut open: bool = ui.data(|d| d.get_temp(id)).unwrap_or(false);
            w::card(ui, |ui| {
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
                icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 9.0, rect.center().y), Vec2::splat(16.0)), Icon::Info, p.venom);
                ui.painter().text(Pos2::new(rect.left() + 28.0, rect.center().y), Align2::LEFT_CENTER, "Why is an extension needed?", theme::font_semi(theme::FS_BODY), p.text);
                icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.right() - 9.0, rect.center().y), Vec2::splat(14.0)), if open { Icon::ChevronUp } else { Icon::ChevronDown }, p.muted);
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    open = !open;
                }
                if open {
                    ui.add_space(theme::S8);
                    ui.spacing_mut().item_spacing.y = theme::S8;
                    for t in [
                        "A web page can claim to be anything. Only the browser itself knows which site you are really on, so a tiny extension tells Magellan the true address of the page.",
                        "Magellan then checks that address against your saved logins on its own. A look-alike site never gets your password.",
                        "The extension talks to the app over a private, encrypted link on this PC. Nothing is sent over a network and no web page can reach it.",
                    ] {
                        ui.add(egui::Label::new(theme::muted(t)).wrap());
                    }
                }
            });
            ui.data_mut(|d| d.insert_temp(id, open));
        }

        // Step 1
        step_card(
            ui,
            1,
            "Install the extension files",
            "Magellan writes its browser extension to a folder you can pick in the next step.",
            if files_ok { StepState::Done } else { StepState::Current },
            |ui| {
                ui.horizontal(|ui| {
                    if Btn::new(if files_ok { "Reinstall files" } else { "Install extension files" })
                        .kind(if files_ok { BtnKind::Secondary } else { BtnKind::Primary })
                        .icon(Icon::Import)
                        .show(ui)
                        .clicked()
                    {
                        install_files = true;
                    }
                });
                if let Some((m, err)) = &self.session.as_ref().unwrap().browser.files_msg {
                    w::inline_message(ui, if *err { Tone::Danger } else { Tone::Ok }, m);
                }
                if files_ok {
                    theme::well().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            icons::show(ui, Icon::Folder, 16.0, p.venom);
                            ui.add(egui::Label::new(theme::mono(dir.display().to_string()).size(12.0)).wrap().selectable(false));
                        });
                    });
                    ui.horizontal(|ui| {
                        if Btn::new("Copy path").icon(Icon::Copy).small().show(ui).clicked() {
                            copy_dir = true;
                        }
                        if Btn::new("Open folder").icon(Icon::Folder).small().show(ui).clicked() {
                            open_dir = true;
                        }
                    });
                }
            },
        );

        // Step 2
        let opened = self.session.as_ref().unwrap().browser.opened_page;
        let kind = self.cfg.browser;
        step_card(
            ui,
            2,
            "Load it in your browser",
            "Chrome calls this 'loading an unpacked extension'. You only do it once.",
            if connected || registered && opened {
                StepState::Done
            } else if files_ok {
                StepState::Current
            } else {
                StepState::Todo
            },
            |ui| {
                ui.horizontal(|ui| {
                    ui.label(theme::caption("Browser"));
                    let mut k = self.cfg.browser;
                    if w::segmented(ui, &mut k, &BrowserKind::ALL.map(|b| (b, b.label()))) {
                        self.cfg.browser = k;
                        let _ = self.cfg.save();
                    }
                });
                if Btn::primary(&format!("Open {} extensions page", kind.label())).icon(Icon::External).show(ui).clicked() {
                    open_page = true;
                }
                ui.label(theme::caption(format!("Opens {} in the browser.", kind.extensions_url())));
                ui.add_space(theme::S4);
                let folder_name = dir.display().to_string();
                for (i, (title, body)) in [
                    ("Turn on Developer mode", "Switch on the 'Developer mode' toggle in the top-right corner of the page."),
                    ("Click 'Load unpacked'", "A new row of buttons appears at the top-left. Choose Load unpacked."),
                    ("Choose the Magellan folder", "Pick the folder from step 1. Tip: paste the copied path into the folder box."),
                    ("Pin the extension (optional)", "Click the puzzle-piece icon in the toolbar, then the pin next to Magellan."),
                ]
                .iter()
                .enumerate()
                {
                    ui.horizontal_top(|ui| {
                        let (rect, _) = ui.allocate_exact_size(Vec2::splat(22.0), Sense::hover());
                        ui.painter().rect(rect, 0.0, p.surface_hi, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
                        ui.painter().text(rect.center(), Align2::CENTER_CENTER, format!("{:02}", i + 1), theme::font_mono(11.0), p.muted);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.0;
                            ui.label(theme::semi(*title));
                            ui.add(egui::Label::new(theme::caption(*body)).wrap());
                            illustration(ui, i, kind, &folder_name);
                        });
                    });
                }
            },
        );

        // Step 3
        step_card(
            ui,
            3,
            "Connect Magellan to the browser",
            "Registers Magellan's secure bridge for the browsers on this PC. Only your user account is touched, no admin rights needed.",
            if connected {
                StepState::Done
            } else if registered || files_ok {
                StepState::Current
            } else {
                StepState::Todo
            },
            |ui| {
                ui.horizontal(|ui| {
                    if Btn::new(if registered { "Reconnect" } else { "Connect" }).kind(if registered { BtnKind::Secondary } else { BtnKind::Primary }).icon(Icon::Sync).show(ui).clicked() {
                        connect = true;
                    }
                    if registered {
                        w::badge(ui, "Registered", Tone::Ok);
                    }
                });
                if let Some((m, err)) = &self.session.as_ref().unwrap().browser.connect_msg {
                    w::inline_message(ui, if *err { Tone::Danger } else { Tone::Ok }, m);
                }
                ui.horizontal(|ui| {
                    if connected {
                        w::status_dot(ui, p.ok);
                        ui.label(RichText::new("Connected").color(p.ok));
                    } else if registered {
                        w::spinner(ui, 16.0, p.venom, 250);
                        ui.label(theme::muted("Waiting for the browser... open any page in the browser."));
                    } else {
                        w::status_dot(ui, p.faint);
                        ui.label(theme::muted("Not registered yet."));
                    }
                });
            },
        );

        // Step 4
        step_card(ui, 4, "Try it", "You are set. Here is what to expect.", if connected { StepState::Current } else { StepState::Todo }, |ui| {
            ui.spacing_mut().item_spacing.y = theme::S8;
            for (icon, title, body) in [
                (Icon::Key, "Autofill", "On a login page, click the small Magellan button inside the username or password field."),
                (Icon::Keyboard, "Shortcut", "Press Ctrl+Shift+L to fill the login for the current page."),
                (Icon::Plus, "Save prompts", "Sign in somewhere new and Magellan offers to save the login in this window."),
                (Icon::Passkey, "Passkeys", "Websites that offer passkeys can store them in Magellan. You approve each use here."),
            ] {
                ui.horizontal_top(|ui| {
                    w::icon_tile(ui, icon, 30.0, Tone::Accent);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(theme::semi(title));
                        ui.add(egui::Label::new(theme::caption(body)).wrap());
                    });
                });
            }
            ui.add_space(theme::S4);
            w::inline_message(ui, Tone::Venom, "Magellan must be running (it can live in the tray) and unlocked for the browser to use it.");
        });

        // Advanced + disconnect
        {
            let id = ui.make_persistent_id("browser-adv");
            let mut open: bool = ui.data(|d| d.get_temp(id)).unwrap_or(false);
            w::card(ui, |ui| {
                let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 24.0), Sense::click());
                icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.left() + 9.0, rect.center().y), Vec2::splat(16.0)), Icon::Gear, p.muted);
                ui.painter().text(Pos2::new(rect.left() + 28.0, rect.center().y), Align2::LEFT_CENTER, "Advanced and disconnect", theme::font_semi(theme::FS_BODY), p.text);
                icons::paint(ui.painter(), Rect::from_center_size(Pos2::new(rect.right() - 9.0, rect.center().y), Vec2::splat(14.0)), if open { Icon::ChevronUp } else { Icon::ChevronDown }, p.muted);
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    open = !open;
                }
                if open {
                    ui.add_space(theme::S8);
                    ui.spacing_mut().item_spacing.y = theme::S8;
                    ui.label(theme::caption("Use a different extension ID (only needed for your own fork of the extension)"));
                    let s = self.session.as_mut().unwrap();
                    if s.settings.ext_id.is_empty() {
                        s.settings.ext_id = ext_id.clone();
                    }
                    w::field(ui, &mut s.settings.ext_id, "Extension ID (32 letters a-p)");
                    let typed = s.settings.ext_id.trim().to_string();
                    ui.horizontal(|ui| {
                        if Btn::new("Use this ID").small().enabled(platform::valid_extension_id(&typed)).show(ui).clicked() {
                            apply_id = Some(typed.clone());
                        }
                        if Btn::ghost("Reset to default").small().show(ui).clicked() {
                            reset_id = true;
                        }
                    });
                    w::divider(ui);
                    if Btn::danger("Disconnect and remove browser registration").icon(Icon::Close).show(ui).clicked() {
                        disconnect = true;
                    }
                    ui.label(theme::caption("Removes Magellan's native-messaging registration. The extension stays in the browser until you remove it there."));
                }
            });
            ui.data_mut(|d| d.insert_temp(id, open));
        }

        // ---- actions ----
        if install_files {
            let res = platform::install_extension_files();
            let s = self.session.as_mut().unwrap();
            match res {
                Ok(d) => s.browser.files_msg = Some((format!("Extension files written to {}", d.display()), false)),
                Err(e) => s.browser.files_msg = Some((format!("Could not write the files: {e}"), true)),
            }
        }
        if copy_dir {
            self.copy(&dir.display().to_string(), "Folder path");
        }
        if open_dir {
            if let Err(e) = platform::open_folder(&dir) {
                self.toast(e, true);
            }
        }
        if open_page {
            match platform::open_extensions_page(self.cfg.browser) {
                Ok(()) => self.session.as_mut().unwrap().browser.opened_page = true,
                Err(e) => self.toast(e, true),
            }
        }
        if connect {
            let res = platform::install_native_host(&ext_id);
            let ok = res.is_ok();
            let s = self.session.as_mut().unwrap();
            s.browser.connect_msg = Some(match res {
                Ok(_) => ("Registered. Now open any page in your browser.".to_string(), false),
                Err(e) => (e, true),
            });
            if ok {
                self.toast("Browser bridge registered", false);
            }
        }
        if let Some(id) = apply_id {
            self.cfg.extension_id = id;
            let _ = self.cfg.save();
            self.toast("Extension ID saved. Press Connect again to apply it.", false);
        }
        if reset_id {
            self.cfg.extension_id = platform::DEFAULT_EXTENSION_ID.to_string();
            let _ = self.cfg.save();
            self.session.as_mut().unwrap().settings.ext_id = self.cfg.extension_id.clone();
        }
        if disconnect {
            platform::uninstall_native_host();
            self.session.as_mut().unwrap().browser.connect_msg = None;
            self.toast("Browser integration removed", false);
        }
    }

    // ---------------------------------------------------------------------------------------

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        w::page_header(ui, Icon::Gear, "Settings", "Make Magellan look and behave the way you like.");
        let mut changed = false;
        let mut theme_changed = false;
        w::card_titled(ui, Some(Icon::Palette), "Appearance", |ui| {
            w::pref_row(ui, "Theme", "System follows your Windows setting.", |ui| {
                let mut m = self.cfg.theme;
                if w::segmented(ui, &mut m, &ThemeMode::ALL.map(|t| (t, t.label()))) {
                    self.cfg.theme = m;
                    theme_changed = true;
                }
            });
            w::divider(ui);
            if w::pref_toggle(ui, "Reduce motion", "Turns off transitions and the animated pixel effects.", &mut self.cfg.reduce_motion) {
                theme::set_reduce_motion(self.cfg.reduce_motion);
                changed = true;
            }
        });
        w::card_titled(ui, Some(Icon::Lock), "Privacy & locking", |ui| {
            ui.spacing_mut().item_spacing.y = theme::S8;
            let idle = self.cfg.autolock_minutes;
            w::pref_row(ui, "Auto-lock after", if idle == 0 { "Stays unlocked until Magellan is closed." } else { "Locks after this long without activity." }, |ui| {
                egui::ComboBox::from_id_salt("autolock").selected_text(crate::config::autolock_label(self.cfg.autolock_minutes)).width(120.0).show_ui(ui, |ui| {
                    for m in crate::config::AUTOLOCK_MINUTES {
                        changed |= ui.selectable_value(&mut self.cfg.autolock_minutes, m, crate::config::autolock_label(m)).changed();
                    }
                });
            });
            if idle == 0 {
                w::inline_message(ui, Tone::Warn, crate::config::autolock_hint(0));
            }
            w::divider(ui);
            changed |= w::pref_toggle(ui, "Lock when the window is minimized", "Minimizing Magellan locks the vault right away.", &mut self.cfg.lock_on_minimize);
            w::divider(ui);
            changed |= w::pref_toggle(ui, "Keep running in the system tray", "Closing the window hides Magellan instead of quitting, so browser autofill keeps working.", &mut self.cfg.close_to_tray);
            w::divider(ui);
            w::pref_row(ui, "Clear clipboard after", "Copied passwords are wiped from the clipboard.", |ui| {
                egui::ComboBox::from_id_salt("clip")
                    .selected_text(if self.cfg.clipboard_clear_secs == 0 { "never".to_string() } else { format!("{} s", self.cfg.clipboard_clear_secs) })
                    .width(110.0)
                    .show_ui(ui, |ui| {
                        for m in [10u32, 20, 30, 60, 0] {
                            changed |= ui.selectable_value(&mut self.cfg.clipboard_clear_secs, m, if m == 0 { "never".into() } else { format!("{m} s") }).changed();
                        }
                    });
            });
            w::divider(ui);
            changed |= w::pref_toggle(ui, "Hide from screenshots and screen sharing", "", &mut self.cfg.hide_from_capture);
            w::divider(ui);
            w::pref_row(ui, "Default website match", "For new logins.", |ui| {
                egui::ComboBox::from_id_salt("defmatch").selected_text(self.cfg.default_uri_match.label()).width(140.0).show_ui(ui, |ui| {
                    for m in UriMatch::ALL {
                        changed |= ui.selectable_value(&mut self.cfg.default_uri_match, m, m.label()).changed();
                    }
                });
            });
            w::divider(ui);
            w::pref_row(ui, "Empty trash after", "", |ui| {
                egui::ComboBox::from_id_salt("trash").selected_text(format!("{} days", self.cfg.trash_days)).width(110.0).show_ui(ui, |ui| {
                    for d in [7u32, 14, 30, 60, 90] {
                        changed |= ui.selectable_value(&mut self.cfg.trash_days, d, format!("{d} days")).changed();
                    }
                });
            });
        });
        if theme_changed {
            theme::set_mode(ui.ctx(), self.cfg.theme);
            let _ = self.cfg.save();
        }
        if changed {
            let _ = self.cfg.save();
            self.capture_applied = None;
        }
        self.credentials_card(ui);
        // Browser integration lives on its own page now.
        let connected = self.shared.host_seen_ago().map(|a| a < 60).unwrap_or(false);
        let mut go_browser = false;
        w::card_titled(ui, Some(Icon::Globe), "Browser integration", |ui| {
            w::pref_row(ui, if connected { "Connected to your browser" } else { "Autofill in Chrome, Edge and Brave" }, "Install the extension and connect it step by step.", |ui| {
                if Btn::new("Open browser setup").icon(Icon::ChevronRight).show(ui).clicked() {
                    go_browser = true;
                }
            });
        });
        if go_browser {
            self.go_nav(Nav::Browser);
        }
        let mut delete_vault = false;
        w::card_titled(ui, Some(Icon::ShieldCheck), "Encryption summary", |ui| {
            let hdr = self.with_vault(|v| v.header().clone());
            if let Some(h) = hdr {
                ui.label(
                    theme::mono(format!("Vault {}  Argon2id {} MiB x {} passes x {} lanes  epoch {}", &h.vault_id[..8], h.kdf.m_kib / 1024, h.kdf.t, h.kdf.p, h.epoch)).size(11.5).color(pal().muted),
                );
            }
            ui.add(egui::Label::new(theme::muted("Vault: AES-256-GCM-SIV + XChaCha20-Poly1305 cascade, HKDF-SHA512, Argon2id + 256-bit Secret Key.")).wrap());
            ui.add(
                egui::Label::new(theme::muted("Browser channel: ML-KEM-1024 (FIPS 203) + pre-shared key, XChaCha20-Poly1305 frames. No RSA / ECC protects your vault or the browser channel.")).wrap(),
            );
            ui.add(egui::Label::new(theme::muted("Passkeys sign with ES256 (ECDSA P-256) because that is what websites accept today; that part is not quantum-resistant.")).wrap());
            ui.add(egui::Label::new(theme::muted(format!("Magellan {}", env!("CARGO_PKG_VERSION")))).wrap());
        });
        w::card_titled(ui, Some(Icon::Warning), "Danger zone", |ui| {
            w::pref_row(ui, "Delete this vault from this PC", "Your sync file and other devices are untouched.", |ui| {
                if Btn::danger("Delete vault").icon(Icon::Trash).show(ui).clicked() {
                    delete_vault = true;
                }
            });
        });
        if delete_vault {
            if let Some(s) = self.session.as_mut() {
                s.modal = Some(Modal::Ask {
                    title: "Delete local vault?".into(),
                    body: "Removes the vault file from this PC. Your sync file / other devices are untouched. Without a copy you will lose your data.".into(),
                    action: ConfirmAction::DeleteLocalVault,
                });
            }
        }
    }

    fn credentials_card(&mut self, ui: &mut egui::Ui) {
        let mut show_key = false;
        let mut apply = false;
        {
            let s = self.session.as_mut().unwrap();
            w::card_titled(ui, Some(Icon::Key), "Master credentials", |ui| {
                ui.spacing_mut().item_spacing.y = theme::S8;
                w::pref_row(ui, "Secret Key", "Needed with your master password on any new device.", |ui| {
                    if Btn::new("Show my Secret Key").icon(Icon::Eye).show(ui).clicked() {
                        show_key = true;
                    }
                });
                w::divider(ui);
                ui.label(theme::semi("Change username or master password"));
                ui.label(theme::caption("Or rotate the Secret Key. Re-encrypts the vault."));
                let mut s1 = false;
                w::labeled(ui, "Current master password", |ui| w::field_password(ui, &mut s.settings.cur_pw, "Current master password", &mut s1));
                if s.settings.new_user.is_empty() {
                    s.settings.new_user = s.username.clone();
                }
                w::labeled_field(ui, "Username", &mut s.settings.new_user, "Username");
                w::labeled(ui, "New master password", |ui| w::field_secret(ui, &mut s.settings.new_pw, "Leave empty to keep the current one", false));
                strength_bar(ui, &s.settings.new_pw);
                w::labeled(ui, "Confirm new master password", |ui| w::field_secret(ui, &mut s.settings.new_pw2, "Type it again", false));
                w::pref_toggle(ui, "Generate a NEW Secret Key", "You must re-enter it on your other devices.", &mut s.settings.rotate_key);
                w::pref_row(ui, "Key stretching", "", |ui| {
                    w::segmented(ui, &mut self.cfg.kdf, &[(KdfLevel::Strong, "Strong"), (KdfLevel::Paranoid, "Paranoid")]);
                });
                ui.label(theme::caption(self.cfg.kdf.label()));
                if let Some((m, err)) = &s.settings.msg {
                    w::inline_message(ui, if *err { Tone::Danger } else { Tone::Ok }, m);
                }
                if Btn::primary("Apply changes").icon(Icon::Check).show(ui).clicked() {
                    apply = true;
                }
            });
        }
        if show_key {
            self.ask_password(Purpose::ShowKey);
        }
        if apply {
            self.apply_credential_change();
        }
    }

    fn apply_credential_change(&mut self) {
        use zeroize::Zeroizing;
        let (cur, user, pw, pw2, rotate, old_user, old_sk) = {
            let s = self.session.as_ref().unwrap();
            (
                Zeroizing::new(s.settings.cur_pw.clone()),
                s.settings.new_user.trim().to_string(),
                Zeroizing::new(s.settings.new_pw.clone()),
                Zeroizing::new(s.settings.new_pw2.clone()),
                s.settings.rotate_key,
                s.username.clone(),
                s.secret_key.clone(),
            )
        };
        let fail = |app: &mut App, m: &str| {
            if let Some(s) = app.session.as_mut() {
                s.settings.msg = Some((m.to_string(), true));
            }
        };
        if !self.verify_password(&cur) {
            return fail(self, "Current master password is incorrect.");
        }
        if user.is_empty() {
            return fail(self, "Username cannot be empty.");
        }
        let new_pw: Zeroizing<String> = if pw.is_empty() {
            cur.clone()
        } else {
            if pw.chars().count() < 12 || generator::strength(&pw) < generator::Strength::Good {
                return fail(self, "New password must be 12+ characters and reasonably strong.");
            }
            if *pw != *pw2 {
                return fail(self, "New passwords do not match.");
            }
            pw
        };
        let sk = if rotate { SecretKey::generate() } else { old_sk };
        let kdf = self.cfg.kdf.params();
        let res = self.with_vault(|v| v.change_credentials(&Credentials { username: &user, password: &new_pw, secret_key: &sk }, kdf));
        match res {
            Some(Ok(())) => {
                self.persist();
                let remembered = self.cfg.secret_key_blob.is_some();
                if rotate && remembered {
                    self.remember_secret_key(&sk, true);
                }
                self.cfg.username = user.clone();
                let _ = self.cfg.save();
                let kit = if rotate { Some(sk.to_display()) } else { None };
                let s = self.session.as_mut().unwrap();
                s.username = user;
                s.secret_key = sk;
                s.settings = SettingsUi { ext_id: s.settings.ext_id.clone(), msg: Some(("Credentials updated and re-encrypted.".into(), false)), ..Default::default() };
                if let Some(k) = kit {
                    s.modal = Some(Modal::ShowKey(k));
                }
                let _ = old_user;
                self.toast("Credentials changed and vault re-keyed. Other devices ask for the new credentials at their next sync.", false);
            }
            Some(Err(e)) => fail(self, &e.to_string()),
            None => {}
        }
    }
}

// -------------------------------------------------------------------------------------------
// Browser-setup helpers
// -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum StepState {
    Done,
    Current,
    Todo,
}

fn step_card(ui: &mut egui::Ui, n: usize, title: &str, desc: &str, state: StepState, body: impl FnOnce(&mut egui::Ui)) {
    let p = pal();
    let frame = egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, if state == StepState::Current { theme::alpha(p.accent, 130) } else { p.border }))
        .corner_radius(CornerRadius::ZERO)
        .inner_margin(Margin::same(theme::S16 as i8));
    frame.show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.spacing_mut().item_spacing.y = theme::S8;
        egui::Sides::new().shrink_left().spacing(theme::S12).show(
            ui,
            |ui| {
                ui.horizontal_top(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(30.0), Sense::hover());
                    match state {
                        StepState::Done => {
                            ui.painter().rect(rect, 0.0, p.ok_soft, Stroke::new(1.0, theme::alpha(p.ok, 160)), StrokeKind::Inside);
                            icons::paint(ui.painter(), Rect::from_center_size(rect.center(), Vec2::splat(16.0)), Icon::Check, p.ok);
                        }
                        StepState::Current => {
                            theme::chamfer_rect(ui.painter(), rect, 6.0, p.accent, Stroke::NONE);
                            ui.painter().text(rect.center(), Align2::CENTER_CENTER, n.to_string(), theme::font_semi(14.0), p.on_accent);
                        }
                        StepState::Todo => {
                            ui.painter().rect_stroke(rect, 0.0, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
                            ui.painter().text(rect.center(), Align2::CENTER_CENTER, n.to_string(), theme::font_semi(14.0), p.muted);
                        }
                    }
                    ui.add_space(theme::S4);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.label(theme::subheading(title));
                        ui.add(egui::Label::new(theme::caption(desc)).wrap());
                    });
                });
            },
            |ui| {
                if state == StepState::Done {
                    w::badge(ui, "Done", Tone::Ok);
                }
            },
        );
        ui.add_space(2.0);
        body(ui);
    });
}

/// Small painted "screenshots" that show where to click in the browser's extensions page.
fn illustration(ui: &mut egui::Ui, which: usize, kind: BrowserKind, path: &str) {
    let p = pal();
    let h = 74.0;
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().min(420.0), h), Sense::hover());
    let pt = ui.painter_at(rect);
    pt.rect(rect, CornerRadius::ZERO, p.input, Stroke::new(1.0, p.border), StrokeKind::Inside);
    // window chrome: three dots + address bar
    for (i, c) in [p.danger, p.warn, p.ok].into_iter().enumerate() {
        pt.circle_filled(rect.left_top() + Vec2::new(14.0 + i as f32 * 12.0, 12.0), 3.0, theme::alpha(c, 170));
    }
    let bar = Rect::from_min_max(rect.left_top() + Vec2::new(54.0, 5.0), Pos2::new(rect.right() - 12.0, rect.top() + 19.0));
    pt.rect_filled(bar, CornerRadius::ZERO, p.surface_hi);
    pt.text(bar.left_center() + Vec2::new(10.0, 0.0), Align2::LEFT_CENTER, if which == 2 { "Select folder".to_string() } else { kind.extensions_url() }, theme::font_mono(10.5), p.muted);
    let hi = |pt: &egui::Painter, r: Rect| {
        pt.rect_stroke(r.expand(3.0), CornerRadius::ZERO, Stroke::new(2.0, p.venom), StrokeKind::Outside);
    };
    let mock_btn = |pt: &egui::Painter, r: Rect, label: &str, on: bool| {
        pt.rect(r, CornerRadius::ZERO, if on { p.accent_soft } else { p.surface_hi }, Stroke::new(1.0, if on { theme::alpha(p.accent, 160) } else { p.border }), StrokeKind::Inside);
        pt.text(r.center(), Align2::CENTER_CENTER, label, theme::font_body(11.0), if on { p.accent } else { p.muted });
    };
    let body_top = rect.top() + 30.0;
    match which {
        0 => {
            pt.text(Pos2::new(rect.left() + 14.0, body_top + 18.0), Align2::LEFT_CENTER, "Extensions", theme::font_semi(13.0), p.text);
            pt.text(Pos2::new(rect.right() - 80.0, body_top + 18.0), Align2::RIGHT_CENTER, "Developer mode", theme::font_body(11.5), p.muted);
            let tg = Rect::from_center_size(Pos2::new(rect.right() - 50.0, body_top + 18.0), Vec2::new(32.0, 18.0));
            pt.rect_filled(tg, CornerRadius::ZERO, p.accent);
            pt.rect_filled(Rect::from_center_size(tg.right_center() - Vec2::new(9.0, 0.0), Vec2::splat(11.0)), 0.0, p.on_accent);
            hi(&pt, tg);
        }
        1 => {
            let a = Rect::from_min_size(Pos2::new(rect.left() + 14.0, body_top + 8.0), Vec2::new(96.0, 26.0));
            mock_btn(&pt, a, "Load unpacked", true);
            mock_btn(&pt, Rect::from_min_size(a.right_top() + Vec2::new(10.0, 0.0), Vec2::new(96.0, 26.0)), "Pack extension", false);
            mock_btn(&pt, Rect::from_min_size(a.right_top() + Vec2::new(116.0, 0.0), Vec2::new(66.0, 26.0)), "Update", false);
            hi(&pt, a);
        }
        2 => {
            let f = Rect::from_min_size(Pos2::new(rect.left() + 14.0, body_top + 8.0), Vec2::new(rect.width() - 128.0, 26.0));
            pt.rect(f, CornerRadius::ZERO, p.surface_hi, Stroke::new(1.0, p.border), StrokeKind::Inside);
            icons::paint(&pt, Rect::from_center_size(f.left_center() + Vec2::new(14.0, 0.0), Vec2::splat(14.0)), Icon::Folder, p.venom);
            let max_w = f.width() - 36.0;
            let mut shown = path.to_string();
            while shown.chars().count() > 8 && pt.layout_no_wrap(shown.clone(), theme::font_mono(10.5), p.text).size().x > max_w {
                let cut = shown.char_indices().nth(if shown.starts_with("...") { 4 } else { 1 }).map(|(i, _)| i).unwrap_or(1);
                shown = format!("...{}", &shown[cut..]);
            }
            pt.text(f.left_center() + Vec2::new(26.0, 0.0), Align2::LEFT_CENTER, shown, theme::font_mono(10.5), p.text);
            mock_btn(&pt, Rect::from_min_size(f.right_top() + Vec2::new(10.0, 0.0), Vec2::new(86.0, 26.0)), "Select Folder", true);
            hi(&pt, f);
        }
        _ => {
            let tb = Pos2::new(rect.right() - 32.0, rect.top() + 12.0);
            icons::paint(&pt, Rect::from_center_size(tb + Vec2::new(-24.0, 0.0), Vec2::splat(12.0)), Icon::Puzzle, p.muted);
            let row = Rect::from_min_size(Pos2::new(rect.right() - 190.0, body_top + 6.0), Vec2::new(176.0, 30.0));
            pt.rect(row, CornerRadius::ZERO, p.surface, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
            crate::logo::paint(&pt, Rect::from_center_size(row.left_center() + Vec2::new(16.0, 0.0), Vec2::splat(18.0)));
            pt.text(row.left_center() + Vec2::new(32.0, 0.0), Align2::LEFT_CENTER, "Magellan", theme::font_body(12.0), p.text);
            let pin = Rect::from_center_size(row.right_center() - Vec2::new(16.0, 0.0), Vec2::splat(18.0));
            icons::paint(&pt, pin.shrink(2.0), Icon::Pin, p.venom);
            hi(&pt, pin);
            pt.text(Pos2::new(rect.left() + 14.0, body_top + 20.0), Align2::LEFT_CENTER, "Click the puzzle icon, then pin", theme::font_body(11.5), p.muted);
        }
    }
}
