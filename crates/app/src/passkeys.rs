//! The passkey approval prompt. Nothing from the browser is signed or stored until the user clicks
//! the button here; the window comes to the front (even from the tray) when a request arrives.

use crate::app::*;
use crate::icons::{self, Icon};
use crate::theme;
use crate::widgets::{self as w, Btn, Tone};
use eframe::egui::{self, Align2};
use magellan_core::passkey_flow::{self, Ask};
use zeroize::Zeroizing;

/// The approve button ignores clicks until the prompt has been on screen (and focused) this long,
/// so a site cannot pop the prompt up under a click the user had already started elsewhere.
const ARM_DELAY: std::time::Duration = std::time::Duration::from_millis(800);

#[derive(Default)]
pub struct PkUi {
    ticket: String,
    sel: usize,
    pw: Zeroizing<String>,
    err: Option<String>,
    /// When the prompt last appeared or the window last gained focus.
    armed_from: Option<std::time::Instant>,
    focused: bool,
}

enum Act {
    None,
    Approve,
    /// `true` = let the browser use its own passkey UI; `false` = the user said no.
    Decline(bool),
}

impl App {
    /// Call every frame (while unlocked). Brings the window forward for new requests and shows the prompt.
    pub fn passkey_prompt(&mut self, ctx: &egui::Context) {
        if self.shared.passkey_alert.swap(false, std::sync::atomic::Ordering::SeqCst) {
            if self.hidden_to_tray {
                self.pk_auto_shown = true;
            }
            self.show_window(ctx);
            self.pk_ui.armed_from = Some(std::time::Instant::now());
        }
        let asks = self.shared.broker.awaiting();
        let Some((ticket, ask)) = asks.into_iter().next() else {
            // Everything answered: if we only came out of the tray for this, go back.
            if self.pk_auto_shown {
                self.pk_auto_shown = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.hidden_to_tray = true;
            }
            return;
        };
        if self.pk_ui.ticket != ticket {
            self.pk_ui = PkUi { ticket: ticket.clone(), armed_from: Some(std::time::Instant::now()), ..Default::default() };
        }
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        if focused && !self.pk_ui.focused {
            self.pk_ui.armed_from = Some(std::time::Instant::now());
        }
        self.pk_ui.focused = focused;
        let armed_for = self.pk_ui.armed_from.map(|t| t.elapsed()).unwrap_or_default();
        let armed = focused && armed_for >= ARM_DELAY;
        if !armed {
            ctx.request_repaint_after(ARM_DELAY.saturating_sub(armed_for) + std::time::Duration::from_millis(20));
        }
        let mut act = Act::None;
        let ui_state = &mut self.pk_ui;
        w::modal(ctx, "passkey", Icon::Passkey, Tone::Venom, "Passkey request", 440.0, |ui| {
            ui.spacing_mut().item_spacing.y = 10.0;
            match &ask {
                Ask::Create(a) => {
                    ui.add(egui::Label::new(theme::subheading(format!("{} wants to create a passkey", a.origin))).wrap());
                    let who = if a.user_display_name.is_empty() || a.user_display_name == a.user_name { a.user_name.clone() } else { format!("{} ({})", a.user_display_name, a.user_name) };
                    let who = if who.is_empty() { "(no name)".to_string() } else { who };
                    theme::well().show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            w::avatar(ui, &who, magellan_core::model::ItemKind::Login, 36.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(theme::caption("Account"));
                                ui.add(egui::Label::new(theme::semi(who.as_str())).truncate());
                            });
                        });
                    });
                    if a.rp_id != host_of(&a.origin) {
                        ui.label(theme::caption(format!("for the site {}", a.rp_id)));
                    }
                    match &a.target {
                        Some((_, name)) => ui.label(theme::muted(format!("It will be added to your existing login \"{name}\"."))),
                        None => ui.label(theme::muted("It will be saved as a new login in your vault.")),
                    };
                    ui.add_space(theme::S12);
                    ui.horizontal(|ui| {
                        if Btn::primary("Create passkey").icon(Icon::Passkey).show(ui).clicked() {
                            act = Act::Approve;
                        }
                        if Btn::new("Use browser instead").show(ui).clicked() {
                            act = Act::Decline(true);
                        }
                        if Btn::ghost("Cancel").show(ui).clicked() {
                            act = Act::Decline(false);
                        }
                    });
                }
                Ask::Get(a) => {
                    ui.add(egui::Label::new(theme::subheading(format!("Sign in to {} with a passkey", a.rp_id))).wrap());
                    ui.label(theme::caption(format!("Requested by {}", a.origin)));
                    ui_state.sel = ui_state.sel.min(a.candidates.len().saturating_sub(1));
                    for (i, c) in a.candidates.iter().enumerate() {
                        let who = if c.user_name.is_empty() { c.item_name.clone() } else { c.user_name.clone() };
                        let sel = ui_state.sel == i;
                        let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 52.0), egui::Sense::click());
                        let p = theme::pal();
                        ui.painter().rect(
                            rect,
                            egui::CornerRadius::same(theme::R_MD + 2),
                            if sel {
                                p.accent_soft
                            } else if resp.hovered() {
                                p.surface_hi
                            } else {
                                p.input
                            },
                            egui::Stroke::new(1.0, if sel { p.accent } else { p.border }),
                            egui::StrokeKind::Inside,
                        );
                        w::paint_avatar(ui.painter(), egui::Rect::from_min_size(rect.left_top() + egui::vec2(10.0, 8.0), egui::vec2(36.0, 36.0)), &c.item_name, magellan_core::model::ItemKind::Login);
                        ui.painter().text(rect.left_top() + egui::vec2(58.0, 17.0), Align2::LEFT_CENTER, who, theme::font_semi(theme::FS_BODY), p.text);
                        ui.painter().text(rect.left_top() + egui::vec2(58.0, 35.0), Align2::LEFT_CENTER, &c.item_name, theme::font_body(12.0), p.muted);
                        if sel {
                            icons::paint(ui.painter(), egui::Rect::from_center_size(rect.right_center() - egui::vec2(20.0, 0.0), egui::vec2(16.0, 16.0)), Icon::Check, p.accent);
                        }
                        if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                            ui_state.sel = i;
                        }
                    }
                    let needs_pw = a.candidates.get(ui_state.sel).map(|c| c.reprompt).unwrap_or(false);
                    if needs_pw {
                        ui.label(theme::muted("This login asks for your master password first."));
                        ui.add(egui::TextEdit::singleline(&mut *ui_state.pw).password(true).hint_text("Master password").desired_width(f32::INFINITY).margin(egui::Margin::symmetric(12, 9)));
                    }
                    if let Some(e) = &ui_state.err {
                        w::inline_message(ui, Tone::Danger, e.as_str());
                    }
                    ui.add_space(theme::S12);
                    ui.horizontal(|ui| {
                        if Btn::primary("Sign in").icon(Icon::Passkey).show(ui).clicked() {
                            act = Act::Approve;
                        }
                        if Btn::new("Use browser instead").show(ui).clicked() {
                            act = Act::Decline(true);
                        }
                        if Btn::ghost("Cancel").show(ui).clicked() {
                            act = Act::Decline(false);
                        }
                    });
                }
            }
        });
        #[cfg(debug_assertions)]
        if matches!(act, Act::None) {
            // Test hook (debug builds only): answer the prompt as a click would.
            match std::env::var("MAGELLAN_DEBUG_PASSKEY").as_deref() {
                Ok("approve") => act = Act::Approve,
                Ok("decline") => act = Act::Decline(false),
                Ok("fallback") => act = Act::Decline(true),
                _ => {}
            }
        }
        if matches!(act, Act::Approve) && !armed {
            act = Act::None; // too soon after the prompt appeared: not a deliberate approval
        }
        match act {
            Act::None => {}
            Act::Decline(fallback) => self.shared.broker.decline(&ticket, fallback),
            Act::Approve => self.approve_passkey(&ticket, &ask),
        }
    }

    fn approve_passkey(&mut self, ticket: &str, ask: &Ask) {
        self.last_input = std::time::Instant::now();
        let shared = self.shared.clone();
        match ask {
            Ask::Create(_) => {
                let t = ticket.to_string();
                if self.mutate(move |v| passkey_flow::approve_create(&shared.broker, v, &t)).is_some() {
                    self.toast("Passkey saved", false);
                } else {
                    self.shared.broker.decline(ticket, false);
                }
            }
            Ask::Get(a) => {
                let Some(c) = a.candidates.get(self.pk_ui.sel).cloned() else { return };
                if c.reprompt && !self.verify_password(&self.pk_ui.pw.clone()) {
                    self.pk_ui.err = Some("Incorrect master password".into());
                    return;
                }
                self.pk_ui.pw = Zeroizing::new(String::new());
                let t = ticket.to_string();
                match self.with_vault(move |v| passkey_flow::approve_get(&shared.broker, v, &t, &c.item_id, &c.credential_id)) {
                    Some(Ok(())) => self.toast("Signed in with passkey", false),
                    _ => {
                        self.shared.broker.decline(ticket, false);
                        self.toast("Could not use that passkey", true);
                    }
                }
            }
        }
    }

    /// Bring the main window to the front (from the tray, minimized, or behind other windows).
    pub fn show_window(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        self.hidden_to_tray = false;
    }
}

fn host_of(origin: &str) -> String {
    let rest = origin.split("://").nth(1).unwrap_or(origin);
    match rest.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h.to_string(),
        _ => rest.to_string(),
    }
}
