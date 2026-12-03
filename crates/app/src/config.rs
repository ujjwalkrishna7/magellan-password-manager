//! Non-secret application settings, stored as JSON next to the vault.
//! (The only sensitive item is the optional on-device Secret Key, which is OS-protected.)

use crate::theme::ThemeMode;
use magellan_core::crypto::{self, KdfParams};
use magellan_core::ipc::data_dir;
use magellan_core::model::UriMatch;
use magellan_core::vault::write_atomic;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KdfLevel {
    Strong,
    Paranoid,
}

impl KdfLevel {
    pub fn params(&self) -> KdfParams {
        match self {
            KdfLevel::Strong => KdfParams::strong(),
            KdfLevel::Paranoid => KdfParams::paranoid(),
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            KdfLevel::Strong => "Strong - 256 MiB, 3 passes (~1 s)",
            KdfLevel::Paranoid => "Paranoid - 1 GiB, 4 passes (~5 s)",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    #[default]
    Chrome,
    Edge,
    Brave,
    Chromium,
}

impl BrowserKind {
    pub const ALL: [BrowserKind; 4] = [BrowserKind::Chrome, BrowserKind::Edge, BrowserKind::Brave, BrowserKind::Chromium];
    pub fn label(&self) -> &'static str {
        match self {
            BrowserKind::Chrome => "Chrome",
            BrowserKind::Edge => "Edge",
            BrowserKind::Brave => "Brave",
            BrowserKind::Chromium => "Chromium",
        }
    }
    pub fn exe_name(&self) -> &'static str {
        match self {
            BrowserKind::Chrome => "chrome.exe",
            BrowserKind::Edge => "msedge.exe",
            BrowserKind::Brave => "brave.exe",
            BrowserKind::Chromium => "chromium.exe",
        }
    }
    pub fn extensions_url(&self) -> String {
        let scheme = match self {
            BrowserKind::Chrome | BrowserKind::Chromium => "chrome",
            BrowserKind::Edge => "edge",
            BrowserKind::Brave => "brave",
        };
        format!("{scheme}://extensions")
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub vault_path: Option<PathBuf>,
    pub sync_path: Option<PathBuf>,
    pub last_sync_ms: u64,
    pub auto_sync: bool,
    pub device_id: String,
    pub username: String,
    /// Base64 of the OS-protected (DPAPI) Secret Key, if the user opted to remember it here.
    pub secret_key_blob: Option<String>,
    pub autolock_minutes: u32,
    pub lock_on_minimize: bool,
    /// Closing the window hides it to the system tray (autofill keeps working) instead of quitting.
    pub close_to_tray: bool,
    pub clipboard_clear_secs: u32,
    pub hide_from_capture: bool,
    pub trash_days: u32,
    pub old_password_days: u32,
    pub default_uri_match: UriMatch,
    pub kdf: KdfLevel,
    pub extension_id: String,
    pub theme: ThemeMode,
    /// Turn off transitions and ambient pixel animations.
    pub reduce_motion: bool,
    pub browser: BrowserKind,
    /// The user closed the "connect your browser" card on the main screen.
    pub browser_prompt_dismissed: bool,
    /// A browser has talked to the app at least once (so the setup prompt is no longer needed).
    pub browser_connected: bool,
}

/// Auto-lock choices, in minutes. `0` means "on restart": no idle timer, so the vault stays
/// unlocked until Magellan is closed (the vault only ever lives in memory).
pub const AUTOLOCK_MINUTES: [u32; 8] = [1, 2, 5, 10, 15, 30, 60, 0];

pub fn autolock_label(minutes: u32) -> String {
    if minutes == 0 {
        "On restart".into()
    } else {
        format!("{minutes} min")
    }
}

pub fn autolock_hint(minutes: u32) -> &'static str {
    if minutes == 0 {
        "Never locks on its own: stays unlocked until Magellan is closed or this PC restarts. Anyone using this PC while you are away could open your vault."
    } else {
        "Locks after this long without activity in the Magellan window."
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            vault_path: None,
            sync_path: None,
            last_sync_ms: 0,
            auto_sync: true,
            device_id: data_encoding::HEXLOWER.encode(&crypto::random::<4>()),
            username: String::new(),
            secret_key_blob: None,
            autolock_minutes: 5,
            lock_on_minimize: false,
            close_to_tray: true,
            clipboard_clear_secs: 20,
            hide_from_capture: true,
            trash_days: 30,
            old_password_days: 365,
            default_uri_match: UriMatch::Host,
            kdf: KdfLevel::Strong,
            extension_id: crate::platform::DEFAULT_EXTENSION_ID.to_string(),
            theme: ThemeMode::System,
            reduce_motion: false,
            browser: BrowserKind::Chrome,
            browser_prompt_dismissed: false,
            browser_connected: false,
        }
    }
}

impl Config {
    fn path() -> PathBuf {
        data_dir().join("config.json")
    }

    pub fn load() -> Config {
        let mut c: Config = std::fs::read(Self::path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if c.extension_id.trim().is_empty() {
            c.extension_id = crate::platform::DEFAULT_EXTENSION_ID.to_string();
        }
        c
    }

    pub fn save(&self) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        write_atomic(&Self::path(), &bytes).map_err(|e| e.to_string())
    }

    pub fn vault_file(&self) -> PathBuf {
        self.vault_path.clone().unwrap_or_else(|| data_dir().join("vault.mgv"))
    }
}

#[cfg(test)]
mod autolock_tests {
    use super::*;

    #[test]
    fn on_restart_is_offered_and_means_no_idle_timer() {
        assert!(AUTOLOCK_MINUTES.contains(&0));
        assert_eq!(autolock_label(0), "On restart");
        assert_eq!(autolock_label(5), "5 min");
        assert!(autolock_hint(0).contains("Anyone using this PC"), "the risk must be spelled out");
        assert!(!autolock_hint(5).contains("Anyone"));
    }

    #[test]
    fn minimizing_does_not_lock_by_default() {
        assert!(!Config::default().lock_on_minimize);
    }

    #[test]
    fn default_still_locks_after_a_few_minutes() {
        assert!(AUTOLOCK_MINUTES.contains(&Config::default().autolock_minutes));
        assert!(Config::default().autolock_minutes > 0);
    }
}
