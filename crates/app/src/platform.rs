//! OS integration: DPAPI protection of the on-device Secret Key, screen-capture exclusion,
//! browser native-host registration, and best-effort secure file deletion.

use crate::config::BrowserKind;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const HOST_NAME: &str = "com.magellan.passwords";

/// The extension's ID is pinned by the `key` in `extension/manifest.json`, so users never paste one.
pub const DEFAULT_EXTENSION_ID: &str = "pgjaglbndfbcgdbehjgdioacmcpifipl";

/// Run a helper console program without flashing a console window.
fn quiet(cmd: &mut std::process::Command) -> &mut std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

// ------------------------------------------------------------------------------------------
// DPAPI (Windows). Elsewhere we deliberately refuse to persist the Secret Key.
// ------------------------------------------------------------------------------------------

#[cfg(windows)]
mod dpapi {
    use super::*;
    use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};

    const ENTROPY: &[u8] = b"magellan/secret-key/v1";

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 }
    }

    pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
        // SAFETY: all pointers refer to live local buffers; the output buffer is copied then freed.
        unsafe {
            let input = blob(data);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            if CryptProtectData(&input, std::ptr::null(), &entropy, std::ptr::null(), std::ptr::null(), 0, &mut out) == 0 {
                return None;
            }
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData as HLOCAL);
            Some(v)
        }
    }

    pub fn unprotect(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        // SAFETY: as above; the plaintext output buffer is wiped before being freed.
        unsafe {
            let input = blob(data);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
            if CryptUnprotectData(&input, std::ptr::null_mut(), &entropy, std::ptr::null(), std::ptr::null(), 0, &mut out) == 0 {
                return None;
            }
            let slice = std::slice::from_raw_parts_mut(out.pbData, out.cbData as usize);
            let v = Zeroizing::new(slice.to_vec());
            slice.fill(0);
            LocalFree(out.pbData as HLOCAL);
            Some(v)
        }
    }
}

pub fn protect(data: &[u8]) -> Option<Vec<u8>> {
    #[cfg(windows)]
    {
        dpapi::protect(data)
    }
    #[cfg(not(windows))]
    {
        let _ = data;
        None
    }
}

pub fn unprotect(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    #[cfg(windows)]
    {
        dpapi::unprotect(data)
    }
    #[cfg(not(windows))]
    {
        let _ = data;
        None
    }
}

pub fn can_remember_secret_key() -> bool {
    cfg!(windows)
}

// ------------------------------------------------------------------------------------------
// Screen capture exclusion (Windows 10 2004+): hides the window from screenshots, screen
// sharing and most remote-capture malware.
// ------------------------------------------------------------------------------------------

#[cfg(windows)]
pub fn exclude_from_capture(window_title: &str, on: bool) -> bool {
    use windows_sys::Win32::System::Threading::GetCurrentProcessId;
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, GetWindowThreadProcessId, SetWindowDisplayAffinity};
    const WDA_NONE: u32 = 0;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x11;
    let wide: Vec<u16> = window_title.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: `wide` is NUL-terminated and outlives the call; the HWND is only used if it belongs to us.
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
        if hwnd.is_null() {
            return false;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != GetCurrentProcessId() {
            return false;
        }
        SetWindowDisplayAffinity(hwnd, if on { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE }) != 0
    }
}

#[cfg(not(windows))]
pub fn exclude_from_capture(_window_title: &str, _on: bool) -> bool {
    false
}

// ------------------------------------------------------------------------------------------
// Browser native-messaging host registration
// ------------------------------------------------------------------------------------------

pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

fn host_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let name = if cfg!(windows) { "magellan-host.exe" } else { "magellan-host" };
    let p = exe.with_file_name(name);
    if p.exists() {
        Ok(p)
    } else {
        Err(format!("{} not found next to the application", name))
    }
}

pub fn install_native_host(extension_id: &str) -> Result<String, String> {
    if !valid_extension_id(extension_id) {
        return Err("Extension ID must be 32 letters (a-p). Copy it from chrome://extensions.".into());
    }
    let exe = host_exe()?;
    let dir = magellan_core::ipc::data_dir().join("native-host");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let manifest = serde_json::json!({
        "name": HOST_NAME,
        "description": "Magellan password manager bridge",
        "path": exe.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{extension_id}/")],
    });
    let manifest_path = dir.join(format!("{HOST_NAME}.json"));
    magellan_core::vault::write_atomic(&manifest_path, serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?.as_bytes()).map_err(|e| e.to_string())?;
    register(&manifest_path)?;
    Ok(manifest_path.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn register(manifest: &Path) -> Result<(), String> {
    let mut ok = 0;
    for base in ["Software\\Google\\Chrome", "Software\\Microsoft\\Edge", "Software\\BraveSoftware\\Brave-Browser", "Software\\Chromium"] {
        let key = format!("HKCU\\{base}\\NativeMessagingHosts\\{HOST_NAME}");
        let status = quiet(std::process::Command::new("reg").args(["add", &key, "/ve", "/t", "REG_SZ", "/d", &manifest.to_string_lossy(), "/f"])).output();
        if matches!(status, Ok(o) if o.status.success()) {
            ok += 1;
        }
    }
    if ok == 0 {
        Err("could not write the browser registry keys".into())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn register(manifest: &Path) -> Result<(), String> {
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or("HOME not set")?;
    for rel in [
        ".config/google-chrome/NativeMessagingHosts",
        ".config/chromium/NativeMessagingHosts",
        ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts",
        "Library/Application Support/Google/Chrome/NativeMessagingHosts",
    ] {
        let d = home.join(rel);
        if d.parent().map(|p| p.exists()).unwrap_or(false) {
            std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
            std::fs::copy(manifest, d.join(format!("{HOST_NAME}.json"))).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub fn uninstall_native_host() {
    #[cfg(windows)]
    for base in ["Software\\Google\\Chrome", "Software\\Microsoft\\Edge", "Software\\BraveSoftware\\Brave-Browser", "Software\\Chromium"] {
        let key = format!("HKCU\\{base}\\NativeMessagingHosts\\{HOST_NAME}");
        let _ = quiet(std::process::Command::new("reg").args(["delete", &key, "/f"])).output();
    }
    let _ = std::fs::remove_file(magellan_core::ipc::data_dir().join("native-host").join(format!("{HOST_NAME}.json")));
}

// ------------------------------------------------------------------------------------------
// Embedded browser extension
// ------------------------------------------------------------------------------------------

/// The extension ships inside the executable so the app is self-contained; the paths are relative
/// to this source file and the repository's `extension/` folder is the single source of truth.
const EXTENSION_FILES: &[(&str, &[u8])] = &[
    ("manifest.json", include_bytes!("../../../extension/manifest.json")),
    ("background.js", include_bytes!("../../../extension/background.js")),
    ("content.js", include_bytes!("../../../extension/content.js")),
    ("passkey-page.js", include_bytes!("../../../extension/passkey-page.js")),
    ("passkey-bridge.js", include_bytes!("../../../extension/passkey-bridge.js")),
    ("popup.html", include_bytes!("../../../extension/popup.html")),
    ("popup.js", include_bytes!("../../../extension/popup.js")),
    ("popup.css", include_bytes!("../../../extension/popup.css")),
    ("icons/icon-16.png", include_bytes!("../../../extension/icons/icon-16.png")),
    ("icons/icon-32.png", include_bytes!("../../../extension/icons/icon-32.png")),
    ("icons/icon-48.png", include_bytes!("../../../extension/icons/icon-48.png")),
    ("icons/icon-128.png", include_bytes!("../../../extension/icons/icon-128.png")),
    ("fonts/Inter-Regular.ttf", include_bytes!("../../../extension/fonts/Inter-Regular.ttf")),
    ("fonts/Inter-SemiBold.ttf", include_bytes!("../../../extension/fonts/Inter-SemiBold.ttf")),
    ("fonts/JetBrainsMono-Regular.ttf", include_bytes!("../../../extension/fonts/JetBrainsMono-Regular.ttf")),
    ("fonts/Inter-LICENSE.txt", include_bytes!("../../../extension/fonts/Inter-LICENSE.txt")),
    ("fonts/JetBrainsMono-OFL.txt", include_bytes!("../../../extension/fonts/JetBrainsMono-OFL.txt")),
];

pub fn extension_dir() -> PathBuf {
    magellan_core::ipc::data_dir().join("extension")
}

/// (Re)write the embedded extension to `<data dir>/extension/`, so the folder always matches this
/// version of the app. Files that are not part of the extension are removed from that folder.
pub fn install_extension_files() -> std::io::Result<PathBuf> {
    let dir = extension_dir();
    std::fs::create_dir_all(&dir)?;
    for (name, bytes) in EXTENSION_FILES {
        // `write_atomic` creates the parent folder (icons/, fonts/) as needed.
        magellan_core::vault::write_atomic(&dir.join(name), bytes).map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    prune_stray(&dir, "");
    Ok(dir)
}

/// Remove files below `dir` that are not part of the extension. Links are never followed or removed,
/// so a planted junction/symlink cannot make this delete anything outside the extension folder.
fn prune_stray(dir: &Path, rel: &str) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let rel_path = if rel.is_empty() { name } else { format!("{rel}/{name}") };
        if ft.is_dir() {
            prune_stray(&e.path(), &rel_path);
            let _ = std::fs::remove_dir(e.path()); // only succeeds when it is now empty
        } else if ft.is_file() && !EXTENSION_FILES.iter().any(|(f, _)| *f == rel_path) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// True when every file in the extension folder is byte-identical to the copy bundled in this app.
pub fn extension_files_current() -> bool {
    let dir = extension_dir();
    EXTENSION_FILES.iter().all(|(n, b)| std::fs::read(dir.join(n)).map(|c| c == *b).unwrap_or(false))
}

/// If the user already set the extension up and this (newer) app carries different files, rewrite
/// the folder so it always matches the app. The browser still has to be told to reload it; the app
/// shows an alert for that when the loaded extension reports an older version.
pub fn refresh_stale_extension() {
    if extension_dir().is_dir() && !extension_files_current() {
        let _ = install_extension_files();
    }
}

/// Used by the installer after an install or upgrade: if the browser integration was set up before,
/// refresh the extension folder and re-point the native-messaging registration at this install
/// (the exe path may have changed). A no-op when the user never set the integration up.
pub fn refresh_integration() -> Result<String, String> {
    let manifest = magellan_core::ipc::data_dir().join("native-host").join(format!("{HOST_NAME}.json"));
    let registered_id = std::fs::read(&manifest)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| v["allowed_origins"][0].as_str().map(|s| s.trim_start_matches("chrome-extension://").trim_end_matches('/').to_string()))
        .filter(|id| valid_extension_id(id));
    let cfg = crate::config::Config::load();
    let was_set_up = registered_id.is_some() || (cfg.browser_connected && extension_files_present());
    if !was_set_up {
        return Ok("browser integration was never set up; nothing to refresh".into());
    }
    if extension_dir().is_dir() {
        install_extension_files().map_err(|e| e.to_string())?;
    }
    let id = registered_id.unwrap_or(cfg.extension_id);
    install_native_host(&id)?;
    Ok("browser integration refreshed".into())
}

/// True when the folder exists and is complete.
pub fn extension_files_present() -> bool {
    let dir = extension_dir();
    EXTENSION_FILES.iter().all(|(n, _)| dir.join(n).is_file())
}

/// True when the native-messaging manifest on disk allows `extension_id`.
pub fn host_registered(extension_id: &str) -> bool {
    let p = magellan_core::ipc::data_dir().join("native-host").join(format!("{HOST_NAME}.json"));
    std::fs::read(p)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .map(|v| v["allowed_origins"].as_array().map(|a| a.iter().any(|o| o.as_str() == Some(&format!("chrome-extension://{extension_id}/")))).unwrap_or(false))
        .unwrap_or(false)
}

#[cfg(windows)]
fn browser_exe(kind: BrowserKind) -> Option<PathBuf> {
    let exe = kind.exe_name();
    for hive in ["HKLM", "HKCU"] {
        let key = format!("{hive}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe}");
        let Ok(out) = quiet(std::process::Command::new("reg").args(["query", &key, "/ve"])).output() else { continue };
        let text = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = text.lines().find(|l| l.contains("REG_SZ")) {
            if let Some((_, v)) = line.split_once("REG_SZ") {
                let p = PathBuf::from(v.trim());
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn browser_exe(_kind: BrowserKind) -> Option<PathBuf> {
    None
}

/// Open the browser's extensions page (`chrome://extensions`, `edge://extensions`, ...).
pub fn open_extensions_page(kind: BrowserKind) -> Result<(), String> {
    let url = kind.extensions_url();
    if let Some(exe) = browser_exe(kind) {
        return std::process::Command::new(exe).arg(&url).spawn().map(|_| ()).map_err(|e| e.to_string());
    }
    #[cfg(windows)]
    {
        // `start` resolves registered application names too.
        let exe = kind.exe_name().trim_end_matches(".exe").to_string();
        let ok = quiet(std::process::Command::new("cmd").args(["/c", "start", "", &exe, &url])).status().map(|s| s.success()).unwrap_or(false);
        if ok {
            return Ok(());
        }
    }
    Err(format!("Could not start {}. Open {} in the browser yourself.", kind.label(), url))
}

/// Show a folder in the system file manager.
pub fn open_folder(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    let prog = "explorer";
    #[cfg(not(windows))]
    let prog = "xdg-open";
    std::process::Command::new(prog).arg(path).spawn().map(|_| ()).map_err(|e| e.to_string())
}

// ------------------------------------------------------------------------------------------
// Secure delete (best effort: SSD wear-levelling and cloud copies can defeat overwriting)
// ------------------------------------------------------------------------------------------

pub fn secure_delete(path: &Path) -> std::io::Result<()> {
    use std::io::Write;
    let len = std::fs::metadata(path)?.len();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(path)?;
        let mut buf = vec![0u8; 64 * 1024];
        let mut left = len;
        while left > 0 {
            magellan_core::crypto::fill_random(&mut buf);
            let n = left.min(buf.len() as u64) as usize;
            f.write_all(&buf[..n])?;
            left -= n as u64;
        }
        f.sync_all()?;
    }
    std::fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every file in `extension/` must be embedded (and nothing embedded may be missing on disk),
    /// otherwise the browser would load an incomplete extension written by the app.
    #[test]
    fn every_extension_file_is_embedded() {
        fn walk(dir: &Path, rel: &str, out: &mut Vec<String>) {
            for e in std::fs::read_dir(dir).unwrap().flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let rel_path = if rel.is_empty() { name } else { format!("{rel}/{}", name) };
                if e.file_type().unwrap().is_dir() {
                    walk(&e.path(), &rel_path, out);
                } else {
                    out.push(rel_path);
                }
            }
        }
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../extension");
        let mut on_disk = Vec::new();
        walk(&root, "", &mut on_disk);
        on_disk.sort();
        let mut embedded: Vec<String> = EXTENSION_FILES.iter().map(|(n, _)| n.to_string()).collect();
        embedded.sort();
        assert_eq!(on_disk, embedded, "extension/ and EXTENSION_FILES disagree");
    }

    #[test]
    fn extension_files_are_written_and_refreshed() {
        let home = std::env::temp_dir().join(format!("magellan-ext-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        // Only this test touches the data dir, so setting the override is race-free here.
        unsafe { std::env::set_var("MAGELLAN_HOME", &home) };
        assert!(!extension_files_present());
        let dir = install_extension_files().unwrap();
        assert_eq!(dir, home.join("extension"));
        assert!(extension_files_present());
        let manifest: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["manifest_version"], 3);
        // A modified or stray file is repaired / removed on the next call.
        assert!(extension_files_current());
        assert!(dir.join("icons").join("icon-128.png").is_file(), "icons are written into their folder");
        std::fs::write(dir.join("background.js"), b"tampered").unwrap();
        assert!(!extension_files_current());
        std::fs::write(dir.join("stray.js"), b"x").unwrap();
        std::fs::write(dir.join("icons").join("stray.png"), b"x").unwrap();
        std::fs::create_dir_all(dir.join("old-folder")).unwrap();
        std::fs::write(dir.join("old-folder").join("leftover.js"), b"x").unwrap();
        refresh_stale_extension();
        assert_ne!(std::fs::read(dir.join("background.js")).unwrap(), b"tampered");
        assert!(extension_files_current());
        assert!(!dir.join("stray.js").exists());
        assert!(!dir.join("icons").join("stray.png").exists());
        assert!(!dir.join("old-folder").exists(), "stale folders are removed once empty");
        assert!(dir.join("icons").join("icon-16.png").is_file(), "real files in subfolders are kept");
        let _ = std::fs::remove_dir_all(&home);
    }
}
