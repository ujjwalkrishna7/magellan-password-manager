//! System-tray icon (Windows), implemented directly on Win32 so it adds no dependencies and no
//! second event loop: a hidden window on its own thread owns the icon and context menu and sends
//! commands to the UI over a channel.
//!
//! Also lets a second launch of Magellan wake the running instance instead of just failing.

use eframe::egui;
use std::sync::mpsc::Receiver;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TrayCmd {
    Show,
    Lock,
    Quit,
}

pub struct Tray {
    pub rx: Receiver<TrayCmd>,
    #[cfg(windows)]
    hwnd: usize,
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::sync::mpsc::{channel, Sender};
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW};
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    pub const CLASS: &str = "MagellanTrayWindow";
    const WM_TRAY: u32 = WM_APP + 1;
    pub const WM_QUIT_TRAY: u32 = WM_APP + 2;
    pub const WM_WAKE: u32 = WM_APP + 3;
    pub const WM_QUIT_APP: u32 = WM_APP + 4;
    const ID_OPEN: usize = 1;
    const ID_LOCK: usize = 2;
    const ID_QUIT: usize = 3;

    struct Link {
        tx: Sender<TrayCmd>,
        ctx: egui::Context,
        taskbar_created: u32,
    }
    static LINK: OnceLock<Mutex<Link>> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn send(cmd: TrayCmd) {
        if let Some(l) = LINK.get() {
            if let Ok(l) = l.lock() {
                let _ = l.tx.send(cmd);
                l.ctx.request_repaint();
            }
        }
    }

    /// The Magellan mark as a 32x32 icon. Built as a classic ICONIMAGE blob (bottom-up 32-bit DIB plus
    /// an empty AND mask) so row order and alpha are unambiguous.
    fn make_icon() -> windows_sys::Win32::UI::WindowsAndMessaging::HICON {
        const N: usize = 32;
        let rgba = crate::logo::rasterize_detail(N, false);
        let mut dib: Vec<u8> = Vec::with_capacity(40 + N * N * 4 + N * N / 8);
        dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
        dib.extend_from_slice(&(N as i32).to_le_bytes()); // biWidth
        dib.extend_from_slice(&((N * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
        dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
        dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression
        dib.extend_from_slice(&((N * N * 4) as u32).to_le_bytes()); // biSizeImage
        dib.extend_from_slice(&[0u8; 16]); // resolution + colour counts
        for y in (0..N).rev() {
            for x in 0..N {
                let o = (y * N + x) * 4;
                dib.extend_from_slice(&[rgba[o + 2], rgba[o + 1], rgba[o], rgba[o + 3]]);
            }
        }
        dib.extend(std::iter::repeat_n(0u8, N * N / 8)); // AND mask: all opaque (alpha channel decides)
                                                         // SAFETY: `dib` is a valid ICONIMAGE for the size passed; the call copies it.
        unsafe { CreateIconFromResourceEx(dib.as_ptr(), dib.len() as u32, 1, 0x0003_0000, N as i32, N as i32, 0) }
    }

    unsafe fn nid(hwnd: HWND, icon: HICON) -> NOTIFYICONDATAW {
        let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        d.hWnd = hwnd;
        d.uID = 1;
        d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        d.uCallbackMessage = WM_TRAY;
        d.hIcon = icon;
        for (i, ch) in "Magellan".encode_utf16().enumerate() {
            d.szTip[i] = ch;
        }
        d
    }

    unsafe fn show_menu(hwnd: HWND) {
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            AppendMenuW(menu, MF_STRING, ID_OPEN, wide("Open Magellan").as_ptr());
            AppendMenuW(menu, MF_STRING, ID_LOCK, wide("Lock now").as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, ID_QUIT, wide("Quit").as_ptr());
            let mut pt = std::mem::zeroed();
            GetCursorPos(&mut pt);
            // Required so the menu dismisses when the user clicks elsewhere.
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, std::ptr::null()) as usize;
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
            match cmd {
                ID_OPEN => send(TrayCmd::Show),
                ID_LOCK => send(TrayCmd::Lock),
                ID_QUIT => send(TrayCmd::Quit),
                _ => {}
            }
        }
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        unsafe {
            match msg {
                WM_TRAY => {
                    match (lparam as u32) & 0xFFFF {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => send(TrayCmd::Show),
                        WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                        _ => {}
                    }
                    0
                }
                WM_WAKE => {
                    send(TrayCmd::Show);
                    0
                }
                WM_QUIT_APP => {
                    send(TrayCmd::Quit);
                    0
                }
                WM_QUIT_TRAY => {
                    let d = nid(hwnd, std::ptr::null_mut());
                    Shell_NotifyIconW(NIM_DELETE, &d);
                    DestroyWindow(hwnd);
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                m => {
                    // Explorer restarted: its tray is empty again, so re-add our icon.
                    let again = LINK.get().and_then(|l| l.lock().ok().map(|l| l.taskbar_created)).unwrap_or(0);
                    if again != 0 && m == again {
                        let d = nid(hwnd, make_icon());
                        Shell_NotifyIconW(NIM_ADD, &d);
                        return 0;
                    }
                    DefWindowProcW(hwnd, m, wparam, lparam)
                }
            }
        }
    }

    pub fn start(ctx: egui::Context) -> Option<Tray> {
        let (tx, rx) = channel();
        let (ready_tx, ready_rx) = channel::<usize>();
        std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || unsafe {
                let class = wide(CLASS);
                let hinst = GetModuleHandleW(std::ptr::null());
                let mut wc: WNDCLASSW = std::mem::zeroed();
                wc.lpfnWndProc = Some(wndproc);
                wc.hInstance = hinst;
                wc.lpszClassName = class.as_ptr();
                if RegisterClassW(&wc) == 0 {
                    let _ = ready_tx.send(0);
                    return;
                }
                let tb = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
                let _ = LINK.set(Mutex::new(Link { tx, ctx, taskbar_created: tb }));
                // A hidden, top-level (not message-only) window so it receives the TaskbarCreated broadcast.
                let hwnd = CreateWindowExW(0, class.as_ptr(), wide("Magellan tray").as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), hinst, std::ptr::null());
                if hwnd.is_null() {
                    let _ = ready_tx.send(0);
                    return;
                }
                let d = nid(hwnd, make_icon());
                if Shell_NotifyIconW(NIM_ADD, &d) == 0 {
                    DestroyWindow(hwnd);
                    let _ = ready_tx.send(0);
                    return;
                }
                let _ = ready_tx.send(hwnd as usize);
                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })
            .ok()?;
        match ready_rx.recv_timeout(std::time::Duration::from_secs(3)) {
            Ok(h) if h != 0 => Some(Tray { rx, hwnd: h }),
            _ => None,
        }
    }

    pub fn stop(t: &Tray) {
        // SAFETY: Shell_NotifyIconW(NIM_DELETE) may be called from any thread with the owning HWND;
        // doing it here (not via the tray thread) guarantees the icon is gone before the process exits.
        unsafe {
            let d = nid(t.hwnd as HWND, std::ptr::null_mut());
            Shell_NotifyIconW(NIM_DELETE, &d);
            PostMessageW(t.hwnd as HWND, WM_QUIT_TRAY, 0, 0);
        }
    }

    /// Ask an already-running Magellan to show its window. Returns true if one was found.
    pub fn wake_existing() -> bool {
        // SAFETY: FindWindowW/PostMessageW with a NUL-terminated class name.
        unsafe {
            let hwnd = FindWindowW(wide(CLASS).as_ptr(), std::ptr::null());
            !hwnd.is_null() && PostMessageW(hwnd, WM_WAKE, 0, 0) != 0
        }
    }

    /// Ask an already-running Magellan to exit cleanly (used by `magellan.exe --quit`).
    pub fn quit_existing() -> bool {
        // SAFETY: as in `wake_existing`.
        unsafe {
            let hwnd = FindWindowW(wide(CLASS).as_ptr(), std::ptr::null());
            !hwnd.is_null() && PostMessageW(hwnd, WM_QUIT_APP, 0, 0) != 0
        }
    }
}

#[cfg(windows)]
pub fn start(ctx: egui::Context) -> Option<Tray> {
    imp::start(ctx)
}
#[cfg(windows)]
impl Drop for Tray {
    /// Remove the icon so it does not linger in the tray after the app exits.
    fn drop(&mut self) {
        imp::stop(self)
    }
}
#[cfg(windows)]
pub fn wake_existing() -> bool {
    imp::wake_existing()
}

#[cfg(windows)]
pub fn quit_existing() -> bool {
    imp::quit_existing()
}

#[cfg(not(windows))]
pub fn start(_ctx: egui::Context) -> Option<Tray> {
    None
}
#[cfg(not(windows))]
pub fn wake_existing() -> bool {
    false
}
#[cfg(not(windows))]
pub fn quit_existing() -> bool {
    false
}
