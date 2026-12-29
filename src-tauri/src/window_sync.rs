//! Real Win32 Window Synchronizer (群控同步器) for multi-window fingerprint operations.
//!
//! Architecture:
//! - Installs `WH_MOUSE_LL` + `WH_KEYBOARD_LL` hooks on a dedicated message-pump thread.
//! - Enqueues input events into a bounded `mpsc::sync_channel(256)` consumed by ONE
//!   persistent worker thread (strictly preserves `KEYDOWN -> KEYUP` ordering and avoids
//!   per-event thread storms or `LowLevelHooksTimeout`).
//! - Maps pointer coordinates proportionally against each window's actual render child
//!   (`Chrome_RenderWidgetHostHWND`) client rect so Chrome tabbar/addressbar height never
//!   causes vertical click offsets.

use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowSyncStatus {
    pub active: bool,
    pub master_id: String,
    pub master_pid: u32,
    pub slave_ids: Vec<String>,
    pub slave_count: usize,
    pub sync_mouse: bool,
    pub sync_keyboard: bool,
    pub humanize_delay_ms: u32,
    pub humanize_offset_px: i32,
}

struct SyncState {
    status: WindowSyncStatus,
    stop_flag: Option<Arc<AtomicBool>>,
    #[cfg(target_os = "windows")]
    hook_thread_id: u32,
}

static SYNC_STATE: OnceLock<Mutex<SyncState>> = OnceLock::new();

fn state_lock() -> &'static Mutex<SyncState> {
    SYNC_STATE.get_or_init(|| {
        Mutex::new(SyncState {
            status: WindowSyncStatus::default(),
            stop_flag: None,
            #[cfg(target_os = "windows")]
            hook_thread_id: 0,
        })
    })
}

pub fn get_status() -> WindowSyncStatus {
    state_lock()
        .lock()
        .map(|s| s.status.clone())
        .unwrap_or_default()
}

pub fn stop_sync() -> WindowSyncStatus {
    if let Ok(mut guard) = state_lock().lock() {
        if let Some(flag) = guard.stop_flag.take() {
            flag.store(true, Ordering::SeqCst);
        }
        #[cfg(target_os = "windows")]
        {
            win32::clear_hook_config();
            if guard.hook_thread_id != 0 {
                unsafe {
                    win32::PostThreadMessageW(guard.hook_thread_id, win32::WM_QUIT, 0, 0);
                }
                guard.hook_thread_id = 0;
            }
        }
        guard.status = WindowSyncStatus::default();
        return guard.status.clone();
    }
    WindowSyncStatus::default()
}

pub fn start_sync(
    master_id: String,
    master_pid: u32,
    slaves: Vec<(String, u32)>,
    sync_mouse: bool,
    sync_keyboard: bool,
    humanize_delay_ms: u32,
    humanize_offset_px: i32,
) -> Result<WindowSyncStatus, String> {
    if slaves.is_empty() {
        return Err("请至少选择一个受控从窗口".into());
    }
    let _ = stop_sync();

    let delay_clamped = humanize_delay_ms.min(300);
    let offset_clamped = humanize_offset_px.clamp(0, 10);
    let slave_ids: Vec<String> = slaves.iter().map(|(id, _)| id.clone()).collect();
    let slave_pids: Vec<u32> = slaves.iter().map(|(_, pid)| *pid).collect();
    let status = WindowSyncStatus {
        active: true,
        master_id,
        master_pid,
        slave_ids,
        slave_count: slave_pids.len(),
        sync_mouse,
        sync_keyboard,
        humanize_delay_ms: delay_clamped,
        humanize_offset_px: offset_clamped,
    };

    #[cfg(target_os = "windows")]
    {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_for_worker = Arc::clone(&stop_flag);
        let stop_for_hook = Arc::clone(&stop_flag);
        let (evt_tx, evt_rx) = std::sync::mpsc::sync_channel::<win32::SyncEvent>(256);

        let worker_slaves = slave_pids.clone();
        std::thread::spawn(move || {
            win32::run_worker_loop(evt_rx, worker_slaves, delay_clamped, offset_clamped, stop_for_worker);
        });

        let (tid_tx, tid_rx) = std::sync::mpsc::channel::<u32>();
        win32::set_hook_config(win32::HookConfig {
            master_pid,
            sync_mouse,
            sync_keyboard,
            stop_flag: stop_for_hook,
            sender: evt_tx,
        });

        std::thread::spawn(move || {
            // Force Win32 message queue creation BEFORE sending tid so an immediate
            // PostThreadMessageW(tid, WM_QUIT, 0, 0) from stop_sync() never fails.
            let mut init_msg = win32::Msg::default();
            unsafe {
                win32::PeekMessageW(&mut init_msg, 0, 0, 0, 0);
            }
            let tid = unsafe { win32::GetCurrentThreadId() };
            let _ = tid_tx.send(tid);
            win32::run_hook_loop();
        });

        let tid = tid_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or(0);
        if let Ok(mut guard) = state_lock().lock() {
            guard.status = status.clone();
            guard.stop_flag = Some(stop_flag);
            guard.hook_thread_id = tid;
        }
    }

    Ok(status)
}

/// Dispatch distinct text lines to multiple running windows using humanized WM_CHAR typing.
/// Zero clipboard interference; each window receives its own unique line!
pub fn dispatch_texts(pid_texts: Vec<(u32, String)>, char_delay_ms: u32) -> Result<usize, String> {
    if pid_texts.is_empty() {
        return Ok(0);
    }
    #[cfg(target_os = "windows")]
    {
        let delay = char_delay_ms.clamp(10, 200);
        Ok(win32::dispatch_texts_impl(pid_texts, delay))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (pid_texts, char_delay_ms);
        Ok(0)
    }
}

#[cfg(target_os = "windows")]
mod win32 {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, SyncSender};
    use std::sync::{Arc, Mutex, OnceLock};

    pub const WH_MOUSE_LL: i32 = 14;
    pub const WH_KEYBOARD_LL: i32 = 13;
    pub const WM_QUIT: u32 = 0x0012;
    const WM_LBUTTONDOWN: u32 = 0x0201;
    const WM_LBUTTONUP: u32 = 0x0202;
    const WM_RBUTTONDOWN: u32 = 0x0204;
    const WM_RBUTTONUP: u32 = 0x0205;
    const WM_MOUSEWHEEL: u32 = 0x020A;
    const WM_KEYDOWN: u32 = 0x0100;
    const WM_KEYUP: u32 = 0x0101;
    const WM_SYSKEYDOWN: u32 = 0x0104;
    const WM_SYSKEYUP: u32 = 0x0105;

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct Point {
        x: i32,
        y: i32,
    }

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    #[repr(C)]
    struct MsLlHookStruct {
        pt: Point,
        mouse_data: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    struct KbdLlHookStruct {
        vk_code: u32,
        scan_code: u32,
        flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Default)]
    pub struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
    }

    type HookProc = unsafe extern "system" fn(i32, usize, isize) -> isize;
    type EnumWindowsProc = unsafe extern "system" fn(isize, isize) -> i32;

    #[link(name = "user32")]
    extern "system" {
        fn SetWindowsHookExW(id_hook: i32, lpfn: HookProc, hmod: isize, dw_thread_id: u32) -> isize;
        fn UnhookWindowsHookEx(hhk: isize) -> i32;
        fn CallNextHookEx(hhk: isize, n_code: i32, w_param: usize, l_param: isize) -> isize;
        fn GetMessageW(lp_msg: *mut Msg, hwnd: isize, w_msg_filter_min: u32, w_msg_filter_max: u32) -> i32;
        pub fn PostThreadMessageW(id_thread: u32, msg: u32, w_param: usize, l_param: isize) -> i32;
        pub fn PeekMessageW(
            lp_msg: *mut Msg,
            hwnd: isize,
            msg_filter_min: u32,
            msg_filter_max: u32,
            remove_msg: u32,
        ) -> i32;
        fn GetForegroundWindow() -> isize;
        fn GetWindowThreadProcessId(hwnd: isize, lpdw_process_id: *mut u32) -> u32;
        fn GetClientRect(hwnd: isize, lp_rect: *mut Rect) -> i32;
        fn ScreenToClient(hwnd: isize, lp_point: *mut Point) -> i32;
        fn PostMessageW(hwnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn EnumWindows(lp_enum_func: EnumWindowsProc, l_param: isize) -> i32;
        fn EnumChildWindows(hwnd_parent: isize, lp_enum_func: EnumWindowsProc, l_param: isize) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetClassNameW(hwnd: isize, lp_class_name: *mut u16, n_max_count: i32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetCurrentThreadId() -> u32;
    }

    pub enum SyncEvent {
        Mouse {
            msg: u32,
            rx: f64,
            ry: f64,
            wheel_data: u32,
        },
        Key {
            msg: u32,
            vk: usize,
            lparam: isize,
        },
    }

    #[derive(Clone)]
    pub struct HookConfig {
        pub master_pid: u32,
        pub sync_mouse: bool,
        pub sync_keyboard: bool,
        pub stop_flag: Arc<AtomicBool>,
        pub sender: SyncSender<SyncEvent>,
    }

    static HOOK_CONFIG: OnceLock<Mutex<Option<HookConfig>>> = OnceLock::new();

    pub fn set_hook_config(cfg: HookConfig) {
        let lock = HOOK_CONFIG.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(cfg);
        }
    }

    pub fn clear_hook_config() {
        if let Some(lock) = HOOK_CONFIG.get() {
            if let Ok(mut guard) = lock.lock() {
                *guard = None;
            }
        }
    }

    fn current_config() -> Option<HookConfig> {
        HOOK_CONFIG.get()?.lock().ok()?.clone()
    }

    fn find_visible_windows_for_pids(target_pids: &[u32]) -> Vec<isize> {
        struct Search {
            pids: Vec<u32>,
            found: Vec<isize>,
        }
        unsafe extern "system" fn enum_cb(hwnd: isize, lparam: isize) -> i32 {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let search = &mut *(lparam as *mut Search);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if search.pids.contains(&pid) {
                let mut r = Rect::default();
                if GetClientRect(hwnd, &mut r) != 0 && (r.right - r.left) > 200 && (r.bottom - r.top) > 150 {
                    search.found.push(hwnd);
                }
            }
            1
        }
        let mut s = Search {
            pids: target_pids.to_vec(),
            found: Vec::new(),
        };
        unsafe {
            EnumWindows(enum_cb, (&mut s as *mut Search) as isize);
        }
        s.found
    }

    fn find_render_child(parent: isize) -> isize {
        unsafe extern "system" fn child_cb(hwnd: isize, lparam: isize) -> i32 {
            let mut buf = [0u16; 64];
            let len = GetClassNameW(hwnd, buf.as_mut_ptr(), 64);
            if len > 0 {
                let cls = String::from_utf16_lossy(&buf[..len as usize]);
                if cls.contains("Chrome_RenderWidgetHostHWND") {
                    *(lparam as *mut isize) = hwnd;
                    return 0;
                }
            }
            1
        }
        let mut target: isize = parent;
        unsafe {
            EnumChildWindows(parent, child_cb, (&mut target as *mut isize) as isize);
        }
        target
    }

    fn is_master_foreground(master_pid: u32) -> Option<isize> {
        unsafe {
            let fg = GetForegroundWindow();
            if fg == 0 {
                return None;
            }
            let mut pid = 0u32;
            GetWindowThreadProcessId(fg, &mut pid);
            if pid == master_pid {
                Some(fg)
            } else {
                None
            }
        }
    }

    const WM_CHAR: u32 = 0x0102;

    fn next_rand(state: &mut u64) -> u64 {
        let mut x = *state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *state = x;
        x
    }

    pub fn dispatch_texts_impl(pid_texts: Vec<(u32, String)>, char_delay_ms: u32) -> usize {
        let mut delivered = 0usize;
        let mut handles = Vec::new();
        for (idx, (pid, text)) in pid_texts.into_iter().enumerate() {
            if text.is_empty() {
                continue;
            }
            let hwnds = find_visible_windows_for_pids(&[pid]);
            let Some(&hwnd) = hwnds.first() else {
                continue;
            };
            let target = find_render_child(hwnd);
            delivered += 1;
            handles.push(std::thread::spawn(move || {
                let mut rng = (pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ ((idx as u64 + 1) << 24)
                    ^ 0xD1B5_4A32_D192_ED03;
                // Initial per-window stagger so multiple windows never start typing at identical ms
                let init_wait = (next_rand(&mut rng) % 90) + 15;
                std::thread::sleep(std::time::Duration::from_millis(init_wait));
                for unit in text.encode_utf16() {
                    unsafe {
                        PostMessageW(target, WM_CHAR, unit as usize, 1);
                    }
                    let jitter = (next_rand(&mut rng) % ((char_delay_ms as u64).max(10)))
                        + ((char_delay_ms as u64) / 2);
                    std::thread::sleep(std::time::Duration::from_millis(jitter));
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        delivered
    }

    /// Single persistent ordered worker thread consuming hook events with humanized anti-correlation jitter.
    pub fn run_worker_loop(
        rx: Receiver<SyncEvent>,
        slave_pids: Vec<u32>,
        humanize_delay_ms: u32,
        humanize_offset_px: i32,
        stop_flag: Arc<AtomicBool>,
    ) {
        let mut rng: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0xCAFE_BABE_1234_5678)
            | 1;
        let mut click_offsets: std::collections::HashMap<isize, (i32, i32)> =
            std::collections::HashMap::new();

        while let Ok(evt) = rx.recv() {
            if stop_flag.load(Ordering::Relaxed) {
                break;
            }
            let slave_hwnds = find_visible_windows_for_pids(&slave_pids);
            let slave_count = slave_hwnds.len().max(1) as u64;
            let per_slave_cap = ((humanize_delay_ms as u64) / slave_count).max(1);
            match evt {
                SyncEvent::Mouse {
                    msg,
                    rx: ratio_x,
                    ry: ratio_y,
                    wheel_data,
                } => unsafe {
                    for shwnd in slave_hwnds {
                        let target = find_render_child(shwnd);
                        let mut srect = Rect::default();
                        if GetClientRect(target, &mut srect) != 0 {
                            let cw = (srect.right - srect.left).max(1);
                            let ch = (srect.bottom - srect.top).max(1);
                            let (dx, dy) = if humanize_offset_px > 0 {
                                if msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN {
                                    let span = (humanize_offset_px * 2 + 1) as u64;
                                    let ox = (next_rand(&mut rng) % span) as i32 - humanize_offset_px;
                                    let oy = (next_rand(&mut rng) % span) as i32 - humanize_offset_px;
                                    click_offsets.insert(shwnd, (ox, oy));
                                    (ox, oy)
                                } else {
                                    *click_offsets.get(&shwnd).unwrap_or(&(0, 0))
                                }
                            } else {
                                (0, 0)
                            };
                            let sx = ((cw as f64 * ratio_x) as i32 + dx).clamp(1, cw - 1);
                            let sy = ((ch as f64 * ratio_y) as i32 + dy).clamp(1, ch - 1);
                            let lp = (((sy as u32) & 0xFFFF) << 16 | ((sx as u32) & 0xFFFF)) as isize;
                            let wp = if msg == WM_MOUSEWHEEL {
                                (wheel_data & 0xFFFF_0000) as usize
                            } else if msg == WM_LBUTTONDOWN {
                                0x0001
                            } else if msg == WM_RBUTTONDOWN {
                                0x0002
                            } else {
                                0
                            };
                            if humanize_delay_ms > 0 && msg != WM_MOUSEWHEEL {
                                let wait_ms = (next_rand(&mut rng) % per_slave_cap) + 4;
                                std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                            }
                            PostMessageW(target, msg, wp, lp);
                        }
                    }
                },
                SyncEvent::Key { msg, vk, lparam } => unsafe {
                    for shwnd in slave_hwnds {
                        let target = find_render_child(shwnd);
                        if humanize_delay_ms > 0 {
                            let wait_ms = (next_rand(&mut rng) % per_slave_cap.min(25)) + 2;
                            std::thread::sleep(std::time::Duration::from_millis(wait_ms));
                        }
                        PostMessageW(target, msg, vk, lparam);
                    }
                },
            }
        }
    }

    unsafe extern "system" fn mouse_hook(n_code: i32, w_param: usize, l_param: isize) -> isize {
        if n_code >= 0 {
            let msg = w_param as u32;
            if matches!(
                msg,
                WM_LBUTTONDOWN | WM_LBUTTONUP | WM_RBUTTONDOWN | WM_RBUTTONUP | WM_MOUSEWHEEL
            ) {
                if let Some(cfg) = current_config() {
                    if cfg.sync_mouse && !cfg.stop_flag.load(Ordering::Relaxed) {
                        if let Some(master_hwnd) = is_master_foreground(cfg.master_pid) {
                            // Map against the actual render child rect on master so tab/address bar height is excluded!
                            let master_render = find_render_child(master_hwnd);
                            let info = &*(l_param as *const MsLlHookStruct);
                            let mut pt = info.pt;
                            let mut mrect = Rect::default();
                            if ScreenToClient(master_render, &mut pt) != 0
                                && GetClientRect(master_render, &mut mrect) != 0
                            {
                                let mw = (mrect.right - mrect.left).max(1) as f64;
                                let mh = (mrect.bottom - mrect.top).max(1) as f64;
                                if pt.x >= 0 && pt.y >= 0 && (pt.x as f64) <= mw && (pt.y as f64) <= mh {
                                    let _ = cfg.sender.try_send(SyncEvent::Mouse {
                                        msg,
                                        rx: pt.x as f64 / mw,
                                        ry: pt.y as f64 / mh,
                                        wheel_data: info.mouse_data,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        CallNextHookEx(0, n_code, w_param, l_param)
    }

    unsafe extern "system" fn kbd_hook(n_code: i32, w_param: usize, l_param: isize) -> isize {
        if n_code >= 0 {
            let msg = w_param as u32;
            if matches!(msg, WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP) {
                if let Some(cfg) = current_config() {
                    if cfg.sync_keyboard && !cfg.stop_flag.load(Ordering::Relaxed) {
                        if is_master_foreground(cfg.master_pid).is_some() {
                            let info = &*(l_param as *const KbdLlHookStruct);
                            let vk = info.vk_code as usize;
                            let scan = info.scan_code as isize;
                            let is_up = matches!(msg, WM_KEYUP | WM_SYSKEYUP);
                            let lp = 1isize
                                | ((scan & 0xFF) << 16)
                                | if is_up { (1isize << 30) | (1isize << 31) } else { 0 };
                            let _ = cfg.sender.try_send(SyncEvent::Key {
                                msg,
                                vk,
                                lparam: lp,
                            });
                        }
                    }
                }
            }
        }
        CallNextHookEx(0, n_code, w_param, l_param)
    }

    pub fn run_hook_loop() {
        unsafe {
            let h_mouse = SetWindowsHookExW(WH_MOUSE_LL, mouse_hook, 0, 0);
            let h_kbd = SetWindowsHookExW(WH_KEYBOARD_LL, kbd_hook, 0, 0);
            let mut msg = Msg::default();
            while GetMessageW(&mut msg, 0, 0, 0) > 0 {
                let _ = ptr::null::<c_void>();
            }
            if h_mouse != 0 {
                UnhookWindowsHookEx(h_mouse);
            }
            if h_kbd != 0 {
                UnhookWindowsHookEx(h_kbd);
            }
        }
    }
}
