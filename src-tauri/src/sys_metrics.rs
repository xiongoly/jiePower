//! Zero-dependency native Win32 system telemetry, hardware machine ID, and window grid tiler.
//!
//! Replaces PowerShell + C# `Add-Type` spawns (eliminating AV/Defender false positives and
//! reducing window tiling latency from ~800ms to <10ms).

use serde::Serialize;
use std::collections::HashMap;

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WindowsOsInfo {
    pub os_name: String,
    pub display_version: String,
    pub build: u32,
    pub label: String,
    pub supported: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemMetrics {
    pub total_memory_mb: u64,
    pub used_memory_mb: u64,
    pub free_memory_mb: u64,
    pub memory_percent: u32,
    pub process_memory_mb: HashMap<String, u64>,
    pub os_info: WindowsOsInfo,
}

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_VM_READ: u32 = 0x0010;
    const STILL_ACTIVE: u32 = 259;
    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const SPI_GETWORKAREA: u32 = 0x0030;
    const SW_RESTORE: i32 = 9;
    const HKEY_CURRENT_USER: isize = -2147483647; // 0x80000001
    const HKEY_LOCAL_MACHINE: isize = -2147483646; // 0x80000002
    const RRF_RT_REG_SZ: u32 = 0x00000002;
    const RRF_RT_REG_DWORD: u32 = 0x00000010;
    const RRF_SUBKEY_WOW6464KEY: u32 = 0x00010000;

    #[repr(C)]
    struct ProcessEntry32W {
        dw_size: u32,
        cnt_usage: u32,
        th32_process_id: u32,
        th32_default_heap_id: usize,
        th32_module_id: u32,
        cnt_threads: u32,
        th32_parent_process_id: u32,
        pc_pri_class_base: i32,
        dw_flags: u32,
        sz_exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
        fn GetExitCodeProcess(hProcess: isize, lpExitCode: *mut u32) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
        fn K32GetProcessMemoryInfo(
            Process: isize,
            ppsmemCounters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lpEnumFunc: unsafe extern "system" fn(isize, isize) -> i32,
            lParam: isize,
        ) -> i32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: isize, lpdwProcessId: *mut u32) -> u32;
        fn GetWindowTextLengthW(hwnd: isize) -> i32;
        fn ShowWindow(hwnd: isize, nCmdShow: i32) -> i32;
        fn MoveWindow(
            hwnd: isize,
            X: i32,
            Y: i32,
            nWidth: i32,
            nHeight: i32,
            bRepaint: i32,
        ) -> i32;
        fn SystemParametersInfoW(
            uiAction: u32,
            uiParam: u32,
            pvParam: *mut c_void,
            fWinIni: u32,
        ) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegGetValueW(
            hkey: isize,
            lpSubKey: *const u16,
            lpValue: *const u16,
            dwFlags: u32,
            pdwType: *mut u32,
            pvData: *mut c_void,
            pcbData: *mut u32,
        ) -> i32;
    }

    fn working_set_bytes(pid: u32) -> u64 {
        if pid == 0 {
            return 0;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, 0, pid);
            if h == 0 {
                return 0;
            }
            let mut counters = ProcessMemoryCounters {
                cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
                page_fault_count: 0,
                peak_working_set_size: 0,
                working_set_size: 0,
                quota_peak_paged_pool_usage: 0,
                quota_paged_pool_usage: 0,
                quota_peak_non_paged_pool_usage: 0,
                quota_non_paged_pool_usage: 0,
                pagefile_usage: 0,
                peak_pagefile_usage: 0,
            };
            let bytes = if K32GetProcessMemoryInfo(h, &mut counters, counters.cb) != 0 {
                counters.working_set_size as u64
            } else {
                0
            };
            CloseHandle(h);
            bytes
        }
    }

    fn process_children_map() -> HashMap<u32, Vec<u32>> {
        let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return map;
        }
        let mut entry = ProcessEntry32W {
            dw_size: std::mem::size_of::<ProcessEntry32W>() as u32,
            cnt_usage: 0,
            th32_process_id: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 0,
            th32_parent_process_id: 0,
            pc_pri_class_base: 0,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        };
        let mut ok = unsafe { Process32FirstW(snap, &mut entry) };
        while ok != 0 {
            if entry.th32_process_id != 0 && entry.th32_parent_process_id != 0 && entry.th32_process_id != entry.th32_parent_process_id {
                map.entry(entry.th32_parent_process_id).or_default().push(entry.th32_process_id);
            }
            ok = unsafe { Process32NextW(snap, &mut entry) };
        }
        unsafe { CloseHandle(snap); }
        map
    }

    pub fn collect_metrics(pids: &[u32]) -> SystemMetrics {
        let mut status = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        let (total_mb, free_mb, mem_pct) = unsafe {
            if GlobalMemoryStatusEx(&mut status) != 0 {
                let t = status.ull_total_phys / (1024 * 1024);
                let f = status.ull_avail_phys / (1024 * 1024);
                (t, f, status.dw_memory_load)
            } else {
                (0, 0, 0)
            }
        };
        let used_mb = total_mb.saturating_sub(free_mb);
        let mut proc_mem = HashMap::new();
        if !pids.is_empty() {
            // Sum full browser process tree (root + renderer + GPU + network children) for real RAM visibility!
            let children_map = process_children_map();
            for &root_pid in pids {
                if root_pid == 0 {
                    continue;
                }
                let mut visited = std::collections::HashSet::new();
                let mut queue = std::collections::VecDeque::new();
                visited.insert(root_pid);
                queue.push_back(root_pid);
                let mut total_bytes: u64 = 0;
                while let Some(curr) = queue.pop_front() {
                    total_bytes = total_bytes.saturating_add(working_set_bytes(curr));
                    if let Some(kids) = children_map.get(&curr) {
                        for &kid in kids {
                            if visited.insert(kid) {
                                queue.push_back(kid);
                            }
                        }
                    }
                }
                if total_bytes > 0 {
                    proc_mem.insert(root_pid.to_string(), total_bytes / (1024 * 1024));
                }
            }
        }
        SystemMetrics {
            total_memory_mb: total_mb,
            used_memory_mb: used_mb,
            free_memory_mb: free_mb,
            memory_percent: mem_pct,
            process_memory_mb: proc_mem,
            os_info: detect_os_info(),
        }
    }

    pub fn is_process_alive(pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut exit_code) != 0 && exit_code == STILL_ACTIVE;
            CloseHandle(h);
            ok
        }
    }

    fn read_reg_sz(hkey: isize, subkey_str: &str, value_str: &str, wow64_64: bool) -> Option<String> {
        let mut subkey: Vec<u16> = subkey_str.encode_utf16().collect();
        subkey.push(0);
        let mut val_name: Vec<u16> = value_str.encode_utf16().collect();
        val_name.push(0);
        let mut buf = [0u16; 256];
        let mut bytes: u32 = (buf.len() * 2) as u32;
        let flags = if wow64_64 {
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY
        } else {
            RRF_RT_REG_SZ
        };
        let rc = unsafe {
            RegGetValueW(
                hkey,
                subkey.as_ptr(),
                val_name.as_ptr(),
                flags,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
            )
        };
        if rc != 0 || bytes < 2 {
            return None;
        }
        let len = ((bytes as usize) / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..len])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    }

    fn read_reg_dword(hkey: isize, subkey_str: &str, value_str: &str) -> Option<u32> {
        let mut subkey: Vec<u16> = subkey_str.encode_utf16().collect();
        subkey.push(0);
        let mut val_name: Vec<u16> = value_str.encode_utf16().collect();
        val_name.push(0);
        let mut out: u32 = 0;
        let mut bytes: u32 = std::mem::size_of::<u32>() as u32;
        let rc = unsafe {
            RegGetValueW(
                hkey,
                subkey.as_ptr(),
                val_name.as_ptr(),
                RRF_RT_REG_DWORD,
                ptr::null_mut(),
                (&mut out as *mut u32) as *mut c_void,
                &mut bytes,
            )
        };
        if rc == 0 { Some(out) } else { None }
    }

    pub fn detect_os_info() -> WindowsOsInfo {
        let sub = "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
        let build = read_reg_sz(HKEY_LOCAL_MACHINE, sub, "CurrentBuildNumber", true)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        // DisplayVersion exists on Win10 20H2+ & Win11; fall back to ReleaseId on older Win10 (1809/1903/1909/2004).
        let display_version = read_reg_sz(HKEY_LOCAL_MACHINE, sub, "DisplayVersion", true)
            .or_else(|| read_reg_sz(HKEY_LOCAL_MACHINE, sub, "ReleaseId", true))
            .unwrap_or_default();
        let os_name = if build >= 22000 {
            "Windows 11".to_string()
        } else if build >= 10240 {
            "Windows 10".to_string()
        } else {
            "Windows".to_string()
        };
        let label = if !display_version.is_empty() && build > 0 {
            format!("{os_name} {display_version} (Build {build})")
        } else if build > 0 {
            format!("{os_name} (Build {build})")
        } else {
            os_name.clone()
        };
        WindowsOsInfo {
            os_name,
            display_version,
            build,
            label,
            supported: build >= 10240 || build == 0,
        }
    }

    pub fn read_system_proxy_server() -> Option<String> {
        let sub = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
        // Respect ProxyEnable == 1 so disabled/stale Win10/Win11 registry values never cause false hits!
        if read_reg_dword(HKEY_CURRENT_USER, sub, "ProxyEnable") != Some(1) {
            return None;
        }
        read_reg_sz(HKEY_CURRENT_USER, sub, "ProxyServer", false)
    }

    struct EnumState {
        targets: Vec<u32>,
        found: Vec<(u32, isize)>,
    }

    unsafe extern "system" fn enum_cb(hwnd: isize, lparam: isize) -> i32 {
        let state = &mut *(lparam as *mut EnumState);
        if IsWindowVisible(hwnd) == 0 || GetWindowTextLengthW(hwnd) <= 0 {
            return 1;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if state.targets.contains(&pid) && !state.found.iter().any(|(p, _)| *p == pid) {
            state.found.push((pid, hwnd));
        }
        1
    }

    pub fn arrange_windows_grid(pids: &[u32], cols: Option<u32>) -> Result<usize, String> {
        if pids.is_empty() {
            return Ok(0);
        }
        let mut state = EnumState {
            targets: pids.to_vec(),
            found: Vec::new(),
        };
        unsafe {
            EnumWindows(enum_cb, (&mut state as *mut EnumState) as isize);
        }
        // Preserve caller PID ordering for predictable left-to-right grid placement
        let mut ordered: Vec<isize> = Vec::new();
        for &pid in pids {
            if let Some((_, hwnd)) = state.found.iter().find(|(p, _)| *p == pid) {
                ordered.push(*hwnd);
            }
        }
        if ordered.is_empty() {
            return Ok(0);
        }
        let mut work = Rect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        unsafe {
            SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                (&mut work as *mut Rect) as *mut c_void,
                0,
            );
        }
        let n = ordered.len();
        let grid_cols = cols
            .filter(|&c| c > 0)
            .map(|c| c as usize)
            .unwrap_or_else(|| (n as f64).sqrt().ceil() as usize)
            .max(1);
        let grid_rows = n.div_ceil(grid_cols).max(1);
        let area_w = (work.right - work.left).max(640);
        let area_h = (work.bottom - work.top).max(480);
        let cell_w = area_w / (grid_cols as i32);
        let cell_h = area_h / (grid_rows as i32);

        for (idx, hwnd) in ordered.iter().enumerate() {
            let r = (idx / grid_cols) as i32;
            let c = (idx % grid_cols) as i32;
            let x = work.left + c * cell_w;
            let y = work.top + r * cell_h;
            unsafe {
                ShowWindow(*hwnd, SW_RESTORE);
                MoveWindow(*hwnd, x, y, cell_w, cell_h, 1);
            }
        }
        Ok(ordered.len())
    }

    pub fn hardware_machine_guid() -> Option<String> {
        let subkey: Vec<u16> = "SOFTWARE\\Microsoft\\Cryptography\0".encode_utf16().collect();
        let val_name: Vec<u16> = "MachineGuid\0".encode_utf16().collect();
        let mut buf = [0u16; 128];
        let mut bytes: u32 = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                subkey.as_ptr(),
                val_name.as_ptr(),
                RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
                ptr::null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
            )
        };
        if rc != 0 || bytes < 2 {
            return None;
        }
        let len = ((bytes as usize) / 2).min(buf.len());
        let s = String::from_utf16_lossy(&buf[..len])
            .trim_end_matches('\0')
            .trim()
            .to_string();
        if s.is_empty() {
            None
        } else {
            Some(s)
        }
    }
}

pub fn detect_windows_os_info() -> WindowsOsInfo {
    #[cfg(target_os = "windows")]
    {
        win::detect_os_info()
    }
    #[cfg(not(target_os = "windows"))]
    {
        WindowsOsInfo {
            os_name: std::env::consts::OS.to_string(),
            display_version: String::new(),
            build: 0,
            label: std::env::consts::OS.to_string(),
            supported: true,
        }
    }
}

pub fn is_process_alive(pid: u32) -> bool {
    #[cfg(target_os = "windows")]
    {
        win::is_process_alive(pid)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pid;
        false
    }
}

pub fn read_windows_system_proxy() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        win::read_system_proxy_server()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

pub fn collect_system_metrics(pids: &[u32]) -> SystemMetrics {
    #[cfg(target_os = "windows")]
    {
        win::collect_metrics(pids)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = pids;
        SystemMetrics {
            total_memory_mb: 0,
            used_memory_mb: 0,
            free_memory_mb: 0,
            memory_percent: 0,
            process_memory_mb: HashMap::new(),
            os_info: detect_windows_os_info(),
        }
    }
}

pub fn arrange_windows_native(pids: &[u32], cols: Option<u32>) -> Result<usize, String> {
    #[cfg(target_os = "windows")]
    {
        win::arrange_windows_grid(pids, cols)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (pids, cols);
        Err("Window tiling is only supported on Windows".into())
    }
}

pub fn hardware_device_id() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let guid = win::hardware_machine_guid()?;
        let hash = crate::vault_crypto::sha256_hex(format!("jiepower-hw-v1:{guid}").as_bytes());
        Some(format!("hw-{}", &hash[..24]))
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_real_windows_memory_metrics() {
        let m = collect_system_metrics(&[std::process::id()]);
        #[cfg(target_os = "windows")]
        {
            assert!(m.total_memory_mb > 512);
            assert!(m.memory_percent <= 100);
            assert!(m.os_info.supported);
            assert!(m.os_info.build >= 10240, "expected Win10/11 build >= 10240, got {}", m.os_info.build);
            assert!(m.os_info.os_name == "Windows 10" || m.os_info.os_name == "Windows 11");
            assert!(is_process_alive(std::process::id()));
            assert!(!is_process_alive(0));
        }
    }

    #[test]
    fn derives_stable_hardware_device_id() {
        #[cfg(target_os = "windows")]
        {
            let a = hardware_device_id();
            let b = hardware_device_id();
            assert!(a.is_some());
            assert_eq!(a, b);
            assert!(a.unwrap().starts_with("hw-"));
        }
    }
}
