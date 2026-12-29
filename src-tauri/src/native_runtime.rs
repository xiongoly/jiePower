//! OS process identity verification, including Chromium's Windows PID handoff.
use super::*;
use std::time::{Duration as StdDuration, Instant};

#[derive(Clone, serde::Deserialize)]
pub(crate) struct ProcessIdentity {
    pub pid: u32,
    pub executable: String,
    pub created: String,
    command: String,
}

fn normalized_path(value: &str) -> String {
    value
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

// Windows command-line quoting used by Chromium: a quote can enclose either
// the whole argument or only the value following '='. No shell interpretation.
fn arguments(command: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut value = String::new();
    let mut quoted = false;
    for ch in command.chars() {
        if ch == '"' {
            quoted = !quoted;
        } else if ch.is_whitespace() && !quoted {
            if !value.is_empty() {
                result.push(std::mem::take(&mut value));
            }
        } else {
            value.push(ch);
        }
    }
    if !value.is_empty() {
        result.push(value);
    }
    result
}

fn matches_profile(process: &ProcessIdentity, profile: &Path, executable: &str) -> bool {
    if normalized_path(&process.executable) != normalized_path(executable) {
        return false;
    }
    let args = arguments(&process.command);
    if args.iter().any(|arg| arg.starts_with("--type=") || arg.eq_ignore_ascii_case("-contentproc")) {
        return false;
    }
    let target = normalized_path(&profile.to_string_lossy());
    // Chromium: --user-data-dir=<path>
    if args.iter().any(|arg| {
        arg.strip_prefix("--user-data-dir=")
            .is_some_and(|p| normalized_path(p) == target)
    }) {
        return true;
    }
    // Firefox / Camoufox: -profile <path>
    args.windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("-profile") && normalized_path(&w[1]) == target)
}

#[cfg(target_os = "windows")]
mod win32_snapshot {
    use super::ProcessIdentity;
    use std::ffi::c_void;
    use std::mem::size_of;

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const INVALID_HANDLE_VALUE: isize = -1;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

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

    #[repr(C)]
    #[derive(Copy, Clone, Default)]
    struct FileTime {
        dw_low_date_time: u32,
        dw_high_date_time: u32,
    }

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
        fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
        fn OpenProcess(dw_desired_access: u32, b_inherit_handle: i32, dw_process_id: u32) -> isize;
        fn CloseHandle(h_object: isize) -> i32;
        fn QueryFullProcessImageNameW(
            h_process: isize,
            dw_flags: u32,
            lp_exe_name: *mut u16,
            lpdw_size: *mut u32,
        ) -> i32;
        fn GetProcessTimes(
            h_process: isize,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process_handle: isize,
            process_information_class: u32,
            process_information: *mut c_void,
            process_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    fn query_command_line(handle: isize) -> Option<String> {
        // 8-byte aligned backing storage for UNICODE_STRING + UTF-16 payload.
        let mut buf = vec![0u64; 512];
        let mut ret_len = 0u32;
        let mut status = unsafe {
            NtQueryInformationProcess(
                handle,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * size_of::<u64>()) as u32,
                &mut ret_len,
            )
        };
        // STATUS_INFO_LENGTH_MISMATCH (0xC0000004) or STATUS_BUFFER_TOO_SMALL (0xC0000023)
        let cap_bytes = (buf.len() * size_of::<u64>()) as u32;
        if status < 0 && ret_len > cap_bytes && ret_len <= 131_072 {
            let words = ((ret_len as usize) + size_of::<u64>() - 1) / size_of::<u64>();
            buf.resize(words, 0);
            status = unsafe {
                NtQueryInformationProcess(
                    handle,
                    PROCESS_COMMAND_LINE_INFORMATION,
                    buf.as_mut_ptr() as *mut c_void,
                    (buf.len() * size_of::<u64>()) as u32,
                    &mut ret_len,
                )
            };
        }
        let byte_len = buf.len() * size_of::<u64>();
        if status < 0 || byte_len < size_of::<UnicodeString>() {
            return None;
        }
        let us = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const UnicodeString) };
        if us.length == 0 || us.buffer.is_null() {
            return Some(String::new());
        }
        let buf_start = buf.as_ptr() as usize;
        let buf_end = buf_start.saturating_add(byte_len);
        let str_start = us.buffer as usize;
        let str_bytes = (us.length as usize) & !1usize;
        let str_end = str_start.checked_add(str_bytes)?;
        if str_start < buf_start || str_end > buf_end || (str_start % 2) != 0 {
            return None;
        }
        let len_u16 = str_bytes / 2;
        let slice = unsafe { std::slice::from_raw_parts(us.buffer, len_u16) };
        Some(String::from_utf16_lossy(slice))
    }

    pub fn enumerate_browser_processes() -> Result<Vec<ProcessIdentity>, String> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE || snap == 0 {
            return Err("NATIVE_RUNTIME_QUERY_FAILED".into());
        }
        let mut results = Vec::new();
        let mut entry = ProcessEntry32W {
            dw_size: size_of::<ProcessEntry32W>() as u32,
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
            let pid = entry.th32_process_id;
            if pid > 4 {
                let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if handle != 0 {
                    if let Some(command) = query_command_line(handle) {
                        // Quickly filter to browser profile processes (supports ANY custom kernel exe name!)
                        if command.contains("--user-data-dir=") || command.contains("-profile") {
                            let mut exe_buf = [0u16; 1024];
                            let mut exe_len = exe_buf.len() as u32;
                            let exe_ok = unsafe {
                                QueryFullProcessImageNameW(handle, 0, exe_buf.as_mut_ptr(), &mut exe_len)
                            };
                            let mut ct = FileTime::default();
                            let mut et = FileTime::default();
                            let mut kt = FileTime::default();
                            let mut ut = FileTime::default();
                            let t_ok = unsafe { GetProcessTimes(handle, &mut ct, &mut et, &mut kt, &mut ut) };
                            if exe_ok != 0 && t_ok != 0 {
                                let executable = String::from_utf16_lossy(&exe_buf[..exe_len as usize]);
                                let ticks = ((ct.dw_high_date_time as u64) << 32) | (ct.dw_low_date_time as u64);
                                results.push(ProcessIdentity {
                                    pid,
                                    executable,
                                    created: format!("ft:{ticks}"),
                                    command,
                                });
                            }
                        }
                    }
                    unsafe {
                        CloseHandle(handle);
                    }
                }
            }
            ok = unsafe { Process32NextW(snap, &mut entry) };
        }
        unsafe {
            CloseHandle(snap);
        }
        Ok(results)
    }
}

fn snapshot() -> Result<Vec<ProcessIdentity>, String> {
    #[cfg(target_os = "windows")]
    {
        win32_snapshot::enumerate_browser_processes()
    }
    #[cfg(not(target_os = "windows"))]
    Err("NATIVE_RUNTIME_PLATFORM_UNSUPPORTED".into())
}

pub(crate) fn root_for_profile(
    profile: &Path,
    executable: &str,
) -> Result<Option<ProcessIdentity>, String> {
    let matches: Vec<_> = snapshot()?
        .into_iter()
        .filter(|p| matches_profile(p, profile, executable))
        .collect();
    if matches.len() > 1 {
        return Err("NATIVE_RUNTIME_AMBIGUOUS".into());
    }
    Ok(matches.into_iter().next())
}

pub(crate) fn wait_for_root(profile: &Path, executable: &str) -> Result<ProcessIdentity, String> {
    let deadline = Instant::now() + StdDuration::from_secs(12);
    let lower_exe = executable.to_ascii_lowercase();
    let needs_handoff_settle = lower_exe.contains("camoufox") || lower_exe.contains("firefox");
    let mut previous = None;
    loop {
        match root_for_profile(profile, executable) {
            Ok(Some(root)) => {
                if !needs_handoff_settle {
                    return Ok(root);
                }
                if previous.as_ref() == Some(&(root.pid, root.created.clone())) {
                    return Ok(root);
                }
                previous = Some((root.pid, root.created));
            }
            Ok(None) => {
                previous = None;
            }
            // During Windows launcher->browser PID handoff (e.g. Firefox/Camoufox),
            // both launcher and browser briefly share `-profile <path>`. Wait for handoff to settle.
            Err(err) if err == "NATIVE_RUNTIME_AMBIGUOUS" => {
                previous = None;
            }
            Err(err) => return Err(err),
        }
        if Instant::now() >= deadline {
            return Err("NATIVE_RUNTIME_START_UNCONFIRMED".into());
        }
        std::thread::sleep(StdDuration::from_millis(50));
    }
}

#[derive(Clone, Debug)]
pub(crate) struct DevToolsInfo {
    pub http: String,
    pub ws: String,
}

pub(crate) fn wait_for_devtools_info(profile: &Path) -> Result<DevToolsInfo, String> {
    let marker = profile.join("DevToolsActivePort");
    let deadline = Instant::now() + StdDuration::from_secs(12);
    loop {
        if let Ok(raw) = std::fs::read_to_string(&marker) {
            let mut lines = raw.lines();
            let port_opt = lines.next().and_then(|value| value.trim().parse::<u16>().ok());
            let ws_path = lines.next().map(|s| s.trim().to_string()).unwrap_or_default();
            if let Some(port) = port_opt {
                if (1..=65535).contains(&port) {
                    let ws = if ws_path.starts_with('/') {
                        format!("ws://127.0.0.1:{port}{ws_path}")
                    } else {
                        format!("ws://127.0.0.1:{port}/devtools/browser")
                    };
                    return Ok(DevToolsInfo {
                        http: format!("127.0.0.1:{port}"),
                        ws,
                    });
                }
            }
        }
        if Instant::now() >= deadline {
            return Err("NATIVE_CDP_ENDPOINT_UNCONFIRMED".into());
        }
        std::thread::sleep(StdDuration::from_millis(100));
    }
}

fn same_process(record: &RuntimeRecord, process: &ProcessIdentity) -> bool {
    process.pid == record.pid
        && process.created == record.process_created
        && matches_profile(process, &record.profile_path, &record.executable)
}

pub(crate) fn verified_records(state: &RuntimeState) -> Result<Vec<RuntimeRecord>, String> {
    let known_before: std::collections::HashSet<String> = {
        let map = state.0.lock().map_err(|_| "RUNTIME_LOCK_POISONED")?;
        map.keys().cloned().collect()
    };
    if known_before.is_empty() {
        return Ok(Vec::new());
    }
    // Run process snapshot outside the RuntimeState lock for better concurrency.
    let processes = snapshot()?;
    let mut dead_ids = Vec::new();
    let active = {
        let mut map = state.0.lock().map_err(|_| "RUNTIME_LOCK_POISONED")?;
        map.retain(|id, r| {
            // Skip eviction for environments inserted concurrently after snapshot() began.
            if !known_before.contains(id) {
                return true;
            }
            if processes.iter().any(|p| same_process(r, p)) {
                return true;
            }
            // Handle post-launch PID handoff (e.g. Firefox/Camoufox Windows launcher process)
            // by re-anchoring to the unique root process matching the exact profile & executable.
            let mut profile_matches = processes
                .iter()
                .filter(|p| matches_profile(p, &r.profile_path, &r.executable));
            if let Some(handed_off) = profile_matches.next() {
                if profile_matches.next().is_none() {
                    r.pid = handed_off.pid;
                    r.process_created = handed_off.created.clone();
                    return true;
                }
            }
            dead_ids.push(id.clone());
            false
        });
        map.values().cloned().collect()
    };
    // Reclaim local proxy bridge ports & CDP keepers for windows closed manually by the user.
    for dead_id in dead_ids {
        crate::proxy_bridge::stop_bridge(&dead_id);
        crate::cdp_stealth::stop_stealth_keeper(&dead_id);
    }
    Ok(active)
}

pub(crate) fn close(id: &str, state: &RuntimeState) -> Result<Option<RuntimeRecord>, String> {
    let record = state
        .0
        .lock()
        .map_err(|_| "RUNTIME_LOCK_POISONED")?
        .get(id)
        .cloned();
    let Some(record) = record else {
        return Ok(None);
    };
    let mut record = record;
    let processes = snapshot()?;
    if !processes.iter().any(|p| same_process(&record, p)) {
        let mut profile_matches = processes
            .iter()
            .filter(|p| matches_profile(p, &record.profile_path, &record.executable));
        if let Some(handed_off) = profile_matches.next() {
            if profile_matches.next().is_none() {
                record.pid = handed_off.pid;
                record.process_created = handed_off.created.clone();
            }
        }
    }
    if processes.iter().any(|p| same_process(&record, p)) {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            // Stage 1: Request a graceful close (WM_CLOSE via `taskkill /PID <pid>` without `/F`)
            // so Chromium/Firefox flushes open tabs, session files, cookies, and `exit_type: Normal`.
            let _ = Command::new(crate::win_system32_exe("taskkill.exe"))
                .args(["/PID", &record.pid.to_string()])
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();

            let graceful_deadline = Instant::now() + StdDuration::from_millis(3500);
            while snapshot()?.iter().any(|p| same_process(&record, p)) {
                if Instant::now() >= graceful_deadline {
                    break;
                }
                std::thread::sleep(StdDuration::from_millis(100));
            }

            // Stage 2: Force-terminate only if the browser ignored WM_CLOSE (e.g. hung page or beforeunload dialog).
            if snapshot()?.iter().any(|p| same_process(&record, p)) {
                // A root is targeted only after PID, creation time, executable and
                // exact profile path agree. Never target another profile's PID.
                let status = Command::new(crate::win_system32_exe("taskkill.exe"))
                    .args(["/PID", &record.pid.to_string(), "/T", "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .map_err(|_| "NATIVE_RUNTIME_CLOSE_FAILED")?;
                if !status.success() && snapshot()?.iter().any(|p| same_process(&record, p)) {
                    return Err("NATIVE_RUNTIME_CLOSE_FAILED".into());
                }
            }
        }
        let deadline = Instant::now() + StdDuration::from_secs(5);
        while snapshot()?.iter().any(|p| same_process(&record, p)) {
            if Instant::now() >= deadline {
                return Err("NATIVE_RUNTIME_CLOSE_UNCONFIRMED".into());
            }
            std::thread::sleep(StdDuration::from_millis(100));
        }
    }
    state
        .0
        .lock()
        .map_err(|_| "RUNTIME_LOCK_POISONED")?
        .remove(id);
    Ok(Some(RuntimeRecord {
        running: false,
        ..record
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quoted_profile_is_exact_and_children_are_excluded() {
        let path = Path::new(r"C:\Data Folder\profiles\abc");
        let mut p = ProcessIdentity {
            pid: 42,
            executable: r"C:\Chrome\chrome.exe".into(),
            created: "time".into(),
            command: String::new(),
        };
        for cmd in [
            r#"chrome.exe --user-data-dir="C:\Data Folder\profiles\abc" --new-window"#,
            r#"chrome.exe "--user-data-dir=C:\Data Folder\profiles\abc""#,
        ] {
            p.command = cmd.into();
            assert!(matches_profile(&p, path, &p.executable));
        }
        p.command.push_str(" --type=renderer");
        assert!(!matches_profile(&p, path, &p.executable));
        p.command = r#"chrome.exe --user-data-dir="C:\Data Folder\profiles\abcd""#.into();
        assert!(!matches_profile(&p, path, &p.executable));
    }
    #[test]
    fn reused_pid_does_not_match() {
        let r = RuntimeRecord {
            environment_id: "abc".into(),
            pid: 42,
            executable: "chrome.exe".into(),
            extension_paths: vec![],
            control_channel: "none".into(),
            cdp_endpoint: None,
            ws_endpoint: None,
            started_at: "t".into(),
            running: true,
            profile_path: PathBuf::from("profile"),
            process_created: "old".into(),
        };
        let p = ProcessIdentity {
            pid: 42,
            executable: "chrome.exe".into(),
            created: "new".into(),
            command: "chrome.exe --user-data-dir=profile".into(),
        };
        assert!(!same_process(&r, &p));
    }
}
