//! Cross-platform OS primitives for `sshboss-xtask` CI and smoke harnesses.
//!
//! Keeping POSIX (`libc`, `MetadataExt`) and Win32 (`windows-sys`, Toolhelp,
//! `iphlpapi`, DACL/SDDL, `user32`, and UI Automation COM) calls inside
//! `sshboss-platform` preserves `check-crate-boundaries` so `sshboss-xtask`
//! remains free of OS `#[cfg(...)]` gates and direct OS crate imports.

use std::path::Path;

/// Parsed summary of a Windows file or directory DACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsDaclReport {
    pub protected: bool,
    pub ace_count: u16,
    pub first_is_inherited: bool,
    pub first_is_allow: bool,
    pub first_principal_sid: String,
    pub first_has_full_control: bool,
    pub sddl: String,
}

/// One listening TCP endpoint owned by a Windows process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsTcpListener {
    pub local_address: String,
    pub local_port: u16,
    pub owning_pid: u32,
}

/// Returns the low 9 POSIX permission bits (`mode & 0o777`) of `path` without
/// following symlinks (`symlink_metadata`).
pub fn file_unix_mode(path: &Path) -> Result<u32, String> {
    imp::file_unix_mode(path)
}

/// Returns `(file_owner_uid, current_effective_uid)` on Unix hosts.
pub fn file_owner_uid_and_current_euid(path: &Path) -> Result<(u32, u32), String> {
    imp::file_owner_uid_and_current_euid(path)
}

/// Sends a POSIX signal (`"0"`, `"TERM"`, `"KILL"`, `"STOP"`, `"CONT"`) to
/// `pid`. Returns `Ok(true)` when delivered (or alive for `"0"`), `Ok(false)`
/// when no such process exists (`ESRCH`), and `Err` on permission or platform
/// refusal.
pub fn send_unix_signal(pid: u32, signal_name: &str) -> Result<bool, String> {
    imp::send_unix_signal(pid, signal_name)
}

/// Reads the DACL and SDDL string of `path` on Windows.
pub fn windows_file_dacl_report(path: &Path) -> Result<WindowsDaclReport, String> {
    win_imp::windows_file_dacl_report(path)
}

/// Writes a test `.instance-ipc` file on Windows, either inheriting its
/// parent's DACL (`inherited == true`) or carrying the protected owner-only
/// `D:P(A;;FA;;;OW)` DACL (`inherited == false`).
pub fn write_windows_owner_only_test_record(
    path: &Path,
    text: &[u8],
    inherited: bool,
) -> Result<(), String> {
    win_imp::write_windows_owner_only_test_record(path, text, inherited)
}

/// Walks the Windows process tree rooted at `root_pid` (inclusive) through
/// parent-process links.
pub fn windows_process_tree(root_pid: u32) -> Result<Vec<u32>, String> {
    win_imp::windows_process_tree(root_pid)
}

/// Force-terminates `root_pid` and all of its descendants on Windows.
pub fn windows_terminate_process_tree(root_pid: u32) {
    win_imp::windows_terminate_process_tree(root_pid);
}

/// Lists all TCPv4 and TCPv6 `LISTEN` sockets owned by `pid` on Windows.
pub fn windows_tcp_listeners_for_pid(pid: u32) -> Result<Vec<WindowsTcpListener>, String> {
    win_imp::windows_tcp_listeners_for_pid(pid)
}

/// Finds a visible top-level window owned by `pid` whose title starts with
/// `title_prefix`.
pub fn windows_find_main_window(pid: u32, title_prefix: &str) -> Option<isize> {
    win_imp::windows_find_main_window(pid, title_prefix)
}

/// Restores and brings `hwnd` to the foreground on Windows.
pub fn windows_activate_window(hwnd: isize) {
    win_imp::windows_activate_window(hwnd);
}

/// Posts `WM_CLOSE` to `hwnd` on Windows (`Process.CloseMainWindow` equivalent).
pub fn windows_close_main_window(hwnd: isize) {
    win_imp::windows_close_main_window(hwnd);
}

/// Probes whether the current Windows runner can create a directory symbolic
/// link `link -> target`, returning the resolved `read_link` target on success.
pub fn windows_probe_directory_symlink(
    target: &Path,
    link: &Path,
) -> Result<std::path::PathBuf, String> {
    win_imp::windows_probe_directory_symlink(target, link)
}

/// Summarizes up to `limit` visible UI Automation descendants under `hwnd` as
/// `"<ControlType> '<Name>'"` entries for timeout diagnostics.
pub fn windows_uia_visible_controls(hwnd: isize, limit: usize) -> Result<Vec<String>, String> {
    win_imp::windows_uia_visible_controls(hwnd, limit)
}

/// Returns whether a visible UI Automation descendant with exact `name` (and
/// optional `kind` such as `"Button"` or `"Edit"`, or `""` for any control
/// type) exists under `hwnd`.
pub fn windows_uia_has_control(hwnd: isize, name: &str, kind: &str) -> Result<bool, String> {
    win_imp::windows_uia_has_control(hwnd, name, kind)
}

/// Returns whether any visible UI Automation descendant under `hwnd` has a
/// `Name` containing `substring`.
pub fn windows_uia_has_name_containing(hwnd: isize, substring: &str) -> Result<bool, String> {
    win_imp::windows_uia_has_name_containing(hwnd, substring)
}

/// Invokes, toggles, or left-clicks the visible UI Automation control matching
/// `name` and optional `kind` under `hwnd`.
pub fn windows_uia_click_control(hwnd: isize, name: &str, kind: &str) -> Result<(), String> {
    win_imp::windows_uia_click_control(hwnd, name, kind)
}

/// Selects the fourth option in each backup category action combo box. This
/// traverses off-screen controls too; focusing each one scrolls it into view.
/// The caller must first wait for a successfully authenticated backup review.
pub fn windows_uia_replace_backup_categories(hwnd: isize) -> Result<usize, String> {
    win_imp::windows_uia_replace_backup_categories(hwnd)
}

/// Reads `ValuePattern.CurrentValue` of the visible `Edit` control named
/// `name` under `hwnd`, returning `Ok(None)` when the control does not expose
/// `ValuePattern`.
pub fn windows_uia_read_edit_value(hwnd: isize, name: &str) -> Result<Option<String>, String> {
    win_imp::windows_uia_read_edit_value(hwnd, name)
}

/// Focuses the visible `Edit` control named `name` under `hwnd`, selects its
/// contents (`Ctrl+A`), and types `value` via `SendInput` Unicode keystrokes.
pub fn windows_uia_click_edit_and_type(hwnd: isize, name: &str, value: &str) -> Result<(), String> {
    win_imp::windows_uia_click_edit_and_type(hwnd, name, value)
}

/// Sends an `Escape` key tap on Windows.
pub fn windows_send_escape() -> Result<(), String> {
    win_imp::windows_send_escape()
}

/// Finds the native Win32 `"Open"` file dialog, brings it to the foreground,
/// focuses its `"File name:"` box (`Alt+N`), enters `file_path`, and submits
/// with `Enter`.
pub fn windows_uia_select_open_dialog_file(
    main_hwnd: isize,
    file_path: &str,
) -> Result<(), String> {
    win_imp::windows_uia_select_open_dialog_file(main_hwnd, file_path)
}

/// Verifies on Windows that `exe` embeds PE icon resource `32512` with the
/// terminal-and-tunnel artwork (not a missing or legacy icon) and that `hwnd`
/// carries non-null `ICON_SMALL` and `ICON_BIG` window icons. Window creation
/// can become visible before `setup` applies its icons, so the live handles are
/// polled briefly rather than sampled once.
pub fn windows_verify_app_icon(exe: &Path, hwnd: isize) -> Result<(), String> {
    win_imp::windows_verify_app_icon(exe, hwnd)
}

#[cfg(unix)]
mod imp {
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    pub(super) fn file_unix_mode(path: &Path) -> Result<u32, String> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        Ok(meta.mode() & 0o777)
    }

    pub(super) fn file_owner_uid_and_current_euid(path: &Path) -> Result<(u32, u32), String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("stat {}: {e}", path.display()))?;
        // SAFETY: `geteuid` takes no arguments and always succeeds.
        let euid = unsafe { libc::geteuid() };
        Ok((meta.uid(), euid))
    }

    pub(super) fn send_unix_signal(pid: u32, signal_name: &str) -> Result<bool, String> {
        let sig = match signal_name {
            "0" => 0,
            "TERM" => libc::SIGTERM,
            "KILL" => libc::SIGKILL,
            "STOP" => libc::SIGSTOP,
            "CONT" => libc::SIGCONT,
            other => return Err(format!("unsupported signal name: {other}")),
        };
        let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
            return Err(format!("invalid pid {pid}"));
        };
        // SAFETY: `kill` sends `sig` (or checks existence when `0`) for `raw_pid`.
        let rc = unsafe { libc::kill(raw_pid, sig) };
        if rc == 0 {
            return Ok(true);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            Ok(false)
        } else {
            Err(format!("kill -{signal_name} {pid}: {err}"))
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::path::Path;

    pub(super) fn file_unix_mode(_path: &Path) -> Result<u32, String> {
        Err("POSIX file modes are only available on Unix".to_string())
    }

    pub(super) fn file_owner_uid_and_current_euid(_path: &Path) -> Result<(u32, u32), String> {
        Err("POSIX UIDs are only available on Unix".to_string())
    }

    pub(super) fn send_unix_signal(_pid: u32, _signal_name: &str) -> Result<bool, String> {
        Err("POSIX signals are only available on Unix".to_string())
    }
}

#[cfg(windows)]
mod win_imp {
    use std::collections::{BTreeSet, VecDeque};
    use std::ffi::c_void;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW,
        SetNamedSecurityInfoW,
    };
    use windows_sys::Win32::Security::{
        GetAce, GetSecurityDescriptorControl, GetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACL,
    };
    use windows_sys::Win32::System::Threading::OpenProcess;

    use super::{WindowsDaclReport, WindowsTcpListener};

    const SE_FILE_OBJECT: i32 = 1;
    const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
    const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
    const SDDL_REVISION_1: u32 = 1;
    const SE_DACL_PROTECTED: u16 = 0x1000;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
    const INHERITED_ACE: u8 = 0x10;
    const FILE_ALL_ACCESS: u32 = 0x001F_01FF;
    const OWNER_ONLY_FILE_DACL_SDDL: &str = "D:P(A;;FA;;;OW)";

    const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    const PROCESS_TERMINATE: u32 = 0x0001;
    const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_LISTENER: i32 = 3;
    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    const SW_RESTORE: i32 = 9;
    const WM_CLOSE: u32 = 0x0010;
    const MOUSEEVENTF_LEFTDOWN: u32 = 0x0002;
    const MOUSEEVENTF_LEFTUP: u32 = 0x0004;

    const INPUT_KEYBOARD: u32 = 1;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;
    const VK_RETURN: u16 = 0x0D;
    const VK_CONTROL: u16 = 0x11;
    const VK_MENU: u16 = 0x12;
    const VK_ESCAPE: u16 = 0x1B;

    const COINIT_MULTITHREADED: u32 = 0;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
    const CLSCTX_INPROC_SERVER: u32 = 1;

    const TREE_SCOPE_CHILDREN: i32 = 0x2;
    const TREE_SCOPE_DESCENDANTS: i32 = 0x4;
    const UIA_INVOKE_PATTERN_ID: i32 = 10000;
    const UIA_VALUE_PATTERN_ID: i32 = 10002;
    const UIA_TOGGLE_PATTERN_ID: i32 = 10015;

    // Exact vtable slot indices verified against Windows SDK `uiautomationclient.h`.
    const SLOT_RELEASE: usize = 2;
    const SLOT_UIA_GET_ROOT_ELEMENT: usize = 5;
    const SLOT_UIA_ELEMENT_FROM_HANDLE: usize = 6;
    const SLOT_UIA_CREATE_TRUE_CONDITION: usize = 21;
    const SLOT_ELEM_FIND_ALL: usize = 6;
    const SLOT_ELEM_GET_CURRENT_PATTERN_AS: usize = 14;
    const SLOT_ELEM_GET_CURRENT_CONTROL_TYPE: usize = 21;
    const SLOT_ELEM_GET_CURRENT_NAME: usize = 23;
    const SLOT_ELEM_GET_CURRENT_NATIVE_HWND: usize = 36;
    const SLOT_ELEM_GET_CURRENT_IS_OFFSCREEN: usize = 38;
    const SLOT_ELEM_GET_CURRENT_BOUNDING_RECT: usize = 43;
    const SLOT_ARRAY_GET_LENGTH: usize = 3;
    const SLOT_ARRAY_GET_ELEMENT: usize = 4;
    const SLOT_INVOKE_INVOKE: usize = 3;
    const SLOT_TOGGLE_TOGGLE: usize = 3;
    const SLOT_VALUE_GET_CURRENT_VALUE: usize = 4;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const CLSID_CUIAUTOMATION: Guid = Guid {
        data1: 0xff48_dba4,
        data2: 0x60ef,
        data3: 0x4201,
        data4: [0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e],
    };
    const IID_IUIAUTOMATION: Guid = Guid {
        data1: 0x30cb_e57d,
        data2: 0xd9d0,
        data3: 0x452a,
        data4: [0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee],
    };
    const IID_IUIAUTOMATION_INVOKE_PATTERN: Guid = Guid {
        data1: 0xfb37_7fbe,
        data2: 0x8ea6,
        data3: 0x46d5,
        data4: [0x9c, 0x73, 0x64, 0x99, 0x64, 0x2d, 0x30, 0x59],
    };
    const IID_IUIAUTOMATION_TOGGLE_PATTERN: Guid = Guid {
        data1: 0x94cf_8058,
        data2: 0x9b8d,
        data3: 0x4ab9,
        data4: [0x8b, 0xfd, 0x4c, 0xd0, 0xa3, 0x3c, 0x8c, 0x70],
    };
    const IID_IUIAUTOMATION_VALUE_PATTERN: Guid = Guid {
        data1: 0xa94c_d8b1,
        data2: 0x0844,
        data3: 0x4cd6,
        data4: [0x9d, 0x2d, 0x64, 0x05, 0x37, 0xab, 0x39, 0xe9],
    };

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Rect {
        left: i32,
        top: i32,
        right: i32,
        bottom: i32,
    }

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
    #[derive(Clone, Copy)]
    struct MibTcpRowOwnerPid {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibTcp6RowOwnerPid {
        uc_local_addr: [u8; 16],
        dw_local_scope_id: u32,
        dw_local_port: u32,
        uc_remote_addr: [u8; 16],
        dw_remote_scope_id: u32,
        dw_remote_port: u32,
        dw_state: u32,
        dw_owning_pid: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MouseInput {
        dx: i32,
        dy: i32,
        mouse_data: u32,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    union InputUnion {
        mi: MouseInput,
        ki: KeybdInput,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InputRecord {
        kind: u32,
        u: InputUnion,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
            security_descriptor: *const c_void,
            requested_string_sd_revision: u32,
            security_information: u32,
            string_security_descriptor: *mut *mut u16,
            string_security_descriptor_len: *mut u32,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> HANDLE;
        fn Process32FirstW(h_snapshot: HANDLE, lppe: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(h_snapshot: HANDLE, lppe: *mut ProcessEntry32W) -> i32;
        fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> i32;
        fn GetCurrentThreadId() -> u32;
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedTcpTable(
            p_tcp_table: *mut u8,
            pdw_size: *mut u32,
            b_order: i32,
            ul_af: u32,
            table_class: i32,
            reserved: u32,
        ) -> u32;
    }

    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            lp_enum_func: unsafe extern "system" fn(isize, isize) -> i32,
            l_param: isize,
        ) -> i32;
        fn IsWindowVisible(h_wnd: isize) -> i32;
        fn GetWindowThreadProcessId(h_wnd: isize, lpdw_process_id: *mut u32) -> u32;
        fn GetWindowTextLengthW(h_wnd: isize) -> i32;
        fn GetWindowTextW(h_wnd: isize, lp_string: *mut u16, n_max_count: i32) -> i32;
        fn ShowWindow(h_wnd: isize, n_cmd_show: i32) -> i32;
        fn SetForegroundWindow(h_wnd: isize) -> i32;
        fn GetForegroundWindow() -> isize;
        fn BringWindowToTop(h_wnd: isize) -> i32;
        fn AttachThreadInput(id_attach: u32, id_attach_to: u32, f_attach: i32) -> i32;
        fn PostMessageW(h_wnd: isize, msg: u32, w_param: usize, l_param: isize) -> i32;
        fn SetCursorPos(x: i32, y: i32) -> i32;
        fn mouse_event(
            dw_flags: u32,
            dx: u32,
            dy: u32,
            dw_data: u32,
            dw_extra_info: usize,
        );
        fn SendInput(c_inputs: u32, p_inputs: *const InputRecord, cb_size: i32) -> u32;
        fn MapVirtualKeyW(u_code: u32, u_map_type: u32) -> u32;
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "oleaut32")]
    extern "system" {
        fn SysFreeString(bstr_string: *mut u16);
        fn SysStringLen(pbstr: *const u16) -> u32;
    }

    fn path_to_wide_null(path: &Path) -> Vec<u16> {
        crate::windows::to_extended_length_path(path)
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn str_to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_ptr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        // SAFETY: Walks `ptr` up to its NUL terminator while the buffer is live.
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
        }
    }

    pub(super) fn windows_file_dacl_report(path: &Path) -> Result<WindowsDaclReport, String> {
        let wide = path_to_wide_null(path);
        // SAFETY: Queries read-only DACL security info and frees `sd` and any
        // `LocalAlloc` buffers (`sddl_ptr`, `sid_str`) before returning.
        unsafe {
            let mut sd: *mut c_void = std::ptr::null_mut();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            );
            if status != 0 {
                return Err(format!(
                    "GetNamedSecurityInfoW({}): {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(status as i32)
                ));
            }
            if dacl.is_null() {
                LocalFree(sd as HLOCAL);
                return Err(format!("no DACL on {}", path.display()));
            }
            let mut control: u16 = 0;
            let mut revision: u32 = 0;
            if GetSecurityDescriptorControl(sd, &mut control, &mut revision) == 0 {
                let err = std::io::Error::last_os_error();
                LocalFree(sd as HLOCAL);
                return Err(format!("GetSecurityDescriptorControl: {err}"));
            }
            let protected = (control & SE_DACL_PROTECTED) != 0;
            let ace_count = (*dacl).AceCount;

            let mut sddl_ptr: *mut u16 = std::ptr::null_mut();
            let mut sddl_len: u32 = 0;
            let sddl = if ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut sddl_ptr,
                &mut sddl_len,
            ) != 0
                && !sddl_ptr.is_null()
            {
                let s = wide_ptr_to_string(sddl_ptr);
                LocalFree(sddl_ptr as HLOCAL);
                s
            } else {
                String::new()
            };

            let mut first_is_inherited = false;
            let mut first_is_allow = false;
            let mut first_principal_sid = String::new();
            let mut first_has_full_control = false;
            if ace_count > 0 {
                let mut ace: *mut c_void = std::ptr::null_mut();
                if GetAce(dacl, 0, &mut ace) != 0 && !ace.is_null() {
                    let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                    first_is_inherited = (allowed.Header.AceFlags & INHERITED_ACE) != 0;
                    first_is_allow = allowed.Header.AceType == ACCESS_ALLOWED_ACE_TYPE;
                    first_has_full_control = (allowed.Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
                    let sid_ptr = &allowed.SidStart as *const u32 as *mut c_void;
                    let mut sid_str: *mut u16 = std::ptr::null_mut();
                    if ConvertSidToStringSidW(sid_ptr, &mut sid_str) != 0 && !sid_str.is_null() {
                        first_principal_sid = wide_ptr_to_string(sid_str);
                        LocalFree(sid_str as HLOCAL);
                    }
                }
            }

            LocalFree(sd as HLOCAL);
            Ok(WindowsDaclReport {
                protected,
                ace_count,
                first_is_inherited,
                first_is_allow,
                first_principal_sid,
                first_has_full_control,
                sddl,
            })
        }
    }

    pub(super) fn write_windows_owner_only_test_record(
        path: &Path,
        text: &[u8],
        inherited: bool,
    ) -> Result<(), String> {
        std::fs::write(path, text)
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        if inherited {
            return Ok(());
        }
        let wide = path_to_wide_null(path);
        let sddl = str_to_wide_null(OWNER_ONLY_FILE_DACL_SDDL);
        // SAFETY: Converts constant SDDL, applies protected owner-only DACL to
        // `path`, and frees `sd` before returning.
        unsafe {
            let mut sd: *mut c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                std::ptr::null_mut(),
            ) == 0
                || sd.is_null()
            {
                return Err(format!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut present: i32 = 0;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted: i32 = 0;
            if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) == 0
                || present == 0
                || dacl.is_null()
            {
                let err = std::io::Error::last_os_error();
                LocalFree(sd as HLOCAL);
                return Err(format!("GetSecurityDescriptorDacl: {err}"));
            }
            let status = SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            );
            LocalFree(sd as HLOCAL);
            if status != 0 {
                return Err(format!(
                    "SetNamedSecurityInfoW({}): {}",
                    path.display(),
                    std::io::Error::from_raw_os_error(status as i32)
                ));
            }
            Ok(())
        }
    }

    fn snapshot_processes() -> Result<Vec<(u32, u32)>, String> {
        // SAFETY: Captures a point-in-time Toolhelp process snapshot and closes
        // the handle before returning.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap.is_null() {
                return Err(format!(
                    "CreateToolhelp32Snapshot: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut pairs = Vec::new();
            let mut entry: ProcessEntry32W = std::mem::zeroed();
            entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    pairs.push((entry.th32_process_id, entry.th32_parent_process_id));
                    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
            Ok(pairs)
        }
    }

    pub(super) fn windows_process_tree(root_pid: u32) -> Result<Vec<u32>, String> {
        let pairs = snapshot_processes()?;
        let mut seen = BTreeSet::new();
        let mut tree = Vec::new();
        let mut pending = VecDeque::new();
        pending.push_back(root_pid);
        while let Some(current) = pending.pop_front() {
            if !seen.insert(current) {
                continue;
            }
            tree.push(current);
            for &(pid, ppid) in &pairs {
                if ppid == current && pid != 0 && !seen.contains(&pid) {
                    pending.push_back(pid);
                }
            }
        }
        Ok(tree)
    }

    pub(super) fn windows_terminate_process_tree(root_pid: u32) {
        let Ok(tree) = windows_process_tree(root_pid) else {
            return;
        };
        for pid in tree.into_iter().rev() {
            // SAFETY: Opens `pid` for termination and closes the handle immediately.
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !handle.is_null() {
                    let _ = TerminateProcess(handle, 1);
                    let _ = CloseHandle(handle);
                }
            }
        }
    }

    fn query_tcp_table_raw(family: u32) -> Result<Vec<u8>, String> {
        let mut size: u32 = 4096;
        for _ in 0..6 {
            let mut buf = vec![0u8; size as usize];
            // SAFETY: `buf` holds `size` writable bytes for `GetExtendedTcpTable`.
            let rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr(),
                    &mut size,
                    0,
                    family,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
            if rc == NO_ERROR {
                buf.truncate(size as usize);
                return Ok(buf);
            }
            if rc == ERROR_INSUFFICIENT_BUFFER {
                size = size.saturating_mul(2).max(4096);
                continue;
            }
            return Err(format!("GetExtendedTcpTable(af={family}) failed with code {rc}"));
        }
        Err(format!("GetExtendedTcpTable(af={family}) kept growing past retries"))
    }

    pub(super) fn windows_tcp_listeners_for_pid(pid: u32) -> Result<Vec<WindowsTcpListener>, String> {
        let mut out = Vec::new();

        let v4 = query_tcp_table_raw(AF_INET)?;
        if v4.len() >= 4 {
            let count = u32::from_ne_bytes([v4[0], v4[1], v4[2], v4[3]]) as usize;
            let row_size = std::mem::size_of::<MibTcpRowOwnerPid>();
            for idx in 0..count {
                let offset = 4 + idx * row_size;
                if offset + row_size > v4.len() {
                    break;
                }
                // SAFETY: `MibTcpRowOwnerPid` is `Copy` of `u32` fields; `read_unaligned`
                // avoids any alignment assumption on the byte buffer.
                let row = unsafe {
                    std::ptr::read_unaligned(v4.as_ptr().add(offset) as *const MibTcpRowOwnerPid)
                };
                if row.dw_owning_pid == pid {
                    let addr = Ipv4Addr::from(row.dw_local_addr.to_ne_bytes()).to_string();
                    let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                    out.push(WindowsTcpListener {
                        local_address: addr,
                        local_port: port,
                        owning_pid: pid,
                    });
                }
            }
        }

        if let Ok(v6) = query_tcp_table_raw(AF_INET6) {
            if v6.len() >= 4 {
                let count = u32::from_ne_bytes([v6[0], v6[1], v6[2], v6[3]]) as usize;
                let row_size = std::mem::size_of::<MibTcp6RowOwnerPid>();
                for idx in 0..count {
                    let offset = 4 + idx * row_size;
                    if offset + row_size > v6.len() {
                        break;
                    }
                    // SAFETY: `MibTcp6RowOwnerPid` is `Copy`; read via `read_unaligned`.
                    let row = unsafe {
                        std::ptr::read_unaligned(
                            v6.as_ptr().add(offset) as *const MibTcp6RowOwnerPid
                        )
                    };
                    if row.dw_owning_pid == pid {
                        let addr = Ipv6Addr::from(row.uc_local_addr).to_string();
                        let port = u16::from_be((row.dw_local_port & 0xFFFF) as u16);
                        out.push(WindowsTcpListener {
                            local_address: addr,
                            local_port: port,
                            owning_pid: pid,
                        });
                    }
                }
            }
        }

        Ok(out)
    }

    fn window_title(hwnd: isize) -> String {
        // SAFETY: Queries title length and copies UTF-16 characters into a bounded Vec.
        unsafe {
            let len = GetWindowTextLengthW(hwnd);
            if len <= 0 {
                return String::new();
            }
            let cap = (len as usize) + 1;
            let mut buf = vec![0u16; cap];
            let read = GetWindowTextW(hwnd, buf.as_mut_ptr(), cap as i32);
            if read <= 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..(read as usize)])
        }
    }

    struct WindowSearch {
        pid: Option<u32>,
        prefix: String,
        exact: bool,
        found: isize,
    }

    unsafe extern "system" fn enum_windows_cb(hwnd: isize, lparam: isize) -> i32 {
        // SAFETY: `lparam` points to the caller's stack-allocated `WindowSearch`.
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let search = &mut *(lparam as *mut WindowSearch);
            if let Some(target_pid) = search.pid {
                let mut win_pid: u32 = 0;
                GetWindowThreadProcessId(hwnd, &mut win_pid);
                if win_pid != target_pid {
                    return 1;
                }
            }
            let title = window_title(hwnd);
            let matched = if search.exact {
                title == search.prefix
            } else {
                title.starts_with(&search.prefix)
            };
            if matched {
                search.found = hwnd;
                return 0;
            }
            1
        }
    }

    pub(super) fn windows_find_main_window(pid: u32, title_prefix: &str) -> Option<isize> {
        let mut search = WindowSearch {
            pid: Some(pid),
            prefix: title_prefix.to_string(),
            exact: false,
            found: 0,
        };
        // SAFETY: `search` lives on the stack for the duration of `EnumWindows`.
        unsafe {
            let _ = EnumWindows(enum_windows_cb, &mut search as *mut WindowSearch as isize);
        }
        if search.found != 0 {
            Some(search.found)
        } else {
            None
        }
    }

    pub(super) fn windows_activate_window(hwnd: isize) {
        if hwnd == 0 {
            return;
        }
        // SAFETY: Restores `hwnd`, temporarily attaches thread input to the
        // foreground thread when distinct so `SetForegroundWindow` succeeds,
        // and detaches immediately.
        unsafe {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            let fg = GetForegroundWindow();
            let cur_tid = GetCurrentThreadId();
            let fg_tid = if fg != 0 {
                GetWindowThreadProcessId(fg, std::ptr::null_mut())
            } else {
                0
            };
            let attached = if fg_tid != 0 && fg_tid != cur_tid {
                AttachThreadInput(cur_tid, fg_tid, 1) != 0
            } else {
                false
            };
            let _ = BringWindowToTop(hwnd);
            let _ = SetForegroundWindow(hwnd);
            if attached {
                let _ = AttachThreadInput(cur_tid, fg_tid, 0);
            }
        }
    }

    pub(super) fn windows_close_main_window(hwnd: isize) {
        if hwnd != 0 {
            // SAFETY: Posts an asynchronous `WM_CLOSE` message to `hwnd`.
            unsafe {
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
    }

    fn key_record(vk: u16, scan: u16, flags: u32) -> InputRecord {
        InputRecord {
            kind: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: vk,
                    w_scan: scan,
                    dw_flags: flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn vk_down_up(vk: u16) -> [InputRecord; 2] {
        // SAFETY: `MapVirtualKeyW` maps a constant virtual-key code to its scan code.
        let scan = unsafe { MapVirtualKeyW(u32::from(vk), 0) as u16 };
        [key_record(vk, scan, 0), key_record(vk, scan, KEYEVENTF_KEYUP)]
    }

    fn send_inputs(records: &[InputRecord]) -> Result<(), String> {
        if records.is_empty() {
            return Ok(());
        }
        // SAFETY: `records` is a contiguous slice of `InputRecord` (`sizeof(INPUT)`).
        let sent = unsafe {
            SendInput(
                records.len() as u32,
                records.as_ptr(),
                std::mem::size_of::<InputRecord>() as i32,
            )
        };
        if sent != records.len() as u32 {
            return Err(format!(
                "SendInput delivered {sent} of {} events: {}",
                records.len(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    fn send_chord(modifier_vk: u16, key_vk: u16) -> Result<(), String> {
        // SAFETY: `MapVirtualKeyW` maps virtual-key constants to scan codes.
        let (mod_scan, key_scan) = unsafe {
            (
                MapVirtualKeyW(u32::from(modifier_vk), 0) as u16,
                MapVirtualKeyW(u32::from(key_vk), 0) as u16,
            )
        };
        let events = [
            key_record(modifier_vk, mod_scan, 0),
            key_record(key_vk, key_scan, 0),
            key_record(key_vk, key_scan, KEYEVENTF_KEYUP),
            key_record(modifier_vk, mod_scan, KEYEVENTF_KEYUP),
        ];
        send_inputs(&events)
    }

    fn send_unicode_text(text: &str) -> Result<(), String> {
        let mut events = Vec::with_capacity(text.len() * 2);
        for unit in text.encode_utf16() {
            events.push(key_record(0, unit, KEYEVENTF_UNICODE));
            events.push(key_record(0, unit, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
        }
        send_inputs(&events)
    }

    fn click_point(x: i32, y: i32) {
        // SAFETY: Moves the cursor to `(x, y)` and synthesizes a left button click.
        unsafe {
            let _ = SetCursorPos(x, y);
            mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
            mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
        }
    }

    // --- Minimal RAII wrapper around COM pointers (`IUnknown::Release` at slot 2) ---

    struct ComPtr(*mut c_void);

    impl ComPtr {
        fn from_raw(ptr: *mut c_void) -> Option<Self> {
            if ptr.is_null() {
                None
            } else {
                Some(Self(ptr))
            }
        }

        fn as_ptr(&self) -> *mut c_void {
            self.0
        }

        unsafe fn method_ptr(&self, slot: usize) -> *const c_void {
            // SAFETY: Every COM interface begins with a pointer to its vtable.
            unsafe {
                let vtable = *(self.0 as *const *const *const c_void);
                *vtable.add(slot)
            }
        }
    }

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Slot 2 on every COM interface is `IUnknown::Release`.
                unsafe {
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(self.method_ptr(SLOT_RELEASE));
                    let _ = release(self.0);
                }
            }
        }
    }

    fn bstr_to_string_and_free(bstr: *mut u16) -> String {
        if bstr.is_null() {
            return String::new();
        }
        // SAFETY: `bstr` was allocated by COM (`SysAllocString*`); reads its
        // length via `SysStringLen` and frees it once via `SysFreeString`.
        unsafe {
            let len = SysStringLen(bstr) as usize;
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(bstr, len));
            SysFreeString(bstr);
            text
        }
    }

    fn control_type_name(id: i32) -> &'static str {
        match id {
            50000 => "Button",
            50001 => "Calendar",
            50002 => "CheckBox",
            50003 => "ComboBox",
            50004 => "Edit",
            50005 => "Hyperlink",
            50006 => "Image",
            50007 => "ListItem",
            50008 => "List",
            50009 => "Menu",
            50010 => "MenuBar",
            50011 => "MenuItem",
            50012 => "ProgressBar",
            50013 => "RadioButton",
            50014 => "ScrollBar",
            50015 => "Slider",
            50016 => "Spinner",
            50017 => "StatusBar",
            50018 => "Tab",
            50019 => "TabItem",
            50020 => "Text",
            50021 => "ToolBar",
            50022 => "ToolTip",
            50023 => "Tree",
            50024 => "TreeItem",
            50025 => "Custom",
            50026 => "Group",
            50028 => "DataGrid",
            50029 => "DataItem",
            50030 => "Document",
            50031 => "SplitButton",
            50032 => "Window",
            50033 => "Pane",
            _ => "Control",
        }
    }

    struct UiaSession {
        uia: ComPtr,
        true_cond: ComPtr,
    }

    impl UiaSession {
        fn new() -> Result<Self, String> {
            // SAFETY: Initializes COM on this thread (tolerating an already-set
            // apartment mode) and instantiates `CLSID_CUIAutomation`.
            unsafe {
                let hr_init = CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED);
                if hr_init < 0 && hr_init != RPC_E_CHANGED_MODE {
                    return Err(format!("CoInitializeEx failed: 0x{:08x}", hr_init as u32));
                }
                let mut raw_uia: *mut c_void = std::ptr::null_mut();
                let hr = CoCreateInstance(
                    &CLSID_CUIAUTOMATION,
                    std::ptr::null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_IUIAUTOMATION,
                    &mut raw_uia,
                );
                if hr < 0 {
                    return Err(format!("CoCreateInstance(CUIAutomation) failed: 0x{:08x}", hr as u32));
                }
                let uia = ComPtr::from_raw(raw_uia)
                    .ok_or_else(|| "CUIAutomation returned null".to_string())?;
                let create_true: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                    std::mem::transmute(uia.method_ptr(SLOT_UIA_CREATE_TRUE_CONDITION));
                let mut raw_cond: *mut c_void = std::ptr::null_mut();
                let hr_cond = create_true(uia.as_ptr(), &mut raw_cond);
                if hr_cond < 0 {
                    return Err(format!("CreateTrueCondition failed: 0x{:08x}", hr_cond as u32));
                }
                let true_cond = ComPtr::from_raw(raw_cond)
                    .ok_or_else(|| "CreateTrueCondition returned null".to_string())?;
                Ok(Self { uia, true_cond })
            }
        }

        fn element_from_handle(&self, hwnd: isize) -> Result<ComPtr, String> {
            // SAFETY: Invokes `IUIAutomation::ElementFromHandle` (slot 6).
            unsafe {
                let func: unsafe extern "system" fn(*mut c_void, isize, *mut *mut c_void) -> i32 =
                    std::mem::transmute(self.uia.method_ptr(SLOT_UIA_ELEMENT_FROM_HANDLE));
                let mut raw: *mut c_void = std::ptr::null_mut();
                let hr = func(self.uia.as_ptr(), hwnd, &mut raw);
                if hr < 0 {
                    return Err(format!("ElementFromHandle failed: 0x{:08x}", hr as u32));
                }
                ComPtr::from_raw(raw).ok_or_else(|| "no main window".to_string())
            }
        }

        fn root_element(&self) -> Result<ComPtr, String> {
            // SAFETY: Invokes `IUIAutomation::GetRootElement` (slot 5).
            unsafe {
                let func: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                    std::mem::transmute(self.uia.method_ptr(SLOT_UIA_GET_ROOT_ELEMENT));
                let mut raw: *mut c_void = std::ptr::null_mut();
                let hr = func(self.uia.as_ptr(), &mut raw);
                if hr < 0 {
                    return Err(format!("GetRootElement failed: 0x{:08x}", hr as u32));
                }
                ComPtr::from_raw(raw).ok_or_else(|| "GetRootElement returned null".to_string())
            }
        }

        fn find_all(&self, root: &ComPtr, scope: i32) -> Result<Vec<ComPtr>, String> {
            // SAFETY: Invokes `IUIAutomationElement::FindAll` (slot 6) with
            // `self.true_cond`, then unpacks `IUIAutomationElementArray`.
            unsafe {
                let find_all_fn: unsafe extern "system" fn(
                    *mut c_void,
                    i32,
                    *mut c_void,
                    *mut *mut c_void,
                ) -> i32 = std::mem::transmute(root.method_ptr(SLOT_ELEM_FIND_ALL));
                let mut raw_arr: *mut c_void = std::ptr::null_mut();
                let hr = find_all_fn(
                    root.as_ptr(),
                    scope,
                    self.true_cond.as_ptr(),
                    &mut raw_arr,
                );
                if hr < 0 {
                    return Err(format!("FindAll failed: 0x{:08x}", hr as u32));
                }
                let Some(arr) = ComPtr::from_raw(raw_arr) else {
                    return Ok(Vec::new());
                };
                let len_fn: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                    std::mem::transmute(arr.method_ptr(SLOT_ARRAY_GET_LENGTH));
                let get_fn: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> i32 =
                    std::mem::transmute(arr.method_ptr(SLOT_ARRAY_GET_ELEMENT));
                let mut len: i32 = 0;
                if len_fn(arr.as_ptr(), &mut len) < 0 || len <= 0 {
                    return Ok(Vec::new());
                }
                let mut items = Vec::with_capacity(len as usize);
                for idx in 0..len {
                    let mut raw_elem: *mut c_void = std::ptr::null_mut();
                    if get_fn(arr.as_ptr(), idx, &mut raw_elem) >= 0 {
                        if let Some(elem) = ComPtr::from_raw(raw_elem) {
                            items.push(elem);
                        }
                    }
                }
                Ok(items)
            }
        }
    }

    fn elem_is_offscreen(elem: &ComPtr) -> Result<bool, ()> {
        // SAFETY: Invokes `IUIAutomationElement::get_CurrentIsOffscreen` (slot 38).
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(elem.method_ptr(SLOT_ELEM_GET_CURRENT_IS_OFFSCREEN));
            let mut val: i32 = 0;
            if f(elem.as_ptr(), &mut val) < 0 {
                return Err(());
            }
            Ok(val != 0)
        }
    }

    fn elem_control_type(elem: &ComPtr) -> Result<&'static str, ()> {
        // SAFETY: Invokes `IUIAutomationElement::get_CurrentControlType` (slot 21).
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut i32) -> i32 =
                std::mem::transmute(elem.method_ptr(SLOT_ELEM_GET_CURRENT_CONTROL_TYPE));
            let mut id: i32 = 0;
            if f(elem.as_ptr(), &mut id) < 0 {
                return Err(());
            }
            Ok(control_type_name(id))
        }
    }

    fn elem_name(elem: &ComPtr) -> Result<String, ()> {
        // SAFETY: Invokes `IUIAutomationElement::get_CurrentName` (slot 23).
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                std::mem::transmute(elem.method_ptr(SLOT_ELEM_GET_CURRENT_NAME));
            let mut bstr: *mut u16 = std::ptr::null_mut();
            if f(elem.as_ptr(), &mut bstr) < 0 {
                return Err(());
            }
            Ok(bstr_to_string_and_free(bstr))
        }
    }

    fn elem_rect(elem: &ComPtr) -> Result<Rect, String> {
        // SAFETY: Invokes `IUIAutomationElement::get_CurrentBoundingRectangle` (slot 43).
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut Rect) -> i32 =
                std::mem::transmute(elem.method_ptr(SLOT_ELEM_GET_CURRENT_BOUNDING_RECT));
            let mut rect = Rect::default();
            let hr = f(elem.as_ptr(), &mut rect);
            if hr < 0 {
                return Err(format!(
                    "get_CurrentBoundingRectangle failed: 0x{:08x}",
                    hr as u32
                ));
            }
            Ok(rect)
        }
    }

    fn elem_native_hwnd(elem: &ComPtr) -> isize {
        // SAFETY: Invokes `IUIAutomationElement::get_CurrentNativeWindowHandle` (slot 36).
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut isize) -> i32 =
                std::mem::transmute(elem.method_ptr(SLOT_ELEM_GET_CURRENT_NATIVE_HWND));
            let mut hwnd: isize = 0;
            if f(elem.as_ptr(), &mut hwnd) >= 0 {
                hwnd
            } else {
                0
            }
        }
    }

    fn elem_pattern(elem: &ComPtr, pattern_id: i32, iid: &Guid) -> Option<ComPtr> {
        // SAFETY: Invokes `IUIAutomationElement::GetCurrentPatternAs` (slot 14).
        unsafe {
            let f: unsafe extern "system" fn(
                *mut c_void,
                i32,
                *const Guid,
                *mut *mut c_void,
            ) -> i32 = std::mem::transmute(elem.method_ptr(SLOT_ELEM_GET_CURRENT_PATTERN_AS));
            let mut raw: *mut c_void = std::ptr::null_mut();
            if f(elem.as_ptr(), pattern_id, iid, &mut raw) >= 0 {
                ComPtr::from_raw(raw)
            } else {
                None
            }
        }
    }

    fn find_matching_descendant(
        session: &UiaSession,
        hwnd: isize,
        name: &str,
        kind: &str,
    ) -> Result<Option<ComPtr>, String> {
        let Ok(root) = session.element_from_handle(hwnd) else {
            return Ok(None);
        };
        let Ok(elements) = session.find_all(&root, TREE_SCOPE_DESCENDANTS) else {
            return Ok(None);
        };
        for item in elements {
            let Ok(false) = elem_is_offscreen(&item) else {
                continue;
            };
            let Ok(item_kind) = elem_control_type(&item) else {
                continue;
            };
            if !kind.is_empty() && item_kind != kind {
                continue;
            }
            let Ok(item_name) = elem_name(&item) else {
                continue;
            };
            if item_name == name {
                return Ok(Some(item));
            }
        }
        Ok(None)
    }

    pub(super) fn windows_uia_visible_controls(
        hwnd: isize,
        limit: usize,
    ) -> Result<Vec<String>, String> {
        let session = UiaSession::new()?;
        let Ok(root) = session.element_from_handle(hwnd) else {
            return Ok(vec!["no main window".to_string()]);
        };
        let elements = session.find_all(&root, TREE_SCOPE_DESCENDANTS)?;
        let mut lines = Vec::new();
        for item in elements {
            let Ok(false) = elem_is_offscreen(&item) else {
                continue;
            };
            let Ok(kind) = elem_control_type(&item) else {
                continue;
            };
            let Ok(name) = elem_name(&item) else {
                continue;
            };
            if name.trim().is_empty() && kind != "Edit" {
                continue;
            }
            lines.push(format!("{kind} '{name}'"));
            if lines.len() >= limit {
                break;
            }
        }
        Ok(lines)
    }

    pub(super) fn windows_uia_has_control(
        hwnd: isize,
        name: &str,
        kind: &str,
    ) -> Result<bool, String> {
        let session = UiaSession::new()?;
        Ok(find_matching_descendant(&session, hwnd, name, kind)?.is_some())
    }

    pub(super) fn windows_uia_has_name_containing(
        hwnd: isize,
        substring: &str,
    ) -> Result<bool, String> {
        let session = UiaSession::new()?;
        let Ok(root) = session.element_from_handle(hwnd) else {
            return Ok(false);
        };
        let Ok(elements) = session.find_all(&root, TREE_SCOPE_DESCENDANTS) else {
            return Ok(false);
        };
        for item in elements {
            let Ok(false) = elem_is_offscreen(&item) else {
                continue;
            };
            let Ok(name) = elem_name(&item) else {
                continue;
            };
            if name.contains(substring) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(super) fn windows_uia_click_control(
        hwnd: isize,
        name: &str,
        kind: &str,
    ) -> Result<(), String> {
        let session = UiaSession::new()?;
        let item = find_matching_descendant(&session, hwnd, name, kind)?
            .ok_or_else(|| format!("Control {name} ({kind}) not found"))?;

        if let Some(invoke) =
            elem_pattern(&item, UIA_INVOKE_PATTERN_ID, &IID_IUIAUTOMATION_INVOKE_PATTERN)
        {
            // SAFETY: Slot 3 of `IUIAutomationInvokePattern` is `Invoke`.
            let hr = unsafe {
                let f: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(invoke.method_ptr(SLOT_INVOKE_INVOKE));
                f(invoke.as_ptr())
            };
            if hr >= 0 {
                return Ok(());
            }
        }

        if let Some(toggle) =
            elem_pattern(&item, UIA_TOGGLE_PATTERN_ID, &IID_IUIAUTOMATION_TOGGLE_PATTERN)
        {
            // SAFETY: Slot 3 of `IUIAutomationTogglePattern` is `Toggle`.
            let hr = unsafe {
                let f: unsafe extern "system" fn(*mut c_void) -> i32 =
                    std::mem::transmute(toggle.method_ptr(SLOT_TOGGLE_TOGGLE));
                f(toggle.as_ptr())
            };
            if hr >= 0 {
                return Ok(());
            }
        }

        let rect = elem_rect(&item)?;
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        if width < 1 || height < 1 {
            return Err(format!("Control {name} has no clickable bounds"));
        }
        windows_activate_window(hwnd);
        click_point(rect.left + width / 2, rect.top + height / 2);
        Ok(())
    }

    pub(super) fn windows_uia_replace_backup_categories(hwnd: isize) -> Result<usize, String> {
        let session = UiaSession::new()?;
        let root = session.element_from_handle(hwnd)?;
        let mut names = Vec::new();
        windows_activate_window(hwnd);
        // WebView2 can expose more controls as focus scrolls the review.
        // Refresh the tree instead of relying on the initial viewport.
        loop {
            let before = names.len();
            for item in session.find_all(&root, TREE_SCOPE_DESCENDANTS)? {
                if elem_control_type(&item).ok().as_deref() != Some("ComboBox") { continue; }
                let name = elem_name(&item).unwrap_or_default();
                if !name.starts_with("Category action: ") || names.contains(&name) { continue; }
                for attempt in 0..3 {
                    // IUIAutomationElement::SetFocus follows IUnknown.
                    let hr = unsafe {
                        let f: unsafe extern "system" fn(*mut c_void) -> i32 =
                            std::mem::transmute(item.method_ptr(3));
                        f(item.as_ptr())
                    };
                    if hr < 0 { return Err(format!("Cannot focus {name}: 0x{:08x}", hr as u32)); }
                    thread::sleep(Duration::from_millis(200));
                    // Select Replace by its unique initial in the English smoke UI.
                    send_inputs(&vk_down_up(0x52))?;
                    thread::sleep(Duration::from_millis(150));
                    match element_value(&item)? {
                        Some(value) if value == "Replace entire category" => break,
                        None => break, // Some providers expose only SelectionPattern.
                        Some(value) if attempt == 2 => {
                            return Err(format!("{name} stayed at {value:?} instead of Replace"));
                        }
                        _ => thread::sleep(Duration::from_millis(800)),
                    }
                }
                names.push(name);
            }
            if names.len() == before { break; }
        }
        if !names.iter().any(|name| name == "Category action: sessions") {
            return Err(format!("Backup review has no sessions category: {names:?}"));
        }
        Ok(names.len())
    }

    pub(super) fn windows_uia_read_edit_value(
        hwnd: isize,
        name: &str,
    ) -> Result<Option<String>, String> {
        let session = UiaSession::new()?;
        let item = find_matching_descendant(&session, hwnd, name, "Edit")?
            .ok_or_else(|| format!("Control {name} (Edit) not found"))?;
        element_value(&item)
    }

    fn element_value(item: &ComPtr) -> Result<Option<String>, String> {
        let Some(val_pat) =
            elem_pattern(item, UIA_VALUE_PATTERN_ID, &IID_IUIAUTOMATION_VALUE_PATTERN)
        else {
            return Ok(None);
        };
        // SAFETY: Slot 4 of `IUIAutomationValuePattern` is `get_CurrentValue`.
        unsafe {
            let f: unsafe extern "system" fn(*mut c_void, *mut *mut u16) -> i32 =
                std::mem::transmute(val_pat.method_ptr(SLOT_VALUE_GET_CURRENT_VALUE));
            let mut bstr: *mut u16 = std::ptr::null_mut();
            if f(val_pat.as_ptr(), &mut bstr) < 0 {
                return Ok(None);
            }
            Ok(Some(bstr_to_string_and_free(bstr)))
        }
    }

    pub(super) fn windows_uia_click_edit_and_type(
        hwnd: isize,
        name: &str,
        value: &str,
    ) -> Result<(), String> {
        let session = UiaSession::new()?;
        let item = find_matching_descendant(&session, hwnd, name, "Edit")?
            .ok_or_else(|| format!("Control {name} (Edit) not found"))?;
        let rect = elem_rect(&item)?;
        let width = rect.right - rect.left;
        let height = rect.bottom - rect.top;
        if width < 1 || height < 1 {
            return Err(format!("Input {name} has no clickable bounds"));
        }
        windows_activate_window(hwnd);
        click_point(rect.left + width / 2, rect.top + height / 2);
        thread::sleep(Duration::from_millis(250));
        send_chord(VK_CONTROL, u16::from(b'A'))?;
        thread::sleep(Duration::from_millis(50));
        send_unicode_text(value)?;
        Ok(())
    }

    pub(super) fn windows_send_escape() -> Result<(), String> {
        let events = vk_down_up(VK_ESCAPE);
        send_inputs(&events)
    }

    fn find_open_dialog_hwnd(main_hwnd: isize) -> Result<isize, String> {
        // WebView2/Windows versions can use either standard picker title.
        const PICKER_TITLES: &[&str] = &["Open", "Choose File to Upload"];
        for title in PICKER_TITLES {
            let mut search = WindowSearch {
                pid: None,
                prefix: (*title).to_string(),
                exact: true,
                found: 0,
            };
            // SAFETY: The callback only reads this live stack search record.
            unsafe {
                let _ = EnumWindows(enum_windows_cb, &mut search as *mut WindowSearch as isize);
            }
            if search.found != 0 {
                return Ok(search.found);
            }
        }

        let session = UiaSession::new()?;
        if let Ok(main_root) = session.element_from_handle(main_hwnd) {
            if let Ok(items) = session.find_all(&main_root, TREE_SCOPE_DESCENDANTS) {
                for item in items {
                    if elem_control_type(&item) == Ok("Window")
                        && elem_name(&item).is_ok_and(|name| PICKER_TITLES.contains(&name.as_str()))
                    {
                        let dlg = elem_native_hwnd(&item);
                        if dlg != 0 {
                            return Ok(dlg);
                        }
                    }
                }
            }
        }
        if let Ok(desktop_root) = session.root_element() {
            if let Ok(items) = session.find_all(&desktop_root, TREE_SCOPE_CHILDREN) {
                for item in items {
                    if elem_control_type(&item) == Ok("Window")
                        && elem_name(&item).is_ok_and(|name| PICKER_TITLES.contains(&name.as_str()))
                    {
                        let dlg = elem_native_hwnd(&item);
                        if dlg != 0 {
                            return Ok(dlg);
                        }
                    }
                }
            }
        }
        Err("Native file picker was not found (expected Open or Choose File to Upload)".to_string())
    }

    pub(super) fn windows_uia_select_open_dialog_file(
        main_hwnd: isize,
        file_path: &str,
    ) -> Result<(), String> {
        // Opening the WebView2 file picker is asynchronous; on busy CI hosts
        // a fixed delay before searching can expire before the dialog exists.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let dialog_hwnd = loop {
            match find_open_dialog_hwnd(main_hwnd) {
                Ok(hwnd) => break hwnd,
                Err(error) if std::time::Instant::now() >= deadline => return Err(error),
                Err(_) => thread::sleep(Duration::from_millis(300)),
            }
        };
        windows_activate_window(dialog_hwnd);
        thread::sleep(Duration::from_millis(200));
        send_chord(VK_MENU, u16::from(b'N'))?;
        thread::sleep(Duration::from_millis(500));
        send_chord(VK_CONTROL, u16::from(b'A'))?;
        thread::sleep(Duration::from_millis(100));
        send_unicode_text(file_path)?;
        thread::sleep(Duration::from_millis(200));
        let enter = vk_down_up(VK_RETURN);
        send_inputs(&enter)
    }

    pub(super) fn windows_probe_directory_symlink(
        target: &Path,
        link: &Path,
    ) -> Result<std::path::PathBuf, String> {
        std::os::windows::fs::symlink_dir(target, link).map_err(|e| e.to_string())?;
        std::fs::read_link(link).map_err(|e| e.to_string())
    }

    pub(super) fn windows_verify_app_icon(exe: &Path, hwnd: isize) -> Result<(), String> {
        const WINDOWS_APP_ICON_RESOURCE_ID: usize = 32512;
        const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;
        const LOAD_LIBRARY_AS_IMAGE_RESOURCE: u32 = 0x0000_0020;
        const IMAGE_ICON: u32 = 1;
        const WM_GETICON: u32 = 0x007F;
        const ICON_SMALL: usize = 0;
        const ICON_BIG: usize = 1;
        const DIB_RGB_COLORS: u32 = 0;

        #[repr(C)]
        struct IconInfo {
            f_icon: i32,
            x_hotspot: u32,
            y_hotspot: u32,
            hbm_mask: *mut c_void,
            hbm_color: *mut c_void,
        }

        #[repr(C)]
        struct BitmapInfoHeader {
            bi_size: u32,
            bi_width: i32,
            bi_height: i32,
            bi_planes: u16,
            bi_bit_count: u16,
            bi_compression: u32,
            bi_size_image: u32,
            bi_x_pels_per_meter: i32,
            bi_y_pels_per_meter: i32,
            bi_clr_used: u32,
            bi_clr_important: u32,
        }

        #[repr(C)]
        struct BitmapInfo {
            bmi_header: BitmapInfoHeader,
            bmi_colors: [u32; 1],
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryExW(
                lp_lib_file_name: *const u16,
                h_file: *mut c_void,
                dw_flags: u32,
            ) -> *mut c_void;
            fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
        }

        #[link(name = "user32")]
        extern "system" {
            fn LoadImageW(
                h_inst: *mut c_void,
                name: *const u16,
                r#type: u32,
                cx: i32,
                cy: i32,
                fu_load: u32,
            ) -> *mut c_void;
            fn DestroyIcon(h_icon: *mut c_void) -> i32;
            fn GetIconInfo(h_icon: *mut c_void, p_icon_info: *mut IconInfo) -> i32;
            fn SendMessageW(
                h_wnd: isize,
                msg: u32,
                w_param: usize,
                l_param: isize,
            ) -> isize;
        }

        #[link(name = "gdi32")]
        extern "system" {
            fn CreateCompatibleDC(hdc: *mut c_void) -> *mut c_void;
            fn DeleteDC(hdc: *mut c_void) -> i32;
            fn DeleteObject(ho: *mut c_void) -> i32;
            fn GetDIBits(
                hdc: *mut c_void,
                hbm: *mut c_void,
                start: u32,
                c_lines: u32,
                lpv_bits: *mut c_void,
                lpbmi: *mut BitmapInfo,
                usage: u32,
            ) -> i32;
        }

        let wide = path_to_wide_null(exe);
        // SAFETY: Loads `exe` as a read-only resource module, decodes icon
        // `32512` at 32x32 into a stack-owned BGRA buffer, frees all Win32
        // handles on every exit path, and queries `WM_GETICON` on `hwnd`.
        unsafe {
            let hmod = LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_IMAGE_RESOURCE,
            );
            if hmod.is_null() {
                return Err(format!(
                    "LoadLibraryExW failed on {}: {}",
                    exe.display(),
                    std::io::Error::last_os_error()
                ));
            }
            let hicon = LoadImageW(
                hmod,
                WINDOWS_APP_ICON_RESOURCE_ID as *const u16,
                IMAGE_ICON,
                32,
                32,
                0,
            );
            if hicon.is_null() {
                let err = std::io::Error::last_os_error();
                let _ = FreeLibrary(hmod);
                return Err(format!(
                    "LoadImageW failed for PE icon resource 32512 in {}: {err}",
                    exe.display()
                ));
            }
            let mut info = IconInfo {
                f_icon: 0,
                x_hotspot: 0,
                y_hotspot: 0,
                hbm_mask: std::ptr::null_mut(),
                hbm_color: std::ptr::null_mut(),
            };
            let got_info = GetIconInfo(hicon, &mut info);
            if got_info == 0 || info.hbm_color.is_null() {
                let err = std::io::Error::last_os_error();
                if !info.hbm_mask.is_null() {
                    let _ = DeleteObject(info.hbm_mask);
                }
                if !info.hbm_color.is_null() {
                    let _ = DeleteObject(info.hbm_color);
                }
                let _ = DestroyIcon(hicon);
                let _ = FreeLibrary(hmod);
                return Err(format!("GetIconInfo failed for PE icon 32512: {err}"));
            }

            let mut bgra = vec![0u8; 32 * 32 * 4];
            let mut bmi = BitmapInfo {
                bmi_header: BitmapInfoHeader {
                    bi_size: std::mem::size_of::<BitmapInfoHeader>() as u32,
                    bi_width: 32,
                    bi_height: -32,
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: 0,
                    bi_size_image: 0,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                bmi_colors: [0],
            };
            let hdc = CreateCompatibleDC(std::ptr::null_mut());
            let lines = GetDIBits(
                hdc,
                info.hbm_color,
                0,
                32,
                bgra.as_mut_ptr().cast(),
                &mut bmi,
                DIB_RGB_COLORS,
            );
            let _ = DeleteDC(hdc);
            let _ = DeleteObject(info.hbm_mask);
            let _ = DeleteObject(info.hbm_color);
            let _ = DestroyIcon(hicon);
            let _ = FreeLibrary(hmod);

            if lines != 32 {
                return Err(format!("GetDIBits copied {lines}/32 scan lines for icon 32512"));
            }

            let rgb_at = |x: usize, y: usize| -> (u8, u8, u8) {
                let o = (y * 32 + x) * 4;
                (bgra[o + 2], bgra[o + 1], bgra[o])
            };
            let top = rgb_at(16, 2);
            let bottom = rgb_at(16, 28);
            let prompt = rgb_at(13, 16);
            if !(top.0 > 100 && top.0 > top.2.saturating_add(40))
                || !(bottom.0 > 150 && bottom.0 > bottom.2.saturating_add(40))
                || !(prompt.1 > 180 && prompt.2 > 180)
            {
                return Err(format!(
                    "Embedded PE icon 32512 did not match terminal-and-tunnel artwork: top={top:?} bottom={bottom:?} prompt={prompt:?}"
                ));
            }

            if hwnd != 0 {
                // A visible native window can precede the setup callback that
                // applies its icons. Poll both handles instead of rejecting that
                // transient startup state; the deadline still catches a missing
                // or failed icon assignment.
                let deadline = std::time::Instant::now()
                    + std::time::Duration::from_secs(30);
                let (small, big) = loop {
                    let small = SendMessageW(hwnd, WM_GETICON, ICON_SMALL, 0);
                    let big = SendMessageW(hwnd, WM_GETICON, ICON_BIG, 0);
                    if (small != 0 && big != 0) || std::time::Instant::now() >= deadline {
                        break (small, big);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(250));
                };
                if small == 0 || big == 0 {
                    return Err(format!(
                        "Main window is missing Win32 icon handle(s): ICON_SMALL={small:#x} ICON_BIG={big:#x}"
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod win_imp {
    use std::path::Path;

    use super::{WindowsDaclReport, WindowsTcpListener};

    fn unsupported() -> String {
        "Windows harness primitives are only available on Windows".to_string()
    }

    pub(super) fn windows_probe_directory_symlink(
        _target: &Path,
        _link: &Path,
    ) -> Result<std::path::PathBuf, String> {
        Err(unsupported())
    }

    pub(super) fn windows_file_dacl_report(_path: &Path) -> Result<WindowsDaclReport, String> {
        Err(unsupported())
    }

    pub(super) fn write_windows_owner_only_test_record(
        _path: &Path,
        _text: &[u8],
        _inherited: bool,
    ) -> Result<(), String> {
        Err(unsupported())
    }

    pub(super) fn windows_process_tree(_root_pid: u32) -> Result<Vec<u32>, String> {
        Err(unsupported())
    }

    pub(super) fn windows_terminate_process_tree(_root_pid: u32) {}

    pub(super) fn windows_tcp_listeners_for_pid(
        _pid: u32,
    ) -> Result<Vec<WindowsTcpListener>, String> {
        Err(unsupported())
    }

    pub(super) fn windows_find_main_window(_pid: u32, _title_prefix: &str) -> Option<isize> {
        None
    }

    pub(super) fn windows_activate_window(_hwnd: isize) {}

    pub(super) fn windows_close_main_window(_hwnd: isize) {}

    pub(super) fn windows_uia_visible_controls(
        _hwnd: isize,
        _limit: usize,
    ) -> Result<Vec<String>, String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_has_control(
        _hwnd: isize,
        _name: &str,
        _kind: &str,
    ) -> Result<bool, String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_has_name_containing(
        _hwnd: isize,
        _substring: &str,
    ) -> Result<bool, String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_click_control(
        _hwnd: isize,
        _name: &str,
        _kind: &str,
    ) -> Result<(), String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_replace_backup_categories(_hwnd: isize) -> Result<usize, String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_read_edit_value(
        _hwnd: isize,
        _name: &str,
    ) -> Result<Option<String>, String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_click_edit_and_type(
        _hwnd: isize,
        _name: &str,
        _value: &str,
    ) -> Result<(), String> {
        Err(unsupported())
    }

    pub(super) fn windows_send_escape() -> Result<(), String> {
        Err(unsupported())
    }

    pub(super) fn windows_uia_select_open_dialog_file(
        _main_hwnd: isize,
        _file_path: &str,
    ) -> Result<(), String> {
        Err(unsupported())
    }

    pub(super) fn windows_verify_app_icon(_exe: &Path, _hwnd: isize) -> Result<(), String> {
        Err(unsupported())
    }
}
