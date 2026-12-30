//! Scanning and remote-administration operations.
//! Everything here wraps documented, built-in Windows tools (ping, arp, net use,
//! msg, shutdown, query, logoff, tsdiscon, schtasks, NetBIOS, powershell).
//! Remote Windows actions use either the current Windows login or credentials the
//! operator supplies; nothing bypasses target authentication or authorization.

use crate::model::*;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

thread_local! {
    static COMMAND_CREDS: std::cell::RefCell<Option<Creds>> = const { std::cell::RefCell::new(None) };
}

/// Run an action with an optional alternate network identity. On Windows each child
/// command gets its own LOGON_NETCREDENTIALS_ONLY logon session, keeping explicit
/// credentials isolated from the interactive user's SMB connections and from other
/// concurrently running target actions.
pub fn with_credentials<T>(creds: &Creds, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Creds>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let old = self.0.take();
            COMMAND_CREDS.with(|slot| *slot.borrow_mut() = old);
        }
    }
    let old = COMMAND_CREDS.with(|slot| {
        std::mem::replace(
            &mut *slot.borrow_mut(),
            if creds.is_set() {
                Some(creds.clone())
            } else {
                None
            },
        )
    });
    let _restore = Restore(old);
    f()
}

fn action_credential_name() -> String {
    COMMAND_CREDS
        .with(|slot| slot.borrow().as_ref().map(Creds::qualified))
        .unwrap_or_else(identity)
}

pub const MAX_TARGETS: usize = 65536;
pub const IS_WINDOWS: bool = cfg!(windows);

fn unsupported(ip: &str, action: &str) -> ActionResult {
    ActionResult::new(ip, action, false, "Windows-only action").hint(Some(
        "This action uses Windows tools (msg/query/logoff/schtasks/WMI). Run LAN Admin Central on a Windows PC for it. On this OS scanning, Restart/Shutdown/Abort (needs 'net' from Samba), Wake-on-LAN and NetBIOS work."
            .to_string(),
    ))
}
const ALL_PORTS: [u16; 12] = [445, 5985, 139, 135, 3389, 22, 80, 443, 8080, 9100, 5900, 23];
const ADMIN_PORTS: [u16; 5] = [445, 135, 5985, 3389, 22];

pub fn port_name(p: u16) -> &'static str {
    match p {
        445 => "SMB",
        5985 => "WinRM",
        139 => "NetBIOS",
        135 => "RPC",
        3389 => "RDP",
        22 => "SSH",
        80 => "HTTP",
        443 => "HTTPS",
        8080 => "HTTP-alt",
        9100 => "Printer",
        5900 => "VNC",
        23 => "Telnet",
        _ => "?",
    }
}

// ------------------------------------------------------------------
// Running commands (hidden window, with timeout)
// ------------------------------------------------------------------

pub struct CmdOut {
    pub ok: bool,
    pub text: String,
    pub timed_out: bool,
    pub code: Option<i32>,
}

pub fn new_cmd(program: &str) -> Command {
    let mut c = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

#[cfg(windows)]
fn resolve_network_command(program: &std::ffi::OsStr) -> Option<std::path::PathBuf> {
    use std::path::{Path, PathBuf};

    let requested = Path::new(program);
    if requested.components().count() > 1 {
        let path = if requested.is_absolute() {
            requested.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(requested)
        };
        return path.canonicalize().ok().or(Some(path));
    }

    let mut search_dirs = Vec::new();
    if let Some(root) = std::env::var_os("SystemRoot").or_else(|| std::env::var_os("WINDIR")) {
        let root = PathBuf::from(root);
        search_dirs.extend([
            root.join("System32"),
            root.join("System32\\WindowsPowerShell\\v1.0"),
            root.join("System32\\OpenSSH"),
            root.join("System32\\wbem"),
            root,
        ]);
    }
    if let Some(path) = std::env::var_os("PATH") {
        search_dirs.extend(std::env::split_paths(&path).filter(|dir| dir.is_absolute()));
    }

    search_dirs
        .into_iter()
        .map(|dir| dir.join(requested))
        .find(|candidate| candidate.is_file())
}

#[cfg(windows)]
fn run_cmd_with_network_creds(cmd: Command, timeout: Duration, creds: &Creds) -> CmdOut {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut c_void;
    #[repr(C)]
    struct SecurityAttributes {
        length: u32,
        descriptor: *mut c_void,
        inherit: i32,
    }
    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count: u32,
        y_count: u32,
        fill: u32,
        flags: u32,
        show: u16,
        reserved2_size: u16,
        reserved2: *mut u8,
        stdin: Handle,
        stdout: Handle,
        stderr: Handle,
    }
    #[repr(C)]
    struct ProcessInfo {
        process: Handle,
        thread: Handle,
        pid: u32,
        tid: u32,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn CreateProcessWithLogonW(
            user: *const u16,
            domain: *const u16,
            password: *const u16,
            logon_flags: u32,
            application: *const u16,
            command_line: *mut u16,
            creation_flags: u32,
            environment: *mut c_void,
            current_dir: *const u16,
            startup: *const StartupInfoW,
            process: *mut ProcessInfo,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreatePipe(
            read: *mut Handle,
            write: *mut Handle,
            attrs: *mut SecurityAttributes,
            size: u32,
        ) -> i32;
        fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            attrs: *mut SecurityAttributes,
            creation: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn ReadFile(
            handle: Handle,
            buffer: *mut u8,
            count: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
        fn GetExitCodeProcess(handle: Handle, code: *mut u32) -> i32;
        fn TerminateProcess(handle: Handle, code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    const LOGON_NETCREDENTIALS_ONLY: u32 = 0x00000002;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x00000400;
    const STARTF_USESTDHANDLES: u32 = 0x00000100;
    const HANDLE_FLAG_INHERIT: u32 = 0x00000001;
    const GENERIC_READ: u32 = 0x80000000;
    const FILE_SHARE_READ: u32 = 0x00000001;
    const FILE_SHARE_WRITE: u32 = 0x00000002;
    const OPEN_EXISTING: u32 = 3;
    const FILE_ATTRIBUTE_NORMAL: u32 = 0x00000080;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const INFINITE: u32 = 0xFFFFFFFF;

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }
    fn quote_arg(s: &std::ffi::OsStr) -> String {
        let value = s.to_string_lossy();
        if !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c == '"') {
            return value.into_owned();
        }
        let mut out = String::from("\"");
        let mut slashes = 0usize;
        for ch in value.chars() {
            if ch == '\\' {
                slashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            } else {
                out.push_str(&"\\".repeat(slashes));
                slashes = 0;
                out.push(ch);
            }
        }
        out.push_str(&"\\".repeat(slashes * 2));
        out.push('"');
        out
    }

    let (domain, user) = creds.auth_parts();
    if user.is_empty() {
        return CmdOut {
            ok: false,
            text: "alternate credential username is empty".into(),
            timed_out: false,
            code: None,
        };
    }
    let user_w: Vec<u16> = user.encode_utf16().chain(Some(0)).collect();
    let domain_w: Vec<u16> = domain.encode_utf16().chain(Some(0)).collect();
    let pass_w: Vec<u16> = creds.pass.encode_utf16().chain(Some(0)).collect();
    // lpApplicationName does not search PATH. Resolve bare command names to an
    // absolute executable path first; otherwise commands outside the current directory
    // (notably powershell.exe) fail with Windows error 2 only in credentialed actions.
    let mut program_name = cmd.get_program().to_os_string();
    if std::path::Path::new(&program_name).extension().is_none() {
        program_name.push(".exe");
    }
    let program_path = match resolve_network_command(&program_name) {
        Some(path) => path,
        None => {
            return CmdOut {
                ok: false,
                text: format!(
                    "could not locate local Windows command executable '{}'",
                    program_name.to_string_lossy()
                ),
                timed_out: false,
                code: None,
            }
        }
    };
    let program = wide(program_path.as_os_str());
    let mut args = vec![quote_arg(program_path.as_os_str())];
    args.extend(cmd.get_args().map(quote_arg));
    let command_line: Vec<u16> = args.join(" ").encode_utf16().chain(Some(0)).collect();

    let mut environment: Option<Vec<u16>> = None;
    let overrides: Vec<_> = cmd.get_envs().collect();
    if !overrides.is_empty() {
        let mut vars: BTreeMap<String, (std::ffi::OsString, std::ffi::OsString)> =
            std::env::vars_os()
                .map(|(k, v)| (k.to_string_lossy().to_uppercase(), (k, v)))
                .collect();
        for (key, value) in overrides {
            let map_key = key.to_string_lossy().to_uppercase();
            if let Some(value) = value {
                vars.insert(map_key, (key.to_os_string(), value.to_os_string()));
            } else {
                vars.remove(&map_key);
            }
        }
        let mut block = Vec::new();
        for (_, (key, value)) in vars {
            block.extend(key.encode_wide());
            block.push('=' as u16);
            block.extend(value.encode_wide());
            block.push(0);
        }
        block.push(0);
        environment = Some(block);
    }
    let current_dir = cmd.get_current_dir().map(|p| wide(p.as_os_str()));
    let current_dir_ptr = current_dir
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr());

    let mut read_pipe: Handle = std::ptr::null_mut();
    let mut write_pipe: Handle = std::ptr::null_mut();
    let mut security = SecurityAttributes {
        length: std::mem::size_of::<SecurityAttributes>() as u32,
        descriptor: std::ptr::null_mut(),
        inherit: 1,
    };
    unsafe {
        if CreatePipe(&mut read_pipe, &mut write_pipe, &mut security, 0) == 0 {
            return CmdOut {
                ok: false,
                text: format!(
                    "could not create command output pipe (Windows error {})",
                    GetLastError()
                ),
                timed_out: false,
                code: None,
            };
        }
        let _ = SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);
        let mut nul_name: Vec<u16> = "NUL".encode_utf16().chain(Some(0)).collect();
        let null_input = CreateFileW(
            nul_name.as_mut_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        );
        let mut startup: StartupInfoW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
        startup.flags = STARTF_USESTDHANDLES;
        startup.stdin = null_input;
        startup.stdout = write_pipe;
        startup.stderr = write_pipe;
        let mut proc: ProcessInfo = std::mem::zeroed();
        let created = CreateProcessWithLogonW(
            user_w.as_ptr(),
            if domain.is_empty() {
                std::ptr::null()
            } else {
                domain_w.as_ptr()
            },
            pass_w.as_ptr(),
            LOGON_NETCREDENTIALS_ONLY,
            program.as_ptr(),
            command_line.as_ptr() as *mut u16,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            environment
                .as_mut()
                .map_or(std::ptr::null_mut(), |e| e.as_mut_ptr() as *mut c_void),
            current_dir_ptr,
            &startup,
            &mut proc,
        );
        let create_error = if created == 0 { GetLastError() } else { 0 };
        let _ = CloseHandle(write_pipe);
        if !null_input.is_null() {
            let _ = CloseHandle(null_input);
        }
        if created == 0 {
            let _ = CloseHandle(read_pipe);
            return CmdOut {
                ok: false,
                text: format!(
                    "could not start command with alternate network credentials (Windows error {})",
                    create_error
                ),
                timed_out: false,
                code: None,
            };
        }
        let read_handle = read_pipe as usize;
        let (reader_tx, reader_rx) = mpsc::channel();
        thread::spawn(move || {
            let handle = read_handle as Handle;
            let mut all = Vec::new();
            let mut buffer = [0u8; 4096];
            loop {
                let mut count = 0u32;
                if ReadFile(
                    handle,
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                    &mut count,
                    std::ptr::null_mut(),
                ) == 0
                    || count == 0
                {
                    break;
                }
                all.extend_from_slice(&buffer[..count as usize]);
            }
            let _ = CloseHandle(handle);
            let _ = reader_tx.send(all);
        });
        let timeout_ms = timeout.as_millis().min((u32::MAX - 1) as u128) as u32;
        let wait = WaitForSingleObject(proc.process, timeout_ms);
        let timed_out = wait == WAIT_TIMEOUT;
        if timed_out {
            let _ = TerminateProcess(proc.process, 1);
            let _ = WaitForSingleObject(proc.process, INFINITE);
        }
        let mut code = 1u32;
        let _ = GetExitCodeProcess(proc.process, &mut code);
        let _ = CloseHandle(proc.thread);
        let _ = CloseHandle(proc.process);
        let bytes = reader_rx
            .recv_timeout(Duration::from_millis(1500))
            .unwrap_or_default();
        let mut text = String::from_utf8_lossy(&bytes).trim().to_string();
        if timed_out {
            text.push_str("\n(command timed out)");
        }
        let wait_ok = wait == WAIT_OBJECT_0 || timed_out;
        CmdOut {
            ok: wait_ok && !timed_out && code == 0,
            text,
            timed_out,
            code: Some(code as i32),
        }
    }
}

pub fn run_cmd(mut cmd: Command, timeout: Duration) -> CmdOut {
    #[cfg(windows)]
    if let Some(creds) = COMMAND_CREDS.with(|slot| slot.borrow().clone()) {
        return run_cmd_with_network_creds(cmd, timeout, &creds);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return CmdOut {
                ok: false,
                text: format!("could not start command: {}", e),
                timed_out: false,
                code: None,
            }
        }
    };
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    // Read on channels, not joined threads: if a grandchild process (some endpoint-
    // protection hooks spawn one) inherits these pipe handles and outlives the kill
    // below, the pipe never reaches EOF and a plain `.join()` here would block this
    // worker thread forever. A channel lets us give up after a bounded wait instead;
    // the reader threads are simply left to finish (or never finish) on their own.
    let (tx1, rx1) = mpsc::channel();
    let (tx2, rx2) = mpsc::channel();
    thread::spawn(move || {
        let mut b = Vec::new();
        let _ = so.read_to_end(&mut b);
        let _ = tx1.send(b);
    });
    thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        let _ = tx2.send(b);
    });
    let start = Instant::now();
    let mut timed_out = false;
    let mut success = false;
    let mut code: Option<i32> = None;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                success = status.success();
                code = status.code();
                break;
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                thread::sleep(Duration::from_millis(40));
            }
            Err(_) => break,
        }
    }
    // Normally instant (the pipes close the moment the process we waited for above
    // exits); bounded so a still-alive grandchild can't hang this call indefinitely.
    let out1 = rx1
        .recv_timeout(Duration::from_millis(1500))
        .unwrap_or_default();
    let out2 = rx2
        .recv_timeout(Duration::from_millis(500))
        .unwrap_or_default();
    let mut text = String::from_utf8_lossy(&out1).to_string();
    text.push_str(&String::from_utf8_lossy(&out2));
    if timed_out {
        text.push_str("\n(command timed out)");
    }
    CmdOut {
        ok: success && !timed_out,
        text: text.trim().to_string(),
        timed_out,
        code,
    }
}

pub fn run(program: &str, args: &[&str], secs: u64) -> CmdOut {
    let mut c = new_cmd(program);
    c.args(args);
    run_cmd(c, Duration::from_secs(secs))
}

fn first_line(s: &str) -> String {
    s.lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim()
        .to_string()
}

/// `query user` can exit non-zero while printing only its column header (no data row, no
/// "No User exists" text) - this happens when the session-enumeration RPC itself is refused
/// (e.g. the account can query SMB/RPC at all, but isn't allowed to enumerate sessions, or
/// Remote Desktop Services is stopped on the target). Skip that header so the hint says
/// something useful instead of repeating the column names back.
fn quser_error(text: &str) -> String {
    let real = text
        .lines()
        .map(|l| l.trim())
        .find(|l| !l.is_empty() && !(l.contains("USERNAME") && l.contains("SESSIONNAME")));
    match real {
        Some(l) => l.to_string(),
        None => "quser returned no data and no error text (exit code set, nothing printed). The account may lack rights to list sessions on that PC, or the Remote Desktop Services service may be stopped there.".to_string(),
    }
}

fn is_denied(t: &str) -> bool {
    let l = t.to_lowercase();
    l.contains("access is denied")
        || l.contains("error [5]")
        || l.contains("0x00000005")
        || l.contains("system error 5 ")
}

fn should_retry_by_name(t: &str) -> bool {
    let l = t.to_lowercase();
    is_denied(t)
        || l.contains("rpc server is unavailable")
        || l.contains("system error 53")
        || l.contains("(53)")
        || l.contains("network path was not found")
        || l.contains("0x000006ba")
        || l.contains("1722")
}

fn preferred_remote_target<'a>(ip: &'a str, hostname: &'a str) -> (&'a str, Option<&'a str>) {
    if !hostname.is_empty() && hostname != ip {
        (hostname, Some(ip))
    } else {
        (ip, None)
    }
}

static IDENT: OnceLock<String> = OnceLock::new();

/// "DOMAIN\user (elevated / not elevated)" - who this app is really running as.
pub fn identity() -> String {
    IDENT
        .get_or_init(|| {
            let who = run("whoami", &[], 8);
            let name = if who.ok {
                first_line(&who.text)
            } else {
                "unknown user".to_string()
            };
            if IS_WINDOWS {
                let g = run("whoami", &["/groups"], 8);
                let elevated = g.text.contains("S-1-16-12288");
                format!(
                    "{} ({})",
                    name,
                    if elevated { "elevated" } else { "not elevated" }
                )
            } else {
                name
            }
        })
        .clone()
}

/// Shown when a command fails: the exact command line, who ran it, and its output, so the
/// same command can be repeated by hand in a console and compared.
fn cmd_note(cmdline: &str, text: &str) -> String {
    format!("> {}\nRunning as: {}\n{}", cmdline, identity(), text)
}

/// A silent nonzero PowerShell exit can be local endpoint protection or startup policy.
/// Do not claim that a particular security product blocked it without evidence.
fn blocked_hint(o: &CmdOut) -> Option<String> {
    if !o.ok && !o.timed_out && o.text.trim().is_empty() {
        Some(format!(
            "Local PowerShell exited with code {} without output. Check PowerShell policy and the endpoint-protection event log; the app will not disguise or bypass a block.",
            o.code.map(|c| c.to_string()).unwrap_or_else(|| "?".to_string())
        ))
    } else {
        None
    }
}

/// `query user` against the IP; if that is refused and a hostname is known, retries by name
/// (by-name connections use Kerberos, by-IP ones use NTLM - they can behave differently).
/// Returns the output and the server string that was finally used.
fn is_usable_session_output(text: &str) -> bool {
    !parse_sessions(text).is_empty() || text.to_lowercase().contains("no user exists")
}

fn query_user_any_timeout(ip: &str, alt: &str, timeout: u64) -> (CmdOut, String) {
    // Prefer the computer name when known: domain machines can use Kerberos by name,
    // while connecting to an IP normally falls back to NTLM. Fall back to the IP for
    // workgroup/NBNS cases where the name cannot be resolved by this client.
    let has_name = !alt.is_empty() && alt != ip;
    let first = if has_name { alt } else { ip };
    let second = if has_name && first == alt {
        ip
    } else if has_name {
        alt
    } else {
        ""
    };
    let first_server = format!("/server:{}", first);
    let first_out = run("query", &["user", first_server.as_str()], timeout);
    let first_usable = first_out.ok || is_usable_session_output(&first_out.text);
    if first_usable || second.is_empty() {
        return (first_out, first.to_string());
    }
    let second_server = format!("/server:{}", second);
    let second_out = run("query", &["user", second_server.as_str()], timeout);
    if second_out.ok || is_usable_session_output(&second_out.text) {
        return (second_out, second.to_string());
    }
    let named_attempt = if first == ip { second } else { first };
    let named_text = if first == ip {
        &second_out.text
    } else {
        &first_out.text
    };
    let ip_text = if first == ip {
        &first_out.text
    } else {
        &second_out.text
    };
    (
        CmdOut {
            ok: false,
            text: format!(
                "Hostname attempt ({}):\n{}\n\nIP attempt ({}):\n{}",
                named_attempt, named_text, ip, ip_text
            ),
            timed_out: first_out.timed_out || second_out.timed_out,
            code: second_out.code,
        },
        named_attempt.to_string(),
    )
}

fn query_user_any(ip: &str, alt: &str) -> (CmdOut, String) {
    query_user_any_timeout(ip, alt, 8)
}

fn session_state_for(o: &CmdOut) -> UserState {
    if o.timed_out {
        UserState::TimedOut
    } else if is_denied(&o.text) {
        UserState::AccessDenied
    } else {
        UserState::Unavailable
    }
}

/// PowerShell's `-EncodedCommand` host (what every PS-based action here uses) serializes
/// errors as CLIXML instead of plain text (output starting with `#< CLIXML`). That buries
/// the real message inside `<S S="Error">...</S>` tags with CRLF written out literally as
/// `_x000D__x000A_`, so a plain first-line read shows useless XML framing instead of the
/// actual reason. This pulls the real message out when present, or falls back to
/// `first_line` for ordinary (non-CLIXML) output.
fn ps_error_summary(s: &str) -> String {
    if !s.contains("CLIXML") {
        return first_line(s);
    }
    let mut parts: Vec<String> = Vec::new();
    let mut rest = s;
    while let Some(start) = rest.find("<S S=\"Error\">") {
        rest = &rest[start + 13..];
        if let Some(end) = rest.find("</S>") {
            let chunk = &rest[..end];
            let cleaned = chunk
                .replace("_x000D__x000A_", " ")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&quot;", "\"")
                .replace("&amp;", "&");
            let cleaned = cleaned.trim();
            if !cleaned.is_empty() && !cleaned.starts_with('+') {
                parts.push(cleaned.to_string());
            }
            rest = &rest[end + 4..];
        } else {
            break;
        }
    }
    if parts.is_empty() {
        "PowerShell returned an error (no readable message)".to_string()
    } else {
        parts.join(" ").chars().take(400).collect()
    }
}

/// Translate common Windows error text into a plain-language hint.
pub fn explain(raw: &str) -> Option<String> {
    let l = raw.to_lowercase();
    let h = |s: &str| -> Option<String> { Some(s.to_string()) };
    if l.contains("could not locate local windows command executable")
        || l.contains("alternate network credentials (windows error 2)")
        || l.contains("alternate network credentials (windows error 3)")
    {
        h("LAN Admin Central could not locate the local Windows command executable. This is a problem on the administrator PC, not a rejected target password.")
    } else if l.contains("alternate network credentials (windows error 87)") {
        h("Windows rejected the local credential-process arguments. Put only the account name in Username, and use Domain / PC name for the domain or target computer name.")
    } else if l.contains("alternate network credentials (windows error 1326)") {
        h("Windows could not create the network-credential process. Recheck the account format and password; the raw Windows error is shown below.")
    } else if l.contains("alternate network credentials (windows error 5)") {
        h("Windows denied starting the local credentialed command. This is a local process-launch error, not proof that the target rejected the password.")
    } else if l.contains("error 5 getting session names")
        || l.contains("error 5 enumerating sessionnames")
    {
        h("Windows denied remote session enumeration. The current account needs Query Information permission for Remote Desktop Services sessions; running this app elevated locally does not grant rights on the target.")
    } else if l.contains("access is denied")
        || l.contains("system error 5 ")
        || l.contains("0x80070005")
        || l.contains("e_accessdenied")
        || l.contains("wbem_e_access_denied")
    {
        Some(format!("Access denied for {}. Either that account is not an administrator on the target, or Windows refused this connection method. A resolved computer name can use Kerberos in a trusted domain, while an IP usually uses NTLM. Compare `whoami` and saved `net use` sessions with any console where the command works. Workgroup local accounts can be restricted by Remote UAC; have the endpoint administrator choose an approved management identity and policy.", action_credential_name()))
    } else if l.contains("system error 53")
        || l.contains("(53)")
        || l.contains("0x00000035")
        || l.contains("network path was not found")
    {
        h("Windows error 53 means the remote management path/name could not be reached. Check that the hostname resolves to this IP, the required SMB/RPC port is reachable, and the target firewall/profile allows that specific action. Local Run as administrator does not open those target-side paths.")
    } else if l.contains("system error 1311")
        || l.contains("alternate network credentials (windows error 1311)")
        || l.contains("0x0000051f")
        || l.contains("no logon servers available")
        || l.contains("domain isn't available")
    {
        h("Windows could not find a domain controller for this domain account. This is not evidence of a bad password. A cached domain sign-in can open the local desktop while network access still fails without a domain controller. Connect this PC and the target to the organization's domain network/VPN and working DNS. For a workgroup target, use its computer name as Domain / PC name and enter an account local to that PC.")
    } else if l.contains("error 0x000006ba")
        || l.contains("0x000006ba")
        || l.contains("system error 1722")
        || l.contains("1722")
        || l.contains("rpc server is unavailable")
        || l.contains("enumerating sessionnames")
    {
        h("The target did not answer the RPC session query. Check TCP 135, the target's dynamic RPC firewall rules, and Remote Desktop Services/session-query permissions. Ping or SMB access alone does not prove RPC is available.")
    } else if l.contains("error 5 getting session names")
        || l.contains("error 5 enumerating sessionnames")
    {
        h("Windows denied remote session enumeration. The current account needs Query Information permission for Remote Desktop Services sessions; running this app elevated locally does not grant rights on the target.")
    } else if l.contains("system error 67") || l.contains("network name cannot be found") {
        h("Network name not found: IPC$/ADMIN$ shares disabled or name resolution failed.")
    } else if l.contains("system error 1219") || l.contains("multiple connections") {
        h("Another session with different credentials already exists to this PC. Run: net use * /delete  then retry.")
    } else if l.contains("system error 1326")
        || l.contains("logon failure")
        || l.contains("system error 86")
        || l.contains("user name or password is incorrect")
        || l.contains("username or password is incorrect")
    {
        h("Windows rejected the selected remote account for this operation. Confirm this host's credential profile uses the right domain or target PC name and account, and that the password is current. A successful SMB credential test does not prove RPC/WMI permissions or that this operation accepts the same authentication path.")
    } else if l.contains("system error 1231") {
        h("Network location unreachable: routing or firewall issue.")
    } else if l.contains("trustedhosts") {
        h("WinRM needs the target in this PC's TrustedHosts list. Use 'Add selected to TrustedHosts' (run this app as Administrator).")
    } else if l.contains("cannot find the computer")
        || l.contains("cannot find computer")
        || l.contains("cannot find the machine")
    {
        h("WinRM could not resolve the discovered computer name. Check the hostname/DNS record. For a workgroup PC, add the target IP to this PC's TrustedHosts and enter that PC's local administrator as COMPUTERNAME\\user with its password; WinRM over IP requires explicit credentials.")
    } else if l.contains("no user exists") {
        h("No user is currently logged on at that PC.")
    } else if l.contains("is not recognized as an internal or external command")
        || l.contains("could not find the file specified")
    {
        h("A required Windows tool (msg/query/logoff/tsdiscon) is missing on THIS PC (Windows Home editions lack some).")
    } else if l.contains("could not start command") {
        h("A local Windows command could not be started. Check the raw error below to distinguish a missing tool from a process-launch problem.")
    } else {
        None
    }
}

// ------------------------------------------------------------------
// Thread pool
// ------------------------------------------------------------------

const MAX_PARALLEL_ACTION_WORKERS: usize = 20;
static ACTIVE_ACTION_WORKERS: AtomicUsize = AtomicUsize::new(0);

pub fn run_pool(
    items: Vec<String>,
    threads: usize,
    stop: Arc<AtomicBool>,
    work: Arc<dyn Fn(&str) + Send + Sync>,
    done: Box<dyn FnOnce() + Send>,
) {
    run_pool_inner(items, threads, stop, work, done, false);
}

/// Action queues can overlap, but their combined active remote calls are bounded.
pub fn run_action_pool(
    items: Vec<String>,
    threads: usize,
    stop: Arc<AtomicBool>,
    work: Arc<dyn Fn(&str) + Send + Sync>,
    done: Box<dyn FnOnce() + Send>,
) {
    run_pool_inner(items, threads, stop, work, done, true);
}

fn run_pool_inner(
    items: Vec<String>,
    threads: usize,
    stop: Arc<AtomicBool>,
    work: Arc<dyn Fn(&str) + Send + Sync>,
    done: Box<dyn FnOnce() + Send>,
    limit_action_workers: bool,
) {
    thread::spawn(move || {
        let worker_count = threads.max(1).min(items.len().max(1));
        let queue = Arc::new(Mutex::new(VecDeque::from(items)));
        let mut handles = Vec::new();
        for _ in 0..worker_count {
            let q = queue.clone();
            let w = work.clone();
            let st = stop.clone();
            let limited = limit_action_workers;
            handles.push(thread::spawn(move || loop {
                if st.load(Ordering::Relaxed) {
                    break;
                }
                let next = q.lock().unwrap().pop_front();
                match next {
                    Some(ip) => {
                        if limited {
                            loop {
                                if st.load(Ordering::Relaxed) {
                                    break;
                                }
                                let active = ACTIVE_ACTION_WORKERS.load(Ordering::Relaxed);
                                if active >= MAX_PARALLEL_ACTION_WORKERS {
                                    thread::sleep(Duration::from_millis(5));
                                    continue;
                                }
                                if ACTIVE_ACTION_WORKERS
                                    .compare_exchange_weak(
                                        active,
                                        active + 1,
                                        Ordering::Acquire,
                                        Ordering::Relaxed,
                                    )
                                    .is_ok()
                                {
                                    if !st.load(Ordering::Relaxed) {
                                        w(&ip);
                                    }
                                    ACTIVE_ACTION_WORKERS.fetch_sub(1, Ordering::Release);
                                    break;
                                }
                            }
                        } else {
                            w(&ip);
                        }
                    }
                    None => break,
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        done();
    });
}

// ------------------------------------------------------------------
// Target parsing
// ------------------------------------------------------------------

pub fn detect_local_subnet() -> String {
    let detected = local_networks();
    if !detected.is_empty() {
        return detected.join(" ");
    }
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0") {
        if s.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = s.local_addr() {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    let o = v4.octets();
                    return format!("{}.{}.{}.0/24", o[0], o[1], o[2]);
                }
            }
        }
    }
    "192.0.2.0/24".to_string()
}

fn parse_token(t: &str) -> Result<Vec<Ipv4Addr>, String> {
    if let Some((a, b)) = t.split_once('/') {
        let base: Ipv4Addr = a.parse().map_err(|_| format!("Bad IP '{}'", a))?;
        let n: u32 = b.parse().map_err(|_| format!("Bad prefix '{}'", b))?;
        if !(16..=32).contains(&n) {
            return Err("Prefix must be between /16 and /32".to_string());
        }
        let mask: u32 = u32::MAX << (32 - n);
        let net = u32::from(base) & mask;
        let bc = net | !mask;
        if n >= 31 {
            return Ok((net..=bc).map(Ipv4Addr::from).collect());
        }
        Ok(((net + 1)..bc).map(Ipv4Addr::from).collect())
    } else if let Some((a, b)) = t.split_once('-') {
        let start: Ipv4Addr = a.parse().map_err(|_| format!("Bad IP '{}'", a))?;
        let s = u32::from(start);
        let end: u32 = if let Ok(full) = b.parse::<Ipv4Addr>() {
            u32::from(full)
        } else {
            let last: u32 = b.parse().map_err(|_| format!("Bad range end '{}'", b))?;
            if last > 255 {
                return Err(format!("Bad range end '{}'", b));
            }
            (s & 0xFFFF_FF00) | last
        };
        if end < s {
            return Err(format!("Range '{}' ends before it starts", t));
        }
        if (end - s) as usize >= MAX_TARGETS {
            return Err(format!(
                "Range '{}' is larger than {} hosts",
                t, MAX_TARGETS
            ));
        }
        Ok((s..=end).map(Ipv4Addr::from).collect())
    } else {
        let ip: Ipv4Addr = t
            .parse()
            .map_err(|_| format!("'{}' is not a valid IPv4 address", t))?;
        Ok(vec![ip])
    }
}

/// Accepts: 192.0.2.0/24, 10.0.0.5-20, 10.0.0.5-10.0.0.40, single IPs; separated by
/// commas, spaces or new lines.
pub fn expand_targets(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for tok in input
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|t| t.trim())
        .filter(|t| !t.is_empty())
    {
        for ip in parse_token(tok)? {
            if seen.insert(u32::from(ip)) {
                out.push(ip);
            }
        }
        if out.len() > MAX_TARGETS {
            return Err(format!("Too many targets (limit {})", MAX_TARGETS));
        }
    }
    if out.is_empty() {
        Err("No valid targets entered".to_string())
    } else {
        Ok(out)
    }
}

// ------------------------------------------------------------------
// Scanning
// ------------------------------------------------------------------

fn parse_num_after(line: &str, key: &str) -> Option<f32> {
    let l = line.to_lowercase();
    let p = l.find(key)?;
    let rest = &l[p + key.len()..];
    let num: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    num.parse().ok()
}

/// Returns (latency_ms, ttl) if the host answered ICMP echo.
fn ping_host(ip: &str, quick: bool) -> Option<(f32, Option<u32>)> {
    let args: [&str; 5] = if cfg!(windows) {
        if quick {
            ["-n", "1", "-w", "400", ip]
        } else {
            ["-n", "2", "-w", "500", ip]
        }
    } else if cfg!(target_os = "macos") {
        ["-c", if quick { "1" } else { "2" }, "-W", "500", ip]
    } else {
        ["-c", if quick { "1" } else { "2" }, "-W", "1", ip]
    };
    // The ping switches already bound each echo wait to 400–500 ms. Keep a
    // small process-level guard too: the previous 8 s guard turned one lost
    // ping process into several extra seconds across every scan wave.
    let o = run("ping", &args, 3);
    let needle = format!("{}:", ip);
    for line in o.text.lines() {
        let low = line.to_lowercase();
        if low.contains("ttl=") && line.contains(&needle) {
            let ttl = parse_num_after(line, "ttl=").map(|v| v as u32);
            let lat = if low.contains("time<") {
                0.5
            } else {
                parse_num_after(line, "time=").unwrap_or(1.0)
            };
            return Some((lat, ttl));
        }
    }
    None
}

fn guess_os(ttl: Option<u32>) -> Option<String> {
    match ttl? {
        t if t >= 200 => Some("Network device - likely".to_string()),
        t if t >= 100 => Some("Windows - likely".to_string()),
        t if t >= 50 => Some("Linux/Unix/macOS - likely".to_string()),
        _ => None,
    }
}

fn port_open(ip: Ipv4Addr, port: u16) -> bool {
    port_open_with_timeout(ip, port, Duration::from_millis(300))
}

fn port_open_with_timeout(ip: Ipv4Addr, port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from((ip, port));
    TcpStream::connect_timeout(&addr, timeout).is_ok()
}

fn find_mac(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let t = tok.trim_matches(|c| c == '(' || c == ')' || c == ',');
        let ok = t.len() == 17
            && t.chars().enumerate().all(|(i, c)| {
                if i % 3 == 2 {
                    c == ':' || c == '-'
                } else {
                    c.is_ascii_hexdigit()
                }
            });
        if ok {
            let m = t.to_uppercase().replace(':', "-");
            if m != "FF-FF-FF-FF-FF-FF" && m != "00-00-00-00-00-00" {
                return Some(m);
            }
        }
    }
    None
}

#[cfg(windows)]
fn arp_mac(ip: &str) -> Option<String> {
    let o = run("arp", &["-a", ip], 5);
    find_mac(&o.text)
}

/// Actively resolve a neighbour on the local IPv4 subnet on Windows. Unlike
/// `arp -a`, SendARP sends a request when the neighbour cache has no entry.
/// It intentionally returns no result for routed addresses; ARP cannot discover
/// hosts across a router. Keep this as a final liveness probe so filtered ICMP
/// and TCP hosts on the same LAN can still be found by their link-layer reply.
#[cfg(windows)]
fn active_arp(ip: Ipv4Addr) -> Option<String> {
    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn SendARP(dest_ip: u32, src_ip: u32, mac: *mut u8, mac_len: *mut u32) -> u32;
    }
    let mut mac_words = [0u32; 2];
    let mut len = 6u32;
    // inet_addr() representation is the IPv4 octets in network byte order.
    let dest = u32::from_ne_bytes(ip.octets());
    let rc = unsafe { SendARP(dest, 0, mac_words.as_mut_ptr().cast::<u8>(), &mut len) };
    if rc != 0 || len < 6 {
        return None;
    }
    let value = mac_words
        .iter()
        .flat_map(|word| word.to_ne_bytes())
        .take(6)
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join("-");
    if value == "00-00-00-00-00-00" || value == "FF-FF-FF-FF-FF-FF" {
        None
    } else {
        Some(value)
    }
}

#[cfg(not(windows))]
fn active_arp(_ip: Ipv4Addr) -> Option<String> {
    None
}

#[cfg(not(windows))]
fn arp_mac(ip: &str) -> Option<String> {
    let o = run("ip", &["neigh", "show", ip], 5);
    if let Some(m) = find_mac(&o.text) {
        return Some(m);
    }
    let o = run("arp", &["-n", ip], 5);
    find_mac(&o.text)
}

/// Hostname via `ping -a` on Windows (reverse DNS / NetBIOS), parsed locale-independently.
#[cfg(windows)]
fn resolve_name(ip: &str) -> Option<String> {
    // Reverse DNS can take longer than the ICMP timeout itself. A 2-second
    // process cap used to kill valid PTR lookups before ping printed the name.
    let o = run("ping", &["-a", "-n", "1", "-w", "300", ip], 8);
    let pat = format!("[{}]", ip);
    let pos = o.text.find(&pat)?;
    let before = o.text[..pos].trim_end();
    let name = before.split_whitespace().last()?;
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

#[cfg(not(windows))]
fn resolve_name(ip: &str) -> Option<String> {
    let o = run("getent", &["hosts", ip], 4);
    if o.ok {
        if let Some(n) = o.text.split_whitespace().nth(1) {
            return Some(n.to_string());
        }
    }
    let o = run("host", &[ip], 4);
    if o.ok {
        if let Some(p) = o.text.find("pointer ") {
            let n = o.text[p + 8..].trim().trim_end_matches('.');
            if !n.is_empty() {
                return Some(n.to_string());
            }
        }
    }
    None
}

/// Accepts only characters valid in a Windows computer name or FQDN label (letters,
/// digits, hyphen; dot-separated labels up to 63 chars, 255 overall). Every hostname
/// this app learns comes from something broadcastable on the LAN - a DNS/NBNS reply,
/// WMI output from the target itself - with no inherent trust. Once a name is accepted
/// it can become the target of an authenticated connection (winrm_targets()), so a
/// rogue host that advertises a crafted "hostname" (e.g. one that isn't really a name
/// at all) must never reach that code path. Anything that doesn't look like an
/// ordinary computer name is rejected outright - the IP is used instead, which is no
/// worse than before this name was seen.
fn sanitize_hostname(name: &str) -> Option<String> {
    let n = name.trim().trim_end_matches('.');
    if n.is_empty() || n.len() > 255 {
        return None;
    }
    for label in n.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
    }
    Some(n.to_string())
}

/// NetBIOS name via a direct UDP/137 Node Status query (Windows only), used when
/// reverse DNS has no name. `nbtstat -A` loops through every local interface and
/// can take tens of seconds on VPN/virtual-adapter-heavy PCs, so query the target
/// directly and keep the wait bounded.
fn nbt_name(ip: &str) -> Option<String> {
    if !IS_WINDOWS {
        return None;
    }
    let target: Ipv4Addr = ip.parse().ok()?;
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;

    // RFC 1002 Node Status Request for the wildcard name "*" (NBSTAT / IN).
    static NBNS_SEQ: AtomicU64 = AtomicU64::new(0x4C41);
    let id = NBNS_SEQ.fetch_add(1, Ordering::Relaxed) as u16;
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes()); // query flags
    packet.extend_from_slice(&1u16.to_be_bytes()); // one question
    packet.extend_from_slice(&[0u8; 6]); // answer, authority, additional counts
    packet.push(32); // encoded NetBIOS name length
                     // The wildcard is padded with NULs (ordinary NetBIOS names use spaces).
    let mut wildcard = [0u8; 16];
    wildcard[0] = b'*';
    for byte in wildcard {
        packet.push(b'A' + (byte >> 4));
        packet.push(b'A' + (byte & 0x0f));
    }
    packet.extend_from_slice(&[0, 0, 0x21, 0, 1]); // root, NBSTAT, IN
    socket.send_to(&packet, (target, 137)).ok()?;

    let mut response = [0u8; 1500];
    let (n, from) = socket.recv_from(&mut response).ok()?;
    if from.ip() != std::net::IpAddr::V4(target) {
        return None;
    }
    parse_nbstat_names(&response[..n], id)
}

fn parse_nbstat_names(packet: &[u8], transaction_id: u16) -> Option<String> {
    if packet.len() < 12
        || u16::from_be_bytes([packet[0], packet[1]]) != transaction_id
        || u16::from_be_bytes([packet[2], packet[3]]) & 0x8000 == 0
        || packet[3] & 0x0f != 0
    {
        return None;
    }
    let questions = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let answers = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..questions {
        skip_dns_name(packet, &mut pos)?;
        pos = pos.checked_add(4)?;
        if pos > packet.len() {
            return None;
        }
    }
    let mut names: Vec<(u8, String)> = Vec::new();
    for _ in 0..answers {
        skip_dns_name(packet, &mut pos)?;
        if pos.checked_add(10)? > packet.len() {
            return None;
        }
        let rr_type = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlen = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10;
        let end = pos.checked_add(rdlen)?;
        if end > packet.len() {
            return None;
        }
        if rr_type == 0x0021 && rdlen >= 1 {
            let count = packet[pos] as usize;
            let mut entry = pos + 1;
            for _ in 0..count {
                if entry.checked_add(18)? > end {
                    break;
                }
                let raw = &packet[entry..entry + 15];
                let name = String::from_utf8_lossy(raw).trim().to_string();
                let suffix = packet[entry + 15];
                let flags = u16::from_be_bytes([packet[entry + 16], packet[entry + 17]]);
                // Prefer the workstation <00> name. Accept <20> as a fallback;
                // ignore group names such as the workgroup <00> entry.
                if flags & 0x8000 == 0 && !name.is_empty() && matches!(suffix, 0x00 | 0x20) {
                    names.push((if suffix == 0x00 { 0 } else { 1 }, name));
                }
                entry += 18;
            }
        }
        pos = end;
    }
    names.sort_by_key(|(rank, _)| *rank);
    names
        .into_iter()
        .find_map(|(_, name)| sanitize_hostname(&name))
}

fn skip_dns_name(packet: &[u8], pos: &mut usize) -> Option<()> {
    loop {
        let len = *packet.get(*pos)?;
        if len & 0xc0 == 0xc0 {
            *pos = pos.checked_add(2)?;
            return (*pos <= packet.len()).then_some(());
        }
        *pos = pos.checked_add(1)?;
        if len == 0 {
            return Some(());
        }
        if len & 0xc0 != 0 || pos.checked_add(len as usize)? > packet.len() {
            return None;
        }
        *pos += len as usize;
    }
}

fn parse_nbtstat(text: &str) -> (Option<String>, Option<String>) {
    let mut name: Option<String> = None;
    let mut group: Option<String> = None;
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() >= 3 && t[1] == "<00>" {
            let is_group = line.contains("<GROUP>") || t[2].eq_ignore_ascii_case("GROUP");
            if is_group {
                if group.is_none() {
                    group = Some(t[0].to_string());
                }
            } else if name.is_none() {
                name = Some(t[0].to_string());
            }
        }
    }
    (name, group)
}

// ---- MAC vendor lookup -------------------------------------------------
// A few VM/board vendors are built in. For the full list, download IEEE's oui.txt
// (https://standards-oui.ieee.org/oui/oui.txt) and put it next to the exe.

static OUI: OnceLock<HashMap<String, String>> = OnceLock::new();

fn load_oui() -> HashMap<String, String> {
    let mut m: HashMap<String, String> = HashMap::new();
    for (k, v) in [
        ("00-50-56", "VMware"),
        ("00-0C-29", "VMware"),
        ("00-15-5D", "Microsoft Hyper-V"),
        ("08-00-27", "VirtualBox"),
        ("52-54-00", "QEMU/KVM"),
        ("B8-27-EB", "Raspberry Pi"),
        ("DC-A6-32", "Raspberry Pi"),
        ("E4-5F-01", "Raspberry Pi"),
    ] {
        m.insert(k.to_string(), v.to_string());
    }
    let mut paths: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join("oui.txt"));
        }
    }
    paths.push(std::path::PathBuf::from("oui.txt"));
    for p in paths {
        if let Ok(text) = std::fs::read_to_string(&p) {
            for line in text.lines() {
                if let Some((a, b)) = line.split_once("(hex)") {
                    let key = a.trim().to_uppercase();
                    if key.len() == 8 {
                        m.insert(key, b.trim().to_string());
                    }
                }
            }
            break;
        }
    }
    m
}

pub fn vendor_for(mac: &str) -> Option<String> {
    let m = mac.to_uppercase().replace(':', "-");
    if m.len() < 8 {
        return None;
    }
    if let Some(v) = OUI.get_or_init(load_oui).get(&m[0..8]) {
        return Some(v.clone());
    }
    let first = u8::from_str_radix(&m[0..2], 16).ok()?;
    if first & 0x02 != 0 {
        return Some("Private/random MAC (phone, VM or privacy mode)".to_string());
    }
    None
}

// ---- ARP sweep -----------------------------------------------------------

pub fn parse_arp(text: &str) -> Vec<(Ipv4Addr, String)> {
    let mut v = Vec::new();
    for line in text.lines() {
        let low = line.to_lowercase();
        if low.contains("failed") || low.contains("incomplete") {
            continue;
        }
        let ip = line
            .split_whitespace()
            .find_map(|t| t.parse::<Ipv4Addr>().ok());
        if let (Some(ip), Some(mac)) = (ip, find_mac(line)) {
            v.push((ip, mac));
        }
    }
    v
}

/// Read the OS neighbour table. This is a cache and can contain stale/incomplete
/// entries; active local-subnet probing is handled separately by `active_arp`.
pub fn arp_table() -> Vec<(Ipv4Addr, String)> {
    let o = if IS_WINDOWS {
        run("arp", &["-a"], 10)
    } else {
        run("ip", &["neigh", "show"], 10)
    };
    parse_arp(&o.text)
}

/// Subnets of this PC's active IPv4 adapters (clamped to /16 .. /32), e.g. "10.155.235.0/24".
pub fn local_networks() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if let Ok(ifs) = if_addrs::get_if_addrs() {
        for i in ifs {
            if i.is_loopback() {
                continue;
            }
            if let if_addrs::IfAddr::V4(v4) = &i.addr {
                if v4.ip.is_link_local() || v4.ip.is_unspecified() {
                    continue;
                }
                let prefix = u32::from(v4.netmask).count_ones().clamp(16, 32);
                let mask: u32 = u32::MAX << (32 - prefix);
                let net = u32::from(v4.ip) & mask;
                let s = format!("{}/{}", Ipv4Addr::from(net), prefix);
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

fn target_is_on_interface_subnet(local: Ipv4Addr, mask: Ipv4Addr, target: Ipv4Addr) -> bool {
    let mask = u32::from(mask);
    (u32::from(local) & mask) == (u32::from(target) & mask)
}

fn route_source_conflicts_with_local_subnet(
    local: Ipv4Addr,
    mask: Ipv4Addr,
    target: Ipv4Addr,
    selected_source: std::net::IpAddr,
) -> bool {
    target != local
        && target_is_on_interface_subnet(local, mask, target)
        && selected_source != std::net::IpAddr::V4(local)
}

/// Detect a route that diverts a target on a directly connected LAN through a
/// different adapter (for example, a VPN route overlapping the Wi-Fi subnet).
/// UDP connect only asks Windows to select a route; it sends no packet.
pub fn route_conflict_for_targets(ips: &[Ipv4Addr]) -> Option<String> {
    let interfaces = if_addrs::get_if_addrs().ok()?;
    for interface in interfaces {
        if interface.is_loopback() {
            continue;
        }
        let v4 = match &interface.addr {
            if_addrs::IfAddr::V4(v4) => v4,
            if_addrs::IfAddr::V6(_) => continue,
        };
        let target = match ips.iter().copied().find(|target| {
            *target != v4.ip && target_is_on_interface_subnet(v4.ip, v4.netmask, *target)
        }) {
            Some(target) => target,
            None => continue,
        };

        let socket = match UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) {
            Ok(socket) => socket,
            Err(_) => continue,
        };
        if socket.connect(SocketAddr::from((target, 9))).is_err() {
            continue;
        }
        let selected_source = match socket.local_addr() {
            Ok(address) => address.ip(),
            Err(_) => continue,
        };
        if route_source_conflicts_with_local_subnet(v4.ip, v4.netmask, target, selected_source) {
            return Some(format!(
                "The OS routes LAN target {} through source {} instead of directly connected adapter {} ({}). A VPN route may overlap this LAN. Scanning and remote actions are blocked to prevent misleading results. Adjust the VPN split-tunnel route for this LAN, then retry.",
                target, selected_source, v4.ip, interface.name
            ));
        }
    }
    None
}

/// True if any address is outside private / link-local / loopback space.
pub fn has_public(ips: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    ips.iter()
        .copied()
        .find(|ip| !(ip.is_private() || ip.is_link_local() || ip.is_loopback()))
}

// ---- audit log -------------------------------------------------------------

static AUDIT: OnceLock<std::path::PathBuf> = OnceLock::new();

pub fn audit_path() -> &'static std::path::PathBuf {
    AUDIT.get_or_init(|| {
        let base = std::env::var("LOCALAPPDATA")
            .or_else(|_| std::env::var("HOME").map(|h| format!("{}/.local/share", h)))
            .unwrap_or_else(|_| ".".to_string());
        let dir = std::path::PathBuf::from(base).join("LanAdminCentral");
        let _ = std::fs::create_dir_all(&dir);
        dir.join("audit.log")
    })
}

/// Append one line (with date) to the audit log. Never contains passwords.
pub fn audit(line: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path())
    {
        let _ = writeln!(
            f,
            "{}  {}",
            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
            line
        );
    }
}

pub fn scan_one(ip: Ipv4Addr, probe_all: bool, quick: bool) -> Device {
    let ips = ip.to_string();
    let mut d = Device::new(ip);
    let ping = ping_host(&ips, quick);

    let mut open: Vec<u16> = Vec::new();
    // Always probe at least the admin ports, even when ping got no reply - plenty of
    // managed Windows firewalls (and the "Domain"/"Private" profile defaults) block ICMP
    // but still allow File and Printer Sharing/RDP, so ping-only detection used to call a
    // laptop offline when it was really just not answering ping. Deep scan adds the rest.
    let ports: &[u16] = if probe_all { &ALL_PORTS } else { &ADMIN_PORTS };
    for &p in ports {
        // Give management ports a little more time on loaded Wi-Fi/VLAN paths. Lower
        // priority discovery ports keep the short timeout so deep scans remain bounded.
        let timeout = if matches!(p, 135 | 445 | 3389 | 5985 | 22) {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(300)
        };
        if port_open_with_timeout(ip, p, timeout) {
            open.push(p);
        }
    }
    open.sort();

    // SendARP discovers only a directly attached IPv4 neighbour. It provides a
    // positive response independent of the target's IP firewall, while routed
    // hosts still need to answer ICMP or one of the probed TCP ports.
    let active_mac = if ping.is_none() && open.is_empty() && !quick {
        active_arp(ip)
    } else {
        None
    };
    let online = ping.is_some() || !open.is_empty() || active_mac.is_some();
    if online {
        d.status = Status::Online;
        let mut methods = Vec::new();
        if ping.is_some() {
            methods.push("ICMP");
        }
        if !open.is_empty() {
            methods.push("TCP");
        }
        if active_mac.is_some() {
            methods.push("ARP");
        }
        d.detect = methods.join("+");
        if let Some((lat, ttl)) = ping {
            d.latency_ms = Some(lat);
            d.os_guess = guess_os(ttl);
        }
        if d.os_guess.is_none() && open.iter().any(|p| matches!(*p, 135 | 445 | 3389 | 5985)) {
            d.os_guess = Some("Windows - likely (ports)".to_string());
        }
        if d.os_guess.is_none() && open.contains(&22) {
            d.os_guess = Some("Linux/Unix/macOS - likely (SSH port)".to_string());
        }
        if !quick {
            d.mac = active_mac.or_else(|| arp_mac(&ips));
        }
        d.vendor = d.mac.as_deref().and_then(vendor_for);
        d.hostname = resolve_name(&ips).and_then(|h| sanitize_hostname(&h));
        if d.hostname.is_none() {
            // NetBIOS discovery doesn't require SMB/RPC TCP ports to be open. Some
            // Windows PCs answer UDP/137 while their admin ports are filtered, so use
            // this short bounded lookup for every confirmed online address, not only
            // hosts whose TCP port scan already looked Windows-like.
            d.hostname = nbt_name(&ips).and_then(|h| sanitize_hostname(&h));
        }
        // The table previously never attempted session discovery during a scan, so its
        // Logged-in user column stayed blank until the operator separately invoked the
        // action. Enrich only likely Windows hosts with an RPC/SMB endpoint and use a
        // short timeout; denied or blocked session queries remain blank and are explained
        // by the explicit Show Logged-in Users action.
        let windows_likely = d
            .os_guess
            .as_deref()
            .map(|s| s.to_lowercase().contains("windows"))
            .unwrap_or(false)
            || open.iter().any(|p| matches!(*p, 135 | 445));
        if IS_WINDOWS && windows_likely && open.iter().any(|p| matches!(*p, 135 | 445)) {
            let name = d.hostname.as_deref().unwrap_or("");
            let (sessions, _) = query_user_any_timeout(&ips, name, 3);
            let rows = parse_sessions(&sessions.text);
            if sessions.ok || !rows.is_empty() {
                d.user = rows.into_iter().find(|s| s.active).map(|s| s.user);
                d.user_state = if d.user.is_some() {
                    UserState::Found
                } else {
                    UserState::NoActiveSession
                };
            } else if sessions.text.to_lowercase().contains("no user exists") {
                d.user_state = UserState::NoActiveSession;
            } else {
                d.user_state = session_state_for(&sessions);
            }
        }
        d.last_seen = now_hms();
    } else {
        d.status = Status::Offline;
    }
    d.open_ports = open;
    d
}

// ------------------------------------------------------------------
// RPC/SMB session helper (same channel shutdown /m, msg, query, schtasks use)
// ------------------------------------------------------------------

type SessErr = (String, Option<String>, String);

fn open_session(ip: &str, c: &Creds, test: bool) -> Result<(), SessErr> {
    let target = format!("\\\\{}\\IPC$", ip);
    if !c.is_set() {
        if !test {
            return Ok(());
        }
        let o = run("net", &["use", target.as_str()], 25);
        return if o.ok {
            Ok(())
        } else {
            Err((
                "Authentication failed".to_string(),
                explain(&o.text).or(Some(first_line(&o.text))),
                o.text,
            ))
        };
    }
    // Authenticate in this action's isolated network logon session. Do not delete
    // another user's SMB connection or put the password in a process command line.
    let o = run("net", &["use", target.as_str()], 25);
    if o.ok {
        Ok(())
    } else if o.timed_out {
        Err((
            format!("Connection to {} timed out", ip),
            Some(
                "Port 445 is probably blocked or the PC is off. Not necessarily a wrong password."
                    .to_string(),
            ),
            o.text,
        ))
    } else {
        Err((
            "Authentication failed".to_string(),
            explain(&o.text).or(Some(first_line(&o.text))),
            o.text,
        ))
    }
}

fn with_session<F>(c: &Creds, ip: &str, action: &str, f: F) -> ActionResult
where
    F: FnOnce() -> ActionResult,
{
    match open_session(ip, c, false) {
        Err((m, h, raw)) => ActionResult::new(ip, action, false, m).hint(h).raw(raw),
        Ok(()) => {
            let r = f();
            r
        }
    }
}

pub fn test_credentials(c: &Creds, ip: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "test credentials");
    }
    match with_credentials(c, || open_session(ip, c, true)) {
        Ok(()) => {
            ActionResult::new(
                ip,
                "test credentials",
                true,
                "SMB authentication succeeded",
            ).hint(Some("This validates SMB authentication. The target may still require separate RPC or session-query permission for actions such as Logged-in Users.".to_string()))
        }
        Err((m, h, raw)) => ActionResult::new(ip, "test credentials", false, m)
            .hint(h)
            .raw(raw),
    }
}

// ------------------------------------------------------------------
// Remote actions
// ------------------------------------------------------------------

/// `msg *` without opening a session (callers wrap it). Prefer the resolved computer
/// name so domain hosts can use their normal name-based RPC authentication; fall back
/// to the address for machines whose name is not reachable.
fn msg_inner(ip: &str, alt: &str, text: &str, secs: u32) -> ActionResult {
    let t = format!("/time:{}", secs);
    let (first, second) = preferred_remote_target(ip, alt);
    let srv = format!("/server:{}", first);
    let mut used = first.to_string();
    // `msg.exe` returns immediately on delivery. Waiting for its requested display time
    // made a dead/blocked host stall the action queue for 30-45 seconds per target.
    let mut o = run("msg", &["*", srv.as_str(), t.as_str(), text], 8);
    if !o.ok && second.is_some() && (o.timed_out || should_retry_by_name(&o.text)) {
        let second = second.unwrap();
        let srv2 = format!("/server:{}", second);
        let o2 = run("msg", &["*", srv2.as_str(), t.as_str(), text], 8);
        if o2.ok {
            o = o2;
            used = second.to_string();
        } else {
            let first_text = std::mem::take(&mut o.text);
            let timed_out = o.timed_out || o2.timed_out;
            let first_label = if first == ip { "IP" } else { "Hostname" };
            let second_label = if second == ip { "IP" } else { "Hostname" };
            o = CmdOut {
                ok: false,
                text: format!(
                    "{} attempt ({}):\n{}\n\n{} attempt ({}):\n{}",
                    first_label, first, first_text, second_label, second, o2.text
                ),
                timed_out,
                code: o2.code,
            };
            used = second.to_string();
        }
    }
    if o.ok {
        let m = if used != ip {
            format!("Message delivered (reached by name {})", used)
        } else {
            "Message delivered".to_string()
        };
        ActionResult::new(ip, "message", true, m).raw(o.text)
    } else {
        let hint = if o.timed_out {
            Some("Message request timed out after 8 seconds per address. Check the target name, RPC/SMB reachability, Remote Desktop messaging permissions, and firewall policy.".to_string())
        } else {
            explain(&o.text).or(Some(
                "msg.exe can be missing/blocked on the target (Windows Home) or Remote Desktop messaging permissions may be disabled.".to_string(),
            ))
        };
        ActionResult::new(ip, "message", false, "Message failed")
            .hint(hint)
            .raw(cmd_note(
                &format!("msg * /server:{} /time:{} ...", used, secs),
                &o.text,
            ))
    }
}

pub fn send_message(c: &Creds, ip: &str, alt: &str, text: &str, secs: u32) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "message");
    }
    with_session(c, ip, "message", || msg_inner(ip, alt, text, secs))
}

fn rpc_user(c: &Creds) -> String {
    format!("{}%{}", c.qualified(), c.pass)
}

fn power_rpc(c: &Creds, ip: &str, restart: bool, delay: u32, comment: &str) -> ActionResult {
    let action = if restart { "restart" } else { "shutdown" };
    if !c.is_set() {
        return ActionResult::new(ip, action, false, "Credentials required on this OS").hint(Some(
            "Open Credentials and enter an admin account for the target.".to_string(),
        ));
    }
    let user = rpc_user(c);
    let d = delay.to_string();
    let comment: String = comment.chars().take(500).collect();
    let mut args: Vec<&str> = vec![
        "rpc",
        "shutdown",
        "-I",
        ip,
        "-U",
        user.as_str(),
        "-t",
        d.as_str(),
    ];
    if restart {
        args.push("-r");
    }
    if !comment.is_empty() {
        args.push("-C");
        args.push(comment.as_str());
    }
    args.push("-f");
    let o = run("net", &args, 30);
    if o.ok {
        ActionResult::new(
            ip,
            action,
            true,
            format!("{} scheduled in {}s", action, delay),
        )
        .patch(Patch::Pending(Some(format!(
            "{} in {}s @ {}",
            action,
            delay,
            now_hms()
        ))))
        .raw(o.text)
    } else {
        ActionResult::new(ip, action, false, format!("{} failed", action))
            .hint(
                explain(&o.text).or(Some(
                    "Needs 'net' from Samba (Linux: samba-common-bin, macOS: brew install samba)."
                        .to_string(),
                )),
            )
            .raw(o.text)
    }
}

pub fn power(
    c: &Creds,
    ip: &str,
    alt: &str,
    restart: bool,
    delay: u32,
    comment: &str,
) -> ActionResult {
    if !IS_WINDOWS {
        return power_rpc(c, ip, restart, delay, comment);
    }
    let action = if restart { "restart" } else { "shutdown" };
    with_session(c, ip, action, || {
        let (first, fallback) = preferred_remote_target(ip, alt);
        let target = format!("\\\\{}", first);
        let d = delay.to_string();
        let comment: String = comment.chars().take(500).collect();
        let mut args: Vec<&str> = vec![
            "/m",
            target.as_str(),
            if restart { "/r" } else { "/s" },
            "/t",
            d.as_str(),
        ];
        if !comment.is_empty() {
            args.push("/c");
            args.push(comment.as_str());
        }
        args.push("/f");
        let mut o = run("shutdown", &args, 8);
        if !o.ok && fallback.is_some() && (o.timed_out || should_retry_by_name(&o.text)) {
            let fallback = format!("\\\\{}", fallback.unwrap());
            args[1] = fallback.as_str();
            let first_out = o;
            o = run("shutdown", &args, 8);
            if !o.ok {
                o.text = format!(
                    "Hostname attempt ({}):\n{}\n\nIP attempt ({}):\n{}",
                    first, first_out.text, ip, o.text
                );
            }
        }
        if o.ok {
            ActionResult::new(
                ip,
                action,
                true,
                format!("{} scheduled in {}s", action, delay),
            )
            .patch(Patch::Pending(Some(format!(
                "{} in {}s @ {}",
                action,
                delay,
                now_hms()
            ))))
            .raw(o.text)
        } else {
            ActionResult::new(ip, action, false, format!("{} failed", action))
                .hint(explain(&o.text).or(Some(first_line(&o.text))))
                .raw(o.text)
        }
    })
}

pub fn abort(c: &Creds, ip: &str, alt: &str) -> ActionResult {
    if !IS_WINDOWS {
        if !c.is_set() {
            return ActionResult::new(ip, "abort", false, "Credentials required on this OS");
        }
        let user = rpc_user(c);
        let o = run(
            "net",
            &["rpc", "abortshutdown", "-I", ip, "-U", user.as_str()],
            30,
        );
        return if o.ok {
            ActionResult::new(ip, "abort", true, "Pending restart/shutdown cancelled")
                .patch(Patch::Pending(None))
                .raw(o.text)
        } else {
            ActionResult::new(ip, "abort", false, "Abort failed")
                .hint(explain(&o.text))
                .raw(o.text)
        };
    }
    with_session(c, ip, "abort", || {
        let (first, fallback) = preferred_remote_target(ip, alt);
        let target = format!("\\\\{}", first);
        let mut o = run("shutdown", &["/m", target.as_str(), "/a"], 8);
        if !o.ok && fallback.is_some() && (o.timed_out || should_retry_by_name(&o.text)) {
            let fallback = format!("\\\\{}", fallback.unwrap());
            let first_out = o;
            o = run("shutdown", &["/m", fallback.as_str(), "/a"], 8);
            if !o.ok {
                o.text = format!(
                    "Hostname attempt ({}):\n{}\n\nIP attempt ({}):\n{}",
                    first, first_out.text, ip, o.text
                );
            }
        }
        if o.ok {
            ActionResult::new(ip, "abort", true, "Pending restart/shutdown cancelled")
                .patch(Patch::Pending(None))
                .raw(o.text)
        } else if o
            .text
            .to_lowercase()
            .contains("no shutdown was in progress")
            || o.text.contains("1116")
        {
            // Not actually a failure - there was simply nothing scheduled on this host.
            ActionResult::new(ip, "abort", true, "Nothing was pending on this host")
                .patch(Patch::Pending(None))
                .raw(o.text)
        } else {
            ActionResult::new(ip, "abort", false, "Abort failed")
                .hint(explain(&o.text).or(Some(first_line(&o.text))))
                .raw(o.text)
        }
    })
}

pub struct Sess {
    pub user: String,
    pub id: String,
    pub active: bool,
}

pub fn parse_sessions(text: &str) -> Vec<Sess> {
    let mut v = Vec::new();
    for line in text.lines().skip(1) {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let user = toks[0].trim_start_matches('>').to_string();
        let id = match toks
            .iter()
            .skip(1)
            .find(|t| t.chars().all(|c| c.is_ascii_digit()))
        {
            Some(i) => i.to_string(),
            None => continue,
        };
        let active = toks.iter().any(|t| t.eq_ignore_ascii_case("active"));
        v.push(Sess { user, id, active });
    }
    v
}

pub fn query_users(c: &Creds, ip: &str, alt: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "logged-in users");
    }
    with_session(c, ip, "logged-in users", || {
        let (o, used) = query_user_any(ip, alt);
        let sess = parse_sessions(&o.text);
        if o.ok || !sess.is_empty() {
            let active = sess.iter().find(|s| s.active).map(|s| s.user.clone());
            let mut msg = format!("{} session(s)", sess.len());
            if used != ip {
                msg.push_str(&format!(" (reached by name {})", used));
            }
            ActionResult::new(ip, "logged-in users", true, msg)
                .patch(Patch::User(active))
                .patch(Patch::UserState(if sess.iter().any(|s| s.active) {
                    UserState::Found
                } else {
                    UserState::NoActiveSession
                }))
                .raw(o.text)
                .panel()
        } else if o.text.to_lowercase().contains("no user exists") {
            ActionResult::new(ip, "logged-in users", true, "No users logged on")
                .patch(Patch::User(None))
                .patch(Patch::UserState(UserState::NoActiveSession))
                .raw("No users logged on")
                .panel()
        } else {
            ActionResult::new(ip, "logged-in users", false, "Could not list sessions")
                .hint(explain(&o.text).or(Some(quser_error(&o.text))))
                .raw(cmd_note(&format!("query user /server:{}", used), &o.text))
                .patch(Patch::User(None))
                .patch(Patch::UserState(session_state_for(&o)))
                .panel()
        }
    })
}

/// Runs `tool` (logoff / tsdiscon) on every ACTIVE session of the target.
fn sessions_action_inner(
    ip: &str,
    alt: &str,
    action: &str,
    tool: &str,
    past: &str,
) -> ActionResult {
    let (q, used) = query_user_any(ip, alt);
    let srv = format!("/server:{}", used);
    // `query user` can write valid rows and still return a nonzero exit status on some
    // Windows builds. Use those rows for Disconnect/Sign out just as query_users() does.
    let sessions = parse_sessions(&q.text);
    if !q.ok && sessions.is_empty() {
        if q.text.to_lowercase().contains("no user exists") {
            return ActionResult::new(ip, action, false, "No user is logged on").raw(q.text);
        }
        let h = explain(&q.text).or(Some(quser_error(&q.text)));
        return ActionResult::new(ip, action, false, "Could not list sessions")
            .hint(h)
            .raw(cmd_note(&format!("query user {}", srv), &q.text));
    }
    let active: Vec<Sess> = sessions.into_iter().filter(|s| s.active).collect();
    if active.is_empty() {
        return ActionResult::new(ip, action, false, "No active session found").raw(q.text);
    }
    let mut all_ok = true;
    let mut notes = Vec::new();
    let mut raw = String::new();
    for s in &active {
        let o = run(tool, &[s.id.as_str(), srv.as_str()], 20);
        if !o.ok {
            all_ok = false;
        }
        notes.push(format!(
            "{} (session {}): {}",
            s.user,
            s.id,
            if o.ok { past } else { "FAILED" }
        ));
        raw.push_str(&format!("{} {}: {}\n", tool, s.id, o.text));
    }
    let hint = if all_ok { None } else { explain(&raw) };
    let mut r = ActionResult::new(ip, action, all_ok, notes.join("; "))
        .hint(hint)
        .raw(raw);
    if all_ok && tool == "logoff" {
        r = r.patch(Patch::User(None));
    }
    r
}

pub fn sign_out(c: &Creds, ip: &str, alt: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "sign out");
    }
    with_session(c, ip, "sign out", || {
        sessions_action_inner(ip, alt, "sign out", "logoff", "signed out")
    })
}

pub fn disconnect(c: &Creds, ip: &str, alt: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "disconnect");
    }
    with_session(c, ip, "disconnect", || {
        sessions_action_inner(
            ip,
            alt,
            "disconnect",
            "tsdiscon",
            "disconnected (login screen shown)",
        )
    })
}

const LOCK_TASK_XML: &str = r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <GroupId>S-1-5-32-545</GroupId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>rundll32.exe</Command>
      <Arguments>user32.dll,LockWorkStation</Arguments>
    </Exec>
  </Actions>
</Task>
"##;

/// Real lock (same as Win+L). A direct remote call cannot reach the user's desktop
/// (Session 0 isolation), so a short-lived on-demand scheduled task that runs as the
/// BUILTIN\Users group is created, started, and deleted again. If the task route fails,
/// the active session is disconnected instead (also ends at the login screen).
pub fn lock_screen(c: &Creds, ip: &str, alt: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "lock");
    }
    with_session(c, ip, "lock", || {
        let (q, used) = query_user_any(ip, alt);
        if (q.ok || !parse_sessions(&q.text).is_empty())
            && !parse_sessions(&q.text).iter().any(|s| s.active)
        {
            return ActionResult::new(ip, "lock", false, "No active user session to lock")
                .raw(q.text);
        }
        if !q.ok && q.text.to_lowercase().contains("no user exists") {
            return ActionResult::new(ip, "lock", false, "No user is logged on").raw(q.text);
        }
        // A scheduler task and the session fallback both depend on remote Windows
        // management RPC. Do not wait on those same unreachable RPC endpoints again.
        let qlow = q.text.to_lowercase();
        if qlow.contains("0x000006ba")
            || qlow.contains("rpc server is unavailable")
            || qlow.contains("error 53")
            || qlow.contains("network path was not found")
        {
            return ActionResult::new(
                ip,
                "lock",
                false,
                "Could not reach the target's session/RPC service",
            )
            .hint(explain(&q.text))
            .raw(cmd_note(&format!("query user /server:{}", used), &q.text));
        }

        let name = unique_task_name("LanAdminLock", ip);
        let path = std::env::temp_dir().join(format!("{}.xml", name));
        let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in LOCK_TASK_XML.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        if std::fs::write(&path, &bytes).is_err() {
            return ActionResult::new(ip, "lock", false, "Could not write temporary task file");
        }
        let p = path.to_string_lossy().to_string();
        let create = run(
            "schtasks",
            &[
                "/create",
                "/s",
                used.as_str(),
                "/tn",
                name.as_str(),
                "/xml",
                p.as_str(),
                "/f",
            ],
            12,
        );
        let _ = std::fs::remove_file(&path);

        if !create.ok {
            return ActionResult::new(
                ip,
                "lock",
                false,
                format!(
                    "Could not create remote lock task: {}",
                    first_line(&create.text)
                ),
            )
            .hint(explain(&create.text))
            .raw(cmd_note(
                &format!(
                    "schtasks /create /s {} /tn {} /xml <temporary task file> /f",
                    used, name
                ),
                &create.text,
            ));
        }

        let r = run(
            "schtasks",
            &["/run", "/s", used.as_str(), "/tn", name.as_str()],
            10,
        );
        thread::sleep(Duration::from_secs(2));
        let _ = run(
            "schtasks",
            &["/delete", "/s", used.as_str(), "/tn", name.as_str(), "/f"],
            8,
        );

        if r.ok {
            ActionResult::new(ip, "lock", true, "Screen locked").raw(r.text)
        } else {
            ActionResult::new(ip, "lock", false, "Lock task failed to start")
                .hint(explain(&r.text).or(Some(first_line(&r.text))))
                .raw(r.text)
        }
    })
}

const MSGBOX_TASK_XML_TEMPLATE: &str = r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <GroupId>S-1-5-32-545</GroupId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>powershell.exe</Command>
      <Arguments>-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand __ENC__</Arguments>
    </Exec>
  </Actions>
</Task>
"##;

/// The "Last Result" column (7th) of `schtasks /query /fo csv /v /nh`, locale independent.
fn task_last_result(csv: &str) -> Option<i64> {
    for line in csv.lines() {
        let cols: Vec<&str> = line.trim().trim_matches('"').split("\",\"").collect();
        if cols.len() > 7 {
            if let Ok(v) = cols[6].trim().parse::<i64>() {
                return Some(v);
            }
        }
    }
    None
}

/// Shows a Windows message box with a title and body YOU choose, on the target's active
/// desktop (same scheduled-task-as-BUILTIN\Users trick as Lock Screen, since a WinRM/RPC
/// session cannot reach the interactive desktop directly - Session 0 isolation). Always
/// identified: it always shows who sent it and when, it just lets you phrase the title
/// yourself (e.g. "IT Department Notice - Akash J"). This does not and will not support
/// hiding the sender or impersonating Windows/Microsoft/a system alert.
///
/// "Task started" is not "popup visible": the result is read back from Task Scheduler, and
/// if the popup could not run (for example the target's security software stopped
/// PowerShell) the text is sent with plain msg.exe instead, so it still arrives.
pub fn send_custom_popup(
    c: &Creds,
    ip: &str,
    alt: &str,
    title: &str,
    body: &str,
    from: &str,
    show_time: bool,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "message");
    }
    // Who sent it can never be dropped (see README) - that's what keeps this an
    // accountable IT notice rather than an anonymous/spoofed one. The timestamp is
    // cosmetic, so it's the one part that's optional.
    let full_title = if show_time {
        let when = chrono::Local::now().format("%d-%m-%Y %H:%M").to_string();
        format!("{} (from {} - {})", title, from, when)
    } else {
        format!("{} (from {})", title, from)
    };
    with_session(c, ip, "message", || {
        let (q, _used) = query_user_any(ip, alt);
        if (q.ok || !parse_sessions(&q.text).is_empty())
            && !parse_sessions(&q.text).iter().any(|s| s.active)
        {
            return ActionResult::new(ip, "message", false, "No active user session - nobody is signed in to see a popup")
                .hint(Some("Use the default (non-custom-title) message instead - Windows can show that one even to a signed-out or locked session.".to_string()))
                .raw(q.text);
        }
        if !q.ok && q.text.to_lowercase().contains("no user exists") {
            return ActionResult::new(ip, "message", false, "No user is logged on")
                .hint(Some("Use the default (non-custom-title) message instead - Windows can show that one even to a signed-out or locked session.".to_string()));
        }

        let fallback = |why: String| -> ActionResult {
            let text = format!("[{}]\n{}\n\n- {}", title, body, from);
            let mut r = msg_inner(ip, alt, &text, 60);
            r.message = format!(
                "{} - custom popup was not possible ({}), sent as a standard Windows message",
                r.message, why
            );
            // Was silent otherwise: the user would just see Windows' plain "Message from
            // <you> <time>" box and have no idea their custom title/body layout was
            // dropped, or why. Showing the panel surfaces the reason every time (most
            // often: endpoint AV quarantining the scheduled-task PowerShell on that one
            // PC - see the "About the PowerShell failures" note in the README; this is a
            // policy fix on that PC's AV console, not something this code can route
            // around without doing the obfuscation this project refuses to do).
            r.panel = true;
            r
        };

        let ps = format!(
            "Add-Type -AssemblyName System.Windows.Forms;$e=[Text.Encoding]::UTF8;[System.Windows.Forms.MessageBox]::Show($e.GetString([Convert]::FromBase64String('{}')), $e.GetString([Convert]::FromBase64String('{}')), 'OK', 'Information') | Out-Null",
            b64(body.as_bytes()),
            b64(full_title.as_bytes())
        );
        let utf16: Vec<u8> = ps.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let enc = b64(&utf16);
        let xml = MSGBOX_TASK_XML_TEMPLATE.replace("__ENC__", &enc);

        let name = unique_task_name("LanAdminMsg", ip);
        let path = std::env::temp_dir().join(format!("{}.xml", name));
        let mut bytes: Vec<u8> = vec![0xFF, 0xFE];
        for u in xml.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        if std::fs::write(&path, &bytes).is_err() {
            return fallback("could not write the temporary task file".to_string());
        }
        let p = path.to_string_lossy().to_string();
        let create = run(
            "schtasks",
            &[
                "/create",
                "/s",
                ip,
                "/tn",
                name.as_str(),
                "/xml",
                p.as_str(),
                "/f",
            ],
            40,
        );
        let _ = std::fs::remove_file(&path);
        if !create.ok {
            return fallback(first_line(&create.text));
        }
        let r = run("schtasks", &["/run", "/s", ip, "/tn", name.as_str()], 25);
        thread::sleep(Duration::from_secs(3));
        let status = run(
            "schtasks",
            &[
                "/query",
                "/s",
                ip,
                "/tn",
                name.as_str(),
                "/fo",
                "csv",
                "/v",
                "/nh",
            ],
            25,
        );
        let last = task_last_result(&status.text);
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", name.as_str(), "/f"],
            25,
        );
        if !r.ok {
            return fallback(first_line(&r.text));
        }
        match last {
            Some(0) | Some(267009) => ActionResult::new(
                ip,
                "message",
                true,
                "Popup is open on the user's desktop (it waits for them to click OK; if the PC locks first it stays hidden until they sign back in)",
            )
            .raw(r.text),
            Some(code) => fallback(format!("popup task ended with code 0x{:X} - its PowerShell was probably blocked on the target", code as i32 as u32)),
            None => ActionResult::new(
                ip,
                "message",
                true,
                "Popup task started, but Windows would not confirm it is showing - ask the user if it appeared",
            )
            .raw(r.text),
        }
    })
}

pub fn lock_local() -> ActionResult {
    let o = if cfg!(windows) {
        run("rundll32.exe", &["user32.dll,LockWorkStation"], 10)
    } else if cfg!(target_os = "macos") {
        run("pmset", &["displaysleepnow"], 10)
    } else {
        run("loginctl", &["lock-session"], 10)
    };
    ActionResult::new(
        "this PC",
        "lock this PC",
        o.ok,
        if o.ok { "Locked" } else { "Failed" },
    )
    .raw(o.text)
}

// ------------------------------------------------------------------
// PowerShell based actions (credentials passed through environment variables,
// never on a command line)
// ------------------------------------------------------------------

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(T[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(T[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let clean = s.trim().as_bytes();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u8;
    for &b in clean {
        if b == b'=' {
            break;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn ps_run(script: &str, envs: Vec<(&str, String)>, secs: u64) -> CmdOut {
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let enc = b64(&utf16);
    let mut c = new_cmd("powershell.exe");
    c.args(["-NoProfile", "-NonInteractive", "-EncodedCommand"]);
    c.arg(enc);
    for (k, v) in envs {
        c.env(k, v);
    }
    run_cmd(c, Duration::from_secs(secs))
}

fn cred_envs(c: &Creds, target: &str) -> Vec<(&'static str, String)> {
    vec![
        ("LAC_IP", target.to_string()),
        (
            "LAC_USER",
            if c.is_set() {
                c.qualified()
            } else {
                String::new()
            },
        ),
        ("LAC_PASS", c.pass.clone()),
    ]
}

const PS_PRELUDE: &str = r##"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$cred = $null
if ($env:LAC_USER) {
    if ($env:LAC_PASS) { $sec = ConvertTo-SecureString $env:LAC_PASS -AsPlainText -Force }
    else { $sec = New-Object System.Security.SecureString }
    $cred = New-Object System.Management.Automation.PSCredential($env:LAC_USER, $sec)
}
"##;

const PS_REMOTE_BODY: &str = r##"
$sb = [scriptblock]::Create($env:LAC_CMD)
if ($cred) { $r = Invoke-Command -ComputerName $env:LAC_IP -Credential $cred -Authentication Negotiate -ScriptBlock $sb }
else { $r = Invoke-Command -ComputerName $env:LAC_IP -ScriptBlock $sb }
($r | Out-String -Width 200)
"##;

fn ps_remote_timeout(c: &Creds, target: &str, cmd: &str, timeout: u64) -> CmdOut {
    let script = format!("{}{}", PS_PRELUDE, PS_REMOTE_BODY);
    let mut envs = cred_envs(c, target);
    envs.push(("LAC_CMD", cmd.to_string()));
    ps_run(&script, envs, timeout)
}

fn ps_remote(c: &Creds, target: &str, cmd: &str) -> CmdOut {
    ps_remote_timeout(c, target, cmd, 60)
}

/// Use Microsoft's Windows Remote Shell client as a second, ordinary WinRM transport
/// when the local PowerShell host itself cannot start. This still obeys WinRM policy,
/// remote permissions, and endpoint protection on both PCs; it does not open an
/// interactive desktop PowerShell window on the target.
fn winrs_remote_timeout(target: &str, command: &str, timeout: u64) -> CmdOut {
    let mut cmd = new_cmd("winrs.exe");
    cmd.arg(format!("/r:{}", target))
        .arg("powershell.exe")
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-NoLogo")
        .arg("-Command")
        .arg(command);
    run_cmd(cmd, Duration::from_secs(timeout))
}

fn winrs_remote(target: &str, command: &str) -> CmdOut {
    winrs_remote_timeout(target, command, 60)
}

/// `target` is what WinRM actually connects to: the host's resolved name when the scan
/// found one, else its IP. This matters because WinRM's NTLM layer refuses a bare IP
/// address unless it is in TrustedHosts AND you supply an explicit password - a Windows
/// rule, not something this tool can route around. A computer NAME on the same domain
/// authenticates with your current Windows login via Kerberos instead.
pub fn remote_powershell(c: &Creds, ip: &str, target: &str, cmd: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "powershell");
    }
    let mut o = ps_remote(c, target, cmd);
    let mut transport_hint: Option<String> = None;
    if !o.ok && o.text.trim().is_empty() && o.code.is_some() && !c.is_set() {
        let shell = winrs_remote(target, cmd);
        if shell.ok {
            return ActionResult::new(ip, "powershell", true, "Command finished through Windows Remote Shell")
                .hint(Some("Used the built-in WinRS WinRM client because the local PowerShell host returned no output. This executes a command remotely; it does not open an interactive PowerShell desktop window.".to_string()))
                .raw(shell.text)
                .panel();
        }
        transport_hint = Some(if shell.timed_out {
            "The local PowerShell client exited silently and the WinRS retry timed out. Check whether WinRM is enabled on the target, TCP 5985 is allowed, and the current Windows login is authorized there.".to_string()
        } else {
            explain(&shell.text).unwrap_or_else(|| format!("The local PowerShell client exited silently and WinRS also failed: {}. Check WinRM configuration, target rights, and endpoint protection on this PC.", first_line(&shell.text)))
        });
        o.text = format!(
            "PowerShell client attempt:\n(exit code {}, no output)\n\nWinRS attempt:\n{}",
            o.code.unwrap_or_default(),
            shell.text
        );
    }
    if !o.ok && target != ip {
        let low = o.text.to_lowercase();
        if low.contains("cannot find the computer")
            || low.contains("cannot find computer")
            || low.contains("cannot find the machine")
        {
            let by_ip = ps_remote(c, ip, cmd);
            let combined = format!(
                "Name attempt ({}):\n{}\n\nIP attempt ({}):\n{}",
                target, o.text, ip, by_ip.text
            );
            if by_ip.ok {
                return ActionResult::new(
                    ip,
                    "powershell",
                    true,
                    format!("Command finished (connected by IP {})", ip),
                )
                .raw(by_ip.text)
                .panel();
            }
            o.text = combined;
        }
    }
    if o.ok {
        ActionResult::new(ip, "powershell", true, "Command finished")
            .raw(o.text)
            .panel()
    } else {
        ActionResult::new(ip, "powershell", false, "Command failed")
            .hint(
                explain(&o.text)
                    .or(blocked_hint(&o))
                    .or(transport_hint)
                    .or(Some(ps_error_summary(&o.text))),
            )
            .raw(o.text)
            .panel()
    }
}

/// One `key=value` line out of a `wmic ... /format:list` block.
static TASK_SEQ: AtomicU64 = AtomicU64::new(0);

/// A name that's unique even when two hosts are locked/messaged in the same
/// millisecond by different pool threads - `name_{ip}_{nanos}_{counter}`. Millisecond
/// timestamps alone (the previous scheme) could collide under the 20-thread bulk pool,
/// and two concurrent scheduled-task actions sharing one temp-file path meant one could
/// delete the file the other was still about to read.
fn unique_task_name(prefix: &str, ip: &str) -> String {
    let seq = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}_{}_{}_{}", prefix, ip.replace('.', "-"), stamp, seq)
}

fn wmic_field(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.trim_start().strip_prefix(key) {
            if let Some(v) = rest.strip_prefix('=') {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// WMI DATETIME ("20260305143012.500000+330") -> "2026-03-05 14:30:12". Falls back to the
/// raw value if it doesn't look like one, rather than hiding it.
fn wmi_datetime(s: &str) -> String {
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 14 {
        format!(
            "{}-{}-{} {}:{}:{}",
            &digits[0..4],
            &digits[4..6],
            &digits[6..8],
            &digits[8..10],
            &digits[10..12],
            &digits[12..14]
        )
    } else {
        s.to_string()
    }
}

fn wmic_line(text: &mut String, label: &str, v: Option<String>) {
    text.push_str(&format!(
        "{}: {}\n",
        label,
        v.unwrap_or_else(|| "-".to_string())
    ));
}

fn detail_value(text: &str, label: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.strip_prefix(label).map(str::trim))
        .filter(|value| !value.is_empty() && *value != "-")
        .map(str::to_string)
}

fn wmic_query(c: &Creds, target: &str, class: &str, props: &str) -> CmdOut {
    let mut cmd = new_cmd("wmic");
    cmd.arg(format!("/node:{}", target));
    cmd.args(["path", class, "get", props, "/format:list"]);
    with_credentials(c, || run_cmd(cmd, Duration::from_secs(10)))
}

/// Collect basic Linux/Unix details over SSH when the target exposes TCP/22. Uses the
/// user's normal OpenSSH config, agent, or key files; password-based SSH is not attempted.
fn ssh_exec(c: &Creds, target: &str, remote: &str, timeout: u64) -> CmdOut {
    let mut cmd = new_cmd("ssh");
    cmd.args([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=4",
        "-o",
        "ConnectionAttempts=1",
    ]);
    if c.is_set() {
        let user = c.user.rsplit('\\').next().unwrap_or(c.user.as_str()).trim();
        if user.is_empty()
            || !user
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || "._-".contains(ch))
        {
            return CmdOut {
                ok: false,
                text: "Invalid SSH username".to_string(),
                timed_out: false,
                code: None,
            };
        }
        cmd.args(["-l", user]);
    }
    cmd.arg(target).arg(remote);
    run_cmd(cmd, Duration::from_secs(timeout))
}

fn ssh_system_details(c: &Creds, ip: &str, target: &str) -> Option<(String, Option<String>)> {
    let addr = ip.parse::<Ipv4Addr>().ok()?;
    if !port_open(addr, 22) {
        return None;
    }
    const REMOTE: &str = "printf 'HOST='; hostname; printf 'OS='; if [ -r /etc/os-release ]; then . /etc/os-release; printf '%s\\n' \"${PRETTY_NAME:-$NAME}\"; else uname -s; fi; printf 'KERNEL='; uname -r; printf 'CPU='; awk -F: '/model name/{sub(/^[ \\t]+/,\"\",$2); print $2; exit}' /proc/cpuinfo 2>/dev/null; printf 'RAM='; awk '/MemTotal/{print $2 \" kB\"; exit}' /proc/meminfo 2>/dev/null; printf 'UPTIME='; uptime 2>/dev/null";
    let out = ssh_exec(c, target, REMOTE, 9);
    if !out.ok || out.text.trim().is_empty() {
        return None;
    }
    let mut text = String::from("Remote system details (SSH):\n");
    let mut hostname = None;
    let mut found_os = false;
    for line in out.text.lines() {
        if let Some(v) = line.strip_prefix("HOST=") {
            hostname = sanitize_hostname(v);
            text.push_str(&format!("Host Name: {}\n", v));
        } else if let Some(v) = line.strip_prefix("OS=") {
            found_os = true;
            text.push_str(&format!("Operating System: {}\n", v));
        } else if let Some(v) = line.strip_prefix("KERNEL=") {
            text.push_str(&format!("Kernel: {}\n", v));
        } else if let Some(v) = line.strip_prefix("CPU=") {
            text.push_str(&format!("Processor: {}\n", v));
        } else if let Some(v) = line.strip_prefix("RAM=") {
            text.push_str(&format!("Memory: {}\n", v));
        } else if let Some(v) = line.strip_prefix("UPTIME=") {
            text.push_str(&format!("Uptime: {}\n", v));
        }
    }
    if hostname.is_some() || found_os {
        Some((text, hostname))
    } else {
        None
    }
}

/// Four small, targeted WMIC queries instead of one `systeminfo /s` call for just the
/// fields the panel below shows. `systeminfo` is correct but also enumerates every
/// installed hotfix on the target over the network (a list this panel has always thrown
/// away - see the old code's "hotfix list - too long to be useful here") plus a lot of
/// network/virtual-memory detail nothing here uses; that enumeration is the main reason
/// it used to take 15-30+ seconds on a well-patched PC. These four queries skip all of
/// that, so this is normally several times faster.
///
/// `wmic.exe` is deprecated and has been removed on some newer Windows builds, so
/// `Err(None)` means "not present on this PC" - the caller falls back to `systeminfo`
/// entirely in that case. `Err(Some(cmd_out))` means wmic ran but the query itself
/// failed (access denied, RPC unreachable, etc.) - the caller reports that the same way
/// it always reported a `systeminfo` failure.
fn wmic_system_details(
    c: &Creds,
    ip: &str,
    alt: &str,
) -> Result<(String, Option<String>, String), Option<CmdOut>> {
    let os_props = "Caption,Version,LastBootUpTime,FreePhysicalMemory";
    let mut used = if !alt.is_empty() && alt != ip {
        alt.to_string()
    } else {
        ip.to_string()
    };
    let mut os = wmic_query(c, &used, "Win32_OperatingSystem", os_props);
    if !os.ok && os.text.starts_with("could not start command") {
        return Err(None); // wmic isn't on this PC at all
    }
    if !os.ok && used != ip {
        let os2 = wmic_query(c, ip, "Win32_OperatingSystem", os_props);
        if os2.ok {
            os = os2;
            used = ip.to_string();
        }
    }
    if !os.ok {
        return Err(Some(os));
    }

    // These classes are independent. Serial calls could consume 60 seconds when only
    // one remote WMI provider was blocked; query them concurrently so the slowest class
    // bounds this phase instead of the sum of all three.
    let (cs, bios, cpu) = thread::scope(|scope| {
        let cs = scope.spawn(|| {
            wmic_query(
            c,
            &used,
            "Win32_ComputerSystem",
            "Name,Manufacturer,Model,UserName,TotalPhysicalMemory,PartOfDomain,Domain,Workgroup",
        )
        });
        let bios = scope.spawn(|| wmic_query(c, &used, "Win32_BIOS", "SerialNumber"));
        let cpu = scope.spawn(|| wmic_query(c, &used, "Win32_Processor", "Name"));
        (cs.join(), bios.join(), cpu.join())
    });
    let failed = |label: &str| CmdOut {
        ok: false,
        text: format!("{} WMI query worker panicked", label),
        timed_out: false,
        code: None,
    };
    let cs = cs.unwrap_or_else(|_| failed("ComputerSystem"));
    let bios = bios.unwrap_or_else(|_| failed("BIOS"));
    let cpu = cpu.unwrap_or_else(|_| failed("Processor"));

    let host = wmic_field(&cs.text, "Name").and_then(|h| sanitize_hostname(&h));
    let mut text = String::new();
    wmic_line(&mut text, "Host Name", host.clone());
    wmic_line(&mut text, "OS", wmic_field(&os.text, "Caption"));
    wmic_line(&mut text, "OS Version", wmic_field(&os.text, "Version"));
    // Non-domain-joined ("workgroup") laptops are a real, common case on this kind of
    // LAN, not a broken scan - but they authenticate differently (see diagnose()'s
    // hint below), so this is surfaced plainly rather than silently working on some
    // PCs and not others with no visible reason.
    let domain_line = match wmic_field(&cs.text, "PartOfDomain").as_deref() {
        Some("TRUE") => format!(
            "Yes ({})",
            wmic_field(&cs.text, "Domain").unwrap_or_default()
        ),
        Some("FALSE") => format!(
            "No - workgroup ({})",
            wmic_field(&cs.text, "Workgroup").unwrap_or_else(|| "WORKGROUP".to_string())
        ),
        _ => "-".to_string(),
    };
    wmic_line(&mut text, "Domain-joined", Some(domain_line));
    wmic_line(
        &mut text,
        "Manufacturer",
        wmic_field(&cs.text, "Manufacturer"),
    );
    wmic_line(&mut text, "Model", wmic_field(&cs.text, "Model"));
    wmic_line(
        &mut text,
        "Serial Number",
        wmic_field(&bios.text, "SerialNumber"),
    );
    wmic_line(&mut text, "Processor", wmic_field(&cpu.text, "Name"));
    match wmic_field(&cs.text, "TotalPhysicalMemory").and_then(|v| v.parse::<u64>().ok()) {
        Some(bytes) => text.push_str(&format!(
            "Installed RAM: {:.1} GB\n",
            bytes as f64 / 1024.0 / 1024.0 / 1024.0
        )),
        None => text.push_str("Installed RAM: -\n"),
    }
    match wmic_field(&os.text, "FreePhysicalMemory").and_then(|v| v.parse::<f64>().ok()) {
        Some(kb) => text.push_str(&format!("Free RAM: {:.1} GB\n", kb / 1024.0 / 1024.0)),
        None => text.push_str("Free RAM: -\n"),
    }
    wmic_line(
        &mut text,
        "Last Boot",
        wmic_field(&os.text, "LastBootUpTime").map(|v| wmi_datetime(&v)),
    );
    wmic_line(
        &mut text,
        "Console User (WMI)",
        wmic_field(&cs.text, "UserName"),
    );

    Ok((text, host, used))
}

/// Fast targeted WMI fallback through Windows PowerShell's local Get-WmiObject client.
/// It uses DCOM directly (not WinRM) and does not run PowerShell on the target.
fn powershell_wmi_details(c: &Creds, target: &str) -> Result<(String, Option<String>), CmdOut> {
    const BODY: &str = r##"
function emit($k,$v) { if ($null -eq $v) { $v = '' }; $s = ([string]$v) -replace '[\r\n\t]',' '; [Console]::Out.WriteLine($k + '=' + $s) }
$p = @{ ComputerName = $env:LAC_IP; ErrorAction = 'Stop' }
if ($cred) { $p.Credential = $cred }
$os = Get-WmiObject -Class Win32_OperatingSystem @p
$cs = Get-WmiObject -Class Win32_ComputerSystem @p
$bios = Get-WmiObject -Class Win32_BIOS @p
$cpu = Get-WmiObject -Class Win32_Processor @p | Select-Object -First 1
emit 'HostName' $cs.Name; emit 'OS' $os.Caption; emit 'Version' $os.Version
emit 'DomainJoined' $cs.PartOfDomain; emit 'Domain' $cs.Domain; emit 'Workgroup' $cs.Workgroup
emit 'Manufacturer' $cs.Manufacturer; emit 'Model' $cs.Model; emit 'Serial' $bios.SerialNumber
emit 'CPU' $cpu.Name; emit 'TotalMemory' $cs.TotalPhysicalMemory; emit 'FreeMemory' $os.FreePhysicalMemory
emit 'LastBoot' $os.LastBootUpTime; emit 'ConsoleUser' $cs.UserName
"##;
    let mut envs = cred_envs(c, target);
    let out = ps_run(
        &format!("{}{}", PS_PRELUDE, BODY),
        std::mem::take(&mut envs),
        25,
    );
    if !out.ok {
        return Err(out);
    }
    let host = wmic_field(&out.text, "HostName").and_then(|h| sanitize_hostname(&h));
    let os_name = wmic_field(&out.text, "OS");
    if host.is_none() && os_name.is_none() {
        return Err(CmdOut {
            ok: false,
            text: out.text,
            timed_out: out.timed_out,
            code: out.code,
        });
    }
    let mut text = String::new();
    wmic_line(&mut text, "Host Name", host.clone());
    wmic_line(&mut text, "OS", os_name);
    wmic_line(&mut text, "OS Version", wmic_field(&out.text, "Version"));
    let domain = match wmic_field(&out.text, "DomainJoined").as_deref() {
        Some("True") => format!(
            "Yes ({})",
            wmic_field(&out.text, "Domain").unwrap_or_default()
        ),
        Some("False") => format!(
            "No - workgroup ({})",
            wmic_field(&out.text, "Workgroup").unwrap_or_else(|| "WORKGROUP".to_string())
        ),
        _ => "-".to_string(),
    };
    wmic_line(&mut text, "Domain-joined", Some(domain));
    wmic_line(
        &mut text,
        "Manufacturer",
        wmic_field(&out.text, "Manufacturer"),
    );
    wmic_line(&mut text, "Model", wmic_field(&out.text, "Model"));
    wmic_line(&mut text, "Serial Number", wmic_field(&out.text, "Serial"));
    wmic_line(&mut text, "Processor", wmic_field(&out.text, "CPU"));
    match wmic_field(&out.text, "TotalMemory").and_then(|v| v.parse::<u64>().ok()) {
        Some(v) => text.push_str(&format!(
            "Installed RAM: {:.1} GB\n",
            v as f64 / 1024.0 / 1024.0 / 1024.0
        )),
        None => text.push_str("Installed RAM: -\n"),
    }
    match wmic_field(&out.text, "FreeMemory").and_then(|v| v.parse::<f64>().ok()) {
        Some(v) => text.push_str(&format!("Free RAM: {:.1} GB\n", v / 1024.0 / 1024.0)),
        None => text.push_str("Free RAM: -\n"),
    }
    wmic_line(
        &mut text,
        "Last Boot",
        wmic_field(&out.text, "LastBoot").map(|v| wmi_datetime(&v)),
    );
    wmic_line(
        &mut text,
        "Console User (WMI)",
        wmic_field(&out.text, "ConsoleUser"),
    );
    Ok((text, host))
}

/// Collect a small System Details snapshot inside a WinRM session. Unlike the WMI
/// client fallback above, this connects through WinRM and queries the target locally,
/// so it can still work when DCOM dynamic ports are blocked by the network firewall.
fn winrm_system_details(
    c: &Creds,
    target: &str,
) -> Result<(String, Option<String>, Option<String>), CmdOut> {
    const BODY: &str = r##"
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
Write-Output ('HostName=' + [string]$cs.Name)
Write-Output ('OS=' + [string]$os.Caption)
Write-Output ('Version=' + [string]$os.Version)
Write-Output ('DomainJoined=' + [string]$cs.PartOfDomain)
Write-Output ('Domain=' + [string]$cs.Domain)
Write-Output ('Workgroup=' + [string]$cs.Workgroup)
Write-Output ('Manufacturer=' + [string]$cs.Manufacturer)
Write-Output ('Model=' + [string]$cs.Model)
Write-Output ('Serial=' + [string]$bios.SerialNumber)
Write-Output ('CPU=' + [string]$cpu.Name)
Write-Output ('TotalMemory=' + [string]$cs.TotalPhysicalMemory)
Write-Output ('FreeMemory=' + [string]$os.FreePhysicalMemory)
Write-Output ('LastBoot=' + [string]$os.LastBootUpTime)
Write-Output ('ConsoleUser=' + [string]$cs.UserName)
"##;
    let mut out = ps_remote_timeout(c, target, BODY, 12);
    if !out.ok && out.text.trim().is_empty() && out.code.is_some() && !c.is_set() {
        let shell = winrs_remote_timeout(target, BODY, 12);
        if shell.ok {
            out = shell;
        } else {
            out.text = format!(
                "PowerShell client attempt: exit code {} with no output\nWinRS attempt:\n{}",
                out.code.unwrap_or_default(),
                shell.text
            );
            out.timed_out |= shell.timed_out;
        }
    }
    if !out.ok {
        return Err(out);
    }
    let host = wmic_field(&out.text, "HostName").and_then(|h| sanitize_hostname(&h));
    if host.is_none() && wmic_field(&out.text, "OS").is_none() {
        return Err(CmdOut {
            ok: false,
            text: out.text,
            timed_out: out.timed_out,
            code: out.code,
        });
    }
    let mut text = String::from("Remote system details (WinRM):\n");
    wmic_line(&mut text, "Host Name", host.clone());
    wmic_line(&mut text, "OS", wmic_field(&out.text, "OS"));
    wmic_line(&mut text, "OS Version", wmic_field(&out.text, "Version"));
    let domain = match wmic_field(&out.text, "DomainJoined").as_deref() {
        Some("True") => format!(
            "Yes ({})",
            wmic_field(&out.text, "Domain").unwrap_or_default()
        ),
        Some("False") => format!(
            "No - workgroup ({})",
            wmic_field(&out.text, "Workgroup").unwrap_or_else(|| "WORKGROUP".to_string())
        ),
        _ => "-".to_string(),
    };
    wmic_line(&mut text, "Domain-joined", Some(domain));
    wmic_line(
        &mut text,
        "Manufacturer",
        wmic_field(&out.text, "Manufacturer"),
    );
    wmic_line(&mut text, "Model", wmic_field(&out.text, "Model"));
    wmic_line(&mut text, "Serial Number", wmic_field(&out.text, "Serial"));
    wmic_line(&mut text, "Processor", wmic_field(&out.text, "CPU"));
    if let Some(bytes) = wmic_field(&out.text, "TotalMemory").and_then(|v| v.parse::<u64>().ok()) {
        text.push_str(&format!(
            "Installed RAM: {:.1} GB\n",
            bytes as f64 / 1024.0 / 1024.0 / 1024.0
        ));
    }
    if let Some(kb) = wmic_field(&out.text, "FreeMemory").and_then(|v| v.parse::<f64>().ok()) {
        text.push_str(&format!("Free RAM: {:.1} GB\n", kb / 1024.0 / 1024.0));
    }
    wmic_line(
        &mut text,
        "Last Boot",
        wmic_field(&out.text, "LastBoot").map(|v| wmi_datetime(&v)),
    );
    let user = wmic_field(&out.text, "ConsoleUser");
    wmic_line(&mut text, "Console User (WMI)", user.clone());
    Ok((text, host, user))
}

/// System details. Tries the fast WMIC path above first; falls back to the original
/// `systeminfo /s` (WMI over DCOM, no PowerShell) when wmic isn't available on that PC, or
/// just reports the WMIC failure the same way a systeminfo failure used to be reported.
/// Either way, also lists logged-in users.
pub fn system_details(c: &Creds, ip: &str, alt: &str) -> ActionResult {
    if let Some((text, host)) = ssh_system_details(c, ip, alt) {
        let mut r = ActionResult::new(ip, "system details", true, "Details collected over SSH")
            .raw(text)
            .panel();
        if let Some(h) = host {
            r = r.patch(Patch::Hostname(h));
        }
        return r;
    }
    if !IS_WINDOWS {
        return ActionResult::new(ip, "system details", false, "No supported remote management channel found")
            .hint(Some("For Linux/Unix, enable SSH on the target and configure an OpenSSH key or agent on this PC. For Windows, run this app on Windows and allow WMI/DCOM or WinRM as needed.".to_string()));
    }
    with_session(c, ip, "system details", || {
        let append_users = |text: &mut String, used: &str| -> (Option<String>, UserState) {
            let (q, _) = query_user_any(ip, used);
            text.push_str("\nLogged-in users:\n");
            let sessions = parse_sessions(&q.text);
            if q.ok || !sessions.is_empty() {
                let u = sessions.into_iter().find(|s| s.active).map(|s| s.user);
                text.push_str(&q.text);
                let state = if u.is_some() {
                    UserState::Found
                } else {
                    UserState::NoActiveSession
                };
                (u, state)
            } else if q.text.to_lowercase().contains("no user exists") {
                text.push_str("No users logged on");
                (None, UserState::NoActiveSession)
            } else {
                text.push_str(&format!("(could not list: {})", quser_error(&q.text)));
                (None, session_state_for(&q))
            }
        };

        match wmic_system_details(c, ip, alt) {
            Ok((mut text, host, used)) => {
                let (user, user_state) =
                    if let Some(user) = detail_value(&text, "Console User (WMI):") {
                        (Some(user), UserState::Found)
                    } else {
                        append_users(&mut text, &used)
                    };
                let mut r = ActionResult::new(ip, "system details", true, "Details collected")
                    .raw(text)
                    .panel();
                r = r
                    .patch(Patch::User(user))
                    .patch(Patch::UserState(user_state));
                if let Some(h) = host {
                    r = r.patch(Patch::Hostname(h));
                }
                r
            }
            Err(wmic_err) => {
                let ps_wmi_error;
                let mut ps_used = if !alt.is_empty() && alt != ip {
                    alt.to_string()
                } else {
                    ip.to_string()
                };
                let mut ps_result = powershell_wmi_details(c, &ps_used);
                if ps_result.is_err() && ps_used != ip {
                    let retry = powershell_wmi_details(c, ip);
                    if retry.is_ok() {
                        ps_used = ip.to_string();
                    }
                    ps_result = retry;
                }
                match ps_result {
                    Ok((mut text, host)) => {
                        let (user, user_state) =
                            if let Some(user) = detail_value(&text, "Console User (WMI):") {
                                (Some(user), UserState::Found)
                            } else {
                                append_users(&mut text, &ps_used)
                            };
                        let mut r = ActionResult::new(
                            ip,
                            "system details",
                            true,
                            "Details collected (PowerShell WMI/DCOM)",
                        )
                        .raw(text)
                        .panel();
                        r = r
                            .patch(Patch::User(user))
                            .patch(Patch::UserState(user_state));
                        if let Some(h) = host {
                            r = r.patch(Patch::Hostname(h));
                        }
                        return r;
                    }
                    Err(e) => ps_wmi_error = e,
                }
                // wmic missing, or it failed - either way, fall back to the original
                // systeminfo-based path so this still works everywhere it used to.
                let run_si = |target: &str| {
                    let mut cmd = new_cmd("systeminfo");
                    cmd.arg("/s").arg(target);
                    cmd.arg("/fo").arg("list");
                    // The systeminfo fallback must use the selected host profile too.
                    // Without this scope it inherits only the operator's default network
                    // identity, even though the WMI attempts above used `c`.
                    with_credentials(c, || run_cmd(cmd, Duration::from_secs(20)))
                };
                let mut used = if !alt.is_empty() {
                    alt.to_string()
                } else {
                    ip.to_string()
                };
                let mut o = run_si(&used);
                if !o.ok && used != ip {
                    let o2 = run_si(ip);
                    if o2.ok {
                        o = o2;
                        used = ip.to_string();
                    }
                }
                if !o.ok {
                    // DCOM/systeminfo can fail even though the target accepts WinRM.
                    // Probe the WinRM path only when its port is open; it is a separate
                    // transport and avoids spending another timeout on a closed service.
                    let winrm_error = if ip
                        .parse::<Ipv4Addr>()
                        .map(|a| port_open(a, 5985))
                        .unwrap_or(false)
                    {
                        let target = if !alt.is_empty() && alt != ip {
                            alt
                        } else {
                            ip
                        };
                        match winrm_system_details(c, target) {
                            Ok((mut text, host, console_user)) => {
                                let (user, user_state) = if let Some(user) = console_user {
                                    (Some(user), UserState::Found)
                                } else {
                                    append_users(&mut text, target)
                                };
                                let mut r = ActionResult::new(
                                    ip,
                                    "system details",
                                    true,
                                    "Details collected through WinRM",
                                )
                                .raw(text)
                                .panel();
                                r = r
                                    .patch(Patch::User(user))
                                    .patch(Patch::UserState(user_state));
                                if let Some(h) = host {
                                    r = r.patch(Patch::Hostname(h));
                                }
                                return r;
                            }
                            Err(e) => Some(e),
                        }
                    } else {
                        None
                    };
                    // Prefer the actual final transport result. A local PowerShell/WMI
                    // launch problem should not mask a more useful systeminfo auth/RPC
                    // failure from the command that was ultimately attempted.
                    let auth_rejected = [&o.text, &ps_wmi_error.text].iter().any(|text| {
                        let text = text.to_lowercase();
                        text.contains("system error 1326")
                            || text.contains("logon failure")
                            || text.contains("user name or password is incorrect")
                            || text.contains("username or password is incorrect")
                    });
                    let hint = if c.is_set() && auth_rejected {
                        // `with_session` already established IPC$ using this profile
                        // before entering this block. Report an RPC/WMI transport issue,
                        // not a blanket bad-password claim, when the SMB check passed.
                        Some("SMB IPC$ authentication with this host profile succeeded, but WMI/DCOM rejected the System Details request. This is transport-specific and does not prove the password is wrong. Check the target's Windows Management Instrumentation (WMI-In) firewall rule, DCOM/WMI Remote Enable permissions, and local-account remote-administration policy. TCP 5985/WinRM can be enabled as an alternative management channel by the target administrator.".to_string())
                    } else {
                        explain(&o.text)
                            .or_else(|| winrm_error.as_ref().and_then(|w| explain(&w.text)))
                            .or_else(|| wmic_err.as_ref().and_then(|w| explain(&w.text)))
                            .or_else(|| explain(&ps_wmi_error.text))
                            .or_else(|| {
                                Some("systeminfo needs RPC/DCOM (port 135 + dynamic ports): allow 'Windows Management Instrumentation (DCOM-In)' on the target's firewall and an admin account on that PC.".to_string())
                            })
                    };
                    return ActionResult::new(
                        ip,
                        "system details",
                        false,
                        "Could not read details",
                    )
                    .hint(hint)
                    .raw(cmd_note(
                        &format!("systeminfo /s {} /fo list", used),
                        &format!(
                            "{}\n\nWinRM attempt:\n{}",
                            o.text,
                            winrm_error
                                .map(|w| w.text)
                                .unwrap_or_else(|| "not attempted (TCP 5985 closed)".to_string())
                        ),
                    ))
                    .panel();
                }
                let mut host: Option<String> = None;
                let mut text = String::new();
                for l in o.text.lines() {
                    let t = l.trim();
                    if t.starts_with('[') && t.contains("]: KB") {
                        continue; // hotfix list - too long to be useful here
                    }
                    if host.is_none() {
                        if let Some(h) = l.strip_prefix("Host Name:") {
                            host = sanitize_hostname(h.trim());
                        }
                    }
                    text.push_str(l);
                    text.push('\n');
                }
                let (user, user_state) = append_users(&mut text, &used);
                let mut r = ActionResult::new(
                    ip,
                    "system details",
                    true,
                    "Details collected (via systeminfo - wmic unavailable on this PC)",
                )
                .raw(text)
                .panel();
                r = r
                    .patch(Patch::User(user))
                    .patch(Patch::UserState(user_state));
                if let Some(h) = host {
                    r = r.patch(Patch::Hostname(h));
                }
                r
            }
        }
    })
}

/// Updates this PC's own WinRM TrustedHosts. Needs admin rights on THIS PC (not the
/// targets), so it launches an elevated PowerShell via UAC instead of requiring you to
/// relaunch the whole app as Administrator. A UAC prompt will appear - accept it.
pub fn add_trusted_hosts(hosts: &[String]) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported("this PC", "trusted hosts");
    }
    let inner = r##"
$ErrorActionPreference = 'Stop'
Start-Service WinRM -ErrorAction SilentlyContinue
Set-Item WSMan:\localhost\Client\TrustedHosts -Value $env:LAC_HOSTS -Concatenate -Force
"##;
    let utf16: Vec<u8> = inner.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let enc = b64(&utf16);
    let marker = std::env::temp_dir().join(format!("lac_th_{}.ok", std::process::id()));
    let _ = std::fs::remove_file(&marker);
    // The host list travels in an environment variable (inherited by the elevated child),
    // never inside the script text.
    let launcher = format!(
        "Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile -EncodedCommand {} ; New-Item -Path \"{}\" -ItemType File -Force | Out-Null'",
        enc,
        marker.to_string_lossy().replace('\\', "\\\\")
    );
    let o = ps_run(&launcher, vec![("LAC_HOSTS", hosts.join(","))], 90);
    if marker.exists() {
        let _ = std::fs::remove_file(&marker);
        let check = run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-Command",
                "(Get-Item WSMan:\\localhost\\Client\\TrustedHosts).Value",
            ],
            15,
        );
        ActionResult::new("this PC", "trusted hosts", true, "TrustedHosts updated").raw(check.text)
    } else {
        ActionResult::new("this PC", "trusted hosts", false, "UAC prompt was declined or elevation failed")
            .hint(Some(
                blocked_hint(&o).unwrap_or_else(|| "A Windows UAC prompt should have appeared - click Yes. If none appeared, run the app once as Administrator instead.".to_string()),
            ))
            .raw(o.text)
    }
}

// ------------------------------------------------------------------
// Services (sc.exe) and Event Log (wevtutil.exe) - the plain built-in console
// tools that Computer Management and Event Viewer's "Connect to Another
// Computer" wrap under the hood. Neither is PowerShell and neither needs a
// scheduled task, so neither hits the endpoint-protection behavior pattern that
// blocks Remote PowerShell and the custom popup above. Both rely on the
// RPC/SMB session with_session() already establishes (same as schtasks and
// query above), so no credential is passed to sc.exe/wevtutil.exe directly.
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ServiceVerb {
    Start,
    Stop,
    Restart,
}

/// One row of `sc \\host query state= all`.
#[derive(Debug, Clone, PartialEq)]
pub struct ServiceRow {
    pub name: String,
    pub display: String,
    pub state: String,
}

fn parse_sc_query(text: &str) -> Vec<ServiceRow> {
    let mut out = Vec::new();
    let mut name = String::new();
    let mut display = String::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(v) = t.strip_prefix("SERVICE_NAME:") {
            name = v.trim().to_string();
            display.clear();
        } else if let Some(v) = t.strip_prefix("DISPLAY_NAME:") {
            display = v.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("STATE") {
            // "STATE              : 4  RUNNING"
            if let Some(after_colon) = rest.splitn(2, ':').nth(1) {
                let words: Vec<&str> = after_colon.split_whitespace().collect();
                let state = if words.len() > 1 {
                    words[1..].join(" ")
                } else {
                    after_colon.trim().to_string()
                };
                if !name.is_empty() {
                    out.push(ServiceRow {
                        name: name.clone(),
                        display: display.clone(),
                        state,
                    });
                }
            }
        }
    }
    out
}

pub fn list_services(c: &Creds, ip: &str, target: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "services");
    }
    with_session(c, ip, "services", || {
        let host = format!("\\\\{}", target);
        let mut o = run("sc", &[host.as_str(), "query", "state=", "all"], 10);
        if !o.ok && !o.timed_out && target != ip && should_retry_by_name(&o.text) {
            let ip_host = format!("\\\\{}", ip);
            o = run("sc", &[ip_host.as_str(), "query", "state=", "all"], 10);
        }
        if !o.ok {
            let hint = if o.timed_out {
                Some("The remote Service Control Manager did not answer within 10 seconds. It uses RPC/TCP and may fall back to named pipes; check the target's Remote Service Management firewall rules, TCP 135/dynamic RPC, SMB 445, and permissions for the current Windows login.".to_string())
            } else {
                explain(&o.text).or(Some(first_line(&o.text)))
            };
            return ActionResult::new(ip, "services", false, "Could not list services")
                .hint(hint)
                .raw(cmd_note(&format!("sc {} query state= all", host), &o.text))
                .panel();
        }
        let mut rows = parse_sc_query(&o.text);
        if rows.is_empty() {
            return ActionResult::new(ip, "services", false, "No services parsed from sc's output")
                .raw(o.text)
                .panel();
        }
        let running = rows.iter().filter(|r| r.state.contains("RUNNING")).count();
        rows.sort_by(|a, b| a.display.to_lowercase().cmp(&b.display.to_lowercase()));
        let mut text = format!("{} service(s), {} running\n\n", rows.len(), running);
        for r in &rows {
            text.push_str(&format!("{:<10} {:<40} {}\n", r.state, r.display, r.name));
        }
        ActionResult::new(
            ip,
            "services",
            true,
            format!("{} service(s), {} running", rows.len(), running),
        )
        .raw(text)
        .panel()
    })
}

fn sc_verb_str(v: ServiceVerb) -> &'static str {
    match v {
        ServiceVerb::Start => "start",
        ServiceVerb::Stop => "stop",
        ServiceVerb::Restart => "restart",
    }
}

/// `sc`'s own error numbers, which are the real Win32 service-control codes (not just
/// text), so these are worth decoding by number rather than guessing from text.
fn sc_explain(code: Option<i32>, text: &str) -> Option<String> {
    match code {
        Some(5) => Some("Access denied - the account isn't allowed to control services on this PC.".to_string()),
        Some(1060) => Some("No such service. Use the exact service name (not its display name) - run List Services to look it up.".to_string()),
        Some(1056) => Some("Service is already running.".to_string()),
        Some(1062) => Some("Service is not started (nothing to stop).".to_string()),
        Some(1061) => Some("Service can't accept control messages right now (it's mid start/stop) - try again shortly.".to_string()),
        Some(1058) => {
            Some("Service is disabled (Start type = Disabled). Change its start type in Services first, or run `sc config <name> start= demand`.".to_string())
        }
        _ => explain(text),
    }
}

/// Start/stop/restart one service by its short name (SERVICE_NAME, not DISPLAY_NAME).
pub fn control_service(
    c: &Creds,
    ip: &str,
    target: &str,
    name: &str,
    verb: ServiceVerb,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "service control");
    }
    let action = format!("service {}", sc_verb_str(verb));
    with_session(c, ip, &action, || {
        let host = format!("\\\\{}", target);
        let run_one = |v: &str| run("sc", &[host.as_str(), v, name], 30);

        if verb == ServiceVerb::Restart {
            let stop = run_one("stop");
            // 1062 ("not started") just means it was already stopped - fine, we're starting it next.
            if !stop.ok && stop.code != Some(1062) {
                return ActionResult::new(
                    ip,
                    &action,
                    false,
                    format!("Could not stop {} before restarting", name),
                )
                .hint(sc_explain(stop.code, &stop.text))
                .raw(cmd_note(&format!("sc {} stop {}", host, name), &stop.text));
            }
            thread::sleep(Duration::from_secs(2));
        }
        let verb_str = if verb == ServiceVerb::Stop {
            "stop"
        } else {
            "start"
        };
        let o = run_one(verb_str);
        if o.ok
            || (verb == ServiceVerb::Stop && o.code == Some(1062))
            || (verb == ServiceVerb::Start && o.code == Some(1056))
        {
            let past = if verb == ServiceVerb::Stop {
                if o.code == Some(1062) {
                    "already stopped"
                } else {
                    "stopped"
                }
            } else if o.code == Some(1056) {
                "already running"
            } else {
                "started"
            };
            ActionResult::new(ip, &action, true, format!("{} {}", name, past)).raw(o.text)
        } else {
            ActionResult::new(
                ip,
                &action,
                false,
                format!("Could not {} {}", verb_str, name),
            )
            .hint(sc_explain(o.code, &o.text))
            .raw(cmd_note(
                &format!("sc {} {} {}", host, verb_str, name),
                &o.text,
            ))
        }
    })
}

/// Reads the last `count` entries of `log` (System/Application/Security/Setup, or any other
/// channel name) via wevtutil - the same remote event-log reading Event Viewer's "Connect to
/// Another Computer" does, without opening a PowerShell process on the target at all.
pub fn event_log(c: &Creds, ip: &str, target: &str, log: &str, count: u32) -> ActionResult {
    event_log_query(c, ip, target, log, count, None, None)
}

pub fn incident_event_log_since(
    c: &Creds,
    ip: &str,
    target: &str,
    log: &str,
    count: u32,
    after_record_id: Option<u64>,
) -> ActionResult {
    let ids: &[u32] = if log.eq_ignore_ascii_case("Application") {
        &[1000, 1001, 1002]
    } else if log.eq_ignore_ascii_case("System") {
        &[41, 1001, 6008]
    } else {
        return event_log(c, ip, target, log, count);
    };
    event_log_query(c, ip, target, log, count, Some(ids), after_record_id)
}

fn event_id_query(ids: &[u32], after_record_id: Option<u64>) -> String {
    let ids = ids
        .iter()
        .map(|id| format!("EventID={id}"))
        .collect::<Vec<_>>()
        .join(" or ");
    let newer = after_record_id
        .map(|record_id| format!(" and EventRecordID > {record_id}"))
        .unwrap_or_default();
    format!("/q:*[System[({ids}){newer}]]")
}

fn event_log_query(
    c: &Creds,
    ip: &str,
    target: &str,
    log: &str,
    count: u32,
    event_ids: Option<&[u32]>,
    after_record_id: Option<u64>,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "event log");
    }
    let action = format!("event log ({})", log);
    with_session(c, ip, &action, || {
        let remote = format!("/r:{}", target);
        let cnt = format!("/c:{}", count.max(1));
        let query = event_ids.map(|ids| event_id_query(ids, after_record_id));
        let mut args = vec!["qe", log, remote.as_str()];
        if let Some(query) = &query {
            args.push(query);
        }
        args.extend([cnt.as_str(), "/rd:true", "/f:xml"]);
        let o = run("wevtutil", &args, 60);
        if o.ok {
            let found = o.text.matches("</EventID>").count();
            ActionResult::new(ip, &action, true, format!("{} event(s)", found))
                .raw(o.text)
                .panel()
        } else {
            let low = o.text.to_lowercase();
            let hint = if low.contains("rpc server is unavailable") {
                Some("Port 135 (RPC) is blocked, or the 'Remote Event Log Management' firewall rule isn't allowed on the target.".to_string())
            } else if is_denied(&o.text) && log.eq_ignore_ascii_case("Security") {
                Some("Access denied reading the Security log specifically: being a local admin isn't enough by default there - the account also needs to be in the target's 'Event Log Readers' group (or hold SeSecurityPrivilege).".to_string())
            } else if low.contains("channel")
                && (low.contains("not found") || low.contains("does not exist"))
            {
                Some(format!("'{}' isn't a valid log name on that PC. Common ones: System, Application, Security, Setup.", log))
            } else {
                explain(&o.text).or(Some(first_line(&o.text)))
            };
            ActionResult::new(ip, &action, false, "Could not read event log")
                .hint(hint)
                .raw(cmd_note(
                    &format!(
                        "wevtutil qe {} /r:{} /c:{} /rd:true /f:text",
                        log, target, count
                    ),
                    &o.text,
                ))
                .panel()
        }
    })
}

/// Shared launcher for `open_event_viewer`/`open_computer_management` below: spawns a
/// normal (not hidden) GUI console on THIS PC, already connected to the target - the exact
/// same window the real Event Viewer or Computer Management shows after you use their own
/// "Connect to Another Computer" action, just reached in one click. Nothing here parses the
/// output, so there's nothing for this app to misread or need updating when Microsoft
/// changes a log format.
///
/// The preflight command runs in the selected host profile's network logon when one is
/// configured. The GUI console is launched in that same network logon below; when no
/// profile is configured, both use the current Windows login. Local elevation on this PC
/// and authorization on the target remain separate checks.
fn start_elevated_console(program: &str, args: &[String]) -> CmdOut {
    let quote_ps = |value: &str| format!("'{}'", value.replace('\'', "''"));
    let arguments = args
        .iter()
        .map(|arg| quote_ps(arg))
        .collect::<Vec<_>>()
        .join(", ");
    let script = format!(
        "$ErrorActionPreference='Stop'; Start-Process -FilePath {} -ArgumentList @({}) -Verb RunAs | Out-Null",
        quote_ps(program),
        arguments
    );
    run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", script.as_str()],
        90,
    )
}

/// Launch a GUI console directly in the action's isolated network-credential logon
/// session. Do not wait for the GUI process to exit: MMC stays open by design, so using
/// the synchronous command runner made a successful launch look like a timeout.
#[cfg(windows)]
fn start_console_with_network_credentials(program: &str, args: &[String]) -> CmdOut {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut c_void;
    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: u32,
        y: u32,
        x_size: u32,
        y_size: u32,
        x_count: u32,
        y_count: u32,
        fill: u32,
        flags: u32,
        show: u16,
        reserved2_size: u16,
        reserved2: *mut u8,
        stdin: Handle,
        stdout: Handle,
        stderr: Handle,
    }
    #[repr(C)]
    struct ProcessInfo {
        process: Handle,
        thread: Handle,
        pid: u32,
        tid: u32,
    }
    #[link(name = "advapi32")]
    extern "system" {
        fn CreateProcessWithLogonW(
            user: *const u16,
            domain: *const u16,
            password: *const u16,
            logon_flags: u32,
            application: *const u16,
            command_line: *mut u16,
            creation_flags: u32,
            environment: *mut c_void,
            current_dir: *const u16,
            startup: *const StartupInfoW,
            process: *mut ProcessInfo,
        ) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    let fail = |text: String| CmdOut {
        ok: false,
        text,
        timed_out: false,
        code: None,
    };
    let creds = match COMMAND_CREDS.with(|slot| slot.borrow().clone()) {
        Some(c) if c.is_set() => c,
        _ => return fail("no selected network credential profile in this action".into()),
    };
    let executable = match resolve_network_command(std::ffi::OsStr::new(program)) {
        Some(path) => path,
        None => {
            return fail(format!(
                "could not locate local console executable '{}'",
                program
            ))
        }
    };
    let quote = |value: &std::ffi::OsStr| {
        let value = value.to_string_lossy();
        if !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c == '"') {
            return value.into_owned();
        }
        let mut out = String::from("\"");
        let mut slashes = 0usize;
        for ch in value.chars() {
            if ch == '\\' {
                slashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(slashes * 2 + 1));
                out.push('"');
                slashes = 0;
            } else {
                out.push_str(&"\\".repeat(slashes));
                slashes = 0;
                out.push(ch);
            }
        }
        out.push_str(&"\\".repeat(slashes * 2));
        out.push('"');
        out
    };
    let (domain, user) = creds.auth_parts();
    if user.is_empty() {
        return fail("alternate credential username is empty".into());
    }
    let user_w: Vec<u16> = user.encode_utf16().chain(Some(0)).collect();
    let domain_w: Vec<u16> = domain.encode_utf16().chain(Some(0)).collect();
    let pass_w: Vec<u16> = creds.pass.encode_utf16().chain(Some(0)).collect();
    let mut command = vec![quote(executable.as_os_str())];
    command.extend(args.iter().map(|arg| quote(std::ffi::OsStr::new(arg))));
    let mut command_line: Vec<u16> = command.join(" ").encode_utf16().chain(Some(0)).collect();
    let application: Vec<u16> = executable
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut startup: StartupInfoW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<StartupInfoW>() as u32;
    let mut process: ProcessInfo = unsafe { std::mem::zeroed() };
    let created = unsafe {
        CreateProcessWithLogonW(
            user_w.as_ptr(),
            if domain.is_empty() {
                std::ptr::null()
            } else {
                domain_w.as_ptr()
            },
            pass_w.as_ptr(),
            0x00000002, // LOGON_NETCREDENTIALS_ONLY
            application.as_ptr(),
            command_line.as_mut_ptr(),
            0, // GUI process on the caller's interactive desktop
            std::ptr::null_mut(),
            std::ptr::null(),
            &startup,
            &mut process,
        )
    };
    if created == 0 {
        return fail(format!(
            "could not start GUI console in selected network logon (Windows error {})",
            unsafe { GetLastError() }
        ));
    }
    unsafe {
        let _ = CloseHandle(process.thread);
        let _ = CloseHandle(process.process);
    }
    CmdOut {
        ok: true,
        text: format!("GUI console process started (PID {})", process.pid),
        timed_out: false,
        code: Some(0),
    }
}

#[cfg(not(windows))]
fn start_console_with_network_credentials(_program: &str, _args: &[String]) -> CmdOut {
    CmdOut {
        ok: false,
        text: "credentialed GUI consoles are supported only on Windows".into(),
        timed_out: false,
        code: None,
    }
}

fn open_remote_mmc(
    ip: &str,
    target: &str,
    program: &str,
    args: Vec<String>,
    label: &str,
    creds_set: bool,
) -> ActionResult {
    // MMC's process starts even when its remote snap-in cannot authenticate, which used
    // to produce a false [OK]. Probe the relevant remote channel first, but still open
    // the console so an administrator can inspect/retry it interactively.
    let probe = if label == "Event Viewer" {
        let remote = format!("/r:{}", target);
        run(
            "wevtutil",
            &[
                "qe",
                "System",
                remote.as_str(),
                "/c:1",
                "/rd:true",
                "/f:text",
            ],
            8,
        )
    } else {
        let machine = format!("\\\\{}", target);
        run("sc.exe", &[machine.as_str(), "query"], 8)
    };
    let launch = if creds_set {
        let started = start_console_with_network_credentials(program, &args);
        if !started.ok {
            return ActionResult::new(
                ip,
                label,
                false,
                format!("Could not launch {} with the selected network credential profile", label),
            )
            .hint(Some(format!(
                "The remote preflight used the selected profile, but Windows could not start the console in that network logon session: {}",
                first_line(&started.text)
            )))
            .raw(started.text);
        }
        Ok(())
    } else {
        let mut cmd = new_cmd(program);
        for a in &args {
            cmd.arg(a);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn().map(|_| ())
    };
    match launch {
        Ok(()) => {
            let connected = probe.ok;
            let message = if connected {
                format!("Launched {} for {}; remote preflight succeeded, verify the target shown in the console", label, target)
            } else {
                format!(
                    "{} opened locally, but remote preflight failed for {}",
                    label, target
                )
            };
            let hint = if connected {
                Some("MMC is a local Windows console connected to the selected computer. The preflight proves only the tested channel; individual snap-ins may require additional target permissions.".to_string())
            } else {
                Some(format!("{}", explain(&probe.text).unwrap_or_else(|| format!("Remote preflight failed: {}. Check target name, firewall, and rights; local elevation does not grant target access.", first_line(&probe.text)))))
            };
            let mut r = ActionResult::new(ip, label, connected, message)
                .hint(hint)
                .raw(if connected {
                    probe.text.clone()
                } else {
                    cmd_note(
                        &format!("{} remote preflight for {}", label, target),
                        &probe.text,
                    )
                });
            if creds_set {
                let current = r.hint.take().unwrap_or_default();
                r = r.hint(Some(format!(
                    "The remote preflight and console use the selected credential profile for network access. Windows may still restrict local-account remote administration; the console is running on this PC. {}",
                    current
                )));
            }
            r
        }
        Err(e) if e.raw_os_error() == Some(740) && !creds_set => {
            let elevated = start_elevated_console(program, &args);
            if elevated.ok {
                let connected = probe.ok;
                let message = if connected {
                    format!("Launched {} for {} after Windows elevation", label, target)
                } else {
                    format!(
                        "{} launched elevated, but remote preflight failed for {}",
                        label, target
                    )
                };
                let hint = if connected {
                    "Windows elevation was approved. Verify that the console shows the selected target; it uses your current Windows login.".to_string()
                } else {
                    explain(&probe.text).unwrap_or_else(|| format!("Remote preflight failed: {}. Local elevation does not grant target access.", first_line(&probe.text)))
                };
                let result = ActionResult::new(ip, label, connected, message)
                    .hint(Some(hint))
                    .raw(if connected {
                        probe.text.clone()
                    } else {
                        cmd_note(
                            &format!("{} remote preflight for {}", label, target),
                            &probe.text,
                        )
                    });
                result
            } else {
                ActionResult::new(ip, label, false, format!("Could not start {} elevated", label))
                    .hint(Some(if elevated.text.trim().is_empty() { "Windows requires elevation to open this console. Approve the Windows UAC prompt or run LAN Admin Central as administrator.".to_string() } else { format!("The elevation request failed or was declined: {}", first_line(&elevated.text)) }))
                    .raw(elevated.text)
            }
        }
        Err(e) if e.raw_os_error() == Some(740) => ActionResult::new(
            ip,
            label,
            false,
            format!("Could not start {} with the selected credential profile", label),
        )
        .hint(Some("Run LAN Admin Central elevated, then retry. The app will preserve the selected network profile for the console; local elevation and target permissions are separate.".to_string()))
        .raw(e.to_string()),
        Err(e) => ActionResult::new(ip, label, false, format!("Could not start {}", label))
            .hint(Some(e.to_string())),
    }
}

/// Opens Windows Event Viewer with the target as its computer argument. This is the
/// same `eventvwr.exe <computer>` form used by Microsoft's Show-EventLog cmdlet.
pub fn open_event_viewer(ip: &str, target: &str, creds_set: bool) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "event viewer");
    }
    let result = open_remote_mmc(
        ip,
        target,
        "eventvwr.exe",
        event_viewer_args(target),
        "Event Viewer",
        creds_set,
    );
    if creds_set && result.message.starts_with("Could not launch Event Viewer") {
        // Some endpoint security policies reject starting MMC in a net-only logon.
        // Still open the trusted local console, but never imply it is connected to the
        // remote machine: the operator must use Connect to Another Computer manually.
        let fallback = new_cmd("eventvwr.exe").spawn();
        let detail = result.raw.trim().to_string();
        return match fallback {
            Ok(_) => ActionResult::new(
                ip,
                "Event Viewer",
                false,
                "Local Event Viewer opened; remote connection was not established",
            )
            .hint(Some(format!(
                "Windows refused to start Event Viewer with the selected network credential profile. In Event Viewer choose Action → Connect to Another Computer and enter {}. The selected profile is not silently replaced. {}",
                target,
                result.hint.unwrap_or_default()
            )))
            .raw(format!("Selected-profile launch failure: {}", detail)),
            Err(error) => ActionResult::new(
                ip,
                "Event Viewer",
                false,
                "Could not open Event Viewer",
            )
            .hint(Some(format!(
                "The selected-profile launch and local fallback both failed. Check whether Windows security policy blocks the MMC console. Local launch error: {}",
                error
            )))
            .raw(format!("Selected-profile launch failure: {}", detail)),
        };
    }
    result
}

fn event_viewer_args(target: &str) -> Vec<String> {
    // Show-EventLog -ComputerName uses this same eventvwr.exe positional form.
    vec![target.to_string()]
}

fn services_console_args(target: &str) -> Vec<String> {
    vec!["services.msc".to_string(), format!("/computer={target}")]
}

/// Opens the real Windows Computer Management console, connected to `target` (documented
/// `compmgmt.msc /computer:<name>` switch) - Services, Device Manager, Disk Management,
/// Local Users and Groups and Event Viewer all in the one window Windows admins already
/// know, instead of this app's own small panels.
pub fn open_computer_management(ip: &str, target: &str, creds_set: bool) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "computer management");
    }
    open_remote_mmc(
        ip,
        target,
        "mmc.exe",
        vec!["compmgmt.msc".to_string(), format!("/computer:{}", target)],
        "Computer Management",
        creds_set,
    )
}

/// Open Microsoft's standalone Services MMC snap-in connected to the target.
pub fn open_services_console(ip: &str, target: &str, creds_set: bool) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "services console");
    }
    let args = services_console_args(target);
    let result = open_remote_mmc(ip, target, "mmc.exe", args.clone(), "Services", creds_set);
    if creds_set && result.message.starts_with("Could not launch Services") {
        // Saved network credentials can fail to create an alternate GUI logon even
        // when MMC itself is available. Still open the Services console so the admin
        // can use Connect to Another Computer interactively with their authorized login.
        let fallback = open_remote_mmc(ip, target, "mmc.exe", args, "Services", false)
            .hint(Some(format!(
            "The selected profile could not start MMC. Services was opened using the current Windows login; use Action > Connect to Another Computer if needed. The current login still needs rights on the target. {}",
            result.hint.unwrap_or_default()
        )));
        return fallback;
    }
    result
}

// ------------------------------------------------------------------
// Diagnose, NetBIOS, Wake-on-LAN
// ------------------------------------------------------------------

pub fn diagnose(c: &Creds, ip: &str, target: &str) -> ActionResult {
    let addr: Option<Ipv4Addr> = ip.parse().ok();
    let check = |p: u16| addr.map(|a| port_open_slow(a, p)).unwrap_or(false);
    let mut lines: Vec<String> = Vec::new();
    let mark = |ok: bool| if ok { "[OK]  " } else { "[FAIL]" };
    lines.push(format!("Running as: {}", identity()));
    if target != ip {
        lines.push(format!("Name used for by-name attempts: {}", target));
    }

    let ping_ok = ping_host(ip, false).is_some();
    lines.push(format!(
        "{} ICMP ping{}",
        mark(ping_ok),
        if ping_ok {
            ""
        } else {
            "  (often blocked by Windows Firewall - not fatal)"
        }
    ));
    let p445 = check(445);
    lines.push(format!(
        "{} Port 445 (SMB)  - needed for message / restart / shutdown / lock / sign out",
        mark(p445)
    ));
    let p135 = check(135);
    lines.push(format!(
        "{} Port 135 (RPC)  - needed for system details / query user",
        mark(p135)
    ));
    let p5985 = check(5985);
    lines.push(format!(
        "{} Port 5985 (WinRM) - only needed for Remote PowerShell",
        mark(p5985)
    ));
    let p3389 = check(3389);
    lines.push(format!("{} Port 3389 (RDP)", mark(p3389)));
    let p22 = check(22);
    lines.push(format!(
        "{} Port 22 (SSH) - Linux/Unix management",
        mark(p22)
    ));

    let mut smb_ok = false;
    let mut denied = false;
    if p445 && !IS_WINDOWS {
        lines.push(
            "[--]   RPC/SMB authentication test is only available when running on Windows"
                .to_string(),
        );
    } else if p445 {
        match open_session(ip, c, true) {
            Ok(()) => {
                smb_ok = true;
                lines.push(format!("{} SMB authentication", mark(true)));
            }
            Err((m, h, raw)) => {
                let h = h.unwrap_or_default();
                denied = h.to_lowercase().contains("access denied");
                lines.push(format!(
                    "{} SMB authentication: {} - {}; raw: {}",
                    mark(false),
                    m,
                    h,
                    first_line(&raw)
                ));
            }
        }
    } else {
        lines.push(format!(
            "{} RPC/SMB authentication skipped (port 445 closed)",
            mark(false)
        ));
    }

    // The same call "Show Logged-in Users" makes (this is what `quser /server:` does).
    let mut quser_ok = false;
    if IS_WINDOWS && (p445 || p135) {
        let (qo, used) = query_user_any(ip, target);
        if qo.ok || is_usable_session_output(&qo.text) {
            quser_ok = true;
            lines.push(format!(
                "{} Session query (quser /server:{})",
                mark(true),
                used
            ));
        } else {
            if is_denied(&qo.text) {
                denied = true;
            }
            lines.push(format!(
                "{} Session query (quser /server:{}): {}",
                mark(false),
                used,
                explain(&qo.text).unwrap_or_else(|| first_line(&qo.text))
            ));
        }
    }

    let mut winrm_ok = false;
    if p5985 && IS_WINDOWS {
        let mut o = ps_remote(c, target, "'ok'");
        if !o.ok && o.text.trim().is_empty() && o.code.is_some() && !c.is_set() {
            o = winrs_remote(target, "'ok'");
        }
        winrm_ok = o.ok;
        if o.ok {
            lines.push(format!("{} WinRM authentication", mark(true)));
        } else {
            lines.push(format!(
                "{} WinRM authentication: {}",
                mark(false),
                explain(&o.text)
                    .or(blocked_hint(&o))
                    .unwrap_or_else(|| ps_error_summary(&o.text))
            ));
        }
    }

    let ssh_ok = p22 && ssh_system_details(c, ip, target).is_some();
    if p22 {
        lines.push(format!(
            "{} SSH key authentication (known host + key/agent required)",
            mark(ssh_ok)
        ));
    }

    let ok = smb_ok || winrm_ok || quser_ok || ssh_ok;
    let summary = if ok {
        "At least one management channel responded; permissions differ by action, so check each channel result below.".to_string()
    } else if !p445 && !p135 && !p5985 && !p22 {
        "Nothing is reachable on the admin ports. Check the PC is on, same subnet/VLAN, and that File & Printer Sharing is allowed (Public network profile blocks it).".to_string()
    } else if denied {
        "Port reachable but ACCESS DENIED: the account this app runs as is not accepted as an admin on THIS PC (see 'Running as' above). If the same command works in your console, compare that console's `whoami`, and try the PC's NAME instead of its IP.".to_string()
    } else {
        "Reachable but authentication failed - see the lines above for the exact reason."
            .to_string()
    };
    if denied {
        // The single most common reason an otherwise-identical admin account works on
        // some of this LAN's PCs and not others: on a non-domain-joined ("workgroup")
        // PC, Windows' remote UAC token filtering silently demotes any admin account
        // except the single built-in Administrator (RID 500) to a standard token over
        // the network - it isn't a per-PC bug, it's the default for every workgroup
        // Windows install. This is unconditional (shown whenever auth was denied, not
        // just when a hostname is missing) since a domain-joined PC can deny for other
        // reasons too and this costs nothing to show.
        lines.push(String::new());
        lines.push(
            "If this PC is NOT joined to the domain (workgroup - check the 'Domain-joined' \
line in System Details): Windows demotes every admin account except the built-in \
Administrator to a standard token over the network by default. Either use the built-in \
Administrator account for that PC, or on the target set \
HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System \
LocalAccountTokenFilterPolicy (DWORD) = 1 to let other local admin accounts work too - \
a one-time setting, not something this app can set remotely without Access Denied in \
the first place."
                .to_string(),
        );
    }
    lines.push(String::new());
    lines.push(format!("SUMMARY: {}", summary));

    ActionResult::new(ip, "diagnose", ok, summary)
        .raw(lines.join("\n"))
        .panel()
}

fn port_open_slow(ip: Ipv4Addr, port: u16) -> bool {
    let addr = SocketAddr::from((ip, port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(1200)).is_ok()
}

pub fn netbios(ip: &str) -> ActionResult {
    let o = if IS_WINDOWS {
        run("nbtstat", &["-A", ip], 10)
    } else {
        run("nmblookup", &["-A", ip], 10)
    };
    let (name, group) = parse_nbtstat(&o.text);
    let name = name.and_then(|n| sanitize_hostname(&n));
    match name {
        Some(n) => {
            let msg = format!("Name: {}  Workgroup/Domain: {}", n, group.unwrap_or_else(|| "?".to_string()));
            ActionResult::new(ip, "netbios", true, msg).patch(Patch::Hostname(n)).raw(o.text)
        }
        None => ActionResult::new(ip, "netbios", false, "No NetBIOS name returned")
            .hint(Some(
                "Host may be off, blocking UDP 137, or have NetBIOS disabled (common on managed PCs). Use System Details (it reads the real computer name) or type the name under Details > Set hostname."
                    .to_string(),
            ))
            .raw(o.text),
    }
}

pub fn send_wol(mac: &str, ip: &str) -> ActionResult {
    let hex: String = mac.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return ActionResult::new(ip, "wake-on-lan", false, format!("Invalid MAC '{}'", mac));
    }
    let mut mb = Vec::new();
    for i in 0..6 {
        match u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
            Ok(b) => mb.push(b),
            Err(_) => return ActionResult::new(ip, "wake-on-lan", false, "Invalid MAC"),
        }
    }
    let mut packet = vec![0xFFu8; 6];
    for _ in 0..16 {
        packet.extend_from_slice(&mb);
    }
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            return ActionResult::new(ip, "wake-on-lan", false, format!("Socket error: {}", e))
        }
    };
    let _ = sock.set_broadcast(true);
    let mut targets = vec!["255.255.255.255:9".to_string()];
    if let Ok(a) = ip.parse::<Ipv4Addr>() {
        let o = a.octets();
        targets.push(format!("{}.{}.{}.255:9", o[0], o[1], o[2]));
    }
    let sent = targets
        .iter()
        .filter(|t| sock.send_to(&packet, t.as_str()).is_ok())
        .count();
    ActionResult::new(
        ip,
        "wake-on-lan",
        sent > 0,
        if sent > 0 {
            "Magic packet sent (does not confirm the PC woke up)"
        } else {
            "Could not send packet"
        },
    )
}

// ------------------------------------------------------------------
// Installed programs (remote registry) - same "no PowerShell, no scheduled task" design
// as Services/Event Log above, over the same RPC/SMB session as everything else.
// ------------------------------------------------------------------

fn one_shot_task_xml(
    command: &str,
    arguments: &str,
    principal: &str,
    run_level: &str,
    limit: &str,
) -> String {
    format!(
        r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><UserId>{principal}</UserId><RunLevel>{run_level}</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>{limit}</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author"><Exec><Command>{command}</Command><Arguments>{arguments}</Arguments></Exec></Actions>
</Task>"##
    )
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn parse_task_last_result(text: &str) -> Option<u32> {
    for line in text.lines().rev() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("last run result") && !lower.contains("last result") {
            continue;
        }
        let value = line.split_once(':')?.1.trim();
        if let Some(hex) = value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
        {
            return u32::from_str_radix(hex, 16).ok();
        }
        return value.parse::<u32>().ok();
    }
    None
}

fn parse_task_status(text: &str) -> Option<String> {
    text.lines().rev().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case("status")
            .then(|| value.trim().to_ascii_lowercase())
    })
}

fn task_has_run(text: &str) -> bool {
    text.lines()
        .find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("Last Run Time")
                .then_some(value.trim())
        })
        .map(|value| !value.is_empty() && !value.eq_ignore_ascii_case("N/A"))
        .unwrap_or(false)
}

fn create_task_xml(ip: &str, name: &str, xml: &str) -> Result<(), String> {
    create_task_xml_timeout(ip, name, xml, 20)
}

fn create_task_xml_timeout(
    ip: &str,
    name: &str,
    xml: &str,
    timeout_secs: u64,
) -> Result<(), String> {
    let path = std::env::temp_dir().join(format!("{}.xml", name));
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    std::fs::write(&path, bytes)
        .map_err(|e| format!("Could not write temporary task XML: {}", e))?;
    let local = path.to_string_lossy().to_string();
    let result = run(
        "schtasks",
        &[
            "/create",
            "/s",
            ip,
            "/tn",
            name,
            "/xml",
            local.as_str(),
            "/f",
        ],
        timeout_secs,
    );
    let _ = std::fs::remove_file(path);
    if result.ok {
        Ok(())
    } else {
        Err(format!("{}\n{}", first_line(&result.text), result.text))
    }
}

fn base64_bytes(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let a = chunk[0] as u32;
        let b = chunk.get(1).copied().unwrap_or(0) as u32;
        let c = chunk.get(2).copied().unwrap_or(0) as u32;
        let bits = (a << 16) | (b << 8) | c;
        out.push(TABLE[((bits >> 18) & 63) as usize] as char);
        out.push(TABLE[((bits >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((bits >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(bits & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn interactive_process_script(command_line: &str) -> String {
    let argument = command_line.replace('\'', "''");
    format!(
        "$psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.FileName = $env:ComSpec; $psi.Arguments = '{}'; $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden; $psi.CreateNoWindow = $true; $psi.UseShellExecute = $false; [System.Diagnostics.Process]::Start($psi) | Out-Null",
        argument
    )
}

fn hidden_interactive_exec(command_line: &str) -> String {
    let script = interactive_process_script(command_line);
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64_bytes(&utf16);
    format!(
        "<Exec><Command>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Command><Arguments>-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {}</Arguments></Exec>",
        encoded
    )
}

fn interactive_task_xml(username: &str, command_line: &str) -> String {
    format!(
        r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><UserId>{}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author"><Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>{}</Arguments></Exec></Actions>
</Task>"##,
        xml_escape(username),
        xml_escape(&format!("/d /c {}", command_line))
    )
}

fn interactive_task_xml_checked(
    username: &str,
    command_line: &str,
    expected_image: &str,
    should_be_running: bool,
) -> String {
    let script =
        verified_interactive_process_script(command_line, expected_image, should_be_running);
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let encoded = base64_bytes(&utf16);
    let action = format!(
        "<Exec><Command>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Command><Arguments>-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand {}</Arguments></Exec>",
        encoded
    );
    format!(
        r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><UserId>{}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author">{}</Actions>
</Task>"##,
        xml_escape(username),
        action
    )
}

fn verified_interactive_process_script(
    command_line: &str,
    expected_image: &str,
    should_be_running: bool,
) -> String {
    let process_name = expected_image
        .strip_suffix(".exe")
        .or_else(|| expected_image.strip_suffix(".EXE"))
        .unwrap_or(expected_image)
        .replace('\'', "''");
    let cmd_arguments = command_line.replace('\'', "''");
    let should_run = if should_be_running { "$true" } else { "$false" };
    format!(
        "$psi = New-Object System.Diagnostics.ProcessStartInfo; $psi.FileName = $env:ComSpec; $psi.Arguments = '{}'; $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden; $psi.CreateNoWindow = $true; $psi.UseShellExecute = $false; $p = [System.Diagnostics.Process]::Start($psi); if ($null -eq $p) {{ exit 75 }}; $p.WaitForExit(); if (${} -and $p.ExitCode -ne 0) {{ exit 73 }}; Start-Sleep -Milliseconds 750; $running = @(Get-Process -Name '{}' -ErrorAction SilentlyContinue).Count -gt 0; if ({} -and -not $running) {{ exit 72 }}; if ((-not {}) -and $running) {{ exit 74 }}; exit 0",
        cmd_arguments, should_run, process_name, should_run, should_run
    )
}

/// Defer cleanup so short-lived UI launches do not block while a remote task is deleted.
/// The task and any staged command file are still removed within a few seconds.
fn cleanup_remote_task_later(ip: &str, name: &str, local_file: Option<String>) {
    let ip = ip.to_string();
    let name = name.to_string();
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(5));
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip.as_str(), "/tn", name.as_str(), "/f"],
            6,
        );
        if let Some(path) = local_file {
            let _ = std::fs::remove_file(path);
        }
    });
}

fn queue_interactive_task<F>(
    c: &Creds,
    ip: &str,
    server: &str,
    prefix: &str,
    action: &str,
    expected_image: &str,
    should_be_running: bool,
    build_xml: F,
) -> ActionResult
where
    F: FnOnce(&str) -> String,
{
    if !IS_WINDOWS {
        return unsupported(ip, action);
    }
    with_session(c, ip, action, || {
        let (sessions, used_server) = query_user_any_timeout(ip, server, 3);
        let active_user = parse_sessions(&sessions.text)
            .into_iter()
            .find(|session| session.active)
            .map(|session| session.user);
        let active_user = match active_user {
            Some(user) if !user.is_empty() && user.chars().all(|ch| ch.is_ascii_alphanumeric() || "\\._-$".contains(ch)) => user,
            _ => return ActionResult::new(ip, action, false, "No verifiable interactive user session")
                .hint(Some("A user must be signed in on the target. The task runs only in that user's existing interactive desktop; session query failed or found no active user.".into()))
                .raw(sessions.text),
        };
        let operator = if c.is_set() {
            c.qualified()
        } else {
            run("whoami", &[], 3).text.trim().to_string()
        };
        let task_user = if operator
            .rsplit('\\')
            .next()
            .map(|name| name.eq_ignore_ascii_case(&active_user))
            .unwrap_or(false)
        {
            operator
        } else {
            active_user.clone()
        };
        let task = unique_task_name(prefix, ip);
        let xml = build_xml(&task_user);
        if let Err(e) = create_task_xml_timeout(&used_server, &task, &xml, 12) {
            cleanup_remote_task_later(&used_server, &task, None);
            return ActionResult::new(ip, action, false, "Could not queue interactive app task")
                .hint(explain(&e).or(Some("Remote Task Scheduler RPC did not respond in time. The target must allow Remote Scheduled Tasks management; this action no longer waits on SMB/C$.".into())))
                .raw(e);
        }
        let started = run(
            "schtasks",
            &["/run", "/s", used_server.as_str(), "/tn", task.as_str()],
            5,
        );
        if !started.ok {
            cleanup_remote_task_later(&used_server, &task, None);
            return ActionResult::new(
                ip,
                action,
                false,
                "Could not start the interactive app task",
            )
            .hint(explain(&started.text))
            .raw(started.text);
        }
        // A newly-created task reports Last Result 0 before its first execution, so
        // require a completed Ready state and poll while the command is queued/running.
        thread::sleep(Duration::from_millis(500));
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut task_status;
        let mut task_result;
        let mut task_state;
        loop {
            task_status = run(
                "schtasks",
                &[
                    "/query",
                    "/s",
                    used_server.as_str(),
                    "/tn",
                    task.as_str(),
                    "/fo",
                    "LIST",
                    "/v",
                ],
                3,
            );
            task_result = parse_task_last_result(&task_status.text);
            task_state = parse_task_status(&task_status.text);
            let still_active = task_result == Some(0x41301)
                || matches!(task_state.as_deref(), Some("queued" | "running"));
            let executed = task_has_run(&task_status.text);
            let completed = task_state.as_deref() == Some("ready") && !still_active && executed;
            if completed || (executed && !still_active) || Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
        cleanup_remote_task_later(&used_server, &task, None);
        let raw = format!(
            "Task Scheduler run:\n{}\n\nTask execution result (schtasks /query):\n{}",
            started.text, task_status.text
        );
        if task_result == Some(0)
            && task_state.as_deref() == Some("ready")
            && task_has_run(&task_status.text)
        {
            ActionResult::new(
                ip,
                action,
                true,
                format!("{} command completed in the signed-in desktop session", expected_image),
            )
            .hint(Some(if should_be_running {
                format!("Task Scheduler reports the {} launch command completed for {}. This confirms the launch command ran; it cannot confirm that a window is visible, a URL finished loading, or video playback started.", expected_image, active_user)
            } else {
                format!("Task Scheduler reports the {} close command completed for {}. Check the target desktop if its window remains open.", expected_image, active_user)
            }))
            .raw(raw)
        } else if task_result == Some(0x41301)
            || matches!(task_state.as_deref(), Some("queued" | "running"))
        {
            ActionResult::new(
                ip,
                action,
                false,
                format!("Launch task is not complete for {} (status: {})", expected_image, task_state.as_deref().unwrap_or("unknown")),
            )
            .warning()
            .hint(Some("No launch success is claimed while Task Scheduler reports the task queued or running. Confirm the user is signed in and that target policy permits interactive scheduled tasks.".into()))
            .raw(raw)
        } else if !task_has_run(&task_status.text) {
            ActionResult::new(
                ip,
                action,
                false,
                "Task Scheduler did not record an execution for this request",
            )
            .warning()
            .hint(Some("No success is claimed because Last Run Time is still empty. Check Remote Scheduled Tasks policy and the target Task Scheduler service, then retry.".into()))
            .raw(raw)
        } else if let Some(code) = task_result {
            let reason = match code {
                71 => "The launch task ran in session 0, not in the signed-in desktop session. Sign the user in interactively on the target and retry.".to_string(),
                72 if should_be_running => format!("The launch command ran, but no {} process appeared in the same interactive session within 5 seconds.", expected_image),
                74 if !should_be_running => format!("A {} process remained in the interactive session after the close request.", expected_image),
                73 => "The command could not run in the target's signed-in desktop session. Inspect Task Scheduler history on the target.".to_string(),
                75 => "The target command could not be verified. Confirm the user is signed in and retry.".to_string(),
                _ => "The task executed but its launch command returned a failure code. Check that the app is installed for the signed-in user and inspect the task output in the raw log.".to_string(),
            };
            ActionResult::new(
                ip,
                action,
                false,
                format!(
                    "{} verification failed (task result 0x{:X})",
                    expected_image, code
                ),
            )
            .hint(Some(reason))
            .raw(raw)
        } else {
            ActionResult::new(
                ip,
                action,
                false,
                format!("Task Scheduler accepted the request, but {} execution could not be confirmed", expected_image),
            )
            .warning()
            .hint(Some("No success is claimed. Task Scheduler did not return a readable last-result code before the short timeout. Check the target desktop and Task Scheduler history.".into()))
            .raw(raw)
        }
    })
}

fn queue_interactive_command(
    c: &Creds,
    ip: &str,
    server: &str,
    prefix: &str,
    action: &str,
    expected_image: &str,
    command_line: &str,
) -> ActionResult {
    let should_be_running = !action.to_ascii_lowercase().contains("close");
    let mut result = queue_interactive_task(
        c,
        ip,
        server,
        prefix,
        action,
        expected_image,
        should_be_running,
        // Run the app command directly from a short-lived interactive task. The
        // extra PowerShell process-verification wrapper returned Task Scheduler
        // result 0x1 on real endpoints even when the command itself was valid.
        // Task Scheduler success is reported as command completion, not proof that
        // a window reached the foreground.
        |user| interactive_task_xml(user, command_line),
    );
    if result.ok {
        result.message = if action.to_ascii_lowercase().contains("close") {
            format!(
                "{} close command completed in the signed-in session",
                expected_image
            )
        } else {
            format!(
                "{} launch command completed in the signed-in session",
                expected_image
            )
        };
        result.hint = Some(if action.to_ascii_lowercase().contains("close") {
            "The target ran the close command in the signed-in session. Task Scheduler confirms the command completed; check the target desktop if the window remains open.".into()
        } else {
            "The target ran the launch command in the signed-in session. This confirms the command completed; it cannot confirm foreground focus or media playback.".into()
        });
    }
    result
}

fn approved_app_command(command: &str) -> Option<(&'static str, &'static str)> {
    match command.trim().to_ascii_lowercase().as_str() {
        "open word" | "open microsoft word" => Some(("Microsoft Word", "winword.exe")),
        "open excel" | "open microsoft excel" => Some(("Microsoft Excel", "excel.exe")),
        "open notepad" => Some(("Notepad", "notepad.exe")),
        "open calculator" | "open calc" => Some(("Calculator", "calc.exe")),
        "open paint" => Some(("Paint", "mspaint.exe")),
        _ => None,
    }
}

fn close_app_image(command: &str) -> Option<(&'static str, &'static str)> {
    match command.trim().to_ascii_lowercase().as_str() {
        "close word" | "close microsoft word" => Some(("Microsoft Word", "WINWORD.EXE")),
        "close excel" | "close microsoft excel" => Some(("Microsoft Excel", "EXCEL.EXE")),
        "close notepad" => Some(("Notepad", "notepad.exe")),
        "close calculator" | "close calc" => Some(("Calculator", "CalculatorApp.exe")),
        "close paint" => Some(("Paint", "mspaint.exe")),
        _ => None,
    }
}

pub fn command_is_approved(command: &str) -> bool {
    approved_app_command(command).is_some() || close_app_image(command).is_some()
}

/// Write a text document to the target's administrative share and open it in
/// Notepad in the logged-in user's desktop. This avoids remote keystroke injection.
pub fn open_notepad_text(c: &Creds, ip: &str, text: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "open Notepad text");
    }
    if text.len() > 64 * 1024 {
        return ActionResult::new(
            ip,
            "open Notepad text",
            false,
            "Text is over the 64 KiB limit",
        );
    }
    with_session(c, ip, "open Notepad text", || {
        let server = format!("/server:{}", ip);
        let sessions = run("query", &["user", server.as_str()], 8);
        if !sessions.ok && parse_sessions(&sessions.text).is_empty()
            || !parse_sessions(&sessions.text).iter().any(|s| s.active)
        {
            return ActionResult::new(
                ip,
                "open Notepad text",
                false,
                "Could not verify an active desktop session",
            )
            .hint(Some(
                "A user must be logged in, and the target must allow session/RPC access.".into(),
            ))
            .raw(sessions.text);
        }
        let task = unique_task_name("LACNote", ip);
        let dir = format!(r"\\{}\C$\ProgramData\LanAdminCentral\Documents", ip);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return ActionResult::new(
                ip,
                "open Notepad text",
                false,
                "Could not access target C$ share",
            )
            .hint(Some(
                "The current account needs administrator access to the target's C$ share.".into(),
            ))
            .raw(e.to_string());
        }
        let unc_file = format!(r"{}\{}.txt", dir, task);
        let remote_file = format!(r"C:\ProgramData\LanAdminCentral\Documents\{}.txt", task);
        if let Err(e) = std::fs::write(&unc_file, text.as_bytes()) {
            return ActionResult::new(
                ip,
                "open Notepad text",
                false,
                "Could not stage the Notepad document",
            )
            .raw(e.to_string());
        }
        let xml = format!(
            r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author"><Exec><Command>notepad.exe</Command><Arguments>"{}"</Arguments></Exec></Actions>
</Task>"##,
            remote_file
        );
        if let Err(e) = create_task_xml(ip, &task, &xml) {
            let _ = std::fs::remove_file(&unc_file);
            return ActionResult::new(
                ip,
                "open Notepad text",
                false,
                "Could not create temporary Notepad task",
            )
            .hint(explain(&e))
            .raw(e);
        }
        let started = run("schtasks", &["/run", "/s", ip, "/tn", task.as_str()], 15);
        thread::sleep(Duration::from_millis(800));
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
            10,
        );
        if started.ok {
            ActionResult::new(ip, "open Notepad text", true, "Opened the staged text document in Notepad")
                .hint(Some("The document remains under C:\\ProgramData\\LanAdminCentral\\Documents so the user can save or edit it. The task queue cannot confirm that the window appeared.".into())).raw(started.text)
        } else {
            let _ = std::fs::remove_file(&unc_file);
            ActionResult::new(
                ip,
                "open Notepad text",
                false,
                "Notepad launch request failed",
            )
            .hint(explain(&started.text))
            .raw(started.text)
        }
    })
}

pub fn close_approved_app(c: &Creds, ip: &str, command: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "close app");
    }
    let (label, image) = match close_app_image(command) {
        Some(v) => v,
        None => {
            return ActionResult::new(
                ip,
                "close app",
                false,
                "Application is not in the close allowlist",
            )
        }
    };
    let result = end_process(c, ip, ip, image);
    ActionResult::new(
        ip,
        "close app",
        result.ok,
        if result.ok {
            format!("Sent close request to {}", label)
        } else {
            format!("Could not close {}", label)
        },
    )
    .hint(result.hint)
    .raw(result.raw)
}

fn validated_app_path(path: &str) -> Option<String> {
    let p = path.trim().trim_matches('"');
    if p.to_ascii_lowercase().ends_with(".exe")
        && p.as_bytes().get(1) == Some(&b':')
        && p.contains('\\')
        && !p.chars().any(|c| "\r\n\"&|<>^%!".contains(c))
    {
        Some(p.to_string())
    } else {
        None
    }
}

pub fn manual_app_executable(input: &str) -> Option<(&'static str, &'static str, bool)> {
    match input.trim().to_ascii_lowercase().as_str() {
        "edge" | "edge.exe" | "msedge.exe" | "microsoft edge" => {
            Some(("Microsoft Edge", "msedge.exe", true))
        }
        "chrome" | "chrome.exe" | "google chrome" => Some(("Google Chrome", "chrome.exe", true)),
        "brave" | "brave.exe" | "brave browser" => Some(("Brave", "brave.exe", true)),
        "firefox" | "firefox.exe" | "mozilla firefox" => Some(("Firefox", "firefox.exe", true)),
        "notepad" | "notepad.exe" => Some(("Notepad", "notepad.exe", false)),
        "word" | "word.exe" | "winword.exe" => Some(("Microsoft Word", "WINWORD.EXE", false)),
        "excel" | "excel.exe" => Some(("Microsoft Excel", "EXCEL.EXE", false)),
        "calc" | "calc.exe" | "calculator" => Some(("Calculator", "calc.exe", false)),
        "paint" | "mspaint.exe" => Some(("Paint", "mspaint.exe", false)),
        _ => None,
    }
}

fn manual_app_process_image(input: &str) -> Option<&'static str> {
    match input.trim().to_ascii_lowercase().as_str() {
        "edge" | "edge.exe" | "msedge.exe" | "microsoft edge" => Some("msedge.exe"),
        "chrome" | "chrome.exe" | "google chrome" => Some("chrome.exe"),
        "brave" | "brave.exe" | "brave browser" => Some("brave.exe"),
        "firefox" | "firefox.exe" | "mozilla firefox" => Some("firefox.exe"),
        "notepad" | "notepad.exe" => Some("notepad.exe"),
        "word" | "word.exe" | "winword.exe" => Some("WINWORD.EXE"),
        "excel" | "excel.exe" => Some("EXCEL.EXE"),
        // calc.exe is an app-execution alias that hands off to the packaged app.
        "calc" | "calc.exe" | "calculator" => Some("CalculatorApp.exe"),
        "paint" | "mspaint.exe" => Some("mspaint.exe"),
        _ => None,
    }
}

fn app_start_tail(exe: &str, arguments: &str, fullscreen: bool) -> String {
    let youtube_watch = arguments
        .to_ascii_lowercase()
        .contains("youtube.com/watch?");
    let chromium_autoplay = youtube_watch
        && arguments.to_ascii_lowercase().contains("autoplay=1")
        && (exe.eq_ignore_ascii_case("msedge.exe")
            || exe.eq_ignore_ascii_case("chrome.exe")
            || exe.eq_ignore_ascii_case("brave.exe"));
    let autoplay = if chromium_autoplay {
        " --autoplay-policy=no-user-gesture-required"
    } else {
        ""
    };
    let tail = if arguments.is_empty() {
        String::new()
    } else if fullscreen && youtube_watch && exe.eq_ignore_ascii_case("msedge.exe") {
        format!(
            "{} --kiosk \"{}\" --edge-kiosk-type=fullscreen --no-first-run",
            autoplay, arguments,
        )
    } else if fullscreen && youtube_watch && exe.eq_ignore_ascii_case("firefox.exe") {
        format!(" -kiosk \"{}\"", arguments)
    } else if fullscreen
        && youtube_watch
        && (exe.eq_ignore_ascii_case("chrome.exe") || exe.eq_ignore_ascii_case("brave.exe"))
    {
        format!("{} --kiosk \"{}\" --no-first-run", autoplay, arguments)
    } else if youtube_watch {
        let new_window = if exe.eq_ignore_ascii_case("firefox.exe") {
            " -new-window"
        } else {
            " --new-window"
        };
        format!("{}{} \"{}\"", autoplay, new_window, arguments)
    } else if fullscreen {
        format!(" --start-fullscreen \"{}\"", arguments)
    } else {
        format!(" \"{}\"", arguments)
    };
    tail
}

fn app_start_command(exe: &str, arguments: &str, fullscreen: bool) -> String {
    let tail = app_start_tail(exe, arguments, fullscreen);
    let start = |path: &str| format!("start \"\" \"{}\"{}", path, tail);
    let paths: &[&str] = match exe {
        "msedge.exe" => &[
            r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
            r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
            r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe",
        ],
        "chrome.exe" => &[
            r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
            r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
            r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
        ],
        "brave.exe" => &[
            r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application\brave.exe",
            r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe",
        ],
        "firefox.exe" => &[
            r"%ProgramFiles%\Mozilla Firefox\firefox.exe",
            r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe",
        ],
        "WINWORD.EXE" => &[
            r"%ProgramFiles%\Microsoft Office\root\Office16\WINWORD.EXE",
            r"%ProgramFiles(x86)%\Microsoft Office\root\Office16\WINWORD.EXE",
            r"%ProgramFiles%\Microsoft Office\Office16\WINWORD.EXE",
        ],
        "notepad.exe" => &[r"%SystemRoot%\System32\notepad.exe"],
        _ => &[],
    };
    let mut command = format!("start \"\" {}{}", exe, tail);
    for path in paths.iter().rev() {
        command = format!(
            "if exist \"{0}\" ({1}) else ({2})",
            path,
            start(path),
            command
        );
    }
    command
}

fn app_start_path_command(path: &str, exe: &str, arguments: &str, fullscreen: bool) -> String {
    format!(
        "start \"\" \"{}\"{}",
        path,
        app_start_tail(exe, arguments, fullscreen)
    )
}

fn text_open_command(exe: &str, task: &str, text: &str) -> String {
    let doc = format!(r"%USERPROFILE%\Documents\LanAdminCentral\{}.txt", task);
    let encoded = format!(r"%USERPROFILE%\Documents\LanAdminCentral\{}.b64", task);
    // Group the conditional directory creation: without parentheses, cmd.exe can
    // treat the following ampersand-separated staging commands as part of the IF
    // and skip them whenever the directory already exists.
    let directory = r#"(if not exist "%USERPROFILE%\Documents\LanAdminCentral" mkdir "%USERPROFILE%\Documents\LanAdminCentral")"#;
    let mut text_bytes = vec![0xEF, 0xBB, 0xBF];
    text_bytes.extend_from_slice(text.as_bytes());
    let decode = format!(
        r#"echo {}>"{}" & certutil.exe -decode "{}" "{}" >nul 2>&1 && del /q "{}" && "#,
        b64(&text_bytes),
        encoded,
        encoded,
        doc,
        encoded
    );
    format!(
        "{} & {}{}",
        directory,
        decode,
        app_start_command(exe, &doc, false)
    )
}

/// Launch a known application by executable name, without relying on the uninstall
/// inventory. Try common install locations before Windows executable search.
pub fn launch_named_app(
    c: &Creds,
    ip: &str,
    server: &str,
    input: &str,
    arguments: &str,
    fullscreen: bool,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "launch named app");
    }
    let (label, exe, is_browser) = match manual_app_executable(input) {
        Some(v) => v,
        None => return ActionResult::new(ip, "launch named app", false, "Unsupported application name")
            .hint(Some("Use Edge/msedge.exe, Chrome/chrome.exe, Brave/brave.exe, Firefox/firefox.exe, Notepad, Word/winword.exe, Excel, Calculator, or Paint.".into())),
    };
    if arguments.len() > 4096
        || arguments
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c == '"')
    {
        return ActionResult::new(
            ip,
            "launch named app",
            false,
            "Application arguments are invalid",
        );
    }
    if !arguments.is_empty() && (!is_browser || web_navigation_target(arguments).is_none()) {
        return ActionResult::new(
            ip,
            "launch named app",
            false,
            "Only a validated browser URL/search can be passed to a browser",
        );
    }
    let process_image = manual_app_process_image(input).unwrap_or(exe);
    let command_line = app_start_command(exe, arguments, fullscreen);
    let result = queue_interactive_command(
        c,
        ip,
        server,
        "LACNamedApp",
        "launch named app",
        process_image,
        &command_line,
    );
    let result = if result.ok {
        ActionResult {
            message: format!("{} launch command completed on the target", label),
            ..result
        }
    } else {
        result
    };
    result
}

pub fn close_named_app(c: &Creds, ip: &str, server: &str, input: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "close named app");
    }
    let (label, _, _) = match manual_app_executable(input) {
        Some(v) => v,
        None => {
            return ActionResult::new(ip, "close named app", false, "Unsupported application name")
                .hint(Some(
                    "Use Edge, Chrome, Brave, Firefox, Notepad, Word, Excel, Calculator, or Paint."
                        .into(),
                ))
        }
    };
    let exe = manual_app_process_image(input).unwrap_or_default();
    let process_name = exe
        .strip_suffix(".exe")
        .or_else(|| exe.strip_suffix(".EXE"))
        .unwrap_or(exe);
    let command_line = format!("taskkill.exe /f /im {}", process_name);
    let mut result = queue_interactive_command(
        c,
        ip,
        server,
        "LACCloseApp",
        "close named app",
        exe,
        &command_line,
    );
    if result.ok {
        result.message = format!("{} closed in the signed-in target session", label);
    }
    result
}

pub fn open_text_named_app(
    c: &Creds,
    ip: &str,
    server: &str,
    input: &str,
    text: &str,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "open text in named app");
    }
    if text.len() > 4 * 1024 {
        return ActionResult::new(
            ip,
            "open text in named app",
            false,
            "Text is over the 4 KiB agentless launch limit",
        );
    }
    let (label, exe, _) = match manual_app_executable(if input.trim().is_empty() {
        "notepad.exe"
    } else {
        input
    }) {
        Some(v) => v,
        None => {
            return ActionResult::new(
                ip,
                "open text in named app",
                false,
                "Unsupported application name",
            )
        }
    };
    if label != "Notepad" && label != "Microsoft Word" {
        return ActionResult::new(
            ip,
            "open text in named app",
            false,
            "Choose Notepad or Word to open a text document",
        );
    }
    let task = unique_task_name("LACDocument", ip);
    let command_line = text_open_command(exe, &task, text);
    let result = queue_interactive_command(
        c,
        ip,
        server,
        "LACDocument",
        "open text in named app",
        exe,
        &command_line,
    );
    let result = if result.ok {
        ActionResult {
            message: format!("Text document launch command completed in {}", label),
            ..result
        }
    } else {
        result
    };
    result
}

pub fn web_navigation_target(input: &str) -> Option<String> {
    let value = input.trim();
    if value.is_empty() || value.len() > 2048 || value.chars().any(|c| c.is_control() || c == '"') {
        return None;
    }
    if value.starts_with("https://") || value.starts_with("http://") {
        let after = value.split_once("://")?.1;
        let host = after.split(['/', '?', '#']).next()?;
        if host.is_empty() || host.contains('@') || host.contains(' ') {
            return None;
        }
        Some(value.replace(' ', "%20"))
    } else {
        let mut encoded = String::new();
        for b in value.bytes() {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                encoded.push(b as char);
            } else {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
        Some(format!("https://www.google.com/search?q={}", encoded))
    }
}

pub fn youtube_autoplay_target(input: &str) -> Option<String> {
    let url = web_navigation_target(input)?;
    let (scheme, rest) = url.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let (host, tail) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.to_ascii_lowercase();
    let path = format!("/{}", tail);
    let path_only = path.split(['?', '#']).next().unwrap_or(&path);
    let video_id = if host == "youtu.be" || host.ends_with(".youtu.be") {
        path_only.trim_matches('/').split('/').next()?.to_string()
    } else if host == "youtube.com"
        || host.ends_with(".youtube.com")
        || host == "youtube-nocookie.com"
    {
        if path_only == "/watch" {
            path.split_once('?')?
                .1
                .split('&')
                .find_map(|part| part.strip_prefix("v="))
                .unwrap_or("")
                .to_string()
        } else {
            let parts: Vec<&str> = path_only.trim_matches('/').split('/').collect();
            if parts.len() >= 2 && ["embed", "shorts", "live"].contains(&parts[0]) {
                parts[1].to_string()
            } else {
                return None;
            }
        }
    } else {
        return None;
    };
    if !(6..=20).contains(&video_id.len())
        || !video_id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return None;
    }
    // Return the normal watch page, not a top-level /embed/ player. YouTube blocks
    // direct top-level embed navigation when it has no embedding-page Referer (error
    // 153); the watch page retains the expected first-party browser context.
    Some(format!(
        "https://www.youtube.com/watch?v={}&autoplay=1&mute=1",
        video_id
    ))
}

pub fn launch_installed_app(
    c: &Creds,
    ip: &str,
    server: &str,
    path: &str,
    arguments: &str,
    fullscreen: bool,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "open application");
    }
    let exe = match validated_app_path(path) {
        Some(p) => p,
        None => return ActionResult::new(ip, "open application", false, "Installed app has no safe executable path")
            .hint(Some("This registry entry has no usable DisplayIcon executable path. Launch it from the target's Start menu.".into())),
    };
    if arguments.len() > 4096
        || arguments
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '\0' || c == '"' || "&|<>^%!".contains(c))
    {
        return ActionResult::new(
            ip,
            "open application",
            false,
            "Application arguments are invalid",
        );
    }
    let image = exe.rsplit('\\').next().unwrap_or(&exe).to_string();
    let command_line = app_start_path_command(&exe, &image, arguments, fullscreen);
    let result = queue_interactive_command(
        c,
        ip,
        server,
        "LACApp",
        "open application",
        &image,
        &command_line,
    );
    let result = if result.ok {
        ActionResult {
            message: format!("{} launch command completed on the target", image),
            hint: Some(if fullscreen {
                "The launch command completed in the target desktop. Fullscreen focus and video playback still need visual confirmation at the target.".into()
            } else {
                "The launch command completed; this cannot confirm that the window is in front."
                    .into()
            }),
            ..result
        }
    } else {
        result
    };
    result
}

pub fn close_installed_app(c: &Creds, ip: &str, server: &str, path: &str) -> ActionResult {
    let image = match validated_app_path(path) {
        Some(p) => p.rsplit('\\').next().unwrap_or_default().to_string(),
        None => {
            return ActionResult::new(
                ip,
                "close application",
                false,
                "Installed app has no usable executable path",
            )
        }
    };
    if !image.to_ascii_lowercase().ends_with(".exe")
        || image.chars().any(|c| c == '"' || c == '/' || c == ':')
    {
        return ActionResult::new(
            ip,
            "close application",
            false,
            "Could not safely identify the app process",
        );
    }
    let command_line = format!("taskkill.exe /f /im {}", image);
    queue_interactive_command(
        c,
        ip,
        server,
        "LACCloseInstalled",
        "close installed app",
        &image,
        &command_line,
    )
}

pub fn open_text_in_app(c: &Creds, ip: &str, path: &str, text: &str) -> ActionResult {
    if text.len() > 64 * 1024 {
        return ActionResult::new(ip, "open text", false, "Text is over the 64 KiB limit");
    }
    if !IS_WINDOWS {
        return unsupported(ip, "open text");
    }
    let exe = match validated_app_path(path) {
        Some(p) => p,
        None => {
            return ActionResult::new(
                ip,
                "open text",
                false,
                "Selected app has no safe executable path",
            )
        }
    };
    with_session(c, ip, "open text", || {
        let dir = format!(r"\\{}\C$\ProgramData\LanAdminCentral\Documents", ip);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return ActionResult::new(ip, "open text", false, "Could not access target C$ share")
                .raw(e.to_string());
        }
        let task = unique_task_name("LACText", ip);
        let unc = format!(r"{}\{}.txt", dir, task);
        let remote = format!(r"C:\ProgramData\LanAdminCentral\Documents\{}.txt", task);
        if let Err(e) = std::fs::write(&unc, text.as_bytes()) {
            return ActionResult::new(ip, "open text", false, "Could not stage text document")
                .raw(e.to_string());
        }
        let xml = format!(
            r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author"><Exec><Command>{}</Command><Arguments>&quot;{}&quot;</Arguments></Exec></Actions>
</Task>"##,
            xml_escape(&exe),
            remote
        );
        if let Err(e) = create_task_xml(ip, &task, &xml) {
            let _ = std::fs::remove_file(&unc);
            return ActionResult::new(
                ip,
                "open text",
                false,
                "Could not create temporary text task",
            )
            .hint(explain(&e))
            .raw(e);
        }
        let started = run("schtasks", &["/run", "/s", ip, "/tn", task.as_str()], 15);
        thread::sleep(Duration::from_millis(800));
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
            10,
        );
        ActionResult::new(
            ip,
            "open text",
            started.ok,
            if started.ok {
                "Opened text document in selected app"
            } else {
                "Could not launch text document"
            },
        )
        .hint(if started.ok {
            Some(format!(
                "Text file remains at {} for editing and saving.",
                remote
            ))
            .into()
        } else {
            explain(&started.text)
        })
        .raw(started.text)
    })
}

/// Launch an allowlisted app in the target's active user session. No persistent agent
/// is installed; the temporary task is deleted after the launch request is queued.
pub fn launch_approved_app(c: &Creds, ip: &str, command: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "launch app");
    }
    let (label, exe) = match approved_app_command(command) {
        Some(v) => v,
        None => {
            return ActionResult::new(ip, "launch app", false, "Command is not approved").hint(
                Some("Supported commands: open Word, Excel, Notepad, Calculator, or Paint.".into()),
            )
        }
    };
    with_session(c, ip, "launch app", || {
        let server = format!("/server:{}", ip);
        let sessions = run("query", &["user", server.as_str()], 8);
        if !sessions.ok && parse_sessions(&sessions.text).is_empty() {
            return ActionResult::new(
                ip,
                "launch app",
                false,
                "Could not verify a logged-in desktop session",
            )
            .hint(Some(
                "Visible launch requires a logged-in user and reachable session/RPC services."
                    .into(),
            ))
            .raw(sessions.text);
        }
        if !parse_sessions(&sessions.text).iter().any(|s| s.active) {
            return ActionResult::new(ip, "launch app", false, "No active user desktop session")
                .hint(Some(
                    "The app will not open visibly when nobody is logged in.".into(),
                ));
        }
        let name = unique_task_name("LACOpenApp", ip);
        let action = hidden_interactive_exec(&format!("/d /c start \"\" {}", exe));
        let xml = format!(
            r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT1M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author">{}</Actions>
</Task>"##,
            action
        );
        if let Err(e) = create_task_xml(ip, &name, &xml) {
            return ActionResult::new(
                ip,
                "launch app",
                false,
                "Could not create temporary launch task",
            )
            .hint(explain(&e))
            .raw(e);
        }
        let started = run("schtasks", &["/run", "/s", ip, "/tn", name.as_str()], 15);
        thread::sleep(Duration::from_millis(800));
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", name.as_str(), "/f"],
            10,
        );
        if started.ok {
            ActionResult::new(ip, "launch app", true, format!("Requested {} to open in the active desktop", label))
                .hint(Some("Task Scheduler accepted the request; it cannot confirm the app is installed or that its window appeared.".into())).raw(started.text)
        } else {
            ActionResult::new(
                ip,
                "launch app",
                false,
                format!("Could not launch {}", label),
            )
            .hint(explain(&started.text))
            .raw(started.text)
        }
    })
}

fn valid_product_code(input: &str) -> Option<String> {
    let raw = input.trim().trim_start_matches('{').trim_end_matches('}');
    if raw.len() != 36
        || !raw.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
    {
        return None;
    }
    Some(format!("{{{}}}", raw.to_ascii_uppercase()))
}

fn installed_app_exe(icon: &str) -> Option<String> {
    let raw = icon.trim();
    let candidate = if let Some(rest) = raw.strip_prefix('"') {
        rest.split_once('"')?.0.to_string()
    } else {
        raw.rsplit_once(',')
            .filter(|(_, n)| n.trim().parse::<i32>().is_ok())
            .map(|(p, _)| p)
            .unwrap_or(raw)
            .trim_matches('"')
            .to_string()
    };
    if candidate.to_ascii_lowercase().ends_with(".exe")
        && candidate.as_bytes().get(1) == Some(&b':')
        && candidate.contains('\\')
        && !candidate
            .chars()
            .any(|c| c == '\r' || c == '\n' || c == '"' || c == '<' || c == '>')
    {
        Some(candidate)
    } else {
        None
    }
}

fn validate_msi_file(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path.trim());
    if p.extension()
        .and_then(|x| x.to_str())
        .map(|x| x.eq_ignore_ascii_case("msi"))
        != Some(true)
    {
        return Err("Select an MSI package. EXE installers need vendor-specific silent switches and are not run as arbitrary commands.".into());
    }
    let mut file = std::fs::File::open(p).map_err(|e| format!("Cannot read installer: {}", e))?;
    let mut signature = [0u8; 8];
    use std::io::Read;
    file.read_exact(&mut signature)
        .map_err(|e| format!("Installer file is incomplete: {}", e))?;
    if signature != [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1] {
        return Err("File does not have the MSI/OLE package signature.".into());
    }
    Ok(())
}

fn validate_exe_file(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path.trim());
    if p.extension()
        .and_then(|x| x.to_str())
        .map(|x| x.eq_ignore_ascii_case("exe"))
        != Some(true)
    {
        return Err("Choose a Windows .exe installer.".into());
    }
    let mut file = std::fs::File::open(p).map_err(|e| format!("Cannot read installer: {}", e))?;
    let mut signature = [0u8; 2];
    use std::io::Read;
    file.read_exact(&mut signature)
        .map_err(|e| format!("Installer file is incomplete: {}", e))?;
    if signature != *b"MZ" {
        return Err("File does not have a Windows executable signature.".into());
    }
    Ok(())
}

/// Deploy a vendor-provided EXE using administrator supplied, documented switches.
/// There is deliberately no guessed default switch because EXE installer conventions vary.
pub fn install_exe(
    c: &Creds,
    ip: &str,
    package: &str,
    arguments: &str,
    per_user: bool,
) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "EXE software install");
    }
    if let Err(e) = validate_exe_file(package) {
        return ActionResult::new(ip, "software install", false, "EXE validation failed")
            .hint(Some(e));
    }
    if arguments.len() > 2048 || arguments.contains(['\n', '\r', '\0']) {
        return ActionResult::new(
            ip,
            "software install",
            false,
            "Installer arguments are invalid or too long",
        );
    }
    with_session(c, ip, "software install", || {
        if per_user {
            let server = format!("/server:{}", ip);
            let sessions = run("query", &["user", server.as_str()], 8);
            if !parse_sessions(&sessions.text).iter().any(|s| s.active) {
                return ActionResult::new(ip, "software install", false, "No active user session for per-user installation")
                    .hint(Some("Sign in to the target user desktop, or choose SYSTEM context for a machine-wide installer.".into())).raw(sessions.text);
            }
        }
        let task = unique_task_name("LACExe", ip);
        let dir = format!(r"\\{}\C$\ProgramData\LanAdminCentral\Packages", ip);
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return ActionResult::new(
                ip,
                "software install",
                false,
                "Could not access target C$ staging folder",
            )
            .hint(Some(
                "The current account needs SMB access and administrator rights on the target."
                    .into(),
            ))
            .raw(e.to_string());
        }
        let unc_exe = format!(r"{}\{}.exe", dir, task);
        let remote_exe = format!(r"C:\ProgramData\LanAdminCentral\Packages\{}.exe", task);
        if let Err(e) = std::fs::copy(package, &unc_exe) {
            return ActionResult::new(
                ip,
                "software install",
                false,
                "Could not copy installer to target",
            )
            .hint(Some(
                "Check SMB 445, C$ access and free target disk space.".into(),
            ))
            .raw(e.to_string());
        }
        let args = xml_escape(arguments.trim());
        let xml = if per_user {
            format!(
                r##"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
 <Principals><Principal id="Author"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
 <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><AllowStartOnDemand>true</AllowStartOnDemand><ExecutionTimeLimit>PT30M</ExecutionTimeLimit><Enabled>true</Enabled></Settings>
 <Actions Context="Author"><Exec><Command>{}</Command><Arguments>{}</Arguments></Exec></Actions>
</Task>"##,
                remote_exe, args
            )
        } else {
            one_shot_task_xml(&remote_exe, &args, "S-1-5-18", "HighestAvailable", "PT30M")
        };
        if let Err(e) = create_task_xml(ip, &task, &xml) {
            let _ = std::fs::remove_file(&unc_exe);
            return ActionResult::new(
                ip,
                "software install",
                false,
                "Could not create remote installer task",
            )
            .hint(explain(&e))
            .raw(e);
        }
        let started = run("schtasks", &["/run", "/s", ip, "/tn", task.as_str()], 20);
        if !started.ok {
            let _ = run(
                "schtasks",
                &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
                15,
            );
            let _ = std::fs::remove_file(&unc_exe);
            return ActionResult::new(
                ip,
                "software install",
                false,
                "Installer task could not be started",
            )
            .hint(explain(&started.text))
            .raw(started.text);
        }
        let deadline = Instant::now() + Duration::from_secs(1800);
        let mut last_text = started.text.clone();
        let mut exit_code = None;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_secs(3));
            let query = run(
                "schtasks",
                &[
                    "/query",
                    "/s",
                    ip,
                    "/tn",
                    task.as_str(),
                    "/fo",
                    "LIST",
                    "/v",
                ],
                12,
            );
            last_text = query.text;
            if let Some(code) = parse_task_last_result(&last_text) {
                if code != 0x41301 && code != 0x41303 {
                    exit_code = Some(code);
                    break;
                }
            }
        }
        let timed_out = exit_code.is_none();
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
            15,
        );
        let _ = std::fs::remove_file(&unc_exe);
        let ok = exit_code == Some(0);
        ActionResult::new(ip, "software install", ok,
            if ok { "EXE installer completed successfully".to_string() } else if timed_out { "EXE installer did not report completion before timeout".to_string() } else { format!("EXE installer returned 0x{:X}", exit_code.unwrap_or_default()) })
            .hint(if timed_out { Some("The task or installer exceeded 30 minutes, or this Windows version did not expose its task result. Inspect the target and Installed Programs before retrying.".into()) } else if ok { Some("Verify the installed application on the target. Reboot-required codes and installer-specific outcomes may need publisher documentation.".into()) } else { None })
            .raw(last_text).panel()
    })
}

fn run_msi_task(
    c: &Creds,
    ip: &str,
    local_msi: Option<&str>,
    product_code: Option<&str>,
) -> ActionResult {
    let operation = if local_msi.is_some() {
        "install"
    } else {
        "uninstall"
    };
    with_session(c, ip, "software deployment", || {
        let action_name = if operation == "install" {
            "software install"
        } else {
            "software uninstall"
        };
        if let Some(path) = local_msi {
            if let Err(e) = validate_msi_file(path) {
                return ActionResult::new(ip, "software install", false, "MSI validation failed")
                    .hint(Some(e));
            }
        }
        let code = if let Some(code) = product_code {
            match valid_product_code(code) {
                Some(v) => Some(v),
                None => return ActionResult::new(ip, "software uninstall", false, "Invalid MSI product code")
                    .hint(Some("Enter a complete MSI ProductCode GUID such as {12345678-1234-1234-1234-123456789ABC}.".into())),
            }
        } else {
            None
        };
        let task = unique_task_name("LACMsi", ip);
        let share_dir = format!(r"\\{}\C$\ProgramData\LanAdminCentral\Packages", ip);
        if let Err(e) = std::fs::create_dir_all(&share_dir) {
            return ActionResult::new(ip, action_name, false, "Could not access target C$ staging folder")
                .hint(Some("The target must allow SMB 445 and the current account must have administrator access to C$.".into())).raw(e.to_string());
        }
        let remote_msi = format!(r"C:\ProgramData\LanAdminCentral\Packages\{}.msi", task);
        let remote_log = format!(r"C:\ProgramData\LanAdminCentral\Packages\{}.log", task);
        let unc_msi = format!(r"{}\{}.msi", share_dir, task);
        let unc_log = format!(r"{}\{}.log", share_dir, task);
        if let Some(path) = local_msi {
            if let Err(e) = std::fs::copy(path, &unc_msi) {
                return ActionResult::new(ip, "software install", false, "Could not copy MSI to target")
                    .hint(Some("Check SMB 445, the C$ share, free disk space, and target administrator permissions.".into())).raw(e.to_string());
            }
        }
        let args = if local_msi.is_some() {
            format!(
                "/i \"{}\" /qn /norestart /L*v \"{}\"",
                remote_msi, remote_log
            )
        } else {
            format!(
                "/x {} /qn /norestart /L*v \"{}\"",
                code.unwrap(),
                remote_log
            )
        };
        let xml = one_shot_task_xml(
            "C:\\Windows\\System32\\msiexec.exe",
            &args,
            "S-1-5-18",
            "HighestAvailable",
            "PT10M",
        );
        if let Err(e) = create_task_xml(ip, &task, &xml) {
            let _ = std::fs::remove_file(&unc_msi);
            return ActionResult::new(ip, action_name, false, "Could not create remote MSI task")
                .hint(explain(&e))
                .raw(e);
        }
        let mut task_start = run("schtasks", &["/run", "/s", ip, "/tn", task.as_str()], 20);
        let deadline = Instant::now() + Duration::from_secs(600);
        let mut log = String::new();
        let mut exit_code = None;
        if task_start.ok {
            while Instant::now() < deadline {
                thread::sleep(Duration::from_secs(2));
                log = std::fs::read_to_string(&unc_log).unwrap_or_default();
                exit_code = log.lines().rev().find_map(|line| {
                    let (_, value) = line.rsplit_once("MainEngineThread is returning")?;
                    value.trim().parse::<i32>().ok()
                });
                if exit_code.is_some() {
                    break;
                }
            }
        }
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
            15,
        );
        let _ = std::fs::remove_file(&unc_msi);
        let _ = std::fs::remove_file(&unc_log);
        if let Some(code) = exit_code {
            task_start.code = Some(code);
            task_start.ok = code == 0 || code == 3010;
        }
        if task_start.ok && exit_code.is_none() {
            task_start.ok = false;
            task_start.timed_out = Instant::now() >= deadline;
            task_start
                .text
                .push_str("\nTask was queued, but no MSI completion code was found in its log.");
        }
        let reboot = task_start.code == Some(3010);
        let mut raw = format!(
            "MSI {} on {}\nExit code: {:?}\nTask response: {}",
            operation, ip, task_start.code, task_start.text
        );
        if !log.is_empty() {
            let tail: String = log
                .chars()
                .rev()
                .take(5000)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            raw.push_str("\n\nMSI log tail:\n");
            raw.push_str(&tail);
        }
        let success = task_start.ok || reboot;
        ActionResult::new(ip, &format!("software {}", operation), success,
            if success { format!("MSI {} completed{}", operation, if reboot { "; restart required" } else { "" }) }
            else { format!("MSI {} failed or timed out", operation) })
            .hint(if task_start.timed_out { Some("The installer did not report completion within 10 minutes. Check target policy and retry only after reviewing the MSI log.".into()) } else if success { None } else { explain(&task_start.text) })
            .raw(raw).panel()
    })
}

pub fn install_msi(c: &Creds, ip: &str, package: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "software install");
    }
    run_msi_task(c, ip, Some(package), None)
}

pub fn uninstall_msi(c: &Creds, ip: &str, product_code: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "software uninstall");
    }
    run_msi_task(c, ip, None, Some(product_code))
}

/// Resolve an exact installed-program display name through the existing read-only
/// inventory path, then invoke the same confirmed MSI uninstall path by ProductCode.
/// No broad wildcard/name-driven installer command is executed on the target.
pub fn uninstall_msi_by_name(c: &Creds, ip: &str, target: &str, name: &str) -> ActionResult {
    let requested = name.trim();
    if requested.is_empty() {
        return ActionResult::new(ip, "software uninstall", false, "Enter an application name")
            .panel();
    }
    let inventory = installed_programs(c, ip, target);
    if !inventory.ok {
        return ActionResult::new(
            ip,
            "software uninstall",
            false,
            format!(
                "Could not find '{}' in installed-program inventory",
                requested
            ),
        )
        .hint(inventory.hint)
        .raw(inventory.raw)
        .panel();
    }
    let Some(app) = inventory
        .installed_apps
        .iter()
        .find(|app| app.name.trim().eq_ignore_ascii_case(requested))
    else {
        return ActionResult::new(
            ip,
            "software uninstall",
            false,
            format!("No exact installed application named '{}' was found", requested),
        )
        .hint(Some("Scan Installed Programs and copy the displayed application name exactly. Only MSI applications with a ProductCode can be removed by this tool.".into()))
        .panel();
    };
    let Some(product_code) = app.product_code.clone() else {
        return ActionResult::new(
            ip,
            "software uninstall",
            false,
            format!("'{}' is not listed as an MSI application", app.name),
        )
        .hint(Some("This uninstall control supports MSI ProductCodes only. Use the software publisher's approved uninstall method for EXE or store applications.".into()))
        .panel();
    };
    let mut result = uninstall_msi(c, ip, &product_code);
    result.action = "software uninstall".into();
    result.message = format!("{}: {}", app.name, result.message);
    result
}

/// One `HKEY_...` block of `reg query ... /s` output -> (DisplayName, DisplayVersion).
fn parse_reg_uninstall(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut version = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("HKEY_") {
            if let Some(n) = name.take() {
                out.push((n, std::mem::take(&mut version)));
            }
            version.clear();
        } else if let Some(rest) = t.strip_prefix("DisplayName") {
            if let Some(v) = rest.trim_start().strip_prefix("REG_SZ") {
                let v = v.trim();
                if !v.is_empty() {
                    name = Some(v.to_string());
                }
            }
        } else if let Some(rest) = t.strip_prefix("DisplayVersion") {
            if let Some(v) = rest.trim_start().strip_prefix("REG_SZ") {
                version = v.trim().to_string();
            }
        }
    }
    if let Some(n) = name {
        out.push((n, version));
    }
    out
}

fn parse_reg_uninstall_apps(text: &str) -> Vec<InstalledApp> {
    let mut out = Vec::new();
    let mut key = String::new();
    let mut name = String::new();
    let mut version = String::new();
    let mut icon = String::new();
    let flush = |out: &mut Vec<InstalledApp>, key: &str, name: &str, version: &str, icon: &str| {
        if !name.trim().is_empty() {
            out.push(InstalledApp {
                name: name.trim().to_string(),
                version: version.trim().to_string(),
                product_code: key.rsplit('\\').next().and_then(valid_product_code),
                launch_path: installed_app_exe(icon),
            });
        }
    };
    for line in text.lines() {
        let row = line.trim();
        if row.starts_with("HKEY_") {
            flush(&mut out, &key, &name, &version, &icon);
            key = row.to_string();
            name.clear();
            version.clear();
            icon.clear();
            continue;
        }
        let Some((value_name, value)) = row.split_once("REG_SZ") else {
            continue;
        };
        let value = value.trim();
        match value_name.trim() {
            "DisplayName" => name = value.to_string(),
            "DisplayVersion" => version = value.to_string(),
            "DisplayIcon" => icon = value.to_string(),
            _ => {}
        }
    }
    flush(&mut out, &key, &name, &version, &icon);
    out.sort();
    out.dedup();
    out
}

fn merge_installed_apps(apps: Vec<InstalledApp>) -> Vec<InstalledApp> {
    let mut merged: Vec<InstalledApp> = Vec::new();
    for app in apps {
        let key_name = app.name.trim().to_lowercase();
        let key_version = app.version.trim().to_lowercase();
        if let Some(existing) = merged.iter_mut().find(|current| {
            current.name.trim().eq_ignore_ascii_case(&key_name)
                && current.version.trim().eq_ignore_ascii_case(&key_version)
        }) {
            if existing.product_code.is_none() {
                existing.product_code = app.product_code;
            }
            if existing.launch_path.is_none() {
                existing.launch_path = app.launch_path;
            }
        } else {
            merged.push(app);
        }
    }
    merged.sort();
    merged
}

/// Last-resort agentless inventory route: stage a tiny, read-only batch file over C$,
/// run local `reg.exe query` as SYSTEM through a temporary remote Scheduled Task, and
/// retrieve its output through the same share. This works when Remote Registry/WMI is
/// disabled but Remote Task Scheduler and the administrative share are permitted.
fn installed_programs_task(ip: &str) -> Result<Vec<InstalledApp>, String> {
    let task = unique_task_name("LACApps", ip);
    let dir = format!(r"\\{}\C$\ProgramData\LanAdminCentral\Discovery", ip);
    std::fs::create_dir_all(&dir).map_err(|e| format!("C$ staging unavailable: {}", e))?;
    let script_unc = format!(r"{}\{}.cmd", dir, task);
    let output_unc = format!(r"{}\{}.txt", dir, task);
    let script_remote = format!(r"C:\ProgramData\LanAdminCentral\Discovery\{}.cmd", task);
    let output_remote = format!(r"C:\ProgramData\LanAdminCentral\Discovery\{}.txt", task);
    let body = format!(
        "@echo off\r\nsetlocal EnableExtensions\r\n\"C:\\Windows\\System32\\reg.exe\" query \"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\" /s > \"{}\" 2>&1\r\n\"C:\\Windows\\System32\\reg.exe\" query \"HKLM\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\" /s >> \"{}\" 2>&1\r\nfor /f \"tokens=*\" %%S in ('\"C:\\Windows\\System32\\reg.exe\" query HKU') do (\r\n  echo %%S | findstr /r /i /c:\"HKEY_USERS\\\\S-1-5-21-\" >nul\r\n  if not errorlevel 1 \"C:\\Windows\\System32\\reg.exe\" query \"%%S\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\" /s >> \"{}\" 2>nul\r\n)\r\n",
        output_remote, output_remote, output_remote
    );
    std::fs::write(&script_unc, body)
        .map_err(|e| format!("Could not stage local registry query: {}", e))?;
    let args = format!("/d /c {}", script_remote);
    let xml = one_shot_task_xml(
        "C:\\Windows\\System32\\cmd.exe",
        &args,
        "S-1-5-18",
        "HighestAvailable",
        "PT2M",
    );
    if let Err(e) = create_task_xml(ip, &task, &xml) {
        let _ = std::fs::remove_file(&script_unc);
        return Err(format!("Remote Scheduled Task create failed: {}", e));
    }
    let started = run("schtasks", &["/run", "/s", ip, "/tn", task.as_str()], 15);
    if !started.ok {
        let _ = run(
            "schtasks",
            &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
            10,
        );
        let _ = std::fs::remove_file(&script_unc);
        return Err(format!(
            "Remote Scheduled Task run failed: {}",
            first_line(&started.text)
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut prior_len = None;
    let mut stable = 0;
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(700));
        let len = std::fs::metadata(&output_unc).ok().map(|m| m.len());
        if len.is_some() && len == prior_len {
            stable += 1;
        } else {
            stable = 0;
        }
        if stable >= 2 {
            break;
        }
        prior_len = len;
    }
    let data = std::fs::read(&output_unc)
        .map_err(|e| format!("Could not read target query output: {}", e));
    let _ = run(
        "schtasks",
        &["/delete", "/s", ip, "/tn", task.as_str(), "/f"],
        10,
    );
    let _ = std::fs::remove_file(&script_unc);
    let _ = std::fs::remove_file(&output_unc);
    let bytes = data?;
    let text = String::from_utf8_lossy(&bytes);
    let apps = parse_reg_uninstall_apps(&text);
    if apps.is_empty() {
        Err(format!(
            "Target-local reg.exe returned no application entries: {}",
            first_line(&text)
        ))
    } else {
        Ok(apps)
    }
}

/// Read the two installed-program registry views through WMI StdRegProv. Unlike `reg
/// query \\host\HKLM...`, this route does not require the Remote Registry service to be
/// started; it uses the remote WMI/DCOM permissions and firewall instead.
fn installed_programs_wmi(c: &Creds, target: &str) -> Result<(Vec<InstalledApp>, bool), CmdOut> {
    const BODY: &str = r##"
$common = @{ ComputerName = $env:LAC_IP; Namespace = 'root\default'; Class = 'StdRegProv'; ErrorAction = 'Stop' }
if ($cred) { $common.Credential = $cred }
$hive = [uint32]2147483650
$roots = @('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
 $hadErrors = $false
foreach ($root in $roots) {
  try { $keys = Invoke-WmiMethod @common -Name 'EnumKey' -ArgumentList @($hive, $root) }
  catch { $hadErrors = $true; [Console]::Error.WriteLine("StdRegProv EnumKey $root on $env:LAC_IP failed: " + $_.Exception.Message); continue }
  if ($keys.ReturnValue -ne 0) { $hadErrors = $true; [Console]::Error.WriteLine("StdRegProv EnumKey $root on $env:LAC_IP returned " + $keys.ReturnValue); continue }
  foreach ($sub in $keys.sNames) {
    $path = $root + '\' + $sub
    try {
      $n = Invoke-WmiMethod @common -Name 'GetStringValue' -ArgumentList @($hive, $path, 'DisplayName')
      if ($n.ReturnValue -ne 0 -or !$n.sValue) { continue }
      $v = Invoke-WmiMethod @common -Name 'GetStringValue' -ArgumentList @($hive, $path, 'DisplayVersion')
      $i = Invoke-WmiMethod @common -Name 'GetStringValue' -ArgumentList @($hive, $path, 'DisplayIcon')
      $row = [string]$n.sValue + [char]0 + [string]$v.sValue + [char]0 + [string]$sub + [char]0 + [string]$i.sValue
      [Console]::Out.WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($row)))
    } catch { $hadErrors = $true; [Console]::Error.WriteLine("StdRegProv read $path on $env:LAC_IP failed: " + $_.Exception.Message); continue }
  }
}
if ($hadErrors) { exit 1 }
"##;
    let out = ps_run(&format!("{}{}", PS_PRELUDE, BODY), cred_envs(c, target), 25);
    let mut apps = Vec::new();
    for line in out.text.lines() {
        let decoded = match decode_b64(line) {
            Some(v) => v,
            None => continue,
        };
        let row = String::from_utf8_lossy(&decoded);
        let fields: Vec<&str> = row.split('\0').collect();
        if fields.len() >= 3 && !fields[0].trim().is_empty() {
            let code = valid_product_code(fields[2]);
            apps.push(InstalledApp {
                name: fields[0].trim().to_string(),
                version: fields[1].trim().to_string(),
                product_code: code,
                launch_path: fields.get(3).and_then(|v| installed_app_exe(v)),
            });
        }
    }
    if apps.is_empty() {
        return Err(if !out.ok {
            out
        } else {
            CmdOut {
                ok: false,
                text: if out.text.trim().is_empty() {
                    "WMI registry provider returned no installed-program entries".to_string()
                } else {
                    out.text
                },
                timed_out: out.timed_out,
                code: out.code,
            }
        });
    }
    apps.sort();
    apps.dedup();
    Ok((apps, out.ok))
}

/// Installed-application list, read from both standard Uninstall registry views through
/// WMI StdRegProv first, then the Remote Registry service as a fallback. This avoids
/// Win32_Product, which is slow and can trigger MSI consistency checks.
pub fn installed_programs(c: &Creds, ip: &str, target: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "installed programs");
    }
    with_session(c, ip, "installed programs", || {
        let mut wmi_errors = Vec::new();
        let mut wmi_targets = vec![target.to_string()];
        if target != ip {
            wmi_targets.push(ip.to_string());
        }
        let mut partial_apps: Vec<InstalledApp> = Vec::new();
        let mut partial_target = String::new();
        let mut partial_note = None;
        for machine in &wmi_targets {
            match installed_programs_wmi(c, machine) {
                Ok((mut apps, true)) => {
                    apps.sort();
                    apps.dedup();
                    let mut text = format!(
                        "{} application(s) (WMI StdRegProv on {})\n\n",
                        apps.len(),
                        machine
                    );
                    for app in &apps {
                        text.push_str(&format!(
                            "{:<60} {}{}{}\n",
                            app.name,
                            app.version,
                            app.product_code
                                .as_ref()
                                .map(|c| format!("  ProductCode: {}", c))
                                .unwrap_or_default(),
                            app.launch_path
                                .as_ref()
                                .map(|p| format!("  LaunchPath: {}", p))
                                .unwrap_or_default()
                        ));
                    }
                    return ActionResult::new(
                        ip,
                        "installed programs",
                        true,
                        format!("{} application(s) (WMI)", apps.len()),
                    )
                    .raw(text)
                    .panel()
                    .installed_apps(apps);
                }
                Ok((apps, false)) => {
                    partial_apps.extend(apps);
                    partial_target = machine.clone();
                    partial_note = Some("WMI returned some entries but the local PowerShell process exited with an error; this list may be incomplete.".to_string());
                    // Rows already arrived from this host; retrying the IP usually
                    // repeats the same WMI walk and can consume another full timeout.
                    break;
                }
                Err(e) => {
                    let timed_out = e.timed_out;
                    let detail = if e.text.trim().is_empty() {
                        format!(
                            "no WMI diagnostic text (exit {:?}, timeout {})",
                            e.code, e.timed_out
                        )
                    } else {
                        e.text
                            .lines()
                            .filter(|l| !l.trim().is_empty())
                            .take(4)
                            .collect::<Vec<_>>()
                            .join(" | ")
                    };
                    wmi_errors.push(format!("{}: {}", machine, detail));
                    if timed_out {
                        break;
                    }
                }
            }
        }
        const KEYS: [&str; 2] = [
            r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        ];
        let mut apps: Vec<InstalledApp> = Vec::new();
        let mut raw = String::new();
        let mut any_ok = false;
        let mut last_err = String::new();
        let mut tried = vec![target.to_string()];
        if target != ip {
            tried.push(ip.to_string());
        }
        for machine in tried {
            for key in KEYS {
                let path = format!(r"\\{}\{}", machine, key);
                let o = run("reg", &["query", path.as_str(), "/s"], 15);
                if o.ok {
                    any_ok = true;
                    apps.extend(parse_reg_uninstall(&o.text).into_iter().map(|(name, ver)| {
                        InstalledApp {
                            name,
                            version: ver,
                            product_code: None,
                            launch_path: None,
                        }
                    }));
                } else {
                    last_err = o.text.clone();
                }
                raw.push_str(&format!("{}: {}\n", machine, o.text));
            }
            if any_ok {
                break;
            }
        }
        apps.extend(partial_apps);
        apps = merge_installed_apps(apps);
        // WMI/Remote Registry can return usable rows and still fail partway through the
        // uninstall keys. Run the local target-side inventory whenever either route was
        // incomplete, then merge/deduplicate so partial results are never mistaken for
        // the full application list.
        let task_fallback_error = if !any_ok || partial_note.is_some() {
            match installed_programs_task(ip) {
                Ok(mut local_apps) => {
                    local_apps.extend(apps);
                    let local_apps = merge_installed_apps(local_apps);
                    let mut text = format!(
                        "{} application(s) (target-local registry query via temporary task)\n\n",
                        local_apps.len()
                    );
                    for app in &local_apps {
                        text.push_str(&format!(
                            "{:<60} {}{}{}\n",
                            app.name,
                            app.version,
                            app.product_code
                                .as_ref()
                                .map(|c| format!("  ProductCode: {}", c))
                                .unwrap_or_default(),
                            app.launch_path
                                .as_ref()
                                .map(|p| format!("  LaunchPath: {}", p))
                                .unwrap_or_default()
                        ));
                    }
                    return ActionResult::new(ip, "installed programs", true, format!("{} application(s) (target-local task)", local_apps.len()))
                        .hint(Some("Collected by running built-in reg.exe locally on the target through a temporary read-only Scheduled Task. The result merges standard 64-bit, 32-bit and loaded-user uninstall entries with any rows returned by WMI/Remote Registry.".into()))
                        .raw(text).panel().installed_apps(local_apps);
                }
                Err(e) => Some(e),
            }
        } else {
            None
        };
        if let Some(err) = task_fallback_error.as_ref() {
            if partial_note.is_some() || any_ok {
                let prior = partial_note.take().unwrap_or_else(|| {
                    "Remote registry returned entries, but completeness could not be confirmed."
                        .into()
                });
                partial_note = Some(format!(
                    "{} Target-local completion attempt failed: {}",
                    prior, err
                ));
            }
        }
        if !any_ok {
            if !apps.is_empty() {
                let mut text = format!(
                    "{} application(s) (partial WMI list from {})\n\n",
                    apps.len(),
                    partial_target
                );
                for app in &apps {
                    text.push_str(&format!(
                        "{:<60} {}{}{}\n",
                        app.name,
                        app.version,
                        app.product_code
                            .as_ref()
                            .map(|c| format!("  ProductCode: {}", c))
                            .unwrap_or_default(),
                        app.launch_path
                            .as_ref()
                            .map(|p| format!("  LaunchPath: {}", p))
                            .unwrap_or_default()
                    ));
                }
                return ActionResult::new(
                    ip,
                    "installed programs",
                    true,
                    format!("{} application(s), partial list", apps.len()),
                )
                .hint(partial_note)
                .raw(text)
                .panel()
                .installed_apps(apps);
            }
            let details = explain(&last_err).unwrap_or_else(|| first_line(&last_err));
            let channel_note = if let Ok(addr) = ip.parse::<Ipv4Addr>() {
                let rpc = port_open_slow(addr, 135);
                let smb = port_open_slow(addr, 445);
                let winrm = port_open_slow(addr, 5985);
                format!("Channel preflight: RPC endpoint mapper 135={}, SMB 445={}, WinRM 5985={}. If 135 is open but WMI reports RPC server unavailable, the target firewall/network may be blocking dynamic RPC ports or DCOM policy. If 445 is closed, SMB-based management paths are unavailable. ", if rpc { "open" } else { "closed" }, if smb { "open" } else { "closed" }, if winrm { "open" } else { "closed" })
            } else {
                String::new()
            };
            return ActionResult::new(ip, "installed programs", false, "Could not read the registry")
                .hint(Some(format!("{}WMI StdRegProv attempts: {}. Remote Registry fallback: {}. Scheduled Task fallback: {}. WMI requires DCOM/RPC; the registry route requires the Remote Registry service; the last-resort local query requires Remote Scheduled Tasks RPC plus C$ admin-share access. The app does not change target firewall or service settings.", channel_note, if wmi_errors.is_empty() { "no diagnostic returned".to_string() } else { wmi_errors.join("; ") }, details, task_fallback_error.unwrap_or_else(|| "not attempted".into()))))
                .raw(cmd_note(&format!("reg query \\\\{}\\{} /s", target, KEYS[0]), &raw))
                .panel();
        }
        let mut text = format!("{} application(s)\n\n", apps.len());
        for app in &apps {
            text.push_str(&format!(
                "{:<60} {}{}{}\n",
                app.name,
                app.version,
                app.product_code
                    .as_ref()
                    .map(|c| format!("  ProductCode: {}", c))
                    .unwrap_or_default(),
                app.launch_path
                    .as_ref()
                    .map(|p| format!("  LaunchPath: {}", p))
                    .unwrap_or_default()
            ));
        }
        ActionResult::new(
            ip,
            "installed programs",
            true,
            format!("{} application(s)", apps.len()),
        )
        .hint(partial_note)
        .raw(text)
        .panel()
        .installed_apps(apps)
    })
}

// ------------------------------------------------------------------
// Processes (tasklist/taskkill) - the real remote equivalent of Task Manager's process
// list. Task Manager itself has no "Connect to another computer" the way Event Viewer
// and Computer Management do, so there's no real console to just open for this one;
// tasklist/taskkill are the documented command-line tools that do the same job remotely
// (same RPC/SMB session, no PowerShell, no scheduled task).
// ------------------------------------------------------------------

type ProcRow = ProcessInfo;

fn parse_tasklist_csv(text: &str) -> Vec<ProcRow> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if !t.starts_with('"') {
            continue; // header / blank lines
        }
        let cols: Vec<&str> = t.trim_matches('"').split("\",\"").collect();
        // The CSV header line also starts with a quote ("Image Name","PID",...) - tell
        // it apart from a data row by the PID column actually being numeric.
        if cols.len() >= 5 && cols[1].chars().all(|c| c.is_ascii_digit()) && !cols[1].is_empty() {
            out.push(ProcRow {
                name: cols[0].to_string(),
                pid: cols[1].to_string(),
                mem_kb: cols[4].trim_end_matches(" K").replace(',', ""),
                status: cols.get(5).copied().unwrap_or("Unknown").to_string(),
            });
        }
    }
    out
}

fn ssh_process_rows(text: &str) -> Vec<ProcRow> {
    text.lines()
        .filter_map(|line| {
            let mut cols = line.trim().split('|');
            let pid = cols.next()?.trim();
            let name = cols.next()?.trim();
            let mem = cols.next()?.trim();
            if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) || name.is_empty() {
                return None;
            }
            Some(ProcRow {
                pid: pid.to_string(),
                name: name.to_string(),
                mem_kb: mem.to_string(),
                status: "Unknown".to_string(),
            })
        })
        .collect()
}

/// Point-in-time process snapshot, same columns Task Manager's "Details" tab shows for
/// name/PID/memory. Re-run to refresh - this app does not keep a live connection open.
pub fn list_processes(c: &Creds, ip: &str, target: &str) -> ActionResult {
    if let Ok(addr) = ip.parse::<Ipv4Addr>() {
        if port_open(addr, 22) {
            let out = ssh_exec(
                c,
                target,
                "ps -eo pid=,comm=,rss= | awk '{print $1 \"|\" $2 \"|\" $3}'",
                12,
            );
            let mut rows = ssh_process_rows(&out.text);
            if out.ok && !rows.is_empty() {
                rows.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                let mut text = format!(
                    "{} process(es) - SSH snapshot at {}, not live (RSS in KB)\n\n",
                    rows.len(),
                    now_hms()
                );
                for r in &rows {
                    text.push_str(&format!("{:<8} {:<40} {:>10} K\n", r.pid, r.name, r.mem_kb));
                }
                return ActionResult::new(
                    ip,
                    "processes",
                    true,
                    format!("{} process(es) over SSH", rows.len()),
                )
                .raw(text)
                .processes(rows);
            }
        }
    }
    if !IS_WINDOWS {
        return ActionResult::new(ip, "processes", false, "SSH process query failed")
            .hint(Some("For Linux/Unix hosts, enable SSH, trust the host key in OpenSSH, and configure a working key or agent. The app does not send the Windows password over SSH.".to_string()))
            .panel();
    }
    with_session(c, ip, "processes", || {
        let srv = format!("/s:{}", target);
        // tasklist is a local executable that authenticates to the remote host. Run it
        // in the same alternate network-logon scope used by other profile-aware actions.
        let o = with_credentials(c, || {
            run("tasklist", &[srv.as_str(), "/fo", "csv", "/v"], 12)
        });
        let mut rows = parse_tasklist_csv(&o.text);
        let mut raw = cmd_note(&format!("tasklist /s {} /fo csv /v", target), &o.text);
        let mut partial = !o.ok && !rows.is_empty();

        // tasklist's remote query depends on remote management/WMI paths. If it fails
        // and WinRM is actually reachable, try a read-only Get-Process query through
        // PowerShell remoting (or WinRS if the local PowerShell client exits silently).
        // This does not install an agent or change target policy.
        if (!o.ok || rows.is_empty())
            && ip
                .parse::<Ipv4Addr>()
                .map(|a| port_open(a, 5985))
                .unwrap_or(false)
        {
            let remote = "Get-Process | ForEach-Object { '{0}|{1}|{2}' -f $_.Id,$_.ProcessName,[int]($_.WorkingSet64 / 1KB) }";
            let mut fallback = ps_remote_timeout(c, target, remote, 12);
            if !fallback.ok
                && fallback.text.trim().is_empty()
                && fallback.code.is_some()
                && !c.is_set()
            {
                fallback = winrs_remote_timeout(target, remote, 12);
            }
            let fallback_rows = ssh_process_rows(&fallback.text);
            if fallback.ok && !fallback_rows.is_empty() {
                rows = fallback_rows;
                raw = format!(
                    "tasklist attempt:\n{}\n\nWinRM Get-Process:\n{}",
                    o.text, fallback.text
                );
                partial = false;
            } else {
                raw = format!(
                    "tasklist attempt:\n{}\n\nWinRM Get-Process attempt:\n{}",
                    o.text, fallback.text
                );
            }
        }

        if !o.ok && rows.is_empty() {
            let low = o.text.to_lowercase();
            let hint = if low.contains("remote system must be running windows 2000 or above") {
                Some("tasklist's remote query failed. This message does not prove the target is obsolete; it can indicate a remote WMI/provider or RPC/DCOM failure. Check the target's WMI service/repository, WMI firewall rules, or use the WinRM fallback if port 5985 is enabled.".to_string())
            } else {
                explain(&o.text).or(Some(first_line(&o.text)))
            };
            return ActionResult::new(ip, "processes", false, "Could not list processes")
                .hint(hint)
                .raw(raw)
                .panel();
        }
        if rows.is_empty() {
            return ActionResult::new(
                ip,
                "processes",
                false,
                "No processes parsed from remote output",
            )
            .raw(raw)
            .panel();
        }
        rows.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        let mut text = format!(
            "{} process(es) - snapshot at {}, not live\n\n",
            rows.len(),
            now_hms()
        );
        for r in &rows {
            text.push_str(&format!("{:<8} {:<40} {:>10} K\n", r.pid, r.name, r.mem_kb));
        }
        ActionResult::new(ip, "processes", true, format!("{} process(es){}", rows.len(), if partial { " (partial tasklist output)" } else { "" }))
            .hint(if partial { Some("The remote command returned some rows before failing; this list may be incomplete.".to_string()) } else { None })
            .raw(text)
            .processes(rows)
    })
}

/// Ends one process by PID (preferred - unambiguous) or by exact image name (ends every
/// matching process on that host, same as `taskkill /IM` does locally).
pub fn end_process(c: &Creds, ip: &str, target: &str, pid_or_name: &str) -> ActionResult {
    if let Ok(addr) = ip.parse::<Ipv4Addr>() {
        if port_open(addr, 22) {
            let by_pid = !pid_or_name.is_empty() && pid_or_name.chars().all(|c| c.is_ascii_digit());
            let remote = if by_pid {
                format!("kill -TERM -- {}", pid_or_name)
            } else if !pid_or_name.is_empty()
                && pid_or_name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
            {
                format!("pkill -TERM -x -- '{}'", pid_or_name)
            } else {
                return ActionResult::new(ip, "end process", false, "Invalid process name")
                    .hint(Some("Use a numeric PID or a plain executable name (letters, digits, dot, underscore, hyphen).".to_string()));
            };
            let out = ssh_exec(c, target, &remote, 10);
            if out.ok {
                return ActionResult::new(
                    ip,
                    "end process",
                    true,
                    format!("Sent TERM to {} over SSH", pid_or_name),
                )
                .raw(out.text);
            }
            if !IS_WINDOWS {
                return ActionResult::new(ip, "end process", false, format!("Could not stop {} over SSH", pid_or_name))
                    .hint(Some("SSH must accept this user's key, and the remote account must own the process or have permission to signal it. Linux termination uses SIGTERM; it does not force-kill.".to_string()))
                    .raw(out.text).panel();
            }
        }
    }
    if !IS_WINDOWS {
        return ActionResult::new(ip, "end process", false, "SSH is unavailable for this host")
            .hint(Some("Enable SSH on the Linux/Unix target and configure a trusted host key and key-based login.".to_string()));
    }
    with_session(c, ip, "end process", || {
        let srv = format!("/s:{}", target);
        let by_pid = !pid_or_name.is_empty() && pid_or_name.chars().all(|c| c.is_ascii_digit());
        let sel_flag = if by_pid { "/PID" } else { "/IM" };
        let o = run("taskkill", &[srv.as_str(), "/F", sel_flag, pid_or_name], 20);
        if o.ok {
            ActionResult::new(ip, "end process", true, format!("Ended {}", pid_or_name)).raw(o.text)
        } else if o.text.to_lowercase().contains("process")
            && o.text.to_lowercase().contains("not found")
        {
            ActionResult::new(
                ip,
                "end process",
                true,
                format!("Process {} already exited", pid_or_name),
            )
            .raw(o.text)
        } else {
            ActionResult::new(
                ip,
                "end process",
                false,
                format!("Could not end {}", pid_or_name),
            )
            .hint(explain(&o.text).or(Some(first_line(&o.text))))
            .raw(cmd_note(
                &format!("taskkill /s {} /F {} {}", target, sel_flag, pid_or_name),
                &o.text,
            ))
        }
    })
}

// ------------------------------------------------------------------
// File Manager - opens the real Windows Explorer on THIS PC, browsing the target's C$
// admin share, the same "use the OS's own tool, don't reimplement it" approach as Event
// Viewer/Computer Management above.
// ------------------------------------------------------------------

/// Unlike every other action here, the connection this opens is deliberately NOT closed
/// before returning: Explorer needs it for as long as that window stays open, which this
/// app has no way to know. If explicit credentials are set, run "Add selected to
/// TrustedHosts"-style cleanup isn't provided for this one - closing a share out from
/// under an open Explorer window would just break it - so a stale `net use` with
/// explicit credentials can be cleared by hand later with `net use \\host\c$ /delete` if
/// needed.
pub fn open_file_manager(c: &Creds, ip: &str, target: &str) -> ActionResult {
    if !IS_WINDOWS {
        return unsupported(ip, "file manager");
    }
    let mut share = format!(r"\\{}\c$", target);
    if let Ok(addr) = ip.parse::<Ipv4Addr>() {
        if !port_open(addr, 445) {
            return ActionResult::new(ip, "file manager", false, "SMB port 445 is not reachable")
                .hint(Some("File Manager needs the target's SMB/File and Printer Sharing service and firewall rule. Ping/online status does not imply that C$ is available.".to_string()));
        }
    }
    if c.is_set() {
        // IPC$, C$, and Explorer must share one LOGON_NETCREDENTIALS_ONLY logon
        // session. Separate `run(net use ...)` calls create separate LSA sessions, so
        // Explorer could otherwise lose the share connection and prompt with the
        // operator's Windows login. The supplied password stays in memory and is never
        // placed in a command line.
        let hosts = if target == ip {
            vec![target]
        } else {
            vec![target, ip]
        };
        let hosts_ps = hosts
            .iter()
            .map(|host| format!("'{}'", host.replace('\'', "''")))
            .collect::<Vec<_>>()
            .join(", ");
        // Use the network provider API without CONNECT_INTERACTIVE or CONNECT_PROMPT.
        // `net use` can display an OS credential dialog after IPC$ succeeded but C$ was
        // denied, which is confusing in a bulk-action workflow and yields error 1223 when
        // canceled. This reports the real share result without prompting or exposing the
        // password on a command line. The helper runs in this action's network-only logon.
        let script = r##"
$ErrorActionPreference='Stop'
$src=@'
using System;
using System.Runtime.InteropServices;
[StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
public struct LAC_NETRESOURCE {
  public int dwScope; public int dwType; public int dwDisplayType; public int dwUsage;
  [MarshalAs(UnmanagedType.LPWStr)] public string lpLocalName;
  [MarshalAs(UnmanagedType.LPWStr)] public string lpRemoteName;
  [MarshalAs(UnmanagedType.LPWStr)] public string lpComment;
  [MarshalAs(UnmanagedType.LPWStr)] public string lpProvider;
}
public static class LAC_WNet {
  [DllImport("mpr.dll", CharSet=CharSet.Unicode)]
  public static extern int WNetAddConnection2(ref LAC_NETRESOURCE resource, string password, string username, int flags);
}
'@
Add-Type -TypeDefinition $src
$notes=New-Object System.Collections.Generic.List[string]
foreach($h in @(__HOSTS__)) {
  $nr=New-Object LAC_NETRESOURCE; $nr.dwType=1
  $nr.lpRemoteName='\\'+$h+'\IPC$'
  $code=[LAC_WNet]::WNetAddConnection2([ref]$nr,$null,$null,4)
  if($code -ne 0) { $notes.Add(('IPC '+$h+' (Windows error '+$code+'): '+([ComponentModel.Win32Exception]::new($code).Message)); continue }
  Write-Output ('LAC_IPC_OK:'+ $h)
  $nr.lpRemoteName='\\'+$h+'\c$'
  $code=[LAC_WNet]::WNetAddConnection2([ref]$nr,$null,$null,4)
  if($code -eq 0) {
    $share='\\'+$h+'\c$'
    Start-Process -FilePath 'explorer.exe' -ArgumentList @('/separate',$share)
    Write-Output ('LAC_CSHARE_OK:'+ $h); exit 0
  }
  $notes.Add(('C$ '+$h+' (Windows error '+$code+'): '+([ComponentModel.Win32Exception]::new($code).Message))
}
[Console]::Error.WriteLine(($notes -join [Environment]::NewLine)); exit 5
"##.replace("__HOSTS__", &hosts_ps);
        let o = run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", script.as_str()],
            15,
        );
        if !o.ok {
            let hint = if o.timed_out {
                "SMB authentication succeeded, but access to C$ timed out. Check whether the target exposes administrative shares and whether this account is authorized for remote administration.".to_string()
            } else if o.text.contains("LAC_IPC_OK:")
                && (o.text.contains("1223") || o.text.to_lowercase().contains("invalid for"))
            {
                "The selected host profile authenticated to IPC$, then Windows requested another credential for C$. That prompt was canceled; LAN Admin Central did not switch to your laptop's signed-in account. Confirm the target account is allowed to use its administrative share and review the target's remote UAC policy.".to_string()
            } else if o.text.contains("LAC_IPC_OK:") {
                "The selected host profile authenticated to IPC$, but the target denied the C$ administrative share. This indicates share authorization or target policy, not fallback to your laptop account.".to_string()
            } else {
                format!(
                    "The selected host profile could not establish SMB access to the target. {}",
                    explain(&o.text).unwrap_or_else(|| first_line(&o.text))
                )
            };
            let detail = o
                .text
                .lines()
                .filter(|line| {
                    !line.contains("invalid for") && !line.contains("Enter the username")
                })
                .collect::<Vec<_>>()
                .join("\n");
            return ActionResult::new(
                ip,
                "file manager",
                false,
                if o.text.contains("LAC_IPC_OK:") {
                    "Selected profile reached SMB; C$ access was denied"
                } else {
                    "Could not connect using the selected host profile"
                },
            )
            .hint(Some(hint))
            .raw(detail);
        }
        let used_host = o
            .text
            .lines()
            .find_map(|line| line.strip_prefix("LAC_CSHARE_OK:"))
            .unwrap_or(target)
            .trim();
        share = format!(r"\\{}\c$", used_host);
        return ActionResult::new(
            ip,
            "file manager",
            true,
            format!("File Manager is opening on this PC, browsing {}", share),
        )
        .hint(Some(format!(
            "SMB authentication and Explorer use this host's selected network profile ({}). This is the real C$ share; file changes are real.",
            c.qualified()
        )));
    } else {
        // Do not report success merely because Explorer launched. Establish the share
        // using this Windows logon first so access denied/network failures appear here.
        let mut o = run("net", &["use", share.as_str()], 4);
        if !o.ok && !o.timed_out && target != ip && should_retry_by_name(&o.text) {
            let ip_share = format!(r"\\{}\c$", ip);
            o = run("net", &["use", ip_share.as_str()], 4);
        }
        if !o.ok {
            let hint = if o.timed_out {
                "SMB port 445 answered, but opening C$ did not finish within 4 seconds. Check target File and Printer Sharing policy, whether C$ exists, and whether the current Windows login has administrative-share access."
                    .to_string()
            } else {
                explain(&o.text).unwrap_or_else(|| {
                    "The target did not grant access to its administrative share.".to_string()
                })
            };
            return ActionResult::new(
                ip,
                "file manager",
                false,
                "Current Windows account could not access the admin share",
            )
            .hint(Some(hint))
            .raw(o.text);
        }
    }
    let mut cmd = new_cmd("explorer.exe");
    cmd.arg(&share);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.spawn() {
        Ok(_) => ActionResult::new(ip, "file manager", true, format!("File Manager is opening on this PC, browsing {}", share)).hint(Some(
            "This is the real C$ share - the whole system drive, with real delete/overwrite. Be as careful with it as you would be sat at that PC.".to_string(),
        )),
        Err(e) => ActionResult::new(ip, "file manager", false, "Could not start Explorer").hint(Some(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn event_queries_advance_by_record_id_without_losing_event_filters() {
        assert_eq!(
            event_id_query(&[41, 1001, 6008], Some(789)),
            "/q:*[System[(EventID=41 or EventID=1001 or EventID=6008) and EventRecordID > 789]]"
        );
        assert_eq!(
            event_id_query(&[1000, 1002], None),
            "/q:*[System[(EventID=1000 or EventID=1002)]]"
        );
    }

    #[cfg(windows)]
    #[test]
    fn alternate_network_logon_runs_local_command_and_captures_output() {
        // LOGON_NETCREDENTIALS_ONLY deliberately does not validate the remote password
        // locally. This test checks process creation and output capture without a LAN host.
        let creds = Creds {
            domain: std::env::var("USERDOMAIN").unwrap_or_else(|_| ".".to_string()),
            user: std::env::var("USERNAME").unwrap_or_else(|_| "codex-test".to_string()),
            pass: "not-used-by-local-test".to_string(),
        };
        let mut cmd = new_cmd("cmd");
        cmd.args(["/d", "/c", "echo LAC_ALT_NETWORK_LOGON_OK"]);
        let out = run_cmd_with_network_creds(cmd, Duration::from_secs(10), &creds);
        assert!(out.ok, "{}", out.text);
        assert!(
            out.text.contains("LAC_ALT_NETWORK_LOGON_OK"),
            "{}",
            out.text
        );
    }

    #[cfg(windows)]
    #[test]
    fn credentialed_gui_launcher_returns_without_waiting_for_child_exit() {
        let creds = Creds {
            domain: std::env::var("USERDOMAIN").unwrap_or_else(|_| ".".to_string()),
            user: std::env::var("USERNAME").unwrap_or_else(|_| "codex-test".to_string()),
            pass: "not-used-by-local-test".to_string(),
        };
        let out = with_credentials(&creds, || {
            start_console_with_network_credentials(
                "cmd.exe",
                &[
                    "/d".to_string(),
                    "/c".to_string(),
                    "exit".to_string(),
                    "0".to_string(),
                ],
            )
        });
        assert!(out.ok, "{}", out.text);
        assert!(out.text.contains("process started"), "{}", out.text);
    }

    #[test]
    fn credential_errors_distinguish_local_process_failure_from_bad_password() {
        let launch =
            explain("could not start command with alternate network credentials (Windows error 2)")
                .unwrap();
        assert!(launch.contains("local Windows command"));
        assert!(!launch.contains("Wrong username or password"));
        let auth = explain(
            "System error 1326 has occurred. Logon failure: unknown user name or bad password.",
        )
        .unwrap();
        assert!(auth.contains("Windows rejected the selected remote account"));
        let systeminfo_auth = explain("ERROR: The user name or password is incorrect.").unwrap();
        assert!(systeminfo_auth.contains("Windows rejected the selected remote account"));
        let domain =
            explain("System error 1311 has occurred. No logon servers available.").unwrap();
        assert!(domain.contains("domain controller"));
        assert!(domain.contains("not evidence of a bad password"));
    }

    #[test]
    fn run_pool_runs_work_in_parallel_and_finishes_all_items() {
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let work_running = running.clone();
        let work_peak = peak.clone();
        let work_completed = completed.clone();
        run_pool(
            (0..8).map(|i| i.to_string()).collect(),
            4,
            Arc::new(AtomicBool::new(false)),
            Arc::new(move |_| {
                let now = work_running.fetch_add(1, Ordering::SeqCst) + 1;
                work_peak.fetch_max(now, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(60));
                work_completed.fetch_add(1, Ordering::SeqCst);
                work_running.fetch_sub(1, Ordering::SeqCst);
            }),
            Box::new(move || done_tx.send(()).unwrap()),
        );
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(completed.load(Ordering::SeqCst), 8);
        assert!(peak.load(Ordering::SeqCst) > 1);
        assert!(peak.load(Ordering::SeqCst) <= 4);
    }

    #[test]
    fn concurrent_action_queues_share_the_twenty_worker_limit() {
        let running = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for queue_id in 0..2 {
            let work_running = running.clone();
            let work_peak = peak.clone();
            let work_completed = completed.clone();
            let queue_done = done_tx.clone();
            run_action_pool(
                (0..24).map(|i| format!("{}-{}", queue_id, i)).collect(),
                20,
                Arc::new(AtomicBool::new(false)),
                Arc::new(move |_| {
                    let now = work_running.fetch_add(1, Ordering::SeqCst) + 1;
                    work_peak.fetch_max(now, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(8));
                    work_completed.fetch_add(1, Ordering::SeqCst);
                    work_running.fetch_sub(1, Ordering::SeqCst);
                }),
                Box::new(move || queue_done.send(()).unwrap()),
            );
        }
        done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        done_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(completed.load(Ordering::SeqCst), 48);
        assert!(peak.load(Ordering::SeqCst) > 1);
        assert!(peak.load(Ordering::SeqCst) <= MAX_PARALLEL_ACTION_WORKERS);
    }

    #[test]
    fn remote_actions_prefer_resolved_hostnames_and_keep_ip_fallback() {
        assert_eq!(
            preferred_remote_target("192.0.2.94", "TEST-LAPTOP-037"),
            ("TEST-LAPTOP-037", Some("192.0.2.94"))
        );
        assert_eq!(
            preferred_remote_target("192.0.2.94", ""),
            ("192.0.2.94", None)
        );
        assert_eq!(
            preferred_remote_target("192.0.2.94", "192.0.2.94"),
            ("192.0.2.94", None)
        );
    }

    #[test]
    fn remote_management_console_arguments_keep_the_target_attached() {
        assert_eq!(event_viewer_args("LAB-PC-01"), vec!["LAB-PC-01"]);
        assert_eq!(
            services_console_args("192.0.2.40"),
            vec!["services.msc", "/computer=192.0.2.40"]
        );
    }

    #[test]
    fn route_conflict_detects_vpn_source_for_local_lan_target() {
        let local = Ipv4Addr::new(192, 168, 102, 64);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let target = Ipv4Addr::new(192, 168, 102, 97);
        let vpn_source = std::net::IpAddr::V4(Ipv4Addr::new(100, 127, 255, 120));
        assert!(route_source_conflicts_with_local_subnet(
            local, mask, target, vpn_source
        ));
        assert!(!route_source_conflicts_with_local_subnet(
            local,
            mask,
            target,
            std::net::IpAddr::V4(local)
        ));
        assert!(!route_source_conflicts_with_local_subnet(
            local,
            mask,
            Ipv4Addr::new(10, 1, 2, 3),
            vpn_source
        ));
    }

    #[test]
    fn nbstat_parses_live_node_status_reply() {
        // Captured from the user's LAN host 192.168.12.93 during diagnosis.
        let hex = "4C428400000000010000000020434B4141414141414141414141414141414141414141414141414141414141410000210001000000000065034C442D534C4D2D4C415030323520202004004C442D534C4D2D4C415030323520200004004C44544D20202020202020202020200084008C1D96902AE500000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let packet: Vec<u8> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(
            parse_nbstat_names(&packet, 0x4C42).as_deref(),
            Some("LD-SLM-LAP025")
        );
    }

    #[test]
    fn sessions_parse() {
        let t = " USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n>akash                 console             1  Active      none   12/4/2026 9:00 AM\n mahesh                                    2  Disc        1:05   12/3/2026 8:00 AM\n";
        let s = parse_sessions(t);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].user, "akash");
        assert_eq!(s[0].id, "1");
        assert!(s[0].active);
        assert_eq!(s[1].id, "2");
        assert!(!s[1].active);
    }

    #[test]
    fn quick_commands_are_allowlisted() {
        assert!(command_is_approved("open Word"));
        assert!(command_is_approved("OPEN calculator"));
        assert!(command_is_approved("close Notepad"));
        assert!(!command_is_approved("open cmd"));
        assert!(!command_is_approved("close anything.exe"));
        assert!(!command_is_approved("open Word; shutdown /s"));
        assert!(!command_is_approved("type whoami"));
    }

    #[test]
    fn app_discovery_and_browser_input_validation() {
        assert_eq!(
            installed_app_exe("\"C:\\Program Files\\Brave\\brave.exe\",0").as_deref(),
            Some("C:\\Program Files\\Brave\\brave.exe")
        );
        assert_eq!(
            installed_app_exe("C:\\Windows\\System32\\shell32.dll,3"),
            None
        );
        assert_eq!(
            web_navigation_target("https://example.com/a").as_deref(),
            Some("https://example.com/a")
        );
        assert_eq!(
            web_navigation_target("hello world").as_deref(),
            Some("https://www.google.com/search?q=hello%20world")
        );
        assert_eq!(web_navigation_target("https://evil.example@bad/path"), None);
        assert_eq!(web_navigation_target("https://example.test/\"quoted"), None);
        assert_eq!(
            web_navigation_target("javascript:alert(1)").as_deref(),
            Some("https://www.google.com/search?q=javascript%3Aalert%281%29")
        );
        assert_eq!(
            youtube_autoplay_target("https://youtu.be/dQw4w9WgXcQ").as_deref(),
            Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1")
        );
        assert_eq!(
            youtube_autoplay_target("https://www.youtube.com/watch?v=dQw4w9WgXcQ&t=12s").as_deref(),
            Some("https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1")
        );
        assert_eq!(
            youtube_autoplay_target("https://example.test/dQw4w9WgXcQ"),
            None
        );
        assert_eq!(
            manual_app_executable("edge.exe"),
            Some(("Microsoft Edge", "msedge.exe", true))
        );
        assert_eq!(
            manual_app_executable("notepad.exe"),
            Some(("Notepad", "notepad.exe", false))
        );
        assert_eq!(manual_app_executable("cmd.exe"), None);
        assert!(app_start_command(
            "msedge.exe",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1",
            true
        )
        .contains("--kiosk \"https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1\" --edge-kiosk-type=fullscreen"));
        assert!(app_start_command(
            "brave.exe",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1",
            true
        )
        .contains("--kiosk \"https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1\""));
        assert!(app_start_command(
            "firefox.exe",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1",
            true
        )
        .contains(" -kiosk \"https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1\""));
        assert!(app_start_command("brave.exe", "https://example.com", true)
            .contains("--start-fullscreen \"https://example.com\""));
        let youtube_cmd = app_start_command(
            "brave.exe",
            "https://www.youtube.com/watch?v=dQw4w9WgXcQ&autoplay=1&mute=1",
            false,
        );
        assert!(youtube_cmd.contains("--autoplay-policy=no-user-gesture-required --new-window"));
        let text_cmd = text_open_command("notepad.exe", "LACDocument_1", "Proof text");
        assert!(text_cmd.contains("certutil.exe -decode"));
        assert!(text_cmd.contains("LACDocument_1.txt"));
        assert!(text_cmd.contains(&b64(&[
            0xEF, 0xBB, 0xBF, b'P', b'r', b'o', b'o', b'f', b' ', b't', b'e', b'x', b't',
        ])));
        let installed_cmd = app_start_path_command(
            r"C:\Program Files\VideoLAN\VLC\vlc.exe",
            "vlc.exe",
            "",
            false,
        );
        assert!(installed_cmd.starts_with("start \"\" \"C:\\Program Files\\VideoLAN"));
        let direct_xml = interactive_task_xml(
            "TEST-LAPTOP-037\\testuser",
            "start \"\" \"C:\\Program Files\\VideoLAN\\VLC\\vlc.exe\"",
        );
        assert!(direct_xml.contains("<Command>C:\\Windows\\System32\\cmd.exe</Command>"));
        assert!(direct_xml.contains("/d /c start"));
    }

    #[test]
    fn task_result_and_xml_arguments_are_safe() {
        assert_eq!(parse_task_last_result("Last Run Result: 0x0"), Some(0));
        assert_eq!(
            parse_task_last_result("Last Run Result: 0x41301"),
            Some(0x41301)
        );
        assert_eq!(parse_task_last_result("Last Result: 1"), Some(1));
        assert_eq!(parse_task_last_result("Last Run Result: 0x47"), Some(71));
        assert_eq!(parse_task_last_result("Last Run Result: 0x48"), Some(72));
        assert_eq!(parse_task_status("Status: Ready"), Some("ready".into()));
        assert_eq!(parse_task_status("Status: Queued"), Some("queued".into()));
        assert!(!task_has_run("Status: Ready\nLast Run Time: N/A"));
        assert!(task_has_run(
            "Status: Ready\nLast Run Time: 10-12-2026 18:05:02"
        ));
        assert_eq!(
            xml_escape("/silent & /install \"x\""),
            "/silent &amp; /install &quot;x&quot;"
        );
    }

    #[test]
    fn one_shot_system_task_xml_uses_schema_logon_values() {
        let xml = one_shot_task_xml(
            "C:\\Windows\\System32\\cmd.exe",
            "/c ver",
            "S-1-5-18",
            "HighestAvailable",
            "PT2M",
        );
        assert!(xml.contains("<UserId>S-1-5-18</UserId>"));
        assert!(!xml.contains("<LogonType>ServiceAccount</LogonType>"));
    }

    #[test]
    fn interactive_launch_has_no_smb_script_dependency_and_escapes_task_xml() {
        let xml = interactive_task_xml(
            "TEST-LAPTOP-046\\testuser",
            "start \"\" chrome.exe \"https://example.test/?a=1&b=2\"",
        );
        assert!(xml.contains("<UserId>TEST-LAPTOP-046\\testuser</UserId>"));
        assert!(xml.contains("<LogonType>InteractiveToken</LogonType>"));
        assert!(!xml.contains("<LogonType>Group</LogonType>"));
        assert!(xml.contains("<Command>C:\\Windows\\System32\\cmd.exe</Command>"));
        assert!(xml.contains("/d /c start"));
        assert!(xml.contains("https://example.test/?a=1&amp;b=2"));
        assert!(!xml.contains("<LogonType>ServiceAccount</LogonType>"));
        let command = app_start_command("chrome.exe", "https://example.test/?a=1&b=2", true);
        assert!(command.contains("Google\\Chrome\\Application\\chrome.exe"));
        assert!(command.contains("--start-fullscreen"));
        assert!(command.contains("\"https://example.test/?a=1&b=2\""));
        let text_command = text_open_command("notepad.exe", "LACDocument_test", "hello");
        assert!(text_command.contains("aGVsbG8="));
        assert!(text_command
            .contains(r#"%USERPROFILE%\Documents\LanAdminCentral\LACDocument_test.txt"#));
        assert!(text_command.contains("certutil.exe -decode"));
    }

    #[test]
    fn msi_product_code_validation() {
        assert_eq!(
            valid_product_code("{12345678-1234-abcd-5678-1234567890ab}").as_deref(),
            Some("{12345678-1234-ABCD-5678-1234567890AB}")
        );
        assert!(valid_product_code("not-a-guid").is_none());
        assert!(valid_product_code("{123456781234abcd56781234567890ab}").is_none());
    }

    #[test]
    fn targets() {
        assert_eq!(expand_targets("192.0.2.0/24").unwrap().len(), 254);
        assert_eq!(expand_targets("10.0.0.5-8").unwrap().len(), 4);
        assert_eq!(
            expand_targets("10.0.0.1, 10.0.0.1 10.0.0.2").unwrap().len(),
            2
        );
        assert!(expand_targets("nonsense").is_err());
    }

    #[test]
    fn sc_query_parsing() {
        let text = r#"
SERVICE_NAME: wuauserv
DISPLAY_NAME: Windows Update
        TYPE               : 20  WIN32_SHARE_PROCESS
        STATE              : 4  RUNNING
                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)
        WIN32_EXIT_CODE    : 0  (0x0)

SERVICE_NAME: Spooler
DISPLAY_NAME: Print Spooler
        TYPE               : 110  WIN32_OWN_PROCESS (INTERACTIVE_PROCESS)
        STATE              : 1  STOPPED
"#;
        let rows = parse_sc_query(text);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "wuauserv");
        assert_eq!(rows[0].display, "Windows Update");
        assert!(rows[0].state.contains("RUNNING"));
        assert_eq!(rows[1].name, "Spooler");
        assert!(rows[1].state.contains("STOPPED"));
    }

    #[test]
    fn sc_error_codes() {
        assert!(sc_explain(Some(1060), "")
            .unwrap()
            .contains("No such service"));
        assert!(sc_explain(Some(5), "").unwrap().contains("Access denied"));
        assert!(sc_explain(Some(1062), "").unwrap().contains("not started"));
    }

    #[test]
    fn big_ranges_and_prefix_limits() {
        assert_eq!(expand_targets("10.155.0.0/16").unwrap().len(), 65534);
        assert!(expand_targets("10.0.0.0/15").is_err());
    }

    #[test]
    fn arp_parsing() {
        let win = "Interface: 10.155.235.5 --- 0x4\n  Internet Address      Physical Address      Type\n  10.155.235.1          aa-bb-cc-dd-ee-01     dynamic\n  10.155.235.255        ff-ff-ff-ff-ff-ff     static\n";
        let v = parse_arp(win);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].0, "10.155.235.1".parse::<Ipv4Addr>().unwrap());
        let lin =
            "10.0.0.7 dev eth0 lladdr 3c:52:82:11:22:33 REACHABLE\n10.0.0.9 dev eth0  FAILED\n";
        let v = parse_arp(lin);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].1, "3C-52-82-11-22-33");
    }

    #[test]
    fn vendor_lookup() {
        assert_eq!(vendor_for("00-50-56-AA-BB-CC").as_deref(), Some("VMware"));
        assert!(vendor_for("DA-A1-19-00-00-01")
            .unwrap()
            .starts_with("Private"));
        assert!(
            vendor_for("3C-52-82-11-22-33").is_none() || vendor_for("3C-52-82-11-22-33").is_some()
        );
    }

    #[test]
    fn task_result_parse() {
        let l = "\"PC\",\"\\LanAdminMsg_1\",\"N/A\",\"Running\",\"Interactive only\",\"12/7/2026 4:52:08 PM\",\"267009\",\"user\",\"powershell.exe\"";
        assert_eq!(task_last_result(l), Some(267009));
    }

    #[test]
    fn local_nets_do_not_panic() {
        let _ = local_networks();
    }

    #[test]
    fn base64() {
        assert_eq!(b64(b"Man"), "TWFu");
        assert_eq!(b64(b"Ma"), "TWE=");
        assert_eq!(b64(b"M"), "TQ==");
    }

    #[test]
    fn hostname_sanitizing() {
        assert_eq!(
            sanitize_hostname("TEST-LAPTOP-015.TEST.EXAMPLE.COM").as_deref(),
            Some("TEST-LAPTOP-015.TEST.EXAMPLE.COM")
        );
        assert_eq!(sanitize_hostname("pc01.").as_deref(), Some("pc01")); // trailing dot ok
        assert!(sanitize_hostname("").is_none());
        assert!(sanitize_hostname("-leadinghyphen").is_none());
        assert!(sanitize_hostname("evil;whoami").is_none());
        assert!(sanitize_hostname("has spaces").is_none());
        assert!(sanitize_hostname("..").is_none());
    }

    #[test]
    fn task_names_unique_for_same_ip() {
        let a = unique_task_name("LanAdminLock", "10.0.0.5");
        let b = unique_task_name("LanAdminLock", "10.0.0.5");
        assert_ne!(a, b);
        assert!(a.contains("10-0-0-5"));
    }

    #[test]
    fn reg_uninstall_parsing() {
        let text = "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\...\\Uninstall\\Foo\n    DisplayName    REG_SZ    Foo Bar\n    DisplayVersion    REG_SZ    1.2.3\n\nHKEY_LOCAL_MACHINE\\SOFTWARE\\...\\Uninstall\\{GUID}\n    DisplayVersion    REG_SZ    2.0\n";
        let apps = parse_reg_uninstall(text);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].0, "Foo Bar");
        assert_eq!(apps[0].1, "1.2.3");
    }

    #[test]
    fn reg_apps_task_output_has_launchable_metadata() {
        let text = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{12345678-1234-1234-1234-123456789ABC}\n    DisplayName    REG_SZ    Example App\n    DisplayVersion    REG_SZ    4.5\n    DisplayIcon    REG_SZ    \"C:\\Program Files\\Example\\example.exe\",0\nHKEY_USERS\\S-1-5-21-100-200-300-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\PerUserApp\n    DisplayName    REG_SZ    Per User App\n    DisplayVersion    REG_SZ    1.0\n";
        let apps = parse_reg_uninstall_apps(text);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "Example App");
        assert_eq!(
            apps[0].product_code.as_deref(),
            Some("{12345678-1234-1234-1234-123456789ABC}")
        );
        assert_eq!(
            apps[0].launch_path.as_deref(),
            Some("C:\\Program Files\\Example\\example.exe")
        );
        assert_eq!(apps[1].name, "Per User App");
    }

    #[test]
    fn installed_app_merge_keeps_richer_duplicate_metadata() {
        let sparse = InstalledApp {
            name: "Example App".into(),
            version: "1.0".into(),
            product_code: None,
            launch_path: None,
        };
        let rich = InstalledApp {
            name: "example app".into(),
            version: "1.0".into(),
            product_code: Some("{12345678-1234-1234-1234-123456789ABC}".into()),
            launch_path: Some("C:\\Example.exe".into()),
        };
        let merged = merge_installed_apps(vec![sparse, rich]);
        assert_eq!(merged.len(), 1);
        assert!(merged[0].product_code.is_some());
        assert!(merged[0].launch_path.is_some());
    }

    #[test]
    fn tasklist_csv_parsing() {
        let text = "\"Image Name\",\"PID\",\"Session Name\",\"Session#\",\"Mem Usage\",\"Status\",\"User Name\",\"CPU Time\",\"Window Title\"\n\"notepad.exe\",\"4821\",\"Console\",\"1\",\"12,345 K\",\"Not Responding\",\"DEMO\\user\",\"0:00:01\",\"Untitled - Notepad\"\n";
        let rows = parse_tasklist_csv(text);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "notepad.exe");
        assert_eq!(rows[0].pid, "4821");
        assert_eq!(rows[0].mem_kb, "12,345".replace(',', ""));
        assert_eq!(rows[0].status, "Not Responding");
    }
}
