//! Drives both shipped Windows automation clients (`automation/SSHBoss.Automation.psm1`
//! via `pwsh` and `automation/SshbossAutomationClient.cs` compiled with `dotnet`)
//! against a running `sshboss-gui.exe` window and a live `sshboss-test-server dav`
//! fixture (`windows-automation-smoke`).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use sshboss_platform::harness_os::{
    windows_close_main_window, windows_find_main_window, windows_terminate_process_tree,
};

use crate::repo_root;

const PWSH_DRIVER_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$Module = $env:SSHBOSS_SMOKE_MODULE
$configDir = $env:SSHBOSS_SMOKE_CONFIG
$fixturePort = [int]$env:SSHBOSS_SMOKE_PORT
$workingDir = $env:SSHBOSS_SMOKE_WORKDIR

function Format-Reply($Reply) {
    $text = '<unreadable payload>'
    try { $text = $Reply.Payload | ConvertTo-Json -Compress -Depth 8 } catch { }
    return "status $($Reply.Status): $text"
}

function Get-ServicePayload($Reply) {
    if ($null -eq $Reply.Payload) {
        throw "The client received an empty payload: $(Format-Reply $Reply)"
    }
    if ($null -eq $Reply.Payload.PSObject.Properties['payload']) {
        throw "The reply carried no payload member: $(Format-Reply $Reply)"
    }
    return $Reply.Payload.payload
}

function Invoke-WhenReady([scriptblock]$Call, [int]$Seconds = 60) {
    $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
    while ($true) {
        $reply = & $Call
        if ($reply.Status -ne 503) { return $reply }
        $text = ''
        try { $text = $reply.Payload | ConvertTo-Json -Compress -Depth 8 } catch { }
        if ($text -notmatch '(?i)busy|try again') { return $reply }
        if ([DateTime]::UtcNow -gt $deadline) { return $reply }
        Start-Sleep -Milliseconds 500
    }
}

Import-Module $Module -Force
$reply = Invoke-WhenReady { Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path '/api/status' }
if ($reply.Status -ne 200) {
    throw "The PowerShell module reached /api/status and it answered $(Format-Reply $reply)."
}
$statusPayload = Get-ServicePayload $reply
if ($null -eq $statusPayload) {
    throw 'The PowerShell module received an empty payload.'
}
Write-Output '::notice::the PowerShell module reached /api/status and read a payload'

$setup = Invoke-WhenReady {
    Invoke-SshBossRequest -ConfigDir $configDir -Method 'POST' -Path '/api/vault/unlock' `
        -Body @{ password = 'automation smoke vault password' }
}
if ($setup.Status -ne 200 -or -not (Get-ServicePayload $setup).success) {
    throw "The PowerShell module could not set up the vault: $(Format-Reply $setup)."
}
Write-Output '::notice::the PowerShell module carried a state-changing POST and the vault was set up'

$refused = $false
try {
    Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path '/etc/passwd' | Out-Null
} catch {
    $refused = $true
}
if (-not $refused) { throw 'The PowerShell module accepted a path outside /api/.' }

$sessionBody = @{ session = @{
    protocol = 'dav'; host = '127.0.0.1'; port = $fixturePort
    username = 'testuser'; password = 'testpass'
    local_dir = $workingDir; initial_dir = '/'
} }
$opened = Invoke-WhenReady { Invoke-SshBossRequest -ConfigDir $configDir -Method 'POST' -Path '/api/tabs/open' -Body $sessionBody }
$openPayload = Get-ServicePayload $opened
if ($opened.Status -ne 200 -or $null -eq $openPayload.tab -or $null -eq $openPayload.tab.id) {
    throw "The PowerShell module could not open a WebDAV session through the channel: $(Format-Reply $opened)."
}
$moduleTab = $openPayload.tab.id
$listed = Invoke-WhenReady { Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path "/api/remote/list?tab=$moduleTab&path=%2F" }
$listPayload = Get-ServicePayload $listed
$names = @($listPayload.entries | ForEach-Object { $_.name })
if ($listed.Status -ne 200 -or $names -notcontains 'automation-smoke.txt') {
    throw "The WebDAV session's root as listed through the PowerShell module did not show the seeded file: $(Format-Reply $listed)."
}
$closed = Invoke-SshBossRequest -ConfigDir $configDir -Method 'POST' -Path '/api/tabs/close' -Body @{ tab = $moduleTab }
if ($closed.Status -ne 200) { throw "The PowerShell module could not close the tab it opened: $(Format-Reply $closed)." }
Write-Output "::notice::the PowerShell module opened a WebDAV session (tab $moduleTab), listed its root ($($names -join ', ')) and closed it, all through the channel"
"#;

const DOTNET_CSPROJ: &str = r#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <RollForward>LatestMajor</RollForward>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
</Project>
"#;

const DOTNET_PROGRAM_CS: &str = r#"using System;
using System.Text.Json;
using System.Threading;
using SshBoss.Automation;

public static class Program
{
    private static AutomationReply SendWhenReady(string configDir, string method, string path, string bodyJson = "null")
    {
        var deadline = DateTime.UtcNow.AddSeconds(60);
        while (true)
        {
            var reply = AutomationClient.Send(configDir, method, path, bodyJson);
            if (reply.Status != 503 || DateTime.UtcNow > deadline) return reply;
            Thread.Sleep(500);
        }
    }

    public static int Main(string[] args)
    {
        try
        {
        var status = SendWhenReady(args[0], "GET", "/api/status");
        Console.WriteLine("status=" + status.Status);
        if (status.Status != 200 || status.PayloadJson.Length == 0) { return 1; }

        var vault = SendWhenReady(args[0], "GET", "/api/vault/status");
        using var document = JsonDocument.Parse(vault.PayloadJson);
        if (!document.RootElement.TryGetProperty("payload", out var payload)) {
            Console.WriteLine("envelope=" + vault.PayloadJson);
            return 1;
        }
        var state = payload.TryGetProperty("vault", out var value) ? value.GetString() : null;
        Console.WriteLine("vault=" + state);
        if (state != "unlocked") { Console.WriteLine("payload=" + payload.GetRawText()); return 1; }

        var session = new
        {
            session = new
            {
                protocol = "dav",
                host = "127.0.0.1",
                port = int.Parse(args[1]),
                username = "testuser",
                password = "testpass",
                local_dir = args[2],
                initial_dir = "/",
            },
        };
        var open = SendWhenReady(args[0], "POST", "/api/tabs/open", JsonSerializer.Serialize(session));
        Console.WriteLine("open=" + open.Status);
        if (open.Status != 200) { Console.WriteLine("payload=" + open.PayloadJson); return 1; }
        using var opened = JsonDocument.Parse(open.PayloadJson);
        if (!opened.RootElement.TryGetProperty("payload", out var openPayload)
            || !openPayload.TryGetProperty("tab", out var tab)
            || !tab.TryGetProperty("id", out var tabIdValue))
        {
            Console.WriteLine("envelope=" + open.PayloadJson);
            return 1;
        }
        var tabId = tabIdValue.GetInt64();
        var list = SendWhenReady(args[0], "GET", "/api/remote/list?tab=" + tabId + "&path=%2F");
        Console.WriteLine("list=" + list.Status);
        if (list.Status != 200) { Console.WriteLine("payload=" + list.PayloadJson); return 1; }
        using var listed = JsonDocument.Parse(list.PayloadJson);
        if (!listed.RootElement.TryGetProperty("payload", out var listPayload)
            || !listPayload.TryGetProperty("entries", out var entries))
        {
            Console.WriteLine("envelope=" + list.PayloadJson);
            return 1;
        }
        var names = new System.Collections.Generic.List<string?>();
        foreach (var entry in entries.EnumerateArray())
        {
            names.Add(entry.TryGetProperty("name", out var name) ? name.GetString() : null);
        }
        Console.WriteLine("entries=" + string.Join(",", names));
        if (!names.Contains("automation-smoke.txt")) { return 1; }
        var close = AutomationClient.Send(args[0], "POST", "/api/tabs/close", "{\"tab\":" + tabId + "}");
        Console.WriteLine("close=" + close.Status);
        return close.Status == 200 ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.ToString());
            return 2;
        }
    }
}
"#;

struct AutomationGuard {
    root: PathBuf,
    app: Option<Child>,
    fixture: Option<Child>,
}

impl Drop for AutomationGuard {
    fn drop(&mut self) {
        if let Some(mut app) = self.app.take() {
            if app.try_wait().ok().flatten().is_none() {
                if let Some(hwnd) = windows_find_main_window(app.id(), "SSHBoss") {
                    windows_close_main_window(hwnd);
                    let deadline = Instant::now() + Duration::from_secs(15);
                    while Instant::now() < deadline {
                        if app.try_wait().ok().flatten().is_some() {
                            break;
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                }
                if app.try_wait().ok().flatten().is_none() {
                    windows_terminate_process_tree(app.id());
                    let _ = app.kill();
                }
            }
            let _ = app.wait();
        }
        if let Some(mut fix) = self.fixture.take() {
            let _ = fix.kill();
            let _ = fix.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

pub fn format_seed_webdav_put(port: u16, path: &str, body: &[u8]) -> Vec<u8> {
    let basic = BASE64.encode(b"testuser:testpass");
    let header = format!(
        "PUT {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {basic}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(body);
    out
}

fn seed_webdav_file(port: u16, path: &str, body: &[u8]) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect WebDAV {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let req = format_seed_webdav_put(port, path, body);
    stream
        .write_all(&req)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write PUT {path}: {e}"))?;
    let mut resp = String::new();
    let _ = stream.read_to_string(&mut resp);
    let status_line = resp.lines().next().unwrap_or("");
    if !status_line.starts_with("HTTP/1.1 2") && !status_line.starts_with("HTTP/1.0 2") {
        return Err(format!("WebDAV PUT {path} failed: {status_line}"));
    }
    Ok(())
}

fn escape_github_workflow_error(msg: &str) -> String {
    msg.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn run_automation_inner(
    binary: &Path,
    module_path: &Path,
    client_path: &Path,
    timeout_seconds: u64,
) -> Result<(), String> {
    if !binary.is_file() {
        return Err(format!("GUI binary not found: {}", binary.display()));
    }
    if !module_path.is_file() {
        return Err(format!(
            "PowerShell module not found: {}",
            module_path.display()
        ));
    }
    if !client_path.is_file() {
        return Err(format!(".NET client not found: {}", client_path.display()));
    }

    let base = std::env::var_os("RUNNER_TEMP")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root = base.join(format!(
        "sshboss-automation-{}-{nanos}",
        std::process::id()
    ));
    let app_dir = root.join("application directory");
    let config_dir = root.join("configuration");
    let working_dir = root.join("unrelated working directory");
    let appdata_dir = root.join("appdata");
    for d in [&app_dir, &config_dir, &working_dir, &appdata_dir] {
        fs::create_dir_all(d).map_err(|e| format!("create {}: {e}", d.display()))?;
    }

    let mut guard = AutomationGuard {
        root: root.clone(),
        app: None,
        fixture: None,
    };

    let exe = app_dir.join("sshboss-gui.exe");
    fs::copy(binary, &exe).map_err(|e| format!("copy {}: {e}", exe.display()))?;

    let mut app_child = Command::new(&exe)
        .current_dir(&working_dir)
        .env("SSHBOSS_CONFIG_DIR", &config_dir)
        .env("USERPROFILE", &working_dir)
        .env("APPDATA", &appdata_dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", exe.display()))?;

    let endpoint_file = config_dir.join(".instance-ipc");
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
    while !endpoint_file.is_file() {
        if let Ok(Some(st)) = app_child.try_wait() {
            return Err(format!(
                "The window exited before it published an endpoint (exit {}).",
                st.code().unwrap_or(1)
            ));
        }
        if Instant::now() > deadline {
            return Err(format!(
                "The window did not publish '{}' within {timeout_seconds} seconds.",
                endpoint_file.display()
            ));
        }
        thread::sleep(Duration::from_millis(250));
    }
    guard.app = Some(app_child);
    thread::sleep(Duration::from_millis(500));

    // Build and start the portable Rust WebDAV fixture (`sshboss-test-server dav`).
    let build_st = Command::new("cargo")
        .args([
            "build",
            "--locked",
            "-q",
            "-p",
            "sshboss-test-support",
            "--bin",
            "sshboss-test-server",
        ])
        .status()
        .map_err(|e| format!("cargo build sshboss-test-server: {e}"))?;
    if !build_st.success() {
        return Err(format!(
            "cargo build --locked -p sshboss-test-support --bin sshboss-test-server exited {}",
            build_st.code().unwrap_or(1)
        ));
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"));
    let fixture_bin = if target_dir.join("debug/sshboss-test-server.exe").is_file() {
        target_dir.join("debug/sshboss-test-server.exe")
    } else {
        target_dir.join("debug/sshboss-test-server")
    };
    let fixture_out = root.join("webdav fixture stdout.txt");
    let out_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&fixture_out)
        .map_err(|e| format!("open {}: {e}", fixture_out.display()))?;
    let err_file = out_file
        .try_clone()
        .map_err(|e| format!("clone {}: {e}", fixture_out.display()))?;

    let mut fixture_child = Command::new(&fixture_bin)
        .arg("dav")
        .env("SSHBOSS_TEST_PORT", "0")
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", fixture_bin.display()))?;

    let mut fixture_port: Option<u16> = None;
    for _ in 0..120 {
        if let Ok(text) = fs::read_to_string(&fixture_out) {
            if let Some(p_str) = text.lines().find_map(|l| l.strip_prefix("READY ")) {
                if let Ok(port) = p_str.trim().parse::<u16>() {
                    fixture_port = Some(port);
                    break;
                }
            }
        }
        if fixture_child.try_wait().ok().flatten().is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(250));
    }
    let exited = fixture_child.try_wait().ok().flatten().is_some();
    guard.fixture = Some(fixture_child);

    let Some(fixture_port) = fixture_port else {
        let fixture_text = fs::read_to_string(&fixture_out).unwrap_or_default();
        return Err(format!(
            "The WebDAV fixture did not report READY (exited: {exited}): {fixture_text}"
        ));
    };

    seed_webdav_file(
        fixture_port,
        "/automation-smoke.txt",
        b"written by the Windows automation smoke",
    )?;
    println!("::notice::the WebDAV fixture listens on {fixture_port} and holds automation-smoke.txt");

    // 1. Drive shipped PowerShell SDK (`automation/SSHBoss.Automation.psm1`).
    let mut pwsh = Command::new("pwsh")
        .args(["-NoProfile", "-NonInteractive", "-Command", "-"])
        .env("SSHBOSS_SMOKE_MODULE", module_path)
        .env("SSHBOSS_SMOKE_CONFIG", &config_dir)
        .env("SSHBOSS_SMOKE_PORT", fixture_port.to_string())
        .env("SSHBOSS_SMOKE_WORKDIR", &working_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::inherit())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn pwsh: {e}"))?;
    if let Some(mut stdin) = pwsh.stdin.take() {
        stdin
            .write_all(PWSH_DRIVER_SCRIPT.as_bytes())
            .map_err(|e| format!("write pwsh script: {e}"))?;
    }
    let pwsh_out = pwsh
        .wait_with_output()
        .map_err(|e| format!("wait pwsh: {e}"))?;
    if !pwsh_out.status.success() {
        let err_text = String::from_utf8_lossy(&pwsh_out.stderr).trim().to_string();
        return Err(if err_text.is_empty() {
            format!(
                "PowerShell automation client exited {}",
                pwsh_out.status.code().unwrap_or(1)
            )
        } else {
            err_text
        });
    }

    // 2. Compile and run shipped C# SDK (`automation/SshbossAutomationClient.cs`).
    let project_dir = root.join("dotnet client");
    fs::create_dir_all(&project_dir)
        .map_err(|e| format!("create {}: {e}", project_dir.display()))?;
    fs::copy(
        client_path,
        project_dir.join("SshbossAutomationClient.cs"),
    )
    .map_err(|e| format!("copy SshbossAutomationClient.cs: {e}"))?;
    fs::write(project_dir.join("automation-client.csproj"), DOTNET_CSPROJ)
        .map_err(|e| format!("write csproj: {e}"))?;
    fs::write(project_dir.join("Program.cs"), DOTNET_PROGRAM_CS)
        .map_err(|e| format!("write Program.cs: {e}"))?;

    let csproj_path = project_dir.join("automation-client.csproj");
    let dotnet_out = Command::new("dotnet")
        .args([
            "run",
            "--project",
            &csproj_path.to_string_lossy(),
            "--configuration",
            "Release",
            "--",
            &config_dir.to_string_lossy(),
            &fixture_port.to_string(),
            &working_dir.to_string_lossy(),
        ])
        .output()
        .map_err(|e| format!("spawn dotnet run: {e}"))?;
    let dotnet_stdout = String::from_utf8_lossy(&dotnet_out.stdout);
    let dotnet_stderr = String::from_utf8_lossy(&dotnet_out.stderr);
    if !dotnet_stdout.trim().is_empty() {
        println!("{}", dotnet_stdout.trim_end());
    }
    if !dotnet_stderr.trim().is_empty() {
        eprintln!("{}", dotnet_stderr.trim_end());
    }
    if !dotnet_out.status.success() {
        let code = dotnet_out.status.code().unwrap_or(1);
        return Err(format!(
            "The .NET client exited {code} without seeing the vault and the WebDAV session it expected; stdout={} stderr={}",
            dotnet_stdout.trim(),
            dotnet_stderr.trim()
        ));
    }

    println!(
        "::notice::the .NET client compiled, reached /api/status, and opened, listed and closed a WebDAV session through the channel"
    );
    Ok(())
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let root = repo_root();
    let mut binary: Option<PathBuf> = None;
    let mut module_path = root.join("automation/SSHBoss.Automation.psm1");
    let mut client_path = root.join("automation/SshbossAutomationClient.cs");
    let mut timeout_seconds: u64 = 180;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--binary requires an executable path".to_string());
                };
                binary = Some(PathBuf::from(val));
            }
            "--module" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--module requires a path".to_string());
                };
                module_path = PathBuf::from(val);
            }
            "--client" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--client requires a path".to_string());
                };
                client_path = PathBuf::from(val);
            }
            "--timeout-seconds" => {
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err("--timeout-seconds requires a positive integer".to_string());
                };
                timeout_seconds = val
                    .parse()
                    .map_err(|_| format!("invalid --timeout-seconds: {val}"))?;
            }
            other if !other.starts_with('-') && binary.is_none() => {
                binary = Some(PathBuf::from(other));
            }
            other => {
                return Err(format!("unknown windows-automation-smoke flag: {other}"))
            }
        }
        i += 1;
    }

    let Some(binary) = binary else {
        return Err("windows-automation-smoke requires --binary <EXE>".to_string());
    };
    if let Err(err) = run_automation_inner(&binary, &module_path, &client_path, timeout_seconds) {
        println!(
            "::error title=Windows automation smoke::{}",
            escape_github_workflow_error(&err)
        );
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_authenticated_webdav_seed_put_and_workflow_error_escaping() {
        let req = String::from_utf8(format_seed_webdav_put(
            18080,
            "/automation-smoke.txt",
            b"hello",
        ))
        .unwrap();
        assert!(req.starts_with("PUT /automation-smoke.txt HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Basic dGVzdHVzZXI6dGVzdHBhc3M=\r\n"));
        assert!(req.ends_with("\r\n\r\nhello"));
        assert_eq!(
            escape_github_workflow_error("100%\r\nbad"),
            "100%25%0D%0Abad"
        );
    }
}
