# Runs the two shipped automation clients against a running window.
#
# The channel is only reachable while the window runs, so this launches the
# packaged executable into a disposable configuration directory, waits for it to
# publish `.instance-ipc`, and then speaks to it twice: once with
# `automation/SSHBoss.Automation.psm1` and once with the .NET client in
# `automation/SshbossAutomationClient.cs`, which is compiled here because source
# that has never been built is not a client.
#
# Both clients are unmodified copies of what ships; the only thing this script
# adds is the caller.
param(
    [Parameter(Mandatory = $true)][string]$Binary,
    [string]$Module = '',
    [string]$Client = '',
    [int]$TimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $Module) { $Module = Join-Path $repo 'automation/SSHBoss.Automation.psm1' }
if (-not $Client) { $Client = Join-Path $repo 'automation/SshbossAutomationClient.cs' }

$root = Join-Path $env:RUNNER_TEMP ('sshboss-automation-' + [guid]::NewGuid().ToString('N'))
$appDir = Join-Path $root 'application directory'
$configDir = Join-Path $root 'configuration'
$workingDir = Join-Path $root 'unrelated working directory'
New-Item -ItemType Directory -Force -Path $appDir, $configDir, $workingDir | Out-Null

$exe = Join-Path $appDir 'sshboss-gui.exe'
Copy-Item -LiteralPath $Binary -Destination $exe
$appDataDir = Join-Path $root 'appdata'
New-Item -ItemType Directory -Force -Path $appDataDir | Out-Null

function Read-SharedText {
    param([string]$Path)
    $stream = [IO.FileStream]::new(
        $Path,
        [IO.FileMode]::Open,
        [IO.FileAccess]::Read,
        [IO.FileShare]::ReadWrite
    )
    try {
        $reader = [IO.StreamReader]::new($stream)
        try {
            return $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Format-Reply {
    # A red run has to say what the service said. The window's answers carry their
    # reason in the payload, and the step log that would show it is on a blob host
    # an annotation reader cannot open - run 47480044437 failed here and reported
    # only that the step exited 1.
    param($Reply)
    $text = '<unreadable payload>'
    try { $text = $Reply.Payload | ConvertTo-Json -Compress -Depth 8 } catch { }
    return "status $($Reply.Status): $text"
}

function Get-ServicePayload {
    # The channel answers the `{status, payload}` object the page receives, not
    # the route's own payload (docs/automation-channel.md). Reading a field
    # straight off the envelope is how run 47524417743 failed: `/api/vault/unlock`
    # answered 200 and the harness still reported a refusal, because `success`
    # is one level below the field it looked at.
    param($Reply)
    if ($null -eq $Reply.Payload) {
        throw "The client received an empty payload: $(Format-Reply $Reply)"
    }
    if ($null -eq $Reply.Payload.PSObject.Properties['payload']) {
        throw "The reply carried no payload member: $(Format-Reply $Reply)"
    }
    return $Reply.Payload.payload
}

function Invoke-WhenReady {
    # "Configuration is busy; try again." is the service's answer while it is
    # loading or migrating its own configuration, which outlasts the endpoint
    # file by a moment on a cold start. That is an invitation rather than a
    # verdict, so it is retried against a deadline; every other answer, including
    # another 503, is returned for the caller to report.
    param([scriptblock] $Call, [int] $Seconds = 60)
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

$endpointFile = Join-Path $configDir '.instance-ipc'
$app = $null
$fixture = $null
try {
    $savedConfigDir = $env:SSHBOSS_CONFIG_DIR
    $savedUserProfile = $env:USERPROFILE
    $savedAppData = $env:APPDATA
    try {
        $env:SSHBOSS_CONFIG_DIR = $configDir
        $env:USERPROFILE = $workingDir
        $env:APPDATA = $appDataDir
        $app = Start-Process -FilePath $exe -WorkingDirectory $workingDir -PassThru
    } finally {
        if ($null -eq $savedConfigDir) { Remove-Item Env:SSHBOSS_CONFIG_DIR -ErrorAction SilentlyContinue } else { $env:SSHBOSS_CONFIG_DIR = $savedConfigDir }
        if ($null -eq $savedUserProfile) { Remove-Item Env:USERPROFILE -ErrorAction SilentlyContinue } else { $env:USERPROFILE = $savedUserProfile }
        if ($null -eq $savedAppData) { Remove-Item Env:APPDATA -ErrorAction SilentlyContinue } else { $env:APPDATA = $savedAppData }
    }
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    while (-not (Test-Path -LiteralPath $endpointFile)) {
        if ($app.HasExited) {
            throw "The window exited before it published an endpoint (exit $($app.ExitCode))."
        }
        if ([DateTime]::UtcNow -gt $deadline) {
            throw "The window did not publish '$endpointFile' within $TimeoutSeconds seconds."
        }
        Start-Sleep -Milliseconds 250
    }

    # The record is written before the listener accepts. A refusal that is not
    # the token's fault (ERR unsupported, ERR bad-envelope) still surfaces as
    # itself, so this pause is short on purpose.
    Start-Sleep -Milliseconds 500

    Import-Module $Module -Force
    $reply = Invoke-WhenReady { Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path '/api/status' }
    if ($reply.Status -ne 200) {
        throw "The PowerShell module reached /api/status and it answered $(Format-Reply $reply)."
    }
    $statusPayload = Get-ServicePayload $reply
    if ($null -eq $statusPayload) {
        throw 'The PowerShell module received an empty payload.'
    }
    Write-Output "::notice::the PowerShell module reached /api/status and read a payload"

    # A read proves the channel; a write proves the envelope. The vault is set up
    # by this call because the window started with an empty configuration
    # directory, so the .NET client below can read the state it produced.
    $setup = Invoke-WhenReady {
        Invoke-SshBossRequest -ConfigDir $configDir -Method 'POST' -Path '/api/vault/unlock' `
            -Body @{ password = 'automation smoke vault password' }
    }
    if ($setup.Status -ne 200 -or -not (Get-ServicePayload $setup).success) {
        throw "The PowerShell module could not set up the vault: $(Format-Reply $setup)."
    }
    Write-Output '::notice::the PowerShell module carried a state-changing POST and the vault was set up'

    # A /api/ path outside the API is refused by the client before any socket is
    # opened; assert the guard here so the refusal stays a property of the file.
    $refused = $false
    try {
        Invoke-SshBossRequest -ConfigDir $configDir -Method 'GET' -Path '/etc/passwd' | Out-Null
    } catch {
        $refused = $true
    }
    if (-not $refused) { throw 'The PowerShell module accepted a path outside /api/.' }

    # --- a route that needs a session, through each client ---------------------
    # Nothing above needed a session, a grant or a server, which is what the
    # ledger rows for both clients said was unproven through this channel. The
    # portable Rust WebDAV fixture (`sshboss-test-server dav`) starts on port 0,
    # prints `READY <port>` on stdout, speaks Basic auth testuser/testpass, and
    # keeps its files in memory. One file is seeded straight into it so the
    # listing has a name to show; what is under test is the service's own
    # session to it, through the channel, not the fixture.
    & cargo build --locked -q -p sshboss-test-support --bin sshboss-test-server
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build --locked -p sshboss-test-support --bin sshboss-test-server exited $LASTEXITCODE"
    }
    $targetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $repo 'target' }
    $fixtureBin = Join-Path $targetDir 'debug/sshboss-test-server.exe'
    $fixtureOut = Join-Path $root 'webdav fixture stdout.txt'
    $env:SSHBOSS_TEST_PORT = '0'
    $fixture = Start-Process -FilePath $fixtureBin -ArgumentList 'dav' `
        -PassThru -NoNewWindow -RedirectStandardOutput $fixtureOut
    Remove-Item Env:SSHBOSS_TEST_PORT -ErrorAction SilentlyContinue
    $fixturePort = $null
    foreach ($attempt in 1..120) {
        if ((Test-Path -LiteralPath $fixtureOut) -and ((Read-SharedText $fixtureOut) -match 'READY (\d+)')) {
            $fixturePort = [int]$Matches[1]
            break
        }
        if ($fixture.HasExited) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($null -eq $fixturePort) {
        $fixtureText = ''
        try { $fixtureText = Read-SharedText $fixtureOut } catch { }
        throw "The WebDAV fixture did not report READY (exited: $($fixture.HasExited)): $fixtureText"
    }
    $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes('testuser:testpass'))
    $seeded = Invoke-RestMethod -Method Put -Uri "http://127.0.0.1:$fixturePort/automation-smoke.txt" `
        -Headers @{ Authorization = "Basic $basic" } -ContentType 'text/plain' -Body 'written by the Windows automation smoke'
    Write-Output "::notice::the WebDAV fixture listens on $fixturePort and holds automation-smoke.txt"

    # The same body the service's own live WebDAV case opens a tab with.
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

    # Compile and run the .NET client in a throwaway console project. The file is
    # copied verbatim, so a client that does not build fails here.
    $project = Join-Path $root 'dotnet client'
    New-Item -ItemType Directory -Force -Path $project | Out-Null
    Copy-Item -LiteralPath $Client -Destination (Join-Path $project 'SshbossAutomationClient.cs')
    @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
  </PropertyGroup>
</Project>
'@ | Set-Content -LiteralPath (Join-Path $project 'automation-client.csproj') -Encoding utf8

    @'
using System;
using System.Text.Json;
using SshBoss.Automation;

public static class Program
{
    public static int Main(string[] args)
    {
        var status = AutomationClient.Send(args[0], "GET", "/api/status");
        Console.WriteLine("status=" + status.Status);
        if (status.Status != 200 || status.PayloadJson.Length == 0) { return 1; }

        // The vault was set up through the other client a moment ago. Reading
        // that state here is what makes this a second client rather than a
        // second copy of the same call.
        var vault = AutomationClient.Send(args[0], "GET", "/api/vault/status");
        using var document = JsonDocument.Parse(vault.PayloadJson);
        // The envelope is the `{status, payload}` object the page receives
        // (docs/automation-channel.md). A reply without that member is a
        // protocol change, not a vault in an unexpected state, so say which.
        if (!document.RootElement.TryGetProperty("payload", out var payload)) {
            Console.WriteLine("envelope=" + vault.PayloadJson);
            return 1;
        }
        var state = payload.TryGetProperty("vault", out var value) ? value.GetString() : null;
        Console.WriteLine("vault=" + state);
        if (state != "unlocked") { Console.WriteLine("payload=" + payload.GetRawText()); return 1; }

        // A route that needs a session: the WebDAV fixture the harness started,
        // opened through this client, listed, and closed. The body is the one the
        // service's own live WebDAV case opens a tab with.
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
        var open = AutomationClient.Send(args[0], "POST", "/api/tabs/open", JsonSerializer.Serialize(session));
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
        var list = AutomationClient.Send(args[0], "GET", "/api/remote/list?tab=" + tabId + "&path=%2F");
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
}
'@ | Set-Content -LiteralPath (Join-Path $project 'Program.cs') -Encoding utf8

    & dotnet run --nologo --project $project --configuration Release -- $configDir $fixturePort $workingDir
    if ($LASTEXITCODE -ne 0) {
        # The program writes `status=`, `vault=`, `open=`, `list=`, `entries=` and
        # `close=` before it decides, and those lines are the difference between a
        # client that could not connect, a vault in a state the harness did not
        # expect, and a session route that did not answer what the fixture held.
        throw "The .NET client exited $LASTEXITCODE without seeing the vault and the WebDAV session it expected; see the status=, vault=, open=, list=, entries= and close= lines above."
    }
    Write-Output '::notice::the .NET client compiled, reached /api/status, and opened, listed and closed a WebDAV session through the channel'
}
catch {
    $escaped = $_.Exception.Message -replace '%', '%25' -replace "`r", '%0D' -replace "`n", '%0A'
    Write-Output "::error title=Windows automation smoke::$escaped"
    throw
}
finally {
    if ($null -ne $app -and -not $app.HasExited) {
        $app.CloseMainWindow() | Out-Null
        if (-not $app.WaitForExit(15000)) { $app.Kill() }
    }
    if ($null -ne $app) { $app.Dispose() }
    if ($null -ne $fixture -and -not $fixture.HasExited) { $fixture.Kill() }
    if ($null -ne $fixture) { $fixture.Dispose() }
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
