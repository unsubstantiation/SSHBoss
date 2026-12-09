<#
.SYNOPSIS
Checks the packaged Windows GUI exposes only its authenticated activation socket.

.DESCRIPTION
Windows counterpart of sshboss-xtask check-native-listeners. It verifies that
  * the activation record in the configuration directory carries a protected
    owner-only DACL and a 127.0.0.1 endpoint with a 64-hex token,
  * the GUI process itself listens only on that loopback port,
  * no process in the GUI tree (including WebView2 children) binds a
    non-loopback address, and
  * unauthenticated HTTP and wrong-token ACTIVATE requests receive no reply.
This is a smoke check of the packaged IPC entry point, not an IPC isolation or
same-user security proof. Run it against a disposable GUI process.

With -Watch <seconds> the tree walk and its loopback check repeat every
quarter second for that long after the idle moment, so a listener a child
opens just after the window appears is caught - the window the Linux
counterpart's --watch gives its walk. Without it the tree is walked once.

With -SelfTest the script runs those same checks against stand-in processes
it starts itself: a clean one (a loopback listener that stays silent) must
pass, and a child listening on 0.0.0.0, a child that starts listening on
0.0.0.0 only once a go-file appears (one call passes it, the -Watch window
refuses it), a stand-in that answers, an inherited record DACL, a record
naming another port and a missing record must each be refused for their own
reason. Nothing of the GUI is needed for it.
#>
param(
    [int]$ProcessId,
    [string]$ConfigDir,
    [double]$Watch = 0,
    [switch]$SelfTest
)
$ErrorActionPreference = 'Stop'
if (-not $SelfTest -and (-not $ProcessId -or -not $ConfigDir)) {
    throw 'Pass -ProcessId and -ConfigDir for the audit, or -SelfTest to run the audit against its own stand-ins.'
}

function Send-UnauthenticatedProbe([int]$Port, [string]$Request) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.ReceiveTimeout = 3000
        $client.SendTimeout = 3000
        $client.Connect('127.0.0.1', $Port)
        $stream = $client.GetStream()
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($Request)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $client.Client.Shutdown([System.Net.Sockets.SocketShutdown]::Send)
        $buffer = New-Object byte[] 1024
        try {
            $read = $stream.Read($buffer, 0, $buffer.Length)
        } catch [System.IO.IOException] {
            $read = 0 # A reset or timeout is the expected refusal.
        } catch [System.Net.Sockets.SocketException] {
            $read = 0
        }
        if ($read -gt 0) {
            throw "Unauthenticated request received a reply: $([System.Text.Encoding]::ASCII.GetString($buffer, 0, $read))"
        }
    } finally {
        $client.Close()
    }
}

# The GUI's process tree through Win32_Process parent links, so WebView2
# helper processes are included in the audit.
function Get-ProcessTree([int]$RootProcessId) {
    $tree = New-Object System.Collections.Generic.List[int]
    $pending = New-Object System.Collections.Generic.Queue[int]
    $pending.Enqueue($RootProcessId)
    while ($pending.Count -gt 0) {
        $current = $pending.Dequeue()
        if ($tree.Contains($current)) { continue }
        $tree.Add($current)
        foreach ($child in (Get-CimInstance Win32_Process -Filter "ParentProcessId=$current" -ErrorAction SilentlyContinue)) {
            $pending.Enqueue([int]$child.ProcessId)
        }
    }
    return $tree.ToArray()
}

# Every check lives here, once: the audit and the self-test both call it, so
# the self-test proves the checks the vault smoke runs and not a copy of them.
# Throws on the first refusal; returns the one-line verdict on success.
function Assert-GuiListeners([int]$ProcessId, [string]$ConfigDir, [double]$Watch = 0) {
    $record = Join-Path $ConfigDir '.instance-ipc'
    if (-not (Test-Path -LiteralPath $record)) { throw "No activation record at $record" }
    $acl = Get-Acl -LiteralPath $record
    if (-not $acl.AreAccessRulesProtected) { throw 'Activation record inherits its DACL' }
    $rules = @($acl.Access)
    if ($rules.Count -ne 1 -or $rules[0].IsInherited -or $rules[0].AccessControlType -ne 'Allow') {
        throw "Unexpected activation record DACL: $($acl.Sddl)"
    }
    $principal = $rules[0].IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($principal -ne 'S-1-3-4') { throw "Activation record DACL principal is $principal" }

    $content = (Get-Content -LiteralPath $record -Raw).Trim()
    $fields = @($content -split '\s+')
    if ($fields.Count -ne 2 -or $fields[0] -notlike '127.0.0.1:*' -or $fields[1] -notmatch '^[0-9a-f]{64}$') {
        throw "Unexpected activation record contents: $content"
    }
    $port = [int]($fields[0].Split(':')[-1])
    $token = $fields[1]

    $own = @(Get-NetTCPConnection -State Listen -OwningProcess $ProcessId -ErrorAction SilentlyContinue)
    if ($own.Count -ne 1 -or $own[0].LocalPort -ne $port -or $own[0].LocalAddress -ne '127.0.0.1') {
        throw "Unexpected GUI listeners: $(($own | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)" }) -join ', ')"
    }
    Send-UnauthenticatedProbe -Port $port -Request "GET /api/status HTTP/1.1`r`nHost: localhost`r`n`r`n"
    $wrong = if ($token.StartsWith('0')) { '1' + $token.Substring(1) } else { '0' + $token.Substring(1) }
    Send-UnauthenticatedProbe -Port $port -Request "ACTIVATE $wrong c2Z0cDovL2V4YW1wbGUudGVzdA==`n"

    # The tree is walked at least once even without -Watch: a helper that was
    # already listening is the failure this exists to find. With a window the
    # walk and its loopback check repeat every quarter second until the window
    # closes, so a listener a child opens just after the idle moment - or just
    # after the window opens - is refused at the sample that sees it.
    $samples = 0
    $deadline = (Get-Date).AddSeconds([Math]::Max(0, $Watch))
    do {
        $tree = @(Get-ProcessTree -RootProcessId $ProcessId)
        $samples++
        foreach ($treePid in $tree) {
            foreach ($listener in @(Get-NetTCPConnection -State Listen -OwningProcess $treePid -ErrorAction SilentlyContinue)) {
                if ($listener.LocalAddress -notin @('127.0.0.1', '::1')) {
                    throw "GUI process $treePid listens on a routable address: $($listener.LocalAddress):$($listener.LocalPort)"
                }
            }
        }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Milliseconds 250
    } while ($true)
    return "GUI process $ProcessId (tree of $($tree.Count)) listens only on 127.0.0.1:$port over $samples sample(s); unauthenticated HTTP and activation were refused"
}

# The stand-in the self-test spawns: one loopback listener that writes its port
# to a file and lives as long as that file does. -EveryAddress binds 0.0.0.0
# instead (the grandchild of the tree-walk case); -ChildOnEveryAddress starts
# such a child of its own before reporting, so the audit sees the whole tree;
# -LateChild starts that child at once but with -LateStart, under which it
# binds nothing until the go-file appears - a helper that starts listening
# after the audit's first sample, which only a sampling window catches;
# -Replies answers every request, which the real GUI never does unasked.
$StandInScript = @'
param([string]$PortFile, [switch]$ChildOnEveryAddress, [switch]$LateChild, [switch]$EveryAddress, [switch]$Replies, [switch]$LateStart, [string]$GoFile)
$ErrorActionPreference = 'Stop'
if ($LateStart) {
    while (-not (Test-Path -LiteralPath $GoFile)) { Start-Sleep -Milliseconds 100 }
}
$address = if ($EveryAddress) { [System.Net.IPAddress]::Any } else { [System.Net.IPAddress]::Loopback }
$listener = [System.Net.Sockets.TcpListener]::new($address, 0)
$listener.Server.ReceiveTimeout = 500
$listener.Start()
if ($ChildOnEveryAddress -or $LateChild) {
    $childPort = Join-Path $PSScriptRoot 'child.port'
    $childArguments = @(
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
        '-PortFile', "`"$childPort`"", '-EveryAddress'
    )
    if ($LateChild) { $childArguments += @('-LateStart', '-GoFile', "`"$($PortFile).go`"") }
    Start-Process -FilePath (Get-Process -Id $PID).Path -WindowStyle Hidden -ArgumentList $childArguments | Out-Null
    if ($ChildOnEveryAddress) {
        $deadline = (Get-Date).AddSeconds(30)
        while (-not (Test-Path -LiteralPath $childPort)) {
            if ((Get-Date) -gt $deadline) { throw 'the stand-in child never reported its port' }
            Start-Sleep -Milliseconds 100
        }
    }
}
Set-Content -LiteralPath $PortFile -Value $listener.LocalEndpoint.Port
while (Test-Path -LiteralPath $PortFile) {
    try { $client = $listener.AcceptTcpClient() } catch [System.Net.Sockets.SocketException] { continue }
    try {
        if ($Replies) {
            $stream = $client.GetStream()
            $bytes = [System.Text.Encoding]::ASCII.GetBytes("HTTP/1.1 200 OK`r`nContent-Length: 2`r`n`r`nhi")
            $stream.Write($bytes, 0, $bytes.Length)
        }
    } finally { $client.Close() }
}
'@

function Start-TestListener([string]$Root, [string]$StandIn, [string]$Name, [switch]$ChildOnEveryAddress, [switch]$LateChild, [switch]$Replies) {
    $portFile = Join-Path $Root "$Name.port"
    $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', "`"$StandIn`"", '-PortFile', "`"$portFile`"")
    if ($ChildOnEveryAddress) { $arguments += '-ChildOnEveryAddress' }
    if ($LateChild) { $arguments += '-LateChild' }
    if ($Replies) { $arguments += '-Replies' }
    $process = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList $arguments -WindowStyle Hidden -PassThru
    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Path -LiteralPath $portFile)) {
        if ($process.HasExited) { throw "the $Name stand-in exited before it listened (exit $($process.ExitCode))" }
        if ((Get-Date) -gt $deadline) { throw "the $Name stand-in never reported its port" }
        Start-Sleep -Milliseconds 100
    }
    $port = [int](Get-Content -LiteralPath $portFile -Raw).Trim()
    return [pscustomobject]@{ Process = $process; Port = $port }
}

# A record shaped like the GUI's (`D:P(A;;FA;;;OW)`, owner-only and protected);
# -Inherited leaves the file as the directory made it.
function Write-TestRecord([string]$Path, [string]$Text, [switch]$Inherited) {
    Set-Content -LiteralPath $Path -Value $Text -NoNewline
    if ($Inherited) { return }
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $ownerRights = [System.Security.Principal.SecurityIdentifier]::new('S-1-3-4')
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $ownerRights, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

# Runs the audit until its outcome - the verdict, or the refusal's message -
# matches, so a listener still settling does not read as the wrong refusal.
function Wait-ForOutcome([int]$ProcessId, [string]$ConfigDir, [string]$Pattern, [double]$Watch = 0) {
    $last = 'nothing yet'
    $deadline = (Get-Date).AddSeconds(15)
    while ($true) {
        try { $last = [string](@(Assert-GuiListeners -ProcessId $ProcessId -ConfigDir $ConfigDir -Watch $Watch)[-1]) }
        catch { $last = $_.Exception.Message }
        if ($last -like $Pattern) { return }
        if ((Get-Date) -gt $deadline) { throw "Self-test: expected '$Pattern' and got '$last'" }
        Start-Sleep -Milliseconds 250
    }
}

function Stop-Tree([int]$RootProcessId) {
    foreach ($child in @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$RootProcessId" -ErrorAction SilentlyContinue)) {
        Stop-Tree ([int]$child.ProcessId)
    }
    Stop-Process -Id $RootProcessId -Force -ErrorAction SilentlyContinue
}

function Invoke-SelfTest {
    $root = Join-Path ([System.IO.Path]::GetTempPath()) ('sshboss-listener-selftest-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $root | Out-Null
    $standIn = Join-Path $root 'stand-in.ps1'
    Set-Content -LiteralPath $standIn -Value $StandInScript
    $token = '0123456789abcdef' * 4
    $started = New-Object System.Collections.Generic.List[int]
    try {
        # A clean stand-in: the audit passes, names its port, and the probes
        # it sent were refused - the stand-in said nothing back.
        $clean = Start-TestListener -Root $root -StandIn $standIn -Name 'clean'
        $started.Add($clean.Process.Id)
        $cleanDir = Join-Path $root 'clean'
        New-Item -ItemType Directory -Path $cleanDir | Out-Null
        Write-TestRecord -Path (Join-Path $cleanDir '.instance-ipc') -Text "127.0.0.1:$($clean.Port) $token"
        Wait-ForOutcome -ProcessId $clean.Process.Id -ConfigDir $cleanDir -Pattern "GUI process * listens only on 127.0.0.1:$($clean.Port)*"

        # The record's three refusals, against the same clean stand-in.
        $inheritedDir = Join-Path $root 'inherited'
        New-Item -ItemType Directory -Path $inheritedDir | Out-Null
        Write-TestRecord -Path (Join-Path $inheritedDir '.instance-ipc') -Text "127.0.0.1:$($clean.Port) $token" -Inherited
        Wait-ForOutcome -ProcessId $clean.Process.Id -ConfigDir $inheritedDir -Pattern 'Activation record inherits its DACL'
        $wrongPortDir = Join-Path $root 'wrong-port'
        New-Item -ItemType Directory -Path $wrongPortDir | Out-Null
        Write-TestRecord -Path (Join-Path $wrongPortDir '.instance-ipc') -Text "127.0.0.1:$($clean.Port + 1) $token"
        Wait-ForOutcome -ProcessId $clean.Process.Id -ConfigDir $wrongPortDir -Pattern "Unexpected GUI listeners: 127.0.0.1:$($clean.Port)"
        $missingDir = Join-Path $root 'missing'
        New-Item -ItemType Directory -Path $missingDir | Out-Null
        Wait-ForOutcome -ProcessId $clean.Process.Id -ConfigDir $missingDir -Pattern 'No activation record at *'

        # A child of the stand-in listens on every address: the stand-in's own
        # listener is right, so this is the tree walk that has to refuse.
        $routable = Start-TestListener -Root $root -StandIn $standIn -Name 'routable' -ChildOnEveryAddress
        $started.Add($routable.Process.Id)
        $routableDir = Join-Path $root 'routable'
        New-Item -ItemType Directory -Path $routableDir | Out-Null
        Write-TestRecord -Path (Join-Path $routableDir '.instance-ipc') -Text "127.0.0.1:$($routable.Port) $token"
        Wait-ForOutcome -ProcessId $routable.Process.Id -ConfigDir $routableDir -Pattern 'GUI process * listens on a routable address: 0.0.0.0:*'

        # A child that is in the tree from the start but binds 0.0.0.0 only
        # once the go-file appears: the idle call - one sample - passes it,
        # and the -Watch window refuses it at a later sample.
        $late = Start-TestListener -Root $root -StandIn $standIn -Name 'late' -LateChild
        $started.Add($late.Process.Id)
        $lateDir = Join-Path $root 'late'
        New-Item -ItemType Directory -Path $lateDir | Out-Null
        Write-TestRecord -Path (Join-Path $lateDir '.instance-ipc') -Text "127.0.0.1:$($late.Port) $token"
        try {
            $idle = [string](@(Assert-GuiListeners -ProcessId $late.Process.Id -ConfigDir $lateDir)[-1])
        } catch {
            throw "Self-test: the idle call refused a stand-in whose child had not started listening: $($_.Exception.Message)"
        }
        if ($idle -notlike "GUI process * listens only on 127.0.0.1:$($late.Port)*") { throw "Self-test: unexpected idle verdict: $idle" }
        Set-Content -LiteralPath (Join-Path $root 'late.port.go') -Value 'go'
        Wait-ForOutcome -ProcessId $late.Process.Id -ConfigDir $lateDir -Pattern 'GUI process * listens on a routable address: 0.0.0.0:*' -Watch 8

        # A stand-in that answers unauthenticated requests: refused on the
        # first probe, quoting what came back.
        $replying = Start-TestListener -Root $root -StandIn $standIn -Name 'replying' -Replies
        $started.Add($replying.Process.Id)
        $replyingDir = Join-Path $root 'replying'
        New-Item -ItemType Directory -Path $replyingDir | Out-Null
        Write-TestRecord -Path (Join-Path $replyingDir '.instance-ipc') -Text "127.0.0.1:$($replying.Port) $token"
        Wait-ForOutcome -ProcessId $replying.Process.Id -ConfigDir $replyingDir -Pattern 'Unauthenticated request received a reply: HTTP/1.1 200 OK*'
    } finally {
        foreach ($standInPid in $started) { Stop-Tree $standInPid }
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }
    Write-Output 'Self-test: the audit passed a clean loopback stand-in, passed at one sample and refused within -Watch a child that starts on 0.0.0.0 late, and refused, each for its own reason, a child on 0.0.0.0, a stand-in that answers, an inherited record, a wrong port and a missing record.'
}

if ($SelfTest) {
    Invoke-SelfTest
} else {
    Write-Output (Assert-GuiListeners -ProcessId $ProcessId -ConfigDir $ConfigDir -Watch $Watch)
}
