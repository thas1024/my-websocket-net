# Live acceptance for the runtime `forward add` / `forward remove` path (T21).
#
# The unit tests assert that the CLI flags and a `[[forwards]]` entry translate to
# the same internal target. What they cannot assert is that the node's *running*
# forward manager really serves a listener added after `run` started -- the manager
# is created during `Node::start`, and before T21 its `add` needed `&mut self`, so a
# runtime add was impossible by construction.
#
# So this script stands up a real Hub and a real node over the plain-WebSocket
# carrier (no TLS) and drives the shipped binary:
#
#   1. a `[[forwards]]` entry from the configuration is served,
#   2. `wsnet forward add` creates a *new* listener on a port the CLI chose,
#   3. that listener carries a byte over the tunnel to a loopback echo target,
#   4. `wsnet forward list` shows it, and `forward remove` stops it,
#   5. a duplicate name is refused rather than silently replaced,
#   6. a configured forward cannot be removed out from under the configuration.
#
# Everything runs in this one script: a listener started in a separate tool call
# dies with that call's shell.

$ErrorActionPreference = "Stop"
$root = "C:\Users\Administrator\Desktop\workspace\my-websocket-net"
$scratch = "C:\Users\Administrator\Desktop\workspace\tmp\livefwd-r04-restored"
if (Test-Path $scratch) { Remove-Item -Recurse -Force $scratch }
New-Item -ItemType Directory -Path $scratch | Out-Null

$keyPath = Join-Path $scratch "shared.key"
Set-Content -Path $keyPath -Value ("5a" * 32) -NoNewline -Encoding ascii
$keyToml = $keyPath.Replace("\", "/")

# A per-run control endpoint, so this cannot collide with another node's default.
# The value is a bare pipe name: `Endpoint` strips a `\\.\pipe\` prefix and refuses
# anything containing a separator.
$endpoint = "wsnet-livefwd-" + ([guid]::NewGuid().ToString("N").Substring(0, 12))

# Concrete ports, chosen by binding and releasing: the CLI needs a real port and a
# `listen = "...:0"` target for the runtime add would not tell us where to connect.
function Get-FreePort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}
$hubPort = Get-FreePort
$socksPort = Get-FreePort
$staticPort = Get-FreePort
$dynamicPort = Get-FreePort

$hubToml = @"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:$hubPort"

[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "$keyToml"

# The Hub dials loopback targets, which section 9.3 only allows with an explicit
# address rule.
[[acl]]
caller = "client-a"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"@
$hubPath = Join-Path $scratch "hub.toml"
Set-Content -Path $hubPath -Value $hubToml -Encoding ascii

# `staticPort` is what the configuration binds; `dynamicPort` is left for the CLI.
$nodeToml = @"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:$socksPort"
udp_enabled = true
carrier = "ws"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:$hubPort"
key_id = "a-1"
secret_file = "$keyToml"
priority = 1

[[forwards]]
name = "static-web"
listen = "127.0.0.1:$staticPort"
hub = "auto"
destination = { type = "address", host = "127.0.0.1", port = 0 }

[router]
final = "server"
"@

# The static forward's target port is the echo listener, which only exists once the
# job below has reported a port; it is filled in after that.
$nodePath = Join-Path $scratch "node.toml"

# --- a TCP echo target ------------------------------------------------------
$tcpPortFile = Join-Path $scratch "tcp.port"
$tcpJob = Start-Job -ArgumentList $tcpPortFile -ScriptBlock {
    param($f)
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    Set-Content -Path $f -Value ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port -Encoding ascii
    while ($true) {
        $client = $listener.AcceptTcpClient()
        $stream = $client.GetStream()
        $buffer = New-Object byte[] 4096
        while (($read = $stream.Read($buffer, 0, 4096)) -gt 0) {
            $stream.Write($buffer, 0, $read)
            $stream.Flush()
        }
        $client.Close()
    }
}
$tcpPort = 0
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $deadline -and $tcpPort -le 0) {
    if (Test-Path $tcpPortFile) { $tcpPort = [int](Get-Content $tcpPortFile -Raw).Trim() }
    Start-Sleep -Milliseconds 100
}
if ($tcpPort -le 0) { throw "the echo target never reported its port" }
Write-Host "tcp echo on 127.0.0.1:$tcpPort; static forward on $staticPort; CLI forward on $dynamicPort"

$nodeToml = $nodeToml.Replace('destination = { type = "address", host = "127.0.0.1", port = 0 }',
                              "destination = { type = ""address"", host = ""127.0.0.1"", port = $tcpPort }")
Set-Content -Path $nodePath -Value $nodeToml -Encoding ascii

$hubExe = Join-Path $root "target\release\wsnetd.exe"
$nodeExe = Join-Path $root "target\release\wsnet.exe"

$hubJob = Start-Job -ArgumentList $hubExe, $hubPath -ScriptBlock {
    param($exe, $cfg)
    & $exe serve --config $cfg 2>&1
}
Start-Sleep -Milliseconds 1200
$nodeJob = Start-Job -ArgumentList $nodeExe, $nodePath, $endpoint -ScriptBlock {
    param($exe, $cfg, $ep)
    $env:RUST_LOG = "wsnet_node=debug"
    & $exe run --config $cfg --endpoint $ep 2>&1
}

# Runs the CLI against this node's control endpoint and returns stdout+stderr.
#
# Two PowerShell behaviours have to be handled here, and both bit this script once:
#
# * `$ErrorActionPreference = "Stop"` at the top of this script applies to native
#   commands too, so a call this test *expects* to fail (a duplicate name, a
#   configured forward) would abort the script before its exit code is read.
# * `2>&1` on a native command does not turn stderr into plain text; PowerShell
#   wraps each line in an `ErrorRecord` whose `ToString()` is prefixed with
#   `wsnet.exe : ` and followed by a line, column and category. That noise would
#   end up in the message assertions, so only the exception's own `TargetObject`
#   -- the CLI's real stderr line -- is kept.
function Invoke-Cli {
    param([string[]] $Arguments)
    # `forward list`, `add` and `remove` each take their own `--endpoint`, so the
    # value is simply appended; nothing here relies on a default endpoint.
    $all = @($Arguments) + @("--endpoint", $endpoint)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $out = & $nodeExe @all 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $lines = foreach ($item in $out) {
        if ($item -is [System.Management.Automation.ErrorRecord]) { $item.TargetObject } else { $item }
    }
    return @{ Code = $code; Text = (($lines | Out-String).Trim()) }
}

# Sends a byte through a local listener and returns what came back.
function Send-ThroughListener {
    param([int] $Port, [string] $Payload)
    $client = New-Object System.Net.Sockets.TcpClient
    $client.Connect("127.0.0.1", $Port)
    $client.ReceiveTimeout = 15000
    $stream = $client.GetStream()
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Payload)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
    $echoed = New-Object byte[] $bytes.Length
    $read = 0
    while ($read -lt $bytes.Length) {
        $n = $stream.Read($echoed, $read, $bytes.Length - $read)
        if ($n -le 0) { break }
        $read += $n
    }
    $client.Close()
    return [System.Text.Encoding]::ASCII.GetString($echoed, 0, $read)
}

function Open-HeldListener {
    param([int] $Port, [string] $Payload)
    $client = New-Object System.Net.Sockets.TcpClient
    $client.Connect("127.0.0.1", $Port)
    $client.ReceiveTimeout = 15000
    $stream = $client.GetStream()
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Payload)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush()
    $echoed = New-Object byte[] $bytes.Length
    $read = 0
    while ($read -lt $bytes.Length) {
        $n = $stream.Read($echoed, $read, $bytes.Length - $read)
        if ($n -le 0) { break }
        $read += $n
    }
    if ([System.Text.Encoding]::ASCII.GetString($echoed, 0, $read) -ne $Payload) {
        $client.Close()
        throw "held connection echo mismatch"
    }
    return $client
}

$checks = [ordered]@{}
$held = $null
try {
    # The node starts SOCKS5 only after its Hub session reached Ready, so a
    # listening socket is the readiness signal.
    $deadline = (Get-Date).AddSeconds(40)
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        try {
            $probe = New-Object System.Net.Sockets.TcpClient
            $probe.Connect("127.0.0.1", $socksPort)
            $probe.Close()
            $ready = $true
            break
        } catch { Start-Sleep -Milliseconds 200 }
    }
    if (-not $ready) { throw "the node never became reachable" }

    # --- 1. the configured forward is served --------------------------------
    $staticEcho = Send-ThroughListener -Port $staticPort -Payload "static forward"
    if ($staticEcho -ne "static forward") { throw "the static forward returned '$staticEcho'" }
    Write-Host "static forward echoed '$staticEcho'"
    $checks["a [[forwards]] entry is served"] = "PASS"

    # --- 2. the CLI adds a forward while the node runs ----------------------
    $added = Invoke-Cli -Arguments @("forward", "add", "--name", "cli-web", "--listen", "127.0.0.1:$dynamicPort",
                                     "--target", "127.0.0.1:$tcpPort")
    Write-Host "forward add -> [$($added.Code)] $($added.Text)"
    if ($added.Code -ne 0) { throw "forward add failed: $($added.Text)" }
    if ($added.Text -notmatch "added cli-web on 127\.0\.0\.1:$dynamicPort") {
        throw "forward add reported '$($added.Text)', expected the bound port"
    }
    $checks["forward add returns the bound address"] = "PASS"

    # --- 3. the new listener carries bytes over the tunnel ------------------
    $dynamicEcho = Send-ThroughListener -Port $dynamicPort -Payload "runtime forward"
    if ($dynamicEcho -ne "runtime forward") { throw "the runtime forward returned '$dynamicEcho'" }
    Write-Host "runtime forward echoed '$dynamicEcho'"
    $checks["a forward added at runtime carries traffic"] = "PASS"

    # --- R04. Status reflects live streams and manager forwards -------------
    $held = Open-HeldListener -Port $dynamicPort -Payload "hold open for status"
    $liveStatus = Invoke-Cli -Arguments @("status")
    Write-Host "live status -> [$($liveStatus.Code)] $($liveStatus.Text)"
    if ($liveStatus.Code -ne 0) { throw "status failed: $($liveStatus.Text)" }
    if ($liveStatus.Text -notmatch "streams open\s+:\s+([1-9][0-9]*)") {
        throw "status did not report the held stream as open"
    }
    if ($liveStatus.Text -notmatch "forwards active\s+:\s+2\b") {
        throw "status did not count both live manager forwards"
    }
    $checks["status reports active streams and dynamic forwards"] = "PASS"
    $held.Close()
    $held = $null
    $closedStatus = $null
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline) {
        $closedStatus = Invoke-Cli -Arguments @("status")
        if ($closedStatus.Code -eq 0 -and $closedStatus.Text -match "streams open\s+:\s+0\b") { break }
        Start-Sleep -Milliseconds 100
    }
    if ($null -eq $closedStatus -or $closedStatus.Text -notmatch "streams open\s+:\s+0\b") {
        throw "status did not return streams_open to zero after close: $($closedStatus.Text)"
    }
    $checks["status returns streams_open to zero after close"] = "PASS"

    # --- 4. forward list shows it, and remove stops it ----------------------
    $listed = Invoke-Cli -Arguments @("forward", "list")
    Write-Host "forward list:`n$($listed.Text)"
    if ($listed.Code -ne 0) { throw "forward list failed: $($listed.Text)" }
    if ($listed.Text -notmatch "cli-web\s+127\.0\.0\.1:$dynamicPort") {
        throw "forward list did not show the runtime forward"
    }
    if ($listed.Text -notmatch "static-web\s+127\.0\.0\.1:$staticPort") {
        throw "forward list did not show the configured forward"
    }
    # The live manager knows the real lifecycle state, which is not always `Bound`.
    if ($listed.Text -notmatch "static-web\s+127\.0\.0\.1:$staticPort\s+\w+") {
        throw "forward list showed no state for the configured forward"
    }
    $checks["forward list shows both, with a live state"] = "PASS"

    # `forward remove` takes the name positionally, unlike `forward add --name`.
    $removed = Invoke-Cli -Arguments @("forward", "remove", "cli-web")
    Write-Host "forward remove -> [$($removed.Code)] $($removed.Text)"
    if ($removed.Code -ne 0) { throw "forward remove failed: $($removed.Text)" }
    if ($removed.Text -notmatch "removed cli-web") { throw "forward remove reported '$($removed.Text)'" }
    $stopped = $false
    try {
        $afterRemove = Send-ThroughListener -Port $dynamicPort -Payload "after removal"
        if ($afterRemove -ne "after removal") { $stopped = $true }
    } catch { $stopped = $true }
    if (-not $stopped) { throw "the removed forward still carried traffic" }
    $checks["forward remove stops the listener"] = "PASS"

    # --- 5. a duplicate name is refused -------------------------------------
    $duplicate = Invoke-Cli -Arguments @("forward", "add", "--name", "static-web", "--listen", "127.0.0.1:$dynamicPort",
                                        "--target", "127.0.0.1:$tcpPort")
    Write-Host "duplicate name -> [$($duplicate.Code)] $($duplicate.Text)"
    if ($duplicate.Code -eq 0) { throw "a duplicate name was accepted" }
    if ($duplicate.Text -notmatch "already taken") { throw "unexpected duplicate message: $($duplicate.Text)" }
    $checks["a duplicate name is refused"] = "PASS"

    # --- 6. a configured forward is not removable at runtime ----------------
    $configured = Invoke-Cli -Arguments @("forward", "remove", "static-web")
    Write-Host "remove a configured forward -> [$($configured.Code)] $($configured.Text)"
    if ($configured.Code -eq 0) { throw "a configured forward was removed at runtime" }
    $stillThere = Send-ThroughListener -Port $staticPort -Payload "still here"
    if ($stillThere -ne "still here") { throw "the configured forward stopped after the refusal" }
    $checks["a configured forward is not removed at runtime"] = "PASS"

    # --- 7. the carrier really was the plain WebSocket one ------------------
    $log = ""
    $deadline = (Get-Date).AddSeconds(15)
    while ((Get-Date) -lt $deadline) {
        $log = ((Receive-Job $nodeJob -Keep) | Out-String)
        if ($log.Contains('carrier bound carrier="ws"')) { break }
        Start-Sleep -Milliseconds 200
    }
    $wsBindings = ([regex]::Matches($log, 'carrier bound carrier="ws"')).Count
    $postBindings = ([regex]::Matches($log, 'carrier bound carrier="post"')).Count
    $sseBindings = ([regex]::Matches($log, 'carrier bound carrier="sse"')).Count
    Write-Host "carrier bindings seen: ws=$wsBindings post=$postBindings sse=$sseBindings"
    if ($wsBindings -lt 1) { throw "the node never bound a websocket carrier" }
    if ($postBindings -ne 0 -or $sseBindings -ne 0) { throw "the node fell back to POST/SSE as well" }
    $checks["only the ws carrier was bound"] = "PASS"
} catch {
    Write-Host "live test failed: $_"
    Write-Host "--- node output ---"
    (Receive-Job $nodeJob -Keep) | Select-Object -Last 30
    Write-Host "--- hub output ---"
    (Receive-Job $hubJob -Keep) | Select-Object -Last 20
} finally {
    if ($null -ne $held) { $held.Close() }
    foreach ($j in @($nodeJob, $hubJob, $tcpJob)) {
        Stop-Job $j -ErrorAction SilentlyContinue | Out-Null
        Remove-Job $j -Force -ErrorAction SilentlyContinue | Out-Null
    }
}

Write-Host "--- checks ---"
foreach ($k in $checks.Keys) { Write-Host ("  {0,-46} {1}" -f $k, $checks[$k]) }
$failed = @($checks.Keys | Where-Object { $checks[$_] -ne "PASS" }).Count
if ($checks.Count -eq 10 -and $failed -eq 0) {
    Write-Host "LIVE FORWARD RESULT: PASS"
    $global:LIVE_FORWARD_EXIT = 0
} else {
    Write-Host "LIVE FORWARD RESULT: FAIL ($($checks.Count - $failed)/10)"
    $global:LIVE_FORWARD_EXIT = 1
}
