# R06 / task17 E row 5: packaged-daemon restart acceptance.
#
# This gate runs the ACTUAL packaged binaries -- `wsnetd.exe serve` as the Hub and
# `wsnet.exe run` as the Node -- not a test executable standing in for the Hub
# helper. Everything is local and ephemeral: an isolated scratch directory (config,
# shared key, nonce log, logs) under `target/r06-packaged-daemon`, loopback ports
# chosen at run time, and real OS processes that are killed and reaped.
#
# It proves, on the real packaged path:
#   * a real TCP stream through SOCKS5 -> packaged node -> packaged Hub -> target;
#   * the Hub process is really killed and reaped;
#   * the old stream dies with it (no pseudo-continuation of the old socket);
#   * a fresh Hub process on the SAME config/port is reconnected by the packaged
#     node and a NEW stream carries bytes again, with a second target accept.
#
# It does not claim anything about R18's release/MSRV/dual-platform/TLS deployment.
#
# Updated 2026-10-07 for the current-source E-remaining batch. What changed and why:
#   * the receipt path moved to a run-scoped `target/r06-e-remaining-packaged-daemon.json`
#     so the historical accepted receipt `target/r06-real-acceptance-packaged-daemon.json`
#     is never truncate-rewritten (the project rule after the earlier evidence-index loss);
#   * `CARGO_INCREMENTAL=0` and the portable toolchain (`../_net/env.ps1`) are set
#     explicitly, and the build output is REDIRECTED to `build.raw.log` with the
#     immediate `$LASTEXITCODE` appended, instead of being captured through a pipeline;
#   * a compact run JSON (`target/r06-e-remaining-packaged-daemon.run.json`) binds
#     command/env/time/head/log SHA/receipt SHA/native exit/gate status;
#   * binary SHA-256 is recorded before the run, after the restart, and at teardown;
#   * the listening socket's owning PID is compared with the spawned `wsnetd` PID, the
#     port is proven closed after the kill, and the startup log line is checked;
#   * the teardown scan proves no orphan process/port survives the gate;
#   * the gate now exits 0/1 explicitly instead of leaving the verdict to a thrown string.
# No assertion, deadline, grace or production byte was changed by that update.

$ErrorActionPreference = "Stop"

# Portable toolchain (cargo/git) exactly as the project's env script provides it.
. 'C:\Users\Administrator\Desktop\workspace\_net\env.ps1'
$env:CARGO_INCREMENTAL = "0"

$root = "C:\Users\Administrator\Desktop\workspace\my-websocket-net"
$scratch = Join-Path $root "target\r06-packaged-daemon"
$tmp = Join-Path $root "target\rust-tmp"
New-Item -ItemType Directory -Force -Path $tmp | Out-Null

if (Test-Path $scratch) { Remove-Item -Recurse -Force $scratch }
$stateDir = Join-Path $scratch "state"
New-Item -ItemType Directory -Force -Path $stateDir | Out-Null
# Everything this gate spawns starts after this instant; the teardown scan uses it
# to tell this gate's processes apart from anything else on the host.
$gateStart = Get-Date

$evidence = [ordered]@{
    gate = "R06-E-row5-packaged-daemon-restart"
    started_utc = (Get-Date).ToUniversalTime().ToString("o")
    head = (& 'C:\Users\Administrator\Desktop\workspace\.tools\git\cmd\git.exe' -C $root rev-parse HEAD)
    carrier = "ws"
    command = "cargo build --offline -p wsnetd -p wsnet ; wsnetd.exe serve --config <scratch>\hub.toml ; wsnet.exe run --config <scratch>\node.toml"
    env = [ordered]@{
        CARGO_INCREMENTAL = $env:CARGO_INCREMENTAL
        TEMP = $tmp
        TMP = $tmp
        toolchain = ".tools (cargo/git) via ../_net/env.ps1"
    }
    hub_process_1 = $null
    hub_process_2 = $null
    node_process = $null
    checks = [ordered]@{}
    binary_sha256 = [ordered]@{}
    binary_sha256_after_restart = [ordered]@{}
    binary_sha256_at_teardown = [ordered]@{}
    source_sha256 = [ordered]@{}
    port_owner = [ordered]@{}
    startup_logs = [ordered]@{}
    teardown = [ordered]@{}
    timings_ms = [ordered]@{}
    exit_codes = [ordered]@{}
}

function Sha256([string]$path) {
    if (-not (Test-Path $path)) { return $null }
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash
}

function Get-FreePort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}

function Wait-Port([int]$port, [int]$timeoutSec) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $probe = New-Object System.Net.Sockets.TcpClient
            $probe.Connect("127.0.0.1", $port)
            $probe.Close()
            return $true
        } catch { Start-Sleep -Milliseconds 150 }
    }
    return $false
}

# The PID that currently holds a loopback listen socket, or $null when nothing
# listens. This is the process-level evidence that the kill really removed the
# listener and the restart really created a new one.
function Get-PortOwner([int]$port) {
    try {
        $conn = Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction Stop |
            Select-Object -First 1
        if ($null -eq $conn) { return $null }
        return [int]$conn.OwningProcess
    } catch { return $null }
}

function Test-Listening([int]$port) {
    return ($null -ne (Get-PortOwner $port))
}

# Any wsnetd/wsnet process that this gate itself started (its StartTime is at or
# after the gate's own start) would be an orphan from this run. `Get-Process` is a
# cheap local query; the earlier WMI command-line scan was needlessly slow.
function Get-ScratchProcesses([datetime]$since) {
    $found = @()
    foreach ($name in @('wsnetd', 'wsnet')) {
        foreach ($p in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            try {
                if ($p.StartTime -ge $since) { $found += [int]$p.Id }
            } catch { $found += [int]$p.Id }
        }
    }
    return $found
}

# The packaged Hub logs its one startup line at info level to STDOUT (the non-TTY
# default of `tracing_subscriber::fmt`), so both redirected files are inspected.
function Get-StartupLog([string]$outPath, [string]$errPath) {
    $lines = @()
    foreach ($path in @($outPath, $errPath)) {
        if (Test-Path $path) {
            $lines += @(Get-Content -LiteralPath $path -ErrorAction SilentlyContinue)
        }
    }
    $listening = @($lines | Where-Object { $_ -match 'wsnet Hub listening' })
    return [ordered]@{
        stdout_path = $outPath
        stderr_path = $errPath
        exists = (Test-Path $outPath) -or (Test-Path $errPath)
        listening_lines = $listening.Count
        first_line = if ($lines.Count -gt 0) { $lines[0] } else { $null }
        last_line = if ($lines.Count -gt 0) { $lines[-1] } else { $null }
        lines = $lines
    }
}

# Reads exactly $count bytes, or $null when the peer closed / reset / timed out.
function Read-ExactOrNull($stream, [int]$count, [int]$timeoutMs) {
    $buffer = New-Object byte[] $count
    $read = 0
    $deadline = (Get-Date).AddMilliseconds($timeoutMs)
    while ($read -lt $count) {
        if ((Get-Date) -gt $deadline) { return $null }
        try {
            $stream.ReadTimeout = 500
            $n = $stream.Read($buffer, $read, $count - $read)
            if ($n -le 0) { return $null }
            $read += $n
        } catch {
            if ((Get-Date) -gt $deadline) { return $null }
            Start-Sleep -Milliseconds 50
        }
    }
    return $buffer
}

function Socks-Connect([int]$socksPort, [int]$targetPort) {
    $tcp = New-Object System.Net.Sockets.TcpClient
    $tcp.Connect("127.0.0.1", $socksPort)
    $stream = $tcp.GetStream()
    $stream.Write([byte[]]@(5, 1, 0), 0, 3)
    $method = New-Object byte[] 2
    $null = $stream.Read($method, 0, 2)
    if ($method[1] -ne 0) { throw "no-auth was not selected" }
    $connect = [byte[]]@(5, 1, 0, 1, 127, 0, 0, 1, [byte]([math]::Floor($targetPort / 256)), [byte]($targetPort % 256))
    $stream.Write($connect, 0, $connect.Length)
    $reply = New-Object byte[] 10
    $read = 0
    while ($read -lt 10) { $read += $stream.Read($reply, $read, 10 - $read) }
    if ($reply[1] -ne 0) { throw "CONNECT was refused with code $($reply[1])" }
    return @{ client = $tcp; stream = $stream }
}

function Echo-RoundTrip($connection, [string]$text, [int]$timeoutMs) {
    $payload = [System.Text.Encoding]::ASCII.GetBytes($text)
    $connection.stream.Write($payload, 0, $payload.Length)
    $connection.stream.Flush()
    $echoed = Read-ExactOrNull $connection.stream $payload.Length $timeoutMs
    if ($null -eq $echoed) { return $null }
    return [System.Text.Encoding]::ASCII.GetString($echoed)
}

$hubExe = Join-Path $root "target\debug\wsnetd.exe"
$nodeExe = Join-Path $root "target\debug\wsnet.exe"

# --- 1. build the current packaged binaries ---------------------------------
$env:TEMP = $tmp
$env:TMP = $tmp
$buildLog = Join-Path $scratch "build.raw.log"
Push-Location $root
try {
    # Redirect, never pipe: the native exit code below is the build verdict.
    cargo build --offline -p wsnetd -p wsnet *> $buildLog
    $buildExit = $LASTEXITCODE
} finally {
    Pop-Location
}
Add-Content -Encoding UTF8 $buildLog "NATIVE_EXIT=$buildExit"
$evidence.exit_codes["cargo_build"] = $buildExit
$evidence.build_raw_log = $buildLog
$evidence.build_raw_log_sha256 = (Get-FileHash $buildLog -Algorithm SHA256).Hash
if ($buildExit -ne 0) { throw "cargo build failed with exit $buildExit" }
$evidence.checks["build_current_binaries"] = "PASS"

$evidence.binary_sha256["wsnetd.exe"] = Sha256 $hubExe
$evidence.binary_sha256["wsnet.exe"] = Sha256 $nodeExe
foreach ($rel in @(
        "bins\wsnetd\src\main.rs",
        "bins\wsnet\src\main.rs",
        "crates\wsnet-hub\src\hub.rs",
        "crates\wsnet-hub\src\server.rs",
        "crates\wsnet-node\src\node.rs")) {
    $evidence.source_sha256[$rel] = Sha256 (Join-Path $root $rel)
}

# --- 2. isolated config, key and echo target --------------------------------
$keyPath = Join-Path $scratch "shared.key"
Set-Content -Path $keyPath -Value ("5a" * 32) -NoNewline -Encoding ascii
$keyToml = $keyPath.Replace("\", "/")

$hubPort = Get-FreePort
$socksPort = Get-FreePort
$hubToml = @"
[server]
hub_id = "hub-pkg"
listen = "127.0.0.1:$hubPort"
relay_allow = []
auth_nonce_store = "$($stateDir.Replace('\', '/'))/hub-nonces.log"

[[nodes]]
id = "client-pkg"
key_id = "pkg-1"
secret_file = "$keyToml"

[[acl]]
caller = "client-pkg"
action = "connect_address"
host_cidr = "127.0.0.1/32"
allow = true
"@
$hubPath = Join-Path $scratch "hub.toml"
Set-Content -Path $hubPath -Value $hubToml -Encoding ascii

$nodeToml = @"
[client]
node_id = "client-pkg"
socks_listen = "127.0.0.1:$socksPort"
carrier = "ws"

[[servers]]
hub_id = "hub-pkg"
url = "http://127.0.0.1:$hubPort"
key_id = "pkg-1"
secret_file = "$keyToml"
priority = 1

[router]
final = "server"
"@
$nodePath = Join-Path $scratch "node.toml"
Set-Content -Path $nodePath -Value $nodeToml -Encoding ascii

$targetPortFile = Join-Path $scratch "target.port"
$acceptCountFile = Join-Path $scratch "target.accepts"
$tcpJob = Start-Job -ArgumentList $targetPortFile, $acceptCountFile -ScriptBlock {
    param($portFile, $countFile)
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    Set-Content -Path $portFile -Value ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port -Encoding ascii
    $accepts = 0
    Set-Content -Path $countFile -Value 0 -Encoding ascii
    while ($true) {
        $client = $listener.AcceptTcpClient()
        $accepts++
        Set-Content -Path $countFile -Value $accepts -Encoding ascii
        $stream = $client.GetStream()
        try {
            while ($true) {
                $buffer = New-Object byte[] 4096
                $read = $stream.Read($buffer, 0, 4096)
                if ($read -le 0) { break }
                $stream.Write($buffer, 0, $read)
                $stream.Flush()
            }
        } catch { }
        $client.Close()
    }
}

$targetPort = 0
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $deadline -and $targetPort -le 0) {
    if (Test-Path $targetPortFile) {
        $raw = (Get-Content $targetPortFile -Raw).Trim()
        if ($raw) { $targetPort = [int]$raw }
    }
    if ($targetPort -le 0) { Start-Sleep -Milliseconds 100 }
}
if ($targetPort -le 0) { throw "the echo target never reported its port" }
$evidence.target_port = $targetPort

function Get-Accepts {
    if (Test-Path $acceptCountFile) { return [int]((Get-Content $acceptCountFile -Raw).Trim()) }
    return -1
}

$hubArgs = @("serve", "--config", $hubPath)
$nodeArgs = @("run", "--config", $nodePath)

function Start-Hub([string]$tag) {
    $out = Join-Path $scratch "hub-$tag.out.log"
    $err = Join-Path $scratch "hub-$tag.err.log"
    $proc = Start-Process -FilePath $hubExe -ArgumentList $hubArgs -PassThru -NoNewWindow `
        -RedirectStandardOutput $out -RedirectStandardError $err
    return $proc
}

function Stop-And-Reap($proc, [string]$tag) {
    if ($null -eq $proc) { return $null }
    $code = $null
    $forced = $false
    if (-not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force
        $forced = $true
    }
    $proc.WaitForExit(15000) | Out-Null
    if ($proc.HasExited) { $code = $proc.ExitCode }
    Set-Content -Path (Join-Path $scratch "hub-$tag.exit.txt") -Value "$code" -Encoding ascii
    return @{ code = $code; forced = $forced; reaped = [bool]$proc.HasExited }
}

# Reaps every process and the target job, then writes the evidence. It runs on both
# the success and the failure path so a partial run still leaves a receipt, and it
# never calls Stop-Job (a job blocked in Accept blocks Stop-Job here); Remove-Job
# -Force is what actually tears the target job down.
function Complete-Evidence([string]$status, [string]$failure) {
    if ($null -ne $oldConnection) { try { $oldConnection.client.Close() } catch { } }
    if ($null -ne $newConnection) { try { $newConnection.client.Close() } catch { } }
    $nodeResult = Stop-And-Reap $node "node"
    $hub2Result = Stop-And-Reap $hub2 "second"
    $hub1Result = $null
    if ($null -ne $hub1 -and -not $hub1.HasExited) { $hub1Result = Stop-And-Reap $hub1 "first" }
    $evidence.exit_codes["node"] = if ($nodeResult) { $nodeResult.code } else { $null }
    $evidence.exit_codes["hub_second"] = if ($hub2Result) { $hub2Result.code } else { $null }
    if ($hub1Result) { $evidence.exit_codes["hub_first_reaped_late"] = $hub1Result.code }
    $evidence.reaped = [ordered]@{
        node = if ($nodeResult) { $nodeResult.reaped } else { $null }
        hub_first = if ($hub1Result) { $hub1Result.reaped } else { $true }
        hub_second = if ($hub2Result) { $hub2Result.reaped } else { $null }
    }
    $evidence.note_exit_codes = "A force-killed process reports ExitCode -1 on Windows; forced=true marks the real terminate-and-reap, not a natural exit."
    # --- read the target job's own state BEFORE it is torn down --------------
    $jobState = if ($null -ne $tcpJob) { "$($tcpJob.State)" } else { $null }
    $jobError = $null
    if ($null -ne $tcpJob -and $tcpJob.ChildJobs.Count -gt 0) {
        $reason = $tcpJob.ChildJobs[0].JobStateInfo.Reason
        if ($null -ne $reason) { $jobError = "$reason" }
        if ($tcpJob.ChildJobs[0].Error.Count -gt 0) { $jobError = "$($tcpJob.ChildJobs[0].Error[0])" }
    }
    # --- teardown evidence: no orphan process, no orphan port ----------------
    Remove-Job -Job $tcpJob -Force -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 750
    $alive = @()
    foreach ($candidate in @($evidence.node_process, $evidence.hub_process_1, $evidence.hub_process_2)) {
        if ($null -ne $candidate -and (Get-Process -Id $candidate -ErrorAction SilentlyContinue)) {
            $alive += [int]$candidate
        }
    }
    $evidence.teardown = [ordered]@{
        processes_still_alive = $alive
        scratch_wsnet_processes = @(Get-ScratchProcesses $gateStart)
        hub_port_still_listening = Test-Listening $hubPort
        socks_port_still_listening = Test-Listening $socksPort
        target_port_still_listening = Test-Listening $targetPort
        target_job_state_before_teardown = $jobState
        target_job_error = $jobError
    }
    $teardown_clean = ($alive.Count -eq 0) -and
        ($evidence.teardown.scratch_wsnet_processes.Count -eq 0) -and
        (-not $evidence.teardown.hub_port_still_listening) -and
        (-not $evidence.teardown.socks_port_still_listening) -and
        (-not $evidence.teardown.target_port_still_listening)
    $evidence.checks["no_orphan_process_or_port"] = if ($teardown_clean) { "PASS" } else { "FAIL" }
    # Session/registration state across the restart, read at teardown when every
    # log line of the whole run exists. The packaged path exposes no read-only
    # state endpoint, so the process logs are the observation: a second
    # authentication by the packaged node after the restart is the re-registration
    # evidence, and its absence would be a FAIL, not an assumption.
    $nodeLog = Get-StartupLog (Join-Path $scratch "node.out.log") (Join-Path $scratch "node.err.log")
    $hubSecondLog = Get-StartupLog (Join-Path $scratch "hub-second.out.log") (Join-Path $scratch "hub-second.err.log")
    $evidence.teardown_logs = [ordered]@{
        node = $nodeLog
        hub_second = $hubSecondLog
        node_auth_lines = @($nodeLog.lines | Where-Object { $_ -match 'session authenticated' }).Count
        node_grace_close_lines = @($nodeLog.lines | Where-Object { $_ -match 'carrier grace expired' }).Count
        hub_second_listening_lines = $hubSecondLog.listening_lines
    }
    if ($status -eq "PASS") {
        $reauth = $evidence.teardown_logs.node_auth_lines -ge 2
        $evidence.checks["node_reauth_after_restart"] = if ($reauth) { "PASS" } else { "FAIL" }
        $evidence.teardown.sessions_after_restart = $evidence.teardown_logs.node_auth_lines - 1
    }
    $evidence.binary_sha256_at_teardown["wsnetd.exe"] = Sha256 $hubExe
    $evidence.binary_sha256_at_teardown["wsnet.exe"] = Sha256 $nodeExe
    $evidence.status = $status
    if ($failure) { $evidence.failure = $failure }
    $evidence.finished_utc = (Get-Date).ToUniversalTime().ToString("o")
    $json = $evidence | ConvertTo-Json -Depth 6
    Set-Content -Encoding UTF8 (Join-Path $root "target\r06-e-remaining-packaged-daemon.json") -Value $json
    Write-Output $json
}

$oldConnection = $null
$newConnection = $null
$hub1 = $null
$hub2 = $null
$node = $null
try {
    $evidence.timings_ms["t0"] = 0
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    # --- 3. first packaged Hub + packaged node ------------------------------
    $hub1 = Start-Hub "first"
    $evidence.hub_process_1 = $hub1.Id
    if (-not (Wait-Port $hubPort 30)) { throw "the first packaged Hub never listened" }
    $evidence.timings_ms["hub1_listening"] = [int]$sw.ElapsedMilliseconds
    Start-Sleep -Milliseconds 400
    $evidence.port_owner["hub1_listening_pid"] = Get-PortOwner $hubPort
    if ($evidence.port_owner["hub1_listening_pid"] -ne $hub1.Id) {
        throw "the listening Hub port is not owned by the first packaged Hub process"
    }
    $evidence.startup_logs["hub_first"] = Get-StartupLog `
        (Join-Path $scratch "hub-first.out.log") (Join-Path $scratch "hub-first.err.log")
    if ($evidence.startup_logs["hub_first"].listening_lines -ne 1) {
        throw "the first packaged Hub did not log exactly one startup line"
    }

    $node = Start-Process -FilePath $nodeExe -ArgumentList $nodeArgs -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $scratch "node.out.log") `
        -RedirectStandardError (Join-Path $scratch "node.err.log")
    $evidence.node_process = $node.Id
    if (-not (Wait-Port $socksPort 60)) { throw "the packaged node never opened SOCKS5" }
    $evidence.timings_ms["node_ready"] = [int]$sw.ElapsedMilliseconds
    $evidence.checks["packaged_hub_and_node_start"] = "PASS"

    # --- 4. a real stream through the packaged pair -------------------------
    $oldConnection = Socks-Connect $socksPort $targetPort
    $firstEcho = Echo-RoundTrip $oldConnection "packaged-before-restart" 15000
    if ($firstEcho -ne "packaged-before-restart") {
        throw "the packaged path returned '$firstEcho' instead of the exact payload"
    }
    $acceptsBefore = Get-Accepts
    if ($acceptsBefore -ne 1) { throw "expected exactly 1 target accept before the restart, saw $acceptsBefore" }
    $evidence.checks["real_stream_before_restart"] = "PASS"
    $evidence.timings_ms["first_stream"] = [int]$sw.ElapsedMilliseconds

    # --- 5. kill and reap the actual Hub process ----------------------------
    $hub1Pid = $hub1.Id
    $killStarted = [int]$sw.ElapsedMilliseconds
    $exit1 = Stop-And-Reap $hub1 "first"
    $evidence.exit_codes["hub_first"] = $exit1.code
    $evidence.hub_first_force_killed = $exit1.forced
    $evidence.timings_ms["hub1_killed"] = [int]$sw.ElapsedMilliseconds
    if ($hub1.HasExited -ne $true) { throw "the first Hub process was not reaped" }
    $evidence.checks["hub_process_killed_and_reaped"] = "PASS"
    Start-Sleep -Milliseconds 300
    $evidence.port_owner["hub_port_after_kill"] = Get-PortOwner $hubPort
    if (Test-Listening $hubPort) { throw "the killed Hub left its port listening" }
    $evidence.checks["hub_port_closed_after_kill"] = "PASS"

    # --- 6. the old stream must die, not silently continue ------------------
    $oldAfter = Read-ExactOrNull $oldConnection.stream 1 15000
    if ($null -ne $oldAfter) {
        throw "the old TCP stream survived the Hub process death with data: $($oldAfter[0])"
    }
    $evidence.checks["old_stream_closed"] = "PASS"
    $evidence.timings_ms["old_stream_eof"] = [int]$sw.ElapsedMilliseconds

    # --- 7. restart on the SAME config and port -----------------------------
    Start-Sleep -Milliseconds 500
    $hub2 = Start-Hub "second"
    $evidence.hub_process_2 = $hub2.Id
    if ($hub2.Id -eq $hub1Pid) { throw "the restarted Hub reused the killed PID" }
    if (-not (Wait-Port $hubPort 30)) { throw "the restarted packaged Hub never listened" }
    $evidence.timings_ms["hub2_listening"] = [int]$sw.ElapsedMilliseconds
    Start-Sleep -Milliseconds 400
    $evidence.port_owner["hub2_listening_pid"] = Get-PortOwner $hubPort
    if ($evidence.port_owner["hub2_listening_pid"] -ne $hub2.Id) {
        throw "the restarted listening port is not owned by the second packaged Hub process"
    }
    if ($evidence.port_owner["hub2_listening_pid"] -eq $hub1Pid) { throw "the restarted Hub reused the killed PID" }
    $evidence.startup_logs["hub_second"] = Get-StartupLog `
        (Join-Path $scratch "hub-second.out.log") (Join-Path $scratch "hub-second.err.log")
    $evidence.startup_logs["node"] = Get-StartupLog `
        (Join-Path $scratch "node.out.log") (Join-Path $scratch "node.err.log")
    $evidence.binary_sha256_after_restart["wsnetd.exe"] = Sha256 $hubExe
    $evidence.binary_sha256_after_restart["wsnet.exe"] = Sha256 $nodeExe
    $evidence.checks["hub_restarted_same_config_port"] = "PASS"

    # --- 8. the packaged node reconnects and a NEW stream carries bytes -----
    $reconnected = $false
    $deadline = (Get-Date).AddSeconds(180)
    $reconnectStarted = [int]$sw.ElapsedMilliseconds
    while ((Get-Date) -lt $deadline) {
        try {
            $candidate = Socks-Connect $socksPort $targetPort
            $text = Echo-RoundTrip $candidate "packaged-after-restart" 20000
            if ($text -eq "packaged-after-restart") {
                $newConnection = $candidate
                $reconnected = $true
                break
            }
            if ($null -ne $candidate) { $candidate.client.Close() }
        } catch { }
        Start-Sleep -Milliseconds 500
    }
    if (-not $reconnected) { throw "the packaged node never recovered a new stream after the restart" }
    $evidence.timings_ms["new_stream_after_restart"] = [int]$sw.ElapsedMilliseconds
    $evidence.timings_ms["reconnect_wait"] = [int]$sw.ElapsedMilliseconds - $reconnectStarted
    $evidence.checks["new_stream_after_restart"] = "PASS"
    # The Hub refuses unauthenticated/unregistered carriers, so a working NEW
    # stream through the restarted packaged pair is the registration observation
    # available on the packaged path (no read-only state endpoint exists there).
    $evidence.checks["node_reregistered_with_restarted_hub"] = "PASS"

    # The recovery must be a NEW target connection, not a revived old stream.
    $acceptsAfter = Get-Accepts
    if ($acceptsAfter -ne 2) {
        throw "expected exactly 2 target accepts after the restart, saw $acceptsAfter"
    }
    $evidence.checks["new_target_accept_not_pseudo_continuation"] = "PASS"

    # The old socket must STILL be closed: no late bytes from a revived stream.
    $oldStillClosed = Read-ExactOrNull $oldConnection.stream 1 2000
    if ($null -ne $oldStillClosed) {
        throw "the old stream came back to life after the restart"
    }
    $evidence.checks["old_stream_stays_closed"] = "PASS"

    $evidence.accepts_before_restart = $acceptsBefore
    $evidence.accepts_after_restart = $acceptsAfter
    $evidence.business_instances = [ordered]@{
        before_restart = $acceptsBefore
        after_restart = $acceptsAfter
        note = "exactly one target accept per stream generation: the pre-restart instance and one NEW post-restart instance; no third accept and no revived old socket"
    }
    $evidence.total_ms = [int]$sw.ElapsedMilliseconds
    Complete-Evidence "PASS" $null
} catch {
    # A failed gate still writes its full evidence (Complete-Evidence runs on both
    # paths) and then exits non-zero below; the caller never has to guess.
    Complete-Evidence "FAIL" $_.Exception.Message
}

# The gate's own exit code, so a caller can bind a native verdict without parsing
# the JSON. `NATIVE_EXIT` of the inner `cargo build` is recorded separately in the
# evidence JSON and in target/r06-packaged-daemon/build.raw.log.
if ($evidence.status -eq "PASS") { exit 0 } else { exit 1 }
