# R17 UDP HOL measurement runner (single-executor, one Cargo build + N native runs).
#
# What it does, in order:
#   1. Pre-flight: refuse to run when another Cargo/rustc/udp_hol process is alive,
#      when the disk is too full, or when the output directory already exists.
#   2. Build the R17 test binary exactly once:
#        cargo test --offline -p wsnet-node --test udp_hol --no-run --message-format=json
#      and take the real executable path from the compiler's JSON artifact message.
#   3. Run each case in its OWN process:
#        <exe> --exact <case test name> --nocapture --test-threads=1
#      sampling PeakWorkingSet64 every 250 ms and enforcing a per-run wall limit.
#   4. Classify the native result (`natural_ok`, `natural_fail`, `timeout`, `killed`,
#      `no_test_executed`, `build_error`, `spawn_error`) and preserve the raw
#      stdout/stderr plus one receipt JSON per run.
#
# This runner never edits source, never re-runs a failed run "for green", and never
# turns a missing execution into a pass. `natural_ok` requires: native exit code 0,
# exactly one matching test reported as passed, and an `R17_RAW` line present.
#
# PeakWorkingSet64 is the Windows whole-process working-set peak of the observed
# test process. It is NOT Linux RSS, NOT a per-component figure, and NOT a proof of
# bounded memory.

[CmdletBinding()]
param(
    [ValidateSet('C1', 'C2', 'C3', 'C4', 'C5a', 'C5b', 'C6')]
    [string[]]$Case = @('C1', 'C2', 'C3', 'C4', 'C5a', 'C5b', 'C6'),
    [int]$Repeats = 3,
    [int]$WallLimitSeconds = 20,
    [int]$TotalWallLimitSeconds = 600,
    [int]$WorkingSetSampleMilliseconds = 250,
    [long]$WorkingSetCeilingBytes = 1073741824,
    [string]$OutDir = '',
    [string]$Label = '',
    [string]$TempDir = 'target/rust-tmp',
    [switch]$SkipBuild,
    [switch]$SkipPreflight,
    [string]$ExePath = ''
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Test-Path (Join-Path $projectRoot 'Cargo.toml'))) {
    throw "run.ps1: cannot find the project root from $PSScriptRoot"
}
Set-Location $projectRoot

$primaryCases = @('C1', 'C2', 'C3', 'C4', 'C5a', 'C5b', 'C6')
$caseTests = [ordered]@{
    'C1'  = 'r17_c1_baseline_ttl1000'
    'C2'  = 'r17_c2_hol_ttl1000'
    'C3'  = 'r17_c3_hol_ttl100'
    'C4'  = 'r17_c4_hol_ttl5000'
    'C5a' = 'r17_c5a_count_cap_burst'
    'C5b' = 'r17_c5b_byte_cap_burst'
    'C6'  = 'r17_c6_target_pause'
}

function Write-Utf8([string]$Path, [string]$Text) {
    $directory = Split-Path -Parent $Path
    if ($directory -and -not (Test-Path $directory)) {
        New-Item -ItemType Directory -Force -Path $directory | Out-Null
    }
    Set-Content -LiteralPath $Path -Value $Text -Encoding UTF8
}

function Get-FileIdentity([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) {
        return [ordered]@{ path = $Path; exists = $false; bytes = $null; sha256 = $null }
    }
    $item = Get-Item -LiteralPath $Path
    $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    [ordered]@{ path = $Path; exists = $true; bytes = $item.Length; sha256 = $hash }
}

function Get-JsonField([string]$Line, [string]$Name) {
    $match = [regex]::Match($Line, '"' + [regex]::Escape($Name) + '":("?)([^",}]*)\1')
    if ($match.Success) { return $match.Groups[2].Value }
    $match = [regex]::Match($Line, '"' + [regex]::Escape($Name) + '":(-?[0-9]+)')
    if ($match.Success) { return $match.Groups[1].Value }
    return $null
}

# --- pre-flight -------------------------------------------------------------
$utc = (Get-Date).ToUniversalTime()
$stamp = $utc.ToString('yyyyMMddTHHmmssfffZ')
if ([string]::IsNullOrWhiteSpace($Label)) { $Label = "run-$stamp" }
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = "target/r17-logs/$Label"
}
$OutDir = [System.IO.Path]::GetFullPath((Join-Path $projectRoot $OutDir))
if (Test-Path -LiteralPath $OutDir) {
    throw "run.ps1: refusing to overwrite the existing evidence directory $OutDir"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

# The project's own temp directory is used for every Cargo/rustc/linker child: this
# session's inherited user TEMP (`%LOCALAPPDATA%\Temp`) is not writable here, which
# fails the MinGW link step with a permission error rather than a source error. The
# value is recorded in the pre-flight receipt either way.
$TempDir = [System.IO.Path]::GetFullPath((Join-Path $projectRoot $TempDir))
if (-not (Test-Path -LiteralPath $TempDir)) {
    New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
}
$env:TEMP = $TempDir
$env:TMP = $TempDir
if ([string]::IsNullOrWhiteSpace($env:CARGO_INCREMENTAL)) { $env:CARGO_INCREMENTAL = '0' }

$preflight = [ordered]@{
    schema             = 'wsnet-r17-runner/1'
    label              = $Label
    started_utc        = $utc.ToString('o')
    project_root       = $projectRoot
    cases              = $Case
    repeats            = $Repeats
    wall_limit_seconds = $WallLimitSeconds
    total_wall_limit_seconds = $TotalWallLimitSeconds
    working_set_sample_ms = $WorkingSetSampleMilliseconds
    working_set_ceiling_bytes = $WorkingSetCeilingBytes
    seed               = '0x521720261017'
    temp               = $env:TEMP
    cargo_incremental  = $env:CARGO_INCREMENTAL
}

if (-not $SkipPreflight) {
    $active = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match '^(cargo|rustc|udp_hol)(\.exe)?$' })
    if ($active.Count -gt 0) {
        $listing = ($active | ForEach-Object { "$($_.ProcessId):$($_.Name)" }) -join ','
        throw "run.ps1: another Cargo/rustc/udp_hol process is alive ($listing); refusing to become a second executor"
    }
    $free = (Get-PSDrive C).Free
    if ($free -lt 2GB) {
        throw "run.ps1: only $free bytes free on C:, refusing to run"
    }
    $preflight['preflight_active_executors'] = 'NONE'
    $preflight['preflight_disk_free_bytes'] = $free
}

# --- one Cargo build, locate the real test executable ------------------------
$buildStdout = Join-Path $OutDir 'build.stdout.jsonl'
$buildStderr = Join-Path $OutDir 'build.stderr.log'
$buildStarted = (Get-Date).ToUniversalTime().ToString('o')
$buildSeconds = $null
$buildExit = $null
$exe = $ExePath

if (-not $SkipBuild) {
    $cargo = Get-Command cargo -ErrorAction SilentlyContinue
    if (-not $cargo) { throw 'run.ps1: cargo is not on PATH (dot-source ../_net/env.ps1 first)' }
    $buildClock = [System.Diagnostics.Stopwatch]::StartNew()
    # A native command's stderr is not an error record: keep it from terminating the
    # runner under Windows PowerShell 5.1, and judge the build by its native exit code.
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & cargo test --offline -p wsnet-node --test udp_hol --no-run --message-format=json 1> $buildStdout 2> $buildStderr
    $buildExit = $LASTEXITCODE
    $ErrorActionPreference = $previousPreference
    $buildClock.Stop()
    $buildSeconds = [math]::Round($buildClock.Elapsed.TotalSeconds, 2)
    if ($buildExit -ne 0) {
        $classification = 'build_error'
        $receipt = [ordered]@{
            schema = 'wsnet-r17-runner/1'; label = $Label; classification = $classification
            build = [ordered]@{
                command = 'cargo test --offline -p wsnet-node --test udp_hol --no-run --message-format=json'
                started_utc = $buildStarted; native_exit = $buildExit; seconds = $buildSeconds
                stdout = $buildStdout; stderr = $buildStderr
            }
        }
        Write-Utf8 (Join-Path $OutDir 'RUNNER_RECEIPT.json') ($receipt | ConvertTo-Json -Depth 8)
        Write-Utf8 (Join-Path $OutDir 'R17_SUMMARY.txt') "R17_SUMMARY classification=build_error build_exit=$buildExit`n"
        Write-Output "R17_SUMMARY classification=build_error build_exit=$buildExit out=$OutDir"
        exit 2
    }
    $candidates = @()
    foreach ($line in [System.IO.File]::ReadLines($buildStdout)) {
        if ($line -notmatch '"reason":"compiler-artifact"') { continue }
        if ($line -notmatch '"name":"udp_hol"') { continue }
        $match = [regex]::Match($line, '"executable":"((?:[^"\\]|\\.)*)"')
        if ($match.Success) {
            $candidates += ($match.Groups[1].Value -replace '\\\\', '\')
        }
    }
    if ($candidates.Count -eq 0) {
        throw "run.ps1: the compiler JSON contained no executable for the udp_hol test target"
    }
    $exe = $candidates[-1]
}

$exeIdentity = Get-FileIdentity $exe
if (-not $exeIdentity.exists) {
    throw "run.ps1: the test executable does not exist: $exe"
}
$exeBytes = $exeIdentity.bytes
$exeSha = $exeIdentity.sha256

$sourceIdentity = [ordered]@{
    test_source = (Get-FileIdentity 'crates/wsnet-node/tests/udp_hol.rs')
    runner = (Get-FileIdentity 'tools/r17/run.ps1')
    cargo_manifest = (Get-FileIdentity 'Cargo.toml')
    cargo_lock = (Get-FileIdentity 'Cargo.lock')
    node_udp = (Get-FileIdentity 'crates/wsnet-node/src/udp.rs')
    node_inbound = (Get-FileIdentity 'crates/wsnet-node/src/inbound.rs')
    node_stream = (Get-FileIdentity 'crates/wsnet-node/src/stream.rs')
    node_http = (Get-FileIdentity 'crates/wsnet-node/src/http.rs')
    socks_udp = (Get-FileIdentity 'crates/wsnet-socks/src/udp.rs')
    hub_relay = (Get-FileIdentity 'crates/wsnet-hub/src/relay.rs')
    hub_dataplane = (Get-FileIdentity 'crates/wsnet-hub/src/dataplane.rs')
    limits = (Get-FileIdentity 'crates/wsnet-limits/src/lib.rs')
}

$preflight['build'] = [ordered]@{
    command = 'cargo test --offline -p wsnet-node --test udp_hol --no-run --message-format=json'
    started_utc = $buildStarted
    native_exit = $buildExit
    seconds = $buildSeconds
    stdout = $buildStdout
    stderr = $buildStderr
    skipped = [bool]$SkipBuild
}
$preflight['executable'] = [ordered]@{ path = $exe; bytes = $exeBytes; sha256 = $exeSha }
$preflight['source_identity'] = $sourceIdentity
Write-Utf8 (Join-Path $OutDir 'PREFLIGHT.json') ($preflight | ConvertTo-Json -Depth 8)

# --- one native run per case/repeat ----------------------------------------
$runReceipts = @()
$totalClock = [System.Diagnostics.Stopwatch]::StartNew()
$totalWallExceeded = $false
$runIndex = 0
$caseList = @($Case | Where-Object { $primaryCases -contains $_ })

foreach ($caseId in $caseList) {
    $testName = $caseTests[$caseId]
    if (-not $testName) { throw "run.ps1: unknown case $caseId" }
    for ($repeat = 1; $repeat -le $Repeats; $repeat++) {
        $runIndex += 1
        $runLabel = '{0}-r{1}' -f $caseId, $repeat
        $runDir = Join-Path $OutDir $runLabel
        New-Item -ItemType Directory -Force -Path $runDir | Out-Null
        $stdoutPath = Join-Path $runDir 'stdout.log'
        $stderrPath = Join-Path $runDir 'stderr.log'

        if ($totalWallExceeded) {
            break
        }
        if ($TotalWallLimitSeconds -gt 0 -and $totalClock.Elapsed.TotalSeconds -ge $TotalWallLimitSeconds) {
            $totalWallExceeded = $true
            break
        }

        $env:R17_REPEAT = "$repeat"
        $arguments = @('--exact', $testName, '--nocapture', '--test-threads=1')
        $startedUtc = (Get-Date).ToUniversalTime().ToString('o')
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        $peakWorkingSet = 0
        $samples = 0
        $timedOut = $false
        $killed = $false
        $killedReason = ''
        $exitCode = $null
        $spawnError = ''
        $process = $null
        try {
            $process = Start-Process -FilePath $exe -ArgumentList $arguments `
                -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath `
                -PassThru -NoNewWindow
        } catch {
            $spawnError = "$($_.Exception.Message)"
        }

        if ($process) {
            $runDeadline = (Get-Date).AddSeconds($WallLimitSeconds)
            while (-not $process.HasExited) {
                try {
                    $process.Refresh()
                    if ($process.PeakWorkingSet64 -gt $peakWorkingSet) {
                        $peakWorkingSet = $process.PeakWorkingSet64
                    }
                    $samples += 1
                    if ($WorkingSetCeilingBytes -gt 0 -and $process.PeakWorkingSet64 -gt $WorkingSetCeilingBytes) {
                        $killed = $true
                        $killedReason = 'working_set_ceiling'
                        try { $process.Kill() } catch {}
                        break
                    }
                } catch {}
                if ((Get-Date) -ge $runDeadline) {
                    $timedOut = $true
                    try { $process.Kill() } catch {}
                    break
                }
                Start-Sleep -Milliseconds $WorkingSetSampleMilliseconds
            }
            try { $process.WaitForExit() } catch {}
            try { $exitCode = $process.ExitCode } catch { $exitCode = $null }
            $clock.Stop()
        } else {
            $clock.Stop()
        }

        $stdoutText = if (Test-Path $stdoutPath) { [System.IO.File]::ReadAllText($stdoutPath) } else { '' }
        $stderrText = if (Test-Path $stderrPath) { [System.IO.File]::ReadAllText($stderrPath) } else { '' }
        $rawLines = @([regex]::Matches($stdoutText, 'R17_RAW \{[^\r\n]*\}') | ForEach-Object { $_.Value })
        $packetLines = @([regex]::Matches($stdoutText, 'R17_PKT \{'))
        $passedMatch = [regex]::Match($stdoutText, 'test result: ok\. (\d+) passed; (\d+) failed')
        $passedCount = if ($passedMatch.Success) { [int]$passedMatch.Groups[1].Value } else { 0 }
        $failedCount = if ($passedMatch.Success) { [int]$passedMatch.Groups[2].Value } else { 0 }
        $hasRaw = $rawLines.Count -gt 0
        $rawLine = if ($hasRaw) { $rawLines[-1] } else { '' }
        $rawField = { param($name) if ($hasRaw) { Get-JsonField $rawLine $name } else { $null } }

        $classification = ''
        if ($spawnError) {
            $classification = 'spawn_error'
        } elseif ($timedOut) {
            $classification = 'timeout'
        } elseif ($killed) {
            $classification = 'killed'
        } elseif ($null -eq $exitCode) {
            $classification = 'spawn_error'
            $spawnError = 'the process exit code could not be read'
        } elseif ($exitCode -ne 0) {
            $classification = 'natural_fail'
        } elseif ($passedCount -ne 1 -or $failedCount -ne 0 -or -not $hasRaw) {
            $classification = 'no_test_executed'
        } else {
            $classification = 'natural_ok'
        }

        $receipt = [ordered]@{
            schema            = 'wsnet-r17-run/1'
            label             = $Label
            case              = $caseId
            test_name         = $testName
            repeat            = $repeat
            run_index         = $runIndex
            classification    = $classification
            native_exit       = $exitCode
            spawn_error       = $spawnError
            timed_out         = $timedOut
            killed            = $killed
            killed_reason     = $killedReason
            wall_seconds      = [math]::Round($clock.Elapsed.TotalSeconds, 3)
            wall_limit_seconds = $WallLimitSeconds
            peak_working_set_bytes = $peakWorkingSet
            working_set_samples = $samples
            working_set_sample_ms = $WorkingSetSampleMilliseconds
            test_passed       = $passedCount
            test_failed       = $failedCount
            r17_raw_present   = $hasRaw
            r17_raw_lines     = $rawLines.Count
            r17_pkt_lines     = $packetLines.Count
            raw               = [ordered]@{
                offered                = & $rawField 'offered'
                target_received        = & $rawField 'target_received'
                target_distinct        = & $rawField 'target_distinct'
                late_over_ttl          = & $rawField 'late_over_ttl'
                lat_p50_us             = & $rawField 'lat_p50_us'
                lat_p90_us             = & $rawField 'lat_p90_us'
                lat_max_us             = & $rawField 'lat_max_us'
                socks_udp_queue_overflow_dropped = & $rawField 'socks_udp_queue_overflow_dropped'
                socks_udp_ttl_expired_dropped    = & $rawField 'socks_udp_ttl_expired_dropped'
                route_queue_overflow_dropped     = & $rawField 'route_queue_overflow_dropped'
                route_ttl_expired                = & $rawField 'route_ttl_expired'
                relay_queue_overflow_derived     = & $rawField 'relay_queue_overflow_derived'
                relay_ttl_derived                = & $rawField 'relay_ttl_derived'
                counted_drops          = & $rawField 'counted_drops'
                residual               = & $rawField 'residual'
                cap_attribution        = & $rawField 'cap_attribution'
                peak_queued            = & $rawField 'peak_queued'
                engine_data_queued_peak_bytes = & $rawField 'engine_data_queued_peak_bytes'
                post_data_parked_peak  = & $rawField 'post_data_parked_peak'
                post_data_retries      = & $rawField 'post_data_retries'
                fault_hits             = & $rawField 'fault_hits'
                fault_hold_max_ms      = & $rawField 'fault_hold_max_ms'
                fault_first_hit_ms     = & $rawField 'fault_first_hit_ms'
                tcp_offered            = & $rawField 'tcp_offered'
                tcp_written            = & $rawField 'tcp_written'
                tcp_target_received    = & $rawField 'tcp_target_received'
                tcp_result             = & $rawField 'tcp_result'
                tcp_eof                = & $rawField 'tcp_eof'
                routes_opened          = & $rawField 'routes_opened'
                routes_exited          = & $rawField 'routes_exited'
                live_routes_final      = & $rawField 'live_routes_final'
                hub_stream_tasks_final = & $rawField 'hub_stream_tasks_final'
                node_streams_final     = & $rawField 'node_streams_final'
                wall_ms                = & $rawField 'wall_ms'
                settle_ms              = & $rawField 'settle_ms'
                pause_actual_ms        = & $rawField 'pause_actual_ms'
            }
            command           = "$exe --exact $testName --nocapture --test-threads=1"
            started_utc       = $startedUtc
            finished_utc      = (Get-Date).ToUniversalTime().ToString('o')
            stdout            = $stdoutPath
            stderr            = $stderrPath
            executable        = [ordered]@{ path = $exe; bytes = $exeBytes; sha256 = $exeSha }
        }
        Write-Utf8 (Join-Path $runDir 'RUN_RECEIPT.json') ($receipt | ConvertTo-Json -Depth 8)
        $runReceipts += $receipt
        Write-Output ("R17_RUN case={0} repeat={1} classification={2} exit={3} wall={4}s peak_ws={5} raw={6}" -f `
            $caseId, $repeat, $classification, $exitCode, $receipt.wall_seconds, $peakWorkingSet, $hasRaw)
    }
    if ($totalWallExceeded) { break }
}
$totalClock.Stop()

$okCount = @($runReceipts | Where-Object { $_.classification -eq 'natural_ok' }).Count
$failCount = @($runReceipts | Where-Object { $_.classification -eq 'natural_fail' }).Count
$timeoutCount = @($runReceipts | Where-Object { $_.classification -eq 'timeout' }).Count
$killedCount = @($runReceipts | Where-Object { $_.classification -eq 'killed' }).Count
$noTestCount = @($runReceipts | Where-Object { $_.classification -eq 'no_test_executed' }).Count
$spawnCount = @($runReceipts | Where-Object { $_.classification -eq 'spawn_error' }).Count

$summary = [ordered]@{
    schema                = 'wsnet-r17-summary/1'
    label                 = $Label
    started_utc           = $utc.ToString('o')
    finished_utc          = (Get-Date).ToUniversalTime().ToString('o')
    out_dir               = $OutDir
    cases                 = $caseList
    repeats               = $Repeats
    planned_runs          = $caseList.Count * $Repeats
    executed_runs         = $runReceipts.Count
    natural_ok            = $okCount
    natural_fail          = $failCount
    timeout               = $timeoutCount
    killed                = $killedCount
    no_test_executed      = $noTestCount
    spawn_error           = $spawnCount
    total_wall_seconds    = [math]::Round($totalClock.Elapsed.TotalSeconds, 3)
    total_wall_limit_seconds = $TotalWallLimitSeconds
    total_wall_exceeded   = $totalWallExceeded
    working_set            = [ordered]@{
        definition = 'PeakWorkingSet64 of the observed test process, sampled every 250 ms, max'
        sample_ms  = $WorkingSetSampleMilliseconds
        not_linux_rss = $true
        not_per_component = $true
        not_bounded_memory_proof = $true
    }
    build = $preflight['build']
    executable = $preflight['executable']
    seed = '0x521720261017'
    runs = $runReceipts
}
Write-Utf8 (Join-Path $OutDir 'RUNNER_RECEIPT.json') ($summary | ConvertTo-Json -Depth 10)
$summaryLine = "R17_SUMMARY classification=done runs=$($runReceipts.Count)/$($caseList.Count * $Repeats) natural_ok=$okCount natural_fail=$failCount timeout=$timeoutCount killed=$killedCount no_test_executed=$noTestCount spawn_error=$spawnCount total_wall_s=$([math]::Round($totalClock.Elapsed.TotalSeconds,2)) build_exit=$buildExit out=$OutDir"
Write-Utf8 (Join-Path $OutDir 'R17_SUMMARY.txt') ($summaryLine + "`n")
Write-Output $summaryLine

if ($okCount -eq $runReceipts.Count -and $runReceipts.Count -eq ($caseList.Count * $Repeats)) {
    exit 0
}
exit 1
