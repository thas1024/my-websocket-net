<#
.SYNOPSIS
  R16 seeded-fuzz runner: fixed budget, real budget/peak accounting, honest exit-code classification.

.DESCRIPTION
  Runs the five R16 groups against the production parsers, one Cargo executor at a
  time, and writes one log and one JSON receipt per group under target/r16-logs.

  What this script guarantees, and what it explicitly does NOT claim:

    * budget        : G1..G5, 20 minutes each, 100 minutes for a formal round
                      (`-Mode formal`). `-Mode smoke` is the coder's 30-second
                      wiring check; it proves the harness is wired to the
                      production entry points and nothing more.
    * peak          : `PeakWorkingSet64` sampled every 500 ms on the observed
                      process, per group; the receipt carries the group maximum,
                      the sample count and the PID. This is a *process
                      working-set* peak. It is NOT Linux kernel RSS, NOT a
                      per-case measurement and NOT a bounded-memory proof.
    * classification: a natural Cargo exit code is recorded as-is (0 = the group
                      ran to its own end with no red; 101 = the runner test
                      failed, i.e. a red or a panic was found; 86 = the in-process
                      per-case watchdog declared a hang). A group killed by the
                      working-set ceiling, by the wall clock or by the harness is
                      recorded as `terminated` — neither a natural failure nor a
                      pass.
    * isolation     : `TEMP`/`TMP` point at `target\rust-tmp`, everything runs
                      `--offline`, and cargo output is redirected to a file and
                      then read, so `$LASTEXITCODE` is the real Cargo exit code
                      instead of a pipe's.

  This is seeded mutation, NOT coverage-guided fuzzing: there is no sanitizer, no
  libFuzzer and no instrumented coverage anywhere in the workspace.

.PARAMETER Mode
  smoke  : 30 seconds per group (the coder's wiring check; never formal evidence).
  quick  : a short non-formal run for development (seconds per group from -Seconds).
  formal : the fixed budget: 20 minutes per group, 100 minutes for the round.

.PARAMETER Groups
  Which groups to run; default all five.

.PARAMETER Seconds
  Per-group seconds for -Mode quick. Ignored by smoke and formal.

.PARAMETER Seed
  Base seed. Each group derives its own default from its group name when omitted.

.PARAMETER WorkingSetCeilingMiB
  Working-set ceiling for the observed process. Exceeding it kills the group and
  records `terminated` with reason `working_set_ceiling`.

.EXAMPLE
  pwsh -File tools/r16/run.ps1 -Mode formal
.EXAMPLE
  pwsh -File tools/r16/run.ps1 -Mode smoke -Groups G1,G2
#>
[CmdletBinding()]
param(
    [ValidateSet('smoke', 'quick', 'formal')]
    [string] $Mode = 'smoke',

    [ValidateSet('G1', 'G2', 'G3', 'G4', 'G5')]
    [string[]] $Groups = @('G1', 'G2', 'G3', 'G4', 'G5'),

    [int] $Seconds = 60,

    [string] $Seed = '',

    [int] $WorkingSetCeilingMiB = 1024,

    [int] $PeakSampleMilliseconds = 500,

    [string] $Label = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
Set-Location $root

$logsDir = Join-Path $root 'target/r16-logs'
$receiptsDir = Join-Path $root 'target/r16-logs/receipts'
$failDir = Join-Path $root 'target/r16-fail'
$corpusRoot = Join-Path $root 'target/r16-corpus'
foreach ($dir in @($logsDir, $receiptsDir, $failDir, $corpusRoot)) {
    if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
}

# --- environment -----------------------------------------------------------------
# The portable toolchain and the project-local TEMP/TMP, per AGENTS.md section 6.
$envScript = Join-Path (Split-Path -Parent $root) '_net/env.ps1'
if (Test-Path $envScript) {
    . $envScript
} else {
    Write-Warning "portable toolchain script not found at $envScript"
}
$rustTmp = Join-Path $root 'target/rust-tmp'
if (-not (Test-Path $rustTmp)) { New-Item -ItemType Directory -Force -Path $rustTmp | Out-Null }
$env:TEMP = $rustTmp
$env:TMP = $rustTmp

if ($Mode -eq 'formal') {
    $secondsPerGroup = 20 * 60
    $formal = $true
} elseif ($Mode -eq 'smoke') {
    $secondsPerGroup = 30
    $formal = $false
} else {
    $secondsPerGroup = $Seconds
    $formal = $false
}

$stamp = (Get-Date -AsUTC -Format 'yyyyMMddTHHmmssZ')
if ([string]::IsNullOrWhiteSpace($Label)) { $Label = "$Mode-$stamp" }

# --- preflight -------------------------------------------------------------------
$drive = Get-PSDrive -Name ($root.Substring(0, 1))
$freeBytes = $drive.Free
Write-Output ("[r16] mode={0} groups={1} seconds_per_group={2} free_disk_bytes={3}" -f `
        $Mode, ($Groups -join ','), $secondsPerGroup, $freeBytes)
if ($freeBytes -lt 2GB) {
    Write-Warning "[r16] less than 2 GiB free; a formal round writes a capped corpus per group"
}

Write-Output '[r16] building the R16 test targets once, so the run itself does no rebuild'
$buildLog = Join-Path $logsDir "build-$Label.txt"
$buildTargets = @()
if ($Groups -contains 'G1') { $buildTargets += @('-p', 'wsnet-protocol', '--test', 'r16_fuzz') }
if (($Groups -contains 'G2') -or ($Groups -contains 'G3') -or ($Groups -contains 'G4')) {
    $buildTargets += @('-p', 'wsnet-transport', '--test', 'r16_fuzz')
}
if ($Groups -contains 'G5') { $buildTargets += @('-p', 'wsnet-hub', '--test', 'r16_vertical') }
& cargo test --offline @buildTargets --no-run --message-format=json-render-diagnostics *> $buildLog
$buildExit = $LASTEXITCODE
Write-Output "[r16] cargo build exit=$buildExit log=$buildLog"
if ($buildExit -ne 0) {
    Get-Content $buildLog -Tail 40
    throw "the R16 test targets did not build (exit $buildExit)"
}

# The exact binary for each (package, test target) pair.
#
# Both `wsnet-protocol` and `wsnet-transport` build a binary literally called
# `r16_fuzz`, so picking "the newest r16_fuzz-*.exe" silently runs the wrong
# binary and reports a green group that executed zero tests. The build's own JSON
# is the only trustworthy mapping, and the runner then *verifies* the observed
# binary really ran the intended test (`1 passed` for the filtered group).
$artifactMap = @{}
foreach ($line in Get-Content $buildLog) {
    if (-not $line.StartsWith('{')) { continue }
    try { $record = $line | ConvertFrom-Json } catch { continue }
    if ($record.reason -ne 'compiler-artifact') { continue }
    if (-not $record.executable) { continue }
    $targetName = $record.target.name
    # `package_id` looks like `path+file:///.../crates/wsnet-transport#0.1.0`, so
    # the package name is the last path segment before the `#`.
    $packageName = ($record.package_id -split '#')[0]
    $packageName = ($packageName -split '[\\/]')[-1]
    $artifactMap["$packageName/$targetName"] = $record.executable
}
Write-Output ("[r16] built test binaries: {0}" -f (($artifactMap.Keys | Sort-Object) -join ', '))

# --- group table ------------------------------------------------------------------
# `entry` is the libtest filter and `pkg`/`test` identify the binary, so the runner
# drives the production entry points through the ordinary cargo test interface.
$table = @(
    [pscustomobject]@{ Id = 'G1'; Pkg = 'wsnet-protocol'; Test = 'r16_fuzz'; Filter = 'r16_g1_protocol_decode'; Entry = 'Record::decode_prefix, Canonical::from_bytes_bounded' }
    [pscustomobject]@{ Id = 'G2'; Pkg = 'wsnet-transport'; Test = 'r16_fuzz'; Filter = 'r16_g2_post_framing'; Entry = 'post::decode' }
    [pscustomobject]@{ Id = 'G3'; Pkg = 'wsnet-transport'; Test = 'r16_fuzz'; Filter = 'r16_g3_sse_stream'; Entry = 'SseDecoder::feed/finish' }
    [pscustomobject]@{ Id = 'G4'; Pkg = 'wsnet-transport'; Test = 'r16_fuzz'; Filter = 'r16_g4_ws_profile'; Entry = 'ws::decode_ref, profile::json::decode, TemplateProfile::decode' }
    [pscustomobject]@{ Id = 'G5'; Pkg = 'wsnet-hub'; Test = 'r16_vertical'; Filter = 'r16_g5_authenticated_vertical'; Entry = 'bound POST /m -> feed_records -> on_open -> authorize_open -> real dial' }
)

$receipts = New-Object System.Collections.Generic.List[object]

foreach ($group in $table) {
    if ($Groups -notcontains $group.Id) { continue }

    $defaultSeed = $null
    if ([string]::IsNullOrWhiteSpace($Seed)) {
        # Same derivation as the harness's `default_seed`, so a run is
        # reproducible from the group name alone.
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($group.Id)
        $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
        $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
        $defaultSeed = [Convert]::ToUInt64($hex.Substring(0, 16), 16)
    } else {
        $defaultSeed = [Convert]::ToUInt64($Seed)
    }

    $log = Join-Path $logsDir ("{0}-{1}-{2}.log" -f $group.Id, $Mode, $Label)
    $env:R16_SEED = $defaultSeed.ToString()
    $env:R16_SECONDS = $secondsPerGroup.ToString()
    $env:R16_QUIET = '1'
    $env:R16_MAX_INPUT = if ($group.Id -eq 'G1') { '98368' } else { '0' }
    $env:R16_CORPUS_DIR = Join-Path $corpusRoot ("{0}-targeted" -f $group.Id)
    $env:R16_FAIL_DIR = $failDir
    $env:R16_LOGS_DIR = $logsDir

    Write-Output ("[r16] {0} starting: entry={1} seed={2} seconds={3}" -f `
            $group.Id, $group.Entry, $defaultSeed, $secondsPerGroup)

    # The test process is started directly rather than through `cargo test`, so the
    # runner can sample the *observed* process's working set and can tell a natural
    # exit from a kill.
    $exePath = $artifactMap["$($group.Pkg)/$($group.Test)"]
    if (-not $exePath -or -not (Test-Path $exePath)) {
        throw "no built test binary for $($group.Id) ($($group.Pkg)/$($group.Test))"
    }

    $arguments = @('--test-threads=1', '--nocapture', $group.Filter)
    $process = Start-Process -FilePath $exePath -ArgumentList $arguments `
        -RedirectStandardOutput $log -RedirectStandardError "$log.stderr" -PassThru -NoNewWindow

    $pid0 = $process.Id
    $samples = 0
    $peakBytes = 0L
    $killedBy = $null
    $killReason = $null
    $wallStart = Get-Date
    # A formal group is 20 minutes of *run*; the runner allows a bounded margin for
    # the group's own bounded failure minimisation, and reports the real wall time.
    $wallLimitSeconds = if ($formal) { $secondsPerGroup + 180 } else { $secondsPerGroup + 60 }

    while (-not $process.HasExited) {
        Start-Sleep -Milliseconds $PeakSampleMilliseconds
        $samples++
        try {
            $process.Refresh()
            $workingSet = $process.PeakWorkingSet64
            if ($workingSet -gt $peakBytes) { $peakBytes = $workingSet }
        } catch {
            $workingSet = 0
        }
        if ($peakBytes -gt ($WorkingSetCeilingMiB * 1MB)) {
            $killedBy = 'runner'
            $killReason = 'working_set_ceiling'
            break
        }
        if (((Get-Date) - $wallStart).TotalSeconds -gt $wallLimitSeconds) {
            $killedBy = 'runner'
            $killReason = 'wall_limit'
            break
        }
    }

    if ($killedBy) {
        try { $process.Kill($true) } catch { }
        Start-Sleep -Milliseconds 500
    }
    $process.WaitForExit()
    $wallSeconds = ((Get-Date) - $wallStart).TotalSeconds

    # Reading the exit code of a killed process is meaningless, so it is recorded
    # as terminated instead of being folded into pass/fail.
    $exitCode = $null
    if (-not $killedBy) {
        $exitCode = $process.ExitCode
    }

    $summaryLine = $null
    if (Test-Path $log) {
        $summaryLine = (Select-String -Path $log -Pattern 'R16_SUMMARY ' |
                Select-Object -Last 1).Line
    }
    $testResultLine = $null
    if (Test-Path $log) {
        $testResultLine = (Select-String -Path $log -Pattern 'test result:' |
                Select-Object -Last 1).Line
    }

    # A group must have really executed its own test: "0 tests matched the filter"
    # is a green-looking outcome that measured nothing, so it is refused here.
    if ($exitCode -eq 0 -and $testResultLine -notmatch '1 passed') {
        $classification = 'no_test_executed'
    } elseif ($killedBy -eq 'runner') {
        $classification = 'terminated'
    } elseif ($exitCode -eq 86) {
        $classification = 'monitored_kill'
    } elseif ($exitCode -eq 0) {
        $classification = 'natural_ok'
    } elseif ($null -ne $exitCode) {
        $classification = 'natural_failure'
    } else {
        $classification = 'unknown'
    }

    $receipt = [pscustomobject]@{
        group             = $group.Id
        mode              = $Mode
        formal            = $formal
        entry             = $group.Entry
        package           = $group.Pkg
        test_target       = $group.Test
        filter            = $group.Filter
        binary            = $exePath
        seed              = $defaultSeed
        seconds_budget    = $secondsPerGroup
        wall_seconds      = [Math]::Round($wallSeconds, 3)
        peak_working_set_bytes = $peakBytes
        peak_sample_count = $samples
        peak_sample_ms    = $PeakSampleMilliseconds
        observed_pid      = $pid0
        process_exit_code = $exitCode
        killed_by         = $killedBy
        kill_reason       = $killReason
        classification    = $classification
        summary_line      = $summaryLine
        test_result_line  = $testResultLine
        log               = $log
        stderr_log        = "$log.stderr"
    }
    $receipts.Add($receipt)

    $receiptPath = Join-Path $receiptsDir ("{0}-{1}.json" -f $group.Id, $Label)
    $receipt | ConvertTo-Json -Depth 5 | Set-Content -Path $receiptPath -Encoding utf8

    Write-Output ("[r16] {0} done: classification={1} exit={2} wall_seconds={3} peak_bytes={4} samples={5}" -f `
            $group.Id, $classification, $exitCode, [Math]::Round($wallSeconds, 1), $peakBytes, $samples)
    if ($summaryLine) { Write-Output ("[r16] {0} {1}" -f $group.Id, $summaryLine) }
}

$roundPath = Join-Path $receiptsDir ("round-{0}.json" -f $Label)
$round = [pscustomobject]@{
    label              = $Label
    mode               = $Mode
    formal             = $formal
    groups             = $Groups
    seconds_per_group  = $secondsPerGroup
    total_budget_secs  = $secondsPerGroup * $Groups.Count
    formal_round_secs  = 100 * 60
    finished_utc       = (Get-Date -AsUTC -Format 'yyyy-MM-ddTHH:mm:ssZ')
    peak_definition    = 'max of Windows PeakWorkingSet64 sampled every 500 ms on the observed test process; a process working-set peak, not Linux kernel RSS, not per-case, not a bounded-memory proof'
    not_claimed        = @(
        'not coverage-guided',
        'not ASAN/sanitizer/libFuzzer',
        'no instrumented coverage',
        'terminated/killed is neither a natural failure nor a pass'
    )
    receipts           = $receipts
}
$round | ConvertTo-Json -Depth 6 | Set-Content -Path $roundPath -Encoding utf8

Write-Output "[r16] round receipt: $roundPath"
$failed = @($receipts | Where-Object { $_.classification -ne 'natural_ok' })
if ($failed.Count -gt 0) {
    Write-Output ("[r16] groups needing attention: {0}" -f (($failed | ForEach-Object { "$($_.group)=$($_.classification)" }) -join ', '))
}
