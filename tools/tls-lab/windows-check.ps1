param([string]$Label = 'windows-final')
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
Set-Location $projectRoot
. ../_net/env.ps1
$labRoot = (Join-Path $projectRoot 'tmp/tls-lab-20261109').Replace('\','/')
$toolRoot = (Resolve-Path ../.tools/mingw64).Path.Replace('\','/')
$env:TEMP = Join-Path $projectRoot 'tmp'
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
$env:CARGO_BUILD_JOBS = '2'
$env:CARGO_INCREMENTAL = '0'
$env:CARGO_TARGET_DIR = "$labRoot/target-windows-188"
$env:PATH = "$labRoot/build-deps/cmake/data/bin;$env:PATH"
$env:LIBCLANG_PATH = "$labRoot/build-deps/clang/native"
$env:BINDGEN_EXTRA_CLANG_ARGS = "--target=x86_64-w64-windows-gnu -I$toolRoot/lib/gcc/x86_64-w64-mingw32/16.2.0/include -I$toolRoot/x86_64-w64-mingw32/include"
$env:CMAKE_GENERATOR = 'Ninja'
foreach ($step in @('build', 'clippy')) {
    $logPath = "$labRoot/$Label-$step.log"
    if ($step -eq 'build') {
        cargo +1.88.0 build --locked --offline --manifest-path tools/tls-lab/Cargo.toml -j 2 *> $logPath
    } else {
        cargo +1.88.0 clippy --locked --offline --manifest-path tools/tls-lab/Cargo.toml --all-targets -j 2 -- -D warnings *> $logPath
    }
    $taskExit = $LASTEXITCODE
    Set-Content "$labRoot/$Label-$step.exit" $taskExit
    Write-Output "$step native exit=$taskExit"
    if ($taskExit -ne 0) { exit $taskExit }
}
