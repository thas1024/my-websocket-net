[CmdletBinding()]
param(
    [string]$ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
)
$ErrorActionPreference = 'Stop'
$hostName = 'root@192.168.100.71'
$port = 22
$remoteRoot = '/root/wsnet-r14-isolated-20261015'
$ownerMarker = 'owner=R14-task29-codex-oneapi-gpt-6-luna'
$ssh = (Get-Command ssh.exe -ErrorAction Stop).Source
$scp = (Get-Command scp.exe -ErrorAction Stop).Source
$tar = (Get-Command tar.exe -ErrorAction Stop).Source
$root = (Resolve-Path $ProjectRoot).Path
$allowed = @('Cargo.toml','Cargo.lock','crates','bins','tools/r14','docs/USAGE.md')
foreach ($item in $allowed) {
    if (-not (Test-Path (Join-Path $root $item))) { throw "Required approved build input is absent: $item" }
}
$stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
$stage = Join-Path $root "target/r14-acquire/source-package-$stamp"
New-Item -ItemType Directory -Path $stage | Out-Null
$archive = Join-Path $stage 'current-dirty-source.tar.gz'
$manifest = Join-Path $stage 'source-manifest.sha256'
$fileList = Join-Path $stage 'source-files.list'
$files = foreach ($item in $allowed) {
    $path = Join-Path $root $item
    if ((Get-Item $path).PSIsContainer) {
        Get-ChildItem -LiteralPath $path -File -Recurse | Where-Object {
            $_.FullName -notmatch '[\\/]target[\\/]|[\\/]\.git[\\/]|[\\/]\.dsh[\\/]'
        }
    } else { Get-Item -LiteralPath $path }
}
$files = @($files | Sort-Object FullName -Unique)
if ($files.Count -eq 0) { throw 'No source inputs selected.' }
$lines = foreach ($file in $files) {
    $relative = [IO.Path]::GetRelativePath($root, $file.FullName).Replace('\','/')
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $relative"
}
[IO.File]::WriteAllText($manifest, (($lines -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
$relativePaths = foreach ($file in $files) { [IO.Path]::GetRelativePath($root, $file.FullName).Replace('\','/') }
[IO.File]::WriteAllText($fileList, (($relativePaths -join "`n") + "`n"), [Text.UTF8Encoding]::new($false))
& $tar -czf $archive -C $root -T $fileList
if ($LASTEXITCODE -ne 0) { throw "tar failed natively: $LASTEXITCODE" }
$archiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
$archiveBytes = (Get-Item -LiteralPath $archive).Length
$remoteCheck = "set -eu; test -d '$remoteRoot' -a ! -L '$remoteRoot'; test `"`$(head -n1 '$remoteRoot/.r14-owner-marker')`" = '$ownerMarker'; test `"`$(stat -c %a '$remoteRoot')`" = 700; test -d '$remoteRoot/source' -a ! -L '$remoteRoot/source'; test -z `"`$(ls -A '$remoteRoot/source')`"; test ! -e '$remoteRoot/tools/source-bundle-$stamp.tar.gz'; test ! -e '$remoteRoot/tools/source-manifest-$stamp.sha256'"
& $ssh -p $port -o BatchMode=yes -o StrictHostKeyChecking=yes $hostName $remoteCheck
if ($LASTEXITCODE -ne 0) { throw "Strict-host-key remote ownership/empty-source preflight failed: $LASTEXITCODE" }
& $scp -P $port -o BatchMode=yes -o StrictHostKeyChecking=yes $archive "${hostName}:$remoteRoot/tools/source-bundle-$stamp.tar.gz"
if ($LASTEXITCODE -ne 0) { throw "Strict-host-key source archive SCP failed: $LASTEXITCODE" }
& $scp -P $port -o BatchMode=yes -o StrictHostKeyChecking=yes $manifest "${hostName}:$remoteRoot/tools/source-manifest-$stamp.sha256"
if ($LASTEXITCODE -ne 0) { throw "Strict-host-key source manifest SCP failed: $LASTEXITCODE" }
$remoteInstall = @"
set -eu
R='$remoteRoot'
A=`$R/tools/source-bundle-$stamp.tar.gz
M=`$R/tools/source-manifest-$stamp.sha256
S=`$R/source
printf '%s  %s\n' '$archiveHash' "`$A" | sha256sum -c -
test -z "`$(ls -A "`$S")"
tar -tzf "`$A" | awk 'BEGIN {ok=1} /^\// || /(^|\/)\.\.($|\/)/ {ok=0} END {exit !ok}'
tar -xzf "`$A" -C "`$S"
cp -- "`$M" "`$S/source-manifest.sha256"
(cd "`$S" && sha256sum -c source-manifest.sha256)
find "`$S" -type f -print0 | xargs -0 sha256sum > "`$R/evidence/source-tree-$stamp.sha256"
printf 'R14_SOURCE_SYNC_OK stamp=%s archive_sha256=%s archive_bytes=%s manifest_count=%s\n' '$stamp' '$archiveHash' '$archiveBytes' "`$(wc -l < "`$M")"
"@
& $ssh -p $port -o BatchMode=yes -o StrictHostKeyChecking=yes $hostName $remoteInstall
if ($LASTEXITCODE -ne 0) { throw "Remote source extraction/hash check failed natively: $LASTEXITCODE" }
Write-Output "PACK_SYNC_OK UTC=$stamp archive=$archive archive_bytes=$archiveBytes archive_sha256=$archiveHash manifest=$manifest file_count=$($files.Count)"
