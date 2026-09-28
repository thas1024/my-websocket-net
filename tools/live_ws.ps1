# Live acceptance for the plain-WebSocket carrier (no TLS).
#
# `carrier = "ws"` with an `http://` base URL makes the node upgrade `ws://host/w`
# and carry every record on that one socket -- no TLS in the path, which is why this
# is the simplest carrier to stand up behind a plain reverse proxy.
#
# The point is not only that traffic flows but that it flowed over `/w`: the node logs
# one `carrier bound` line per carrier it installed, so this script asserts a `ws`
# binding and the absence of `post`/`sse`. A silent fallback to POST+SSE would fail
# that check.
#
# Everything runs in this one script on purpose: a listener started in a separate tool
# call dies with that call's shell.

$ErrorActionPreference = "Stop"
$root = "C:\Users\Administrator\Desktop\workspace\my-websocket-net"
$scratch = "C:\Users\Administrator\Desktop\workspace\tmp\livews"
if (Test-Path $scratch) { Remove-Item -Recurse -Force $scratch }
New-Item -ItemType Directory -Path $scratch | Out-Null

$keyPath = Join-Path $scratch "shared.key"
Set-Content -Path $keyPath -Value ("5a" * 32) -NoNewline -Encoding ascii
$keyToml = $keyPath.Replace("\", "/")

$hubPort = 18462
$socksPort = 18092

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

$nodeToml = @"
[client]
node_id = "client-a"
socks_listen = "127.0.0.1:$socksPort"
udp_enabled = true
# The carrier under test: plain WebSocket, no TLS.
carrier = "ws"

[[servers]]
hub_id = "hub-a"
url = "http://127.0.0.1:$hubPort"
key_id = "a-1"
secret_file = "$keyToml"
priority = 1

[router]
final = "server"
"@
$nodePath = Join-Path $scratch "node.toml"
Set-Content -Path $nodePath -Value $nodeToml -Encoding ascii

# --- a TCP echo target and a UDP echo target, each in its own job ------------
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
        $read = $stream.Read($buffer, 0, 4096)
        if ($read -gt 0) { $stream.Write($buffer, 0, $read); $stream.Flush() }
        $client.Close()
    }
}

$udpPortFile = Join-Path $scratch "udp.port"
$udpJob = Start-Job -ArgumentList $udpPortFile -ScriptBlock {
    param($f)
    $socket = New-Object System.Net.Sockets.UdpClient 0
    Set-Content -Path $f -Value ([System.Net.IPEndPoint]$socket.Client.LocalEndPoint).Port -Encoding ascii
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback, 0)
    while ($true) {
        $data = $socket.Receive([ref]$remote)
        [void]$socket.Send($data, $data.Length, $remote)
    }
}

$tcpPort = 0
$udpPort = 0
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $deadline -and ($tcpPort -le 0 -or $udpPort -le 0)) {
    if ($tcpPort -le 0 -and (Test-Path $tcpPortFile)) { $tcpPort = [int](Get-Content $tcpPortFile -Raw).Trim() }
    if ($udpPort -le 0 -and (Test-Path $udpPortFile)) { $udpPort = [int](Get-Content $udpPortFile -Raw).Trim() }
    Start-Sleep -Milliseconds 100
}
if ($tcpPort -le 0 -or $udpPort -le 0) { throw "the echo targets never reported their ports" }
Write-Host "tcp echo on 127.0.0.1:$tcpPort, udp echo on 127.0.0.1:$udpPort"

# --- the Hub and the node ---------------------------------------------------
# Both run as jobs rather than as `Start-Process` children: a job captures the
# process's own stdout/stderr, which is what lets this script assert *which* carrier
# the node bound. `Start-Process -RedirectStandardError` turned out not to capture
# anything from these binaries here, and an assertion that silently reads an empty
# file is worse than no assertion.
$hubExe = Join-Path $root "target\release\wsnetd.exe"
$nodeExe = Join-Path $root "target\release\wsnet.exe"
$hubJob = Start-Job -ArgumentList $hubExe, $hubPath -ScriptBlock {
    param($exe, $cfg)
    & $exe serve --config $cfg 2>&1
}
Start-Sleep -Milliseconds 1200
$nodeJob = Start-Job -ArgumentList $nodeExe, $nodePath -ScriptBlock {
    param($exe, $cfg)
    $env:RUST_LOG = "wsnet_node=debug"
    & $exe run --config $cfg 2>&1
}

$checks = [ordered]@{}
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

    # --- SOCKS5 CONNECT over the WebSocket carrier ---------------------------
    $tcp = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $socksPort)
    $stream = $tcp.GetStream()
    $stream.Write([byte[]]@(5,1,0), 0, 3)
    $method = New-Object byte[] 2
    $null = $stream.Read($method, 0, 2)
    if ($method[1] -ne 0) { throw "no-auth was not selected" }
    $connect = [byte[]]@(5,1,0,1, 127,0,0,1, [byte]([math]::Floor($tcpPort / 256)), [byte]($tcpPort % 256))
    $stream.Write($connect, 0, $connect.Length)
    $reply = New-Object byte[] 10
    $read = 0
    while ($read -lt 10) { $read += $stream.Read($reply, $read, 10 - $read) }
    if ($reply[1] -ne 0) { throw "CONNECT was refused with code $($reply[1])" }
    $payload = [System.Text.Encoding]::ASCII.GetBytes("over raw websocket")
    $stream.Write($payload, 0, $payload.Length)
    $stream.Flush()
    $echoed = New-Object byte[] $payload.Length
    $read = 0
    while ($read -lt $payload.Length) { $read += $stream.Read($echoed, $read, $payload.Length - $read) }
    $text = [System.Text.Encoding]::ASCII.GetString($echoed)
    if ($text -ne "over raw websocket") { throw "tcp echo returned '$text'" }
    Write-Host "SOCKS5 CONNECT echoed '$text'"
    $checks["tcp over ws"] = "PASS"

    # --- SOCKS5 UDP ASSOCIATE over the same WebSocket carrier ----------------
    $udpControl = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $socksPort)
    $ctrl = $udpControl.GetStream()
    $ctrl.Write([byte[]]@(5,1,0), 0, 3)
    $null = $ctrl.Read($method, 0, 2)
    # RFC 1928: all zeros when the client does not yet know its sending port.
    $associate = [byte[]]@(5,3,0,1, 0,0,0,0, 0,0)
    $ctrl.Write($associate, 0, $associate.Length)
    $read = 0
    while ($read -lt 10) { $read += $ctrl.Read($reply, $read, 10 - $read) }
    if ($reply[1] -ne 0) { throw "UDP ASSOCIATE was refused with code $($reply[1])" }
    $bindIp = "$($reply[4]).$($reply[5]).$($reply[6]).$($reply[7])"
    # Arithmetic, not `-shl`: PowerShell keeps the byte type through a shift and
    # wraps a value above 0x7f to zero.
    $bindPort = ([int]$reply[8] * 256) + $reply[9]
    Write-Host "udp association bound to ${bindIp}:${bindPort}"

    $client = New-Object System.Net.Sockets.UdpClient 0
    $client.Client.ReceiveTimeout = 20000
    $udpPayload = [System.Text.Encoding]::ASCII.GetBytes("datagram over ws")
    $header = [byte[]]@(0,0,0,1, 127,0,0,1, [byte]([math]::Floor($udpPort / 256)), [byte]($udpPort % 256))
    $datagram = $header + $udpPayload
    $bind = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($bindIp), $bindPort)
    [void]$client.Send($datagram, $datagram.Length, $bind)
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $answer = $client.Receive([ref]$remote)
    $answerText = [System.Text.Encoding]::ASCII.GetString($answer[10..($answer.Length - 1)])
    $answerPort = ([int]$answer[8] * 256) + $answer[9]
    if ($answerText -ne "datagram over ws") { throw "udp echo returned '$answerText'" }
    if ($answerPort -ne $udpPort) { throw "udp answer named port $answerPort, expected $udpPort" }
    Write-Host "SOCKS5 UDP echoed '$answerText' from port $answerPort"
    $checks["udp datagram over ws"] = "PASS"

    # --- the carrier actually used ------------------------------------------
    # Read from the job's captured output, retrying because the node writes its
    # bindings as it starts the session.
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
    (Receive-Job $nodeJob -Keep) | Select-Object -Last 20
} finally {
    foreach ($j in @($nodeJob, $hubJob)) {
        Stop-Job $j -ErrorAction SilentlyContinue | Out-Null
        Remove-Job $j -Force -ErrorAction SilentlyContinue | Out-Null
    }
    foreach ($j in @($tcpJob, $udpJob)) {
        Stop-Job $j -ErrorAction SilentlyContinue | Out-Null
        Remove-Job $j -Force -ErrorAction SilentlyContinue | Out-Null
    }
}

Write-Host "--- checks ---"
foreach ($k in $checks.Keys) { Write-Host ("  {0,-32} {1}" -f $k, $checks[$k]) }
$failed = @($checks.Keys | Where-Object { $checks[$_] -ne "PASS" }).Count
if ($checks.Count -eq 3 -and $failed -eq 0) {
    Write-Host "LIVE WS RESULT: PASS"
} else {
    Write-Host "LIVE WS RESULT: FAIL"
}
