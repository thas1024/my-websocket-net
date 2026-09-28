# Live UDP acceptance against the release binaries.
#
# Everything runs inside this one script on purpose: a listener started in a
# separate tool call dies with that call's shell. The script starts the Hub, the
# node, and a UDP echo target, drives a real SOCKS5 UDP ASSOCIATE from a UDP
# socket, and asserts the payload comes back rewritten with the echo's own address.

$ErrorActionPreference = "Stop"
$root = "C:\Users\Administrator\Desktop\workspace\my-websocket-net"
$scratch = "C:\Users\Administrator\Desktop\workspace\tmp\liveudp"
if (Test-Path $scratch) { Remove-Item -Recurse -Force $scratch }
New-Item -ItemType Directory -Path $scratch | Out-Null

$psk = "9e" * 32
$keyPath = Join-Path $scratch "shared.key"
Set-Content -Path $keyPath -Value $psk -NoNewline -Encoding ascii
$keyToml = $keyPath.Replace("\", "/")

$hubPort = 18452
$socksPort = 18082

$hubToml = @"
[server]
hub_id = "hub-a"
listen = "127.0.0.1:$hubPort"

[[nodes]]
id = "client-a"
key_id = "a-1"
secret_file = "$keyToml"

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

# --- UDP echo target, in-process -------------------------------------------
# The job binds its own port and reports it through a file: binding the port in the
# parent first would leave the job unable to bind it at all.
$portFile = Join-Path $scratch "echo.port"
$echoJob = Start-Job -ArgumentList $portFile -ScriptBlock {
    param($portFile)
    $s = New-Object System.Net.Sockets.UdpClient 0
    $port = ([System.Net.IPEndPoint]$s.Client.LocalEndPoint).Port
    Set-Content -Path $portFile -Value $port -Encoding ascii
    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Loopback, 0)
    while ($true) {
        $data = $s.Receive([ref]$remote)
        [void]$s.Send($data, $data.Length, $remote)
    }
}
$echoPort = 0
$deadline = (Get-Date).AddSeconds(15)
while ((Get-Date) -lt $deadline) {
    if (Test-Path $portFile) {
        $echoPort = [int](Get-Content $portFile -Raw).Trim()
        if ($echoPort -gt 0) { break }
    }
    Start-Sleep -Milliseconds 100
}
if ($echoPort -le 0) { throw "the echo target never reported its port" }
Write-Host "udp echo target on 127.0.0.1:$echoPort"

$hub = Start-Process -FilePath (Join-Path $root "target\release\wsnetd.exe") -ArgumentList "serve", "--config", $hubPath -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $scratch "hub.err")
Start-Sleep -Milliseconds 800
$node = Start-Process -FilePath (Join-Path $root "target\release\wsnet.exe") -ArgumentList "run", "--config", $nodePath -PassThru -WindowStyle Hidden -RedirectStandardError (Join-Path $scratch "node.err")

$result = "FAIL"
try {
    # Wait for the node's SOCKS5 listener. The node only starts it after its Hub
    # session reached Ready, so a listening socket is the readiness signal.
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

    # --- SOCKS5 UDP ASSOCIATE -------------------------------------------------
    $tcp = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $socksPort)
    $stream = $tcp.GetStream()
    $stream.Write([byte[]]@(5,1,0), 0, 3)
    $method = New-Object byte[] 2
    $null = $stream.Read($method, 0, 2)
    if ($method[1] -ne 0) { throw "no-auth was not selected" }

    # RFC 1928 requires all zeros here when the client does not yet know its port,
    # which is exactly the case this asserts.
    $request = [byte[]]@(5,3,0,1, 0,0,0,0, 0,0)
    $stream.Write($request, 0, $request.Length)
    $reply = New-Object byte[] 10
    $read = 0
    while ($read -lt 10) { $read += $stream.Read($reply, $read, 10 - $read) }
    if ($reply[1] -ne 0) { throw "UDP ASSOCIATE was refused with code $($reply[1])" }
    $bindIp = "$($reply[4]).$($reply[5]).$($reply[6]).$($reply[7])"
    # Arithmetic, not `-shl`: PowerShell keeps the `byte` type through a shift and
    # silently wraps a value above 0x7f to zero.
    $bindPort = ([int]$reply[8] * 256) + $reply[9]
    Write-Host "association bound to ${bindIp}:${bindPort}"

    # --- one datagram through the tunnel -------------------------------------
    $client = New-Object System.Net.Sockets.UdpClient 0
    $client.Client.ReceiveTimeout = 20000
    $payload = [System.Text.Encoding]::ASCII.GetBytes("live udp")
    $header = [byte[]]@(0,0,0,1, 127,0,0,1, [byte]([math]::Floor($echoPort / 256)), [byte]($echoPort % 256))
    $datagram = $header + $payload
    $bind = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Parse($bindIp), $bindPort)
    [void]$client.Send($datagram, $datagram.Length, $bind)

    $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
    $answer = $client.Receive([ref]$remote)
    $answerText = [System.Text.Encoding]::ASCII.GetString($answer[10..($answer.Length - 1)])
    $answerPort = ([int]$answer[8] * 256) + $answer[9]
    if ($answerText -ne "live udp") { throw "the answer payload was '$answerText'" }
    if ($answerPort -ne $echoPort) { throw "the answer named port $answerPort, expected $echoPort" }
    Write-Host "echoed '$answerText' from port $answerPort"
    $result = "PASS"
} catch {
    Write-Host "live test failed: $_"
    Get-Content (Join-Path $scratch "node.err") -ErrorAction SilentlyContinue | Select-Object -Last 15
} finally {
    foreach ($p in @($node, $hub)) { if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } }
    Stop-Job $echoJob -ErrorAction SilentlyContinue | Out-Null
    Remove-Job $echoJob -Force -ErrorAction SilentlyContinue | Out-Null
}
Write-Host "LIVE UDP RESULT: $result"
