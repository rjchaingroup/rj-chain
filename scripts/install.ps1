# RJ Chain – one-line install of an observer node on Windows (rj-testnet-3).
#
#   irm @BASE@/install.ps1 | iex
#
# Options via environment variables (set them before the command, in the same PowerShell window):
#   $env:RJ_PORT = "8600"                         other local port (default: first free from 8545)
#   $env:RJ_PUBLIC = "https://node.example.org"   this PC is reachable under that URL (reverse proxy/tunnel)
#   $env:RJ_UNINSTALL = "1"                       stop and remove the node (chain data is kept)
#
# What it does: downloads rj-chain.exe + rj-cli.exe, checks their SHA-256, downloads the testnet genesis
# and checks its hash, creates a node data folder and starts the node hidden in the background after
# every sign-in (scheduled task, no admin rights needed). The node is light on purpose: below-normal
# priority, 2 worker threads, ~10 MB of RAM.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Version     = "0.0.0"
$Network     = "rj-testnet-3"
$GenesisHash = "@GENESIS_HASH@"
$ShaWin64    = "@SHA_WIN64@"
$Base        = if ($env:RJ_BASE) { $env:RJ_BASE.TrimEnd('/') } else { "@BASE@" }

$Root     = Join-Path $env:LOCALAPPDATA "RJChain"
$BinDir   = Join-Path $Root "bin"
$Data     = Join-Path $Root $Network
$Runner   = Join-Path $Root "run-node.ps1"
$TaskName = "RJ Chain Node"
$Startup  = Join-Path ([Environment]::GetFolderPath('Startup')) "RJ Chain Node.lnk"

function Say($m)  { Write-Host "> $m" -ForegroundColor Cyan }
function Ok($m)   { Write-Host "OK $m" -ForegroundColor Green }
function Fail($m) { Write-Host "ERROR $m" -ForegroundColor Red; throw $m }

function Stop-Node {
    try { Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
    Get-Process -Name rj-chain -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path.StartsWith($BinDir, 'OrdinalIgnoreCase') } | Stop-Process -Force -ErrorAction SilentlyContinue
    # the hidden runner loop (powershell) that restarts the node
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -and $_.CommandLine.Contains($Runner) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
}

# ── uninstall ──
if ($env:RJ_UNINSTALL -eq "1") {
    Stop-Node
    try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
    Remove-Item -Force -ErrorAction SilentlyContinue $Startup, $Runner
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $BinDir
    Ok "RJ Chain node removed. The chain data is kept in $Data (delete it yourself if you want)."
    return
}

# ── platform ──
$arch = $env:PROCESSOR_ARCHITECTURE
if ($arch -ne "AMD64" -and $arch -ne "ARM64") { Fail "Unsupported CPU $arch (64-bit Windows needed)." }
# ARM64 Windows runs the x64 build through its built-in emulation

# ── binaries ──
$pkg = "rj-chain-$Version-x86_64-windows.zip"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("rjchain-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    Say "Downloading RJ Chain $Version for Windows ..."
    Invoke-WebRequest -UseBasicParsing -Uri "$Base/$pkg" -OutFile (Join-Path $tmp $pkg)
    $sha = (Get-FileHash -Algorithm SHA256 (Join-Path $tmp $pkg)).Hash.ToLower()
    if ($sha -ne $ShaWin64) { Fail "Checksum mismatch for $pkg - not installing." }
    Expand-Archive -Force -Path (Join-Path $tmp $pkg) -DestinationPath (Join-Path $tmp "x")
    Stop-Node
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    Copy-Item -Force (Join-Path $tmp "x\rj-chain.exe"), (Join-Path $tmp "x\rj-cli.exe") $BinDir
    Ok "Installed rj-chain.exe and rj-cli.exe to $BinDir (checksum verified)"

    # ── node data (first run only) ──
    if (-not (Test-Path (Join-Path $Data "genesis.json"))) {
        $g = Join-Path $tmp "genesis.json"
        Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Network/genesis.json" -OutFile $g
        & (Join-Path $BinDir "rj-chain.exe") --data $Data join --genesis $g --expect-hash $GenesisHash | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "Genesis check failed - this is not $Network." }
        Ok "Node created for $Network (genesis hash verified)"
    } else {
        Ok "Existing node data kept: $Data"
    }
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmp
}

$peers = @()
try {
    $txt = (Invoke-WebRequest -UseBasicParsing -Uri "$Base/$Network/peers.txt").Content
    $peers = @($txt -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -match '^https?://[A-Za-z0-9.:/_~%-]+$' -and $_.Length -le 200 } | Select-Object -First 16)
} catch {}
if ($peers.Count -eq 0) { $peers = @("https://rjchain.pw") }

# ── local port: given, kept from the last install, or the first free one from 8545 ──
function Test-PortFree([int]$p) {
    try { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $p); $l.Start(); $l.Stop(); return $true } catch { return $false }
}
$portFile = Join-Path $Data "rpc.port"
$port = $env:RJ_PORT
if (-not $port -and (Test-Path $portFile)) { $port = (Get-Content $portFile -Raw).Trim() }
if (-not $port) { $port = 8545; while (-not (Test-PortFree $port)) { $port++; if ($port -gt 8599) { Fail "No free port 8545-8599 - set `$env:RJ_PORT." } } }
Set-Content -Path $portFile -Value $port -Encoding ascii

$publicFile = Join-Path $Data "public.url"
$public = $env:RJ_PUBLIC
if ($public) {
    if ($public -notmatch '^https?://') { Fail "RJ_PUBLIC must start with https:// (or http://)" }
    Set-Content -Path $publicFile -Value $public -Encoding ascii
} elseif (Test-Path $publicFile) { $public = (Get-Content $publicFile -Raw).Trim() }

$nodeArgs = @("--data", "`"$Data`"", "run", "--rpc", "127.0.0.1:$port")
foreach ($p in $peers) { $nodeArgs += @("--peer", $p) }
if ($public) { $nodeArgs += @("--advertise", $public) }
$argLine = ($nodeArgs -join ' ')

# ── hidden runner: starts the node at below-normal priority and restarts it if it stops ──
$exe = Join-Path $BinDir "rj-chain.exe"
$log = Join-Path $Data "node.log"
@"
# RJ Chain node runner (created by install.ps1) - keeps the node running in the background
`$env:TOKIO_WORKER_THREADS = '2'
`$env:RAYON_NUM_THREADS = '1'
`$env:RUST_LOG = 'warn'
while (`$true) {
    `$p = Start-Process -FilePath '$($exe.Replace("'", "''"))' -ArgumentList '$($argLine.Replace("'", "''"))' -WindowStyle Hidden -PassThru ``
        -RedirectStandardOutput '$($log.Replace("'", "''"))' -RedirectStandardError '$($log.Replace("'", "''")).err'
    try { `$p.PriorityClass = 'BelowNormal' } catch {}
    `$p.WaitForExit()
    Start-Sleep -Seconds 10
}
"@ | Set-Content -Path $Runner -Encoding utf8

$psArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$Runner`""
$autostart = "scheduled task '$TaskName'"
try {
    $action   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $psArgs
    $trigger  = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
                  -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew -Priority 7
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
        -Description "RJ Chain observer node ($Network)" -Force | Out-Null
    Remove-Item -Force -ErrorAction SilentlyContinue $Startup
    Start-ScheduledTask -TaskName $TaskName
} catch {
    # no task scheduler rights → start-up folder shortcut instead
    $sh = New-Object -ComObject WScript.Shell
    $lnk = $sh.CreateShortcut($Startup)
    $lnk.TargetPath = "powershell.exe"; $lnk.Arguments = $psArgs; $lnk.WindowStyle = 7
    $lnk.Save()
    Start-Process powershell.exe -ArgumentList $psArgs -WindowStyle Hidden
    $autostart = "start-up folder"
}

# ── check ──
Say "Starting node and syncing ..."
$rpc = "http://127.0.0.1:$port"
$body = '{"jsonrpc":"2.0","id":1,"method":"getChainInfo","params":{}}'
$info = $null
for ($i = 0; $i -lt 30; $i++) {
    try { $info = (Invoke-RestMethod -Method Post -Uri $rpc -ContentType 'application/json' -Body $body -TimeoutSec 2).result } catch {}
    if ($info -and $info.height -gt 0) { break }
    Start-Sleep -Seconds 2
}
if (-not $info) { Fail "Node did not answer on $rpc - see the log: $log" }
Write-Host ""
Ok "RJ Chain node is running"
Write-Host "   Network     $Network   height $($info.height)   final $($info.finalizedHeight)"
if ($info.height -eq 0) { Write-Host "   (still connecting to the network - the height goes up within a minute or two)" }
if ($public) { Write-Host "   Public URL  $public  (other nodes will find this node and fetch blocks from it)" }
Write-Host "   Explorer    $rpc   (open in your browser)"
Write-Host "   Wallet CLI  `$env:RJ_RPC='$rpc'; & '$BinDir\rj-cli.exe' address"
Write-Host "   Logs        $log"
Write-Host "   Autostart   $autostart (hidden, after every sign-in)"
Write-Host "   Update      run the same install command again (keeps your data)"
Write-Host "   Remove      `$env:RJ_UNINSTALL='1'; irm $Base/install.ps1 | iex"
Write-Host "   Testnet coins have no value. Keep node_key.json and wallet files private."
