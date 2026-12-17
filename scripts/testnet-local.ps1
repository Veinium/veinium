<#
.SYNOPSIS
  Local 3-node Veinium (VNM) test network: start 3 nodes on 127.0.0.1, connect them, merge-mine all algos for
  -Minutes, run the load tests, collect the report, stop ONLY the processes this script started (by PID).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\testnet-local.ps1 -Minutes 3
  powershell -ExecutionPolicy Bypass -File scripts\testnet-local.ps1 -Network testnet -Minutes 5 -Fresh
#>
param(
  [ValidateSet('regtest','testnet')] [string]$Network = 'regtest',
  [double]$Minutes = 2,             # merged-mining warm-up before the load tests
  [int]$Nodes = 3,
  [switch]$Fresh,                   # wipe <DataRoot>\local-N first
  [switch]$SkipLoadtest,
  [string]$LoadtestArgs = '-block-phase 45s -skew-phase 45s -tx-phase 40s -rpc-phase 20s -rpc-clients 128',
  [string]$MergesimRates = 'sha256d=20,scrypt=20,kawpow=10',
  [string]$DataRoot = (Join-Path $PSScriptRoot '..\data'),
  [string]$ReportDir = (Join-Path $PSScriptRoot '..\reports'),
  [string]$NodeMemLimit = '400MiB', # GOMEMLIMIT per node (3 nodes + tools stay well under 2 GB)
  [int]$NodeProcs = 2
)
$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $repo 'bin'
$user = 'local'
$pass = 'local-' + [guid]::NewGuid().ToString('N').Substring(0, 12)
$baseP2P = if ($Network -eq 'regtest') { 27740 } else { 17740 }
$started = New-Object System.Collections.Generic.List[object]
$pidFile = Join-Path $DataRoot 'local-pids.txt'

function Invoke-VeiniumRpc([int]$port, [string]$method, $params = @()) {
  $body = @{ jsonrpc = '1.0'; id = 1; method = $method; params = @($params) } | ConvertTo-Json -Compress -Depth 5
  $cred = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${user}:${pass}"))
  $r = Invoke-RestMethod -Uri "http://127.0.0.1:$port/" -Method Post -Body $body -ContentType 'application/json' `
        -Headers @{ Authorization = "Basic $cred" } -TimeoutSec 5
  return $r.result
}

function Stop-StartedNodes {
  foreach ($n in $started) {
    try { Invoke-VeiniumRpc $n.Rpc 'stop' | Out-Null } catch { }
  }
  foreach ($n in $started) {
    $p = Get-Process -Id $n.Pid -ErrorAction SilentlyContinue
    if ($p -and $p.Path -and ($p.Path -ne $n.Path)) { Write-Warning "PID $($n.Pid) is not our veiniumd anymore; not touching it"; continue }
    if ($p -and -not $p.WaitForExit(30000)) {
      Write-Warning "node $($n.Index) (pid $($n.Pid)) did not stop via RPC; killing that PID only"
      Stop-Process -Id $n.Pid -Force -ErrorAction SilentlyContinue
    }
    Write-Host "node $($n.Index) (pid $($n.Pid)) stopped"
  }
  Remove-Item $pidFile -ErrorAction SilentlyContinue
}

try {
  New-Item -ItemType Directory -Force -Path $bin, $DataRoot, $ReportDir | Out-Null
  Write-Host "== building veiniumd, vein-mergesim, vein-loadtest"
  Push-Location $repo
  try {
    go build -o (Join-Path $bin 'veiniumd.exe') ./cmd/veiniumd; if ($LASTEXITCODE) { throw 'build veiniumd failed' }
    go build -o (Join-Path $bin 'vein-mergesim.exe') ./cmd/vein-mergesim; if ($LASTEXITCODE) { throw 'build mergesim failed' }
    go build -o (Join-Path $bin 'vein-loadtest.exe') ./cmd/vein-loadtest; if ($LASTEXITCODE) { throw 'build loadtest failed' }
  } finally { Pop-Location }
  $veiniumd = Join-Path $bin 'veiniumd.exe'

  for ($i = 0; $i -lt $Nodes; $i++) {
    $dd = Join-Path $DataRoot "local-$i"
    if ($Fresh -and (Test-Path $dd)) { Remove-Item -Recurse -Force $dd }
    New-Item -ItemType Directory -Force -Path $dd | Out-Null
    $p2p = $baseP2P + 10 * $i; $rpc = $p2p + 1
    $nodeArgs = @('-network', $Network, '-datadir', $dd, '-bind', '127.0.0.1', '-port', "$p2p", '-rpcbind', '127.0.0.1',
              '-rpcport', "$rpc", '-rpcuser', $user, '-rpcpassword', $pass)
    if ($i -gt 0) {
      $peers = (0..($i - 1) | ForEach-Object { "127.0.0.1:$($baseP2P + 10 * $_)" }) -join ','
      $nodeArgs += @('-addnode', $peers)
    }
    $env:GOMEMLIMIT = $NodeMemLimit; $env:GOMAXPROCS = "$NodeProcs"
    $p = Start-Process -FilePath $veiniumd -ArgumentList $nodeArgs -PassThru -WindowStyle Hidden `
          -RedirectStandardOutput (Join-Path $dd 'stdout.log') -RedirectStandardError (Join-Path $dd 'stderr.log')
    Remove-Item Env:GOMEMLIMIT, Env:GOMAXPROCS -ErrorAction SilentlyContinue
    $started.Add([pscustomobject]@{ Index = $i; Pid = $p.Id; Rpc = $rpc; P2P = $p2p; Path = $veiniumd })
    "$i $($p.Id) $rpc" | Add-Content $pidFile
    Write-Host "node $i pid $($p.Id) p2p 127.0.0.1:$p2p rpc 127.0.0.1:$rpc datadir $dd"
    $ok = $false
    for ($t = 0; $t -lt 120; $t++) {
      Start-Sleep -Milliseconds 500
      if ($p.HasExited) { throw "node $i exited early: $(Get-Content (Join-Path $dd 'stderr.log') -Tail 20 | Out-String)" }
      try { Invoke-VeiniumRpc $rpc 'getblockcount' | Out-Null; $ok = $true; break } catch { }
    }
    if (-not $ok) { throw "node $i RPC not ready" }
  }
  Start-Sleep -Seconds 3
  foreach ($n in $started) { Write-Host "node $($n.Index): peers=$(@(Invoke-VeiniumRpc $n.Rpc 'getpeerinfo').Count) height=$(Invoke-VeiniumRpc $n.Rpc 'getblockcount')" }

  $urls = ($started | ForEach-Object { "http://127.0.0.1:$($_.Rpc)" }) -join ','
  if ($Minutes -gt 0) {
    Write-Host "== merged mining all algos for $Minutes min (each algo submits to a different node)"
    & (Join-Path $bin 'vein-mergesim.exe') -rpc $urls -rpcuser $user -rpcpass $pass -algos sha256d,scrypt,kawpow `
        -rates $MergesimRates -duration "$([int]($Minutes * 60))s" -parents 2 -dummy-aux -spread -gomaxprocs 4
    if ($LASTEXITCODE) { throw 'mergesim failed' }
  }
  foreach ($n in $started) { Write-Host "node $($n.Index): height=$(Invoke-VeiniumRpc $n.Rpc 'getblockcount') best=$(Invoke-VeiniumRpc $n.Rpc 'getbestblockhash')" }

  if (-not $SkipLoadtest) {
    Write-Host "== load tests"
    $lt = @('-rpc', $urls, '-rpcuser', $user, '-rpcpass', $pass, '-network', $Network, '-out', $ReportDir, '-gomaxprocs', '4') + ($LoadtestArgs -split '\s+' | Where-Object { $_ })
    & (Join-Path $bin 'vein-loadtest.exe') @lt
    if ($LASTEXITCODE) { throw 'loadtest failed' }
    $rep = Get-ChildItem $ReportDir -Filter 'loadtest-*.md' | Sort-Object LastWriteTime | Select-Object -Last 1
    if ($rep) { Write-Host "== report: $($rep.FullName)" }
  }
}
finally {
  Write-Host "== stopping the $($started.Count) node(s) started by this script"
  Stop-StartedNodes
}
