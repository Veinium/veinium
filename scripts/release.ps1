<#
.SYNOPSIS
  Reproducible Veinium release build: veiniumd, veinium-cli, veinium-explorer and veinium-wallet for
  windows/amd64, windows/arm64, linux/amd64, linux/arm64, darwin/amd64 and darwin/arm64.

.DESCRIPTION
  The sources are exported from git (git archive <Ref>, line endings exactly as committed), so uncommitted
  changes never end up in a release and the result does not depend on the checkout directory.
  Every binary is built with CGO_ENABLED=0, -trimpath, -buildvcs=false and
  -ldflags "-s -w -buildid= -X github.com/Veinium/veinium/internal/version.Version=<version>" (+ -H windowsgui for the Windows wallet,
  + -X main.defaultNetwork=testnet for the wallet of a version containing "testnet").
  Archives (zip for Windows, tar.gz elsewhere) have sorted entries, one fixed mtime (SOURCE_DATE_EPOCH, default:
  commit time of <Ref>), owner 0/0 and fixed modes. SHA256SUMS lists every archive.
  Same commit + same Go version => same SHA-256, on any machine (scripts/release.sh gives the same bytes).

  The machine is protected: one go build at a time (GOFLAGS=-p=1), GOMAXPROCS=4, GOMEMLIMIT=1500MiB, and on
  Windows each build waits until at least -MinFreeMB MB of RAM are available.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts\release.ps1 -Version 1.0.0
.EXAMPLE
  scripts\release.ps1 -Version 1.0.0-testnet4 -SigningKey D:\keys\veinium-release-signing.key -VerifyReproducible
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Ref = "HEAD",
    [string]$OutDir = "",
    [long]$SourceDateEpoch = -1,
    [string[]]$Platforms = @("windows/amd64", "windows/arm64", "linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64"),
    [string]$SigningKey = "",
    [int]$MinFreeMB = 8000,
    [switch]$VerifyReproducible,
    [switch]$Force,
    [switch]$KeepWork
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version 2

$Commands = @("veiniumd", "veinium-cli", "veinium-explorer", "veinium-wallet")
$Docs = @("LICENSE", "README.md", "README.fr.md", "WHITEPAPER.md", "CHANGELOG.md", "RELEASE-SIGNING-KEY.pub")
$Repo = Split-Path -Parent $PSScriptRoot
$OnWindows = $env:OS -eq "Windows_NT"

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$') {
    throw "version '$Version' is not a semantic version like 1.0.0 or 1.0.0-testnet4"
}

# Mainnet release guard: the development fund address must be set (consensus/devfund.go). It applies to final
# versions (1.0.0, 1.0.1...); pre-releases (-testnet7, -ci, -rc1) skip it, veiniumd refuses mainnet anyway.
if ($Version -notmatch '-') {
    $env:VEINIUM_MAINNET_RELEASE = '1'
    & go test -count=1 -run '^TestMainnetDevFundAddressSet$' ./consensus/
    $rc = $LASTEXITCODE
    Remove-Item Env:VEINIUM_MAINNET_RELEASE
    if ($rc -ne 0) { throw 'mainnet release refused: MainNetDevFundAddress is not set (consensus/devfund.go)' }
}
foreach ($p in $Platforms) {
    if ($p -notmatch '^(windows|linux|darwin)/(amd64|arm64)$') { throw "unsupported platform $p" }
}

function Invoke-Native {
    param([string]$What, [scriptblock]$Block)
    & $Block
    if ($LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

function Wait-FreeMemory {
    if ($MinFreeMB -le 0 -or -not $OnWindows) { return }
    while ($true) {
        $mb = (Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory).AvailableMBytes
        if ($mb -ge $MinFreeMB) { return }
        Write-Host "  only $mb MB of RAM available (< $MinFreeMB), waiting 60 s"
        Start-Sleep -Seconds 60
    }
}

# ---- source export
$Commit = (& git -C $Repo rev-parse --verify "$Ref^{commit}").Trim()
if ($LASTEXITCODE -ne 0) { throw "unknown git ref $Ref" }
if ($SourceDateEpoch -lt 0) {
    if ($env:SOURCE_DATE_EPOCH) { $SourceDateEpoch = [long]$env:SOURCE_DATE_EPOCH }
    else { $SourceDateEpoch = [long]((& git -C $Repo log -1 --format=%ct $Commit).Trim()) }
}
if ($OutDir -eq "") { $OutDir = Join-Path (Split-Path -Parent $Repo) (Join-Path "dist\release" $Version) }
$OutDir = [IO.Path]::GetFullPath($OutDir)

$Work = Join-Path ([IO.Path]::GetTempPath()) ("veinium-release-" + $Version + "-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
$Src = Join-Path $Work "src"
New-Item -ItemType Directory -Force -Path $Src | Out-Null

Write-Host "Veinium release $Version"
Write-Host "  commit            $Commit"
Write-Host "  SOURCE_DATE_EPOCH $SourceDateEpoch ($([DateTimeOffset]::FromUnixTimeSeconds($SourceDateEpoch).UtcDateTime.ToString('u')))"
Write-Host "  output            $OutDir"

$tarFile = Join-Path $Work "src.tar"
Invoke-Native "git archive" { & git -C $Repo -c core.autocrlf=false archive --format=tar -o $tarFile $Commit }
# Windows: use the system bsdtar (a GNU tar from Git/MSYS earlier in PATH misreads "D:\..." as a remote host).
$Tar = "tar"
if ($OnWindows -and (Test-Path "$env:SystemRoot\System32\tar.exe")) { $Tar = "$env:SystemRoot\System32\tar.exe" }
Invoke-Native "tar -x" { & $Tar -xf $tarFile -C $Src }
Remove-Item $tarFile

# ---- Go environment (restored at the end)
$EnvNames = @("CGO_ENABLED", "GOOS", "GOARCH", "GOAMD64", "GOARM64", "GOFLAGS", "GOMAXPROCS", "GOMEMLIMIT",
    "GOTOOLCHAIN", "GOWORK", "GOEXPERIMENT", "SOURCE_DATE_EPOCH")
$SavedEnv = @{}
foreach ($n in $EnvNames) { $SavedEnv[$n] = [Environment]::GetEnvironmentVariable($n) }

function Set-GoEnv([string]$GoOS, [string]$GoArch) {
    $env:CGO_ENABLED = "0"
    $env:GOFLAGS = "-p=1"
    $env:GOTOOLCHAIN = "local"
    # A release must never ship with a Go older than the one go.mod names: older patch releases carry known
    # standard-library vulnerabilities (govulncheck, 2026-12-21). With GOTOOLCHAIN=local the go command also
    # refuses, this check gives a clear message first.
    $MinGo = [version]"1.27.5"
    $gv = (& go env GOVERSION) -replace '^go', ''
    if ([version]$gv -lt $MinGo) {
        throw "release: Go $gv is too old, $MinGo or newer is required (put its bin folder first on PATH)"
    }
    $env:GOWORK = "off"
    $env:GOEXPERIMENT = ""
    $env:SOURCE_DATE_EPOCH = "$SourceDateEpoch"
    if (-not $SavedEnv["GOMAXPROCS"]) { $env:GOMAXPROCS = "4" }
    if (-not $SavedEnv["GOMEMLIMIT"]) { $env:GOMEMLIMIT = "1500MiB" }
    $env:GOOS = $GoOS
    $env:GOARCH = $GoArch
    $env:GOAMD64 = $(if ($GoArch -eq "amd64") { "v1" } else { "" })
    $env:GOARM64 = $(if ($GoArch -eq "arm64") { "v8.0" } else { "" })
}

function Build-Release([string]$Dest) {
    if (Test-Path $Dest) {
        if ((Get-ChildItem $Dest -Force | Measure-Object).Count -gt 0) {
            if (-not $Force) { throw "$Dest is not empty (use -Force to replace it)" }
            Remove-Item $Dest -Recurse -Force
        }
    }
    New-Item -ItemType Directory -Force -Path $Dest | Out-Null
    $bins = Join-Path $Work ("bin-" + [guid]::NewGuid().ToString("N").Substring(0, 8))
    foreach ($plat in $Platforms) {
        $goos, $goarch = $plat.Split("/")
        $name = "veinium-$Version-$goos-$goarch"
        $pdir = Join-Path $bins $name
        New-Item -ItemType Directory -Force -Path $pdir | Out-Null
        $ext = $(if ($goos -eq "windows") { ".exe" } else { "" })
        $files = @()
        foreach ($c in $Commands) {
            $ld = "-s -w -buildid= -X github.com/Veinium/veinium/internal/version.Version=$Version"
            if ($goos -eq "windows" -and $c -eq "veinium-wallet") { $ld += " -H windowsgui" }
            # Testnet packages: a double-clicked wallet opens testnet.
            if ($c -eq "veinium-wallet" -and $Version -match "testnet") { $ld += " -X main.defaultNetwork=testnet" }
            $out = Join-Path $pdir ($c + $ext)
            Wait-FreeMemory
            Write-Host "  build $goos/$goarch $c"
            Set-GoEnv $goos $goarch
            Push-Location $Src
            try { Invoke-Native "go build $c ($plat)" { & go build -trimpath -buildvcs=false -ldflags $ld -o $out "./cmd/$c" } }
            finally { Pop-Location }
            $files += "$c$ext=$out"
        }
        foreach ($d in $Docs) {
            $p = Join-Path $Src $d
            if (Test-Path $p) { $files += "$d=$p" }
        }
        $archive = Join-Path $Dest ($name + $(if ($goos -eq "windows") { ".zip" } else { ".tar.gz" }))
        Invoke-Native "archive $name" { & $ReleaseTool archive -o $archive -prefix $name -mtime $SourceDateEpoch @files }
        # Windows x64: also a per-user installer (Start menu/desktop shortcuts, Installed apps entry, uninstaller)
        # that embeds exactly the files of the zip.
        if ($plat -eq "windows/amd64" -and ($Commands -contains "veinium-wallet")) {
            $pl = Join-Path $Src "cmd\veinium-setup\payload"
            foreach ($fi in $files) {
                $rel, $path = $fi.Split("=", 2)
                $to = Join-Path $pl $rel
                New-Item -ItemType Directory -Force -Path (Split-Path $to) | Out-Null
                Copy-Item $path $to
            }
            $setup = Join-Path $Dest "Veinium-Setup-$Version-windows-amd64.exe"
            $ld = "-s -w -buildid= -H windowsgui -X github.com/Veinium/veinium/internal/version.Version=$Version"
            Wait-FreeMemory
            Write-Host "  build $goos/$goarch veinium-setup"
            Set-GoEnv $goos $goarch
            Push-Location $Src
            try { Invoke-Native "go build veinium-setup" { & go build -trimpath -buildvcs=false -ldflags $ld -o $setup "./cmd/veinium-setup" } }
            finally { Pop-Location }
            Get-ChildItem $pl -Force | Where-Object { $_.Name -ne "README.txt" } | Remove-Item -Recurse -Force
        }
    }
    Invoke-Native "SHA256SUMS" { & $ReleaseTool sums -dir $Dest }
    Remove-Item $bins -Recurse -Force
}

$ok = $false
try {
    # Host tools (release packaging, signing), built from the same exported sources.
    $hostExt = $(if ($OnWindows) { ".exe" } else { "" })
    $ReleaseTool = Join-Path $Work ("tools\release" + $hostExt)
    $SignTool = Join-Path $Work ("tools\sign" + $hostExt)
    foreach ($n in $EnvNames) { [Environment]::SetEnvironmentVariable($n, $SavedEnv[$n]) }
    $env:GOOS = ""; $env:GOARCH = ""; $env:CGO_ENABLED = "0"; $env:GOFLAGS = "-p=1"
    Wait-FreeMemory
    Push-Location $Src
    try {
        Invoke-Native "go build tools/release" { & go build -trimpath -o $ReleaseTool ./tools/release }
        Invoke-Native "go build tools/sign" { & go build -trimpath -o $SignTool ./tools/sign }
    }
    finally { Pop-Location }

    # Windows resources (icon, VERSIONINFO publisher/product/version, manifest), generated in the exported tree
    # (deterministic, no timestamp) so Explorer/SmartScreen show who published each executable.
    Push-Location $Src
    try {
        $resTmp = Join-Path $Work "winres"
        New-Item -ItemType Directory -Force -Path $resTmp | Out-Null
        $ico = Join-Path $resTmp "veinium.ico"
        Invoke-Native "app icon" { & go run ./tools/walletlogo -in walletui/web/static/logo-256.png -out $resTmp -ico $ico }
        $descs = @{ "veiniumd" = "Veinium full node"; "veinium-cli" = "Veinium command-line RPC client";
            "veinium-explorer" = "Veinium block explorer"; "veinium-wallet" = "Veinium Wallet" }
        Invoke-Native "winres veinium-setup" { & go run ./tools/winres -dir cmd/veinium-setup -name Veinium-Setup -desc "Veinium Wallet installer" -version $Version -icon $ico -gui }
        foreach ($c in $Commands) {
            $wargs = @("-dir", "cmd/$c", "-name", $c, "-desc", $descs[$c], "-version", $Version, "-icon", $ico)
            if ($c -eq "veinium-wallet") { $wargs += "-gui" }
            Invoke-Native "winres $c" { & go run ./tools/winres @wargs }
        }
    }
    finally { Pop-Location }

    Build-Release $OutDir

    if ($VerifyReproducible) {
        Write-Host "Second build in another directory to check reproducibility"
        $second = Join-Path $Work "verify"
        Build-Release $second
        Invoke-Native "reproducibility check" { & $ReleaseTool compare (Join-Path $OutDir "SHA256SUMS") (Join-Path $second "SHA256SUMS") }
    }

    if ($SigningKey -ne "") {
        $pub = Join-Path $Src "RELEASE-SIGNING-KEY.pub"
        $sums = Join-Path $OutDir "SHA256SUMS"
        if (Test-Path $pub) {
            Invoke-Native "sign" { & $SignTool sign -key $SigningKey -pub $pub -in $sums }
            Invoke-Native "verify" { & $SignTool verify -pub $pub -in $sums -checkfiles }
        }
        else {
            Invoke-Native "sign" { & $SignTool sign -key $SigningKey -in $sums }
        }
    }
    else {
        Write-Host "Not signed. Sign with: go run ./tools/sign sign -key <key> -pub RELEASE-SIGNING-KEY.pub -in `"$OutDir\SHA256SUMS`""
    }
    $ok = $true
}
finally {
    foreach ($n in $EnvNames) { [Environment]::SetEnvironmentVariable($n, $SavedEnv[$n]) }
    if ($KeepWork -or -not $ok) { Write-Host "work directory kept: $Work" }
    else { Remove-Item $Work -Recurse -Force -ErrorAction SilentlyContinue }
}

Write-Host ""
Write-Host "SHA256SUMS ($OutDir):"
Get-Content (Join-Path $OutDir "SHA256SUMS") | ForEach-Object { Write-Host "  $_" }
