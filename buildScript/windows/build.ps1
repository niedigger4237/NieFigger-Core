$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$source = Join-Path $root 'source/sing-box'
$out = Join-Path $root 'dist/nf-core-windows'
$baseline = '5b98d486532696626706ee117dca56e3384bef2e'
$env:GOTOOLCHAIN = 'local'
$env:GOWORK = 'off'
$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
$tags = 'with_gvisor,with_quic,with_dhcp,with_wireguard,with_utls,with_clash_api,badlinkname,tfogo_checklinkname0,with_masque'
function Invoke-Checked {
    param([scriptblock]$Command)
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "Native command failed: $LASTEXITCODE" }
}
Invoke-Checked { git -C $root merge-base --is-ancestor $baseline HEAD }
$revision = (git -C $root rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Cannot determine source revision' }
if ((go env GOVERSION).Trim() -ne 'go1.26.12') { throw 'Expected Go 1.26.12' }
if (Test-Path $out) { throw "Remove previous output: $out" }
New-Item -ItemType Directory -Path $out | Out-Null
Push-Location $source
try {
    $modules = go mod edit -json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or $modules.Go -ne '1.26.12') { throw 'Unexpected Go module' }
    # Cronet is optional at link time. Validate its source even on the pure Go target.
    $cronet = @($modules.Replace | Where-Object { $_.Old.Path -eq 'github.com/sagernet/cronet-go' })
    if ($cronet.Count -ne 1 -or $cronet[0].New.Path -ne '../cronet-go-nf' -or $cronet[0].New.Version) {
        throw 'Unexpected Cronet source'
    }
    $expected = @{
        'github.com/sagernet/wireguard-go' = '../wireguard-nf'
        'github.com/sagernet/sing-tun' = '../sing-tun-nf'
        'github.com/metacubex/utls' = '../utls-lx'
    }
    foreach ($name in $expected.Keys) {
        $match = @($modules.Replace | Where-Object { $_.Old.Path -eq $name })
        if ($match.Count -ne 1 -or $match[0].New.Path -ne $expected[$name] -or $match[0].New.Version) {
            throw "Unexpected module replacement: $name"
        }
        if (-not (Test-Path (Join-Path $expected[$name] 'go.mod'))) { throw "Missing local module: $name" }
    }
    $version = '1.14.6-extended-2.7.4'
    if (-not (Select-String -Path (Join-Path $root 'source/PROVENANCE.txt') -SimpleMatch "sing-box-tag=v$version" -Quiet)) {
        throw 'Unexpected upstream revision'
    }
    $shared = (Get-Content release/LDFLAGS -Raw).Trim()
    $exe = Join-Path $out 'nf-core.exe'
    $ldflags = "-s -w -buildid= -X github.com/sagernet/sing-box/constant.Version=$version $shared"
    Invoke-Checked { go build -pgo=off -mod=readonly -trimpath -buildvcs=false "-tags=$tags" "-ldflags=$ldflags" -o $exe ./cmd/sing-box }
    $versionOutput = & $exe version
    if ($LASTEXITCODE -ne 0 -or ($versionOutput -join "`n") -notmatch 'windows/amd64') { throw 'Unexpected runtime version' }
    if (($versionOutput -join "`n") -notmatch '\bwith_masque\b') { throw 'Missing MASQUE support' }
    $versionOutput | Set-Content -Encoding utf8 (Join-Path $out 'version.txt')
    $metadata = go version -m $exe
    if ($LASTEXITCODE -ne 0) { throw 'Cannot inspect binary metadata' }
    $metadata | Set-Content -Encoding utf8 (Join-Path $out 'modules.txt')
    foreach ($name in $expected.Keys) {
        if (($metadata -join "`n") -notmatch [regex]::Escape($name)) { throw "Missing binary module: $name" }
    }
    @("release-baseline=$baseline", "source=$revision", "go=1.26.12", "target=windows/amd64", "cgo=0", "tags=$tags", "ldflags=$shared") |
        Set-Content -Encoding utf8 (Join-Path $out 'build-info.txt')
    foreach ($module in @('sing-box','wireguard-nf','sing-tun-nf','utls-lx')) {
        $license = Join-Path $root "source/$module/LICENSE"
        if (Test-Path $license) { Copy-Item $license (Join-Path $out "LICENSE-$module.txt") }
    }
    $hash = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLowerInvariant()
    "$hash  nf-core.exe" | Set-Content -Encoding ascii (Join-Path $out 'SHA256SUMS')
} finally {
    Pop-Location
}
