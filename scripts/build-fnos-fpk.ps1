param(
    [string]$KeyPath = "",
    [string]$CertPath = "",
    [string]$Tag = "latest",
    [string]$BinDir = "",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$RootDir = Split-Path -Parent $PSScriptRoot
$ResolvedOut = if ([System.IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $RootDir $OutDir }
New-Item -ItemType Directory -Force -Path $ResolvedOut | Out-Null

# Parse Cargo.toml version
$CargoToml = Get-Content -Raw (Join-Path $RootDir "Cargo.toml")
$VerMatch = [regex]::Match($CargoToml, '(?m)^version\s*=\s*"([^"]+)"')
if (-not $VerMatch.Success) { throw "Cannot parse version from Cargo.toml" }
$Version = $VerMatch.Groups[1].Value

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("fnos_build_" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null

try {
    # 1. Prepare fnpack 1.3.4
    $FnpackCache = Join-Path ([System.IO.Path]::GetTempPath()) "fnpack-1.3.4-windows-amd64.exe"
    if (-not (Test-Path $FnpackCache)) {
        Write-Host "Downloading official fnpack 1.3.4..."
        Invoke-WebRequest -Uri "https://static2.fnnas.com/fnpack/fnpack-1.3.4-windows-amd64" -OutFile $FnpackCache -UseBasicParsing
    }

    # 2. Locate or download Linux amd64 & arm64 binaries
    $SrcDir = if ($BinDir) {
        if ([System.IO.Path]::IsPathRooted($BinDir)) { $BinDir } else { Join-Path $RootDir $BinDir }
    } else {
        $TempBin = Join-Path $TempRoot "bins"
        New-Item -ItemType Directory -Force -Path $TempBin | Out-Null
        $BaseUrl = if ($Tag -eq "latest") {
            "https://github.com/innboom/chmlfrp-lite/releases/latest/download"
        } else {
            "https://github.com/innboom/chmlfrp-lite/releases/download/$Tag"
        }
        foreach ($name in @("chmlfrp-lite-linux-amd64", "chmlfrp-lite-linux-arm64")) {
            Write-Host "Downloading $BaseUrl/$name ..."
            Invoke-WebRequest -Uri "$BaseUrl/$name" -OutFile (Join-Path $TempBin $name) -UseBasicParsing
        }
        $TempBin
    }

    $SignArgs = @("--nosign")
    if ($KeyPath -and $CertPath) {
        $AbsKey = (Resolve-Path $KeyPath).Path
        $AbsCert = (Resolve-Path $CertPath).Path
        $SignArgs = @("--key", $AbsKey, "--cert", $AbsCert)
        Write-Host "Signing mode ENABLED with certificate: $AbsCert"
    } else {
        Write-Host "WARNING: Building with --nosign (for local testing only; pass -KeyPath and -CertPath for fnOS Store upload)."
    }

    $Targets = @(
        @{ Platform = "x86"; Bin = "chmlfrp-lite-linux-amd64"; Out = "chmlfrp-lite-fnos-amd64.fpk" },
        @{ Platform = "arm"; Bin = "chmlfrp-lite-linux-arm64"; Out = "chmlfrp-lite-fnos-arm64.fpk" }
    )

    $Utf8NoBom = New-Object System.Text.UTF8Encoding($false)

    foreach ($t in $Targets) {
        $BinFile = Join-Path $SrcDir $t.Bin
        if (-not (Test-Path $BinFile)) {
            Write-Warning "Binary not found: $BinFile (skipping $($t.Out))"
            continue
        }
        $Stage = Join-Path $TempRoot ("stage_" + $t.Platform)
        Copy-Item -Recurse -Force (Join-Path $RootDir "fnos") $Stage

        # Force LF on all text/script files and inject version + platform
        $TextFiles = Get-ChildItem -Recurse -File $Stage | Where-Object {
            $_.Extension -notin @(".PNG", ".png", ".ico", ".jpg")
        }
        foreach ($tf in $TextFiles) {
            $txt = [System.IO.File]::ReadAllText($tf.FullName) -replace "`r`n", "`n"
            if ($tf.Name -eq "manifest") {
                $txt = [regex]::Replace($txt, '(?m)^version=.*', "version=$Version")
                $txt = [regex]::Replace($txt, '(?m)^platform=.*', "platform=$($t.Platform)")
            }
            [System.IO.File]::WriteAllText($tf.FullName, $txt, $Utf8NoBom)
        }

        $SrvDir = Join-Path $Stage "app\server"
        New-Item -ItemType Directory -Force -Path $SrvDir | Out-Null
        Copy-Item -Force $BinFile (Join-Path $SrvDir "chmlfrp-lite")

        Push-Location $TempRoot
        try {
            $BuiltFpk = Join-Path $TempRoot "chmlfrp-lite.fpk"
            if (Test-Path $BuiltFpk) { Remove-Item -Force $BuiltFpk }
            & $FnpackCache build @SignArgs --directory $Stage
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path $BuiltFpk)) {
                throw "fnpack build failed for platform $($t.Platform)"
            }
            $FinalOut = Join-Path $ResolvedOut $t.Out
            Move-Item -Force $BuiltFpk $FinalOut
            Write-Host "Successfully built: $FinalOut"
        } finally {
            Pop-Location
        }
    }
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempRoot
}
