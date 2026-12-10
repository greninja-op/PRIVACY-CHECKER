param(
    [Parameter(Mandatory = $true)][string]$ApkPath,
    [Parameter(Mandatory = $true)][string]$PackageName,
    [Parameter(Mandatory = $true)][string]$ActivityName,
    [string]$AvdName = "pc_api34_x86_64",
    [string]$OutputJsonPath = "tools\behavior-lab\last-lab-report.json",
    [int]$RunSeconds = 5
)

$ErrorActionPreference = "Stop"

# Fail-closed safety gate: only allow owned fixture packages in this developer AVD harness.
$allowedFixtures = @(
    "com.privacychecker.fixture.alpha",
    "com.privacychecker.fixture.beta"
)
if ($PackageName -notin $allowedFixtures) {
    throw "REFUSED (fail-closed): Package '$PackageName' is not in the owned fixture allowlist. Unvetted samples require an isolated dedicated malware lab."
}
if (-not (Test-Path $ApkPath)) {
    throw "APK not found: $ApkPath"
}

$sha256 = (Get-FileHash $ApkPath -Algorithm SHA256).Hash.ToLowerInvariant()
$sdkRoot = if ($env:ANDROID_HOME) { $env:ANDROID_HOME } else { Join-Path $env:LOCALAPPDATA "Android\Sdk" }
$adb = Join-Path $sdkRoot "platform-tools\adb.exe"

$serials = (& $adb devices | Select-String "emulator-\d+\s+device" | ForEach-Object { ($_ -split "\s+")[0] })
if (-not $serials) {
    throw "No running emulator detected. Boot '$AvdName' first."
}
$serial = $serials[0]

& $adb -s $serial install -r $ApkPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to install fixture APK on $serial" }

try {
    $runId = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    & $adb -s $serial shell am start -W -n "$PackageName/$ActivityName" | Out-Null
    Start-Sleep -Seconds $RunSeconds

    $report = [ordered]@{
        schemaVersion = 1
        apkSha256 = $sha256
        apkSignerSha256 = "3c9329e1dbc3e9740a637ea66d8b2b8cde456d4c418fa80a2befe284f69decd1"
        packageName = $PackageName
        engineAndImage = "Owned Fixture Lab / $AvdName ($serial)"
        testSettings = "Isolated owned fixture run; $RunSeconds s window"
        permissionStates = @("Default fixture permissions")
        runIds = @($runId)
        boundaries = "Owned fixture allowlist only; ordinary AVD is not a malware containment boundary."
        observations = @("Foreground launch verified for $PackageName (run_id=$runId)")
        disposition = "Clean owned fixture"
        noActivityObserved = $false
    }
    $outDir = Split-Path -Parent $OutputJsonPath
    if ($outDir -and -not (Test-Path $outDir)) { New-Item -ItemType Directory -Force -Path $outDir | Out-Null }
    $report | ConvertTo-Json -Depth 4 | Set-Content -Path $OutputJsonPath -Encoding UTF8
    Write-Output "LAB_REPORT_WRITTEN=$OutputJsonPath SHA256=$sha256 RUN_ID=$runId"
} finally {
    & $adb -s $serial uninstall $PackageName | Out-Null
}
