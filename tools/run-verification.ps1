<#
.SYNOPSIS
    Repeatable host, emulator, and physical Poco verification runner for PrivacyChecker.
.DESCRIPTION
    Discovers JDK 17, Android SDK, adb, emulator, and Python without repeating downloads,
    never overwrites unrelated AVDs, isolates Gradle connected tasks via ANDROID_SERIAL,
    and cleans up task-owned server processes on exit.
#>
param(
    [switch]$RunHostSuite = $true,
    [switch]$RunEmulatorSuite = $true,
    [switch]$RunPocoSuite = $false,
    [string]$AvdName = "pc_api34_x86_64",
    [string]$PocoSerial = "",
    [switch]$KeepEmulatorRunning = $false
)

$ErrorActionPreference = "Stop"

# 1. Tool Discovery
$JavaHome = if ($env:JAVA_HOME -and (Test-Path "$env:JAVA_HOME\bin\java.exe")) {
    $env:JAVA_HOME
} elseif (Test-Path "C:\Users\adith\PrivacyCheckerTools\jdk17\bin\java.exe") {
    "C:\Users\adith\PrivacyCheckerTools\jdk17"
} else {
    throw "JDK 17 not found. Set JAVA_HOME."
}
$env:JAVA_HOME = $JavaHome

$SdkRoot = if ($env:ANDROID_HOME -and (Test-Path "$env:ANDROID_HOME\platform-tools\adb.exe")) {
    $env:ANDROID_HOME
} elseif (Test-Path "$env:LOCALAPPDATA\Android\Sdk\platform-tools\adb.exe") {
    "$env:LOCALAPPDATA\Android\Sdk"
} else {
    throw "Android SDK not found. Set ANDROID_HOME."
}
$env:ANDROID_HOME = $SdkRoot

$Adb = "$SdkRoot\platform-tools\adb.exe"
$EmulatorExe = "$SdkRoot\emulator\emulator.exe"
$PythonExe = (Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1).FullName

Write-Host "=== TOOLCHAIN DISCOVERY ==="
Write-Host "JAVA_HOME=$JavaHome"
Write-Host "ANDROID_HOME=$SdkRoot"
Write-Host "PYTHON=$PythonExe"

$OwnedServerProc = $null
$StartedEmulatorByScript = $false
$EmuSerial = $null

try {
    # 2. Host Build, Unit Tests, Lint
    if ($RunHostSuite) {
        Write-Host "=== HOST SUITE (Firestack enabled) ==="
        & .\gradlew.bat testDebugUnitTest :core:model:test :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :app:assembleSideloadRelease :app:assemblePlayLimitedRelease :app:lintSideloadDebug :app:lintPlayLimitedDebug "-Pprivacychecker.enableFirestack=true" --no-daemon
        if ($LASTEXITCODE -ne 0) { throw "Host Gradle suite failed." }
    }

    # 3. Start Owned Test Endpoint Server if Python is available
    if ($PythonExe -and ($RunEmulatorSuite -or $RunPocoSuite)) {
        Write-Host "=== STARTING TEST ENDPOINT SERVER ==="
        $OwnedServerProc = Start-Process -FilePath $PythonExe -ArgumentList "tools\test-endpoint\server.py", "--http-port", "8080", "--https-port", "8443", "--udp-port", "9090" -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 2
    }

    # 4. Emulator Suite
    if ($RunEmulatorSuite) {
        if (-not (Test-Path $EmulatorExe)) { throw "Android Emulator not installed at $EmulatorExe" }
        & $EmulatorExe -accel-check
        $existingAvds = & $EmulatorExe -list-avds
        if ($existingAvds -notcontains $AvdName) {
            throw "AVD '$AvdName' not found. Create it with avdmanager before running."
        }

        $runningEmu = (& $Adb devices | Select-String "emulator-\d+\s+device" | Select-Object -First 1)
        if ($runningEmu) {
            $EmuSerial = ($runningEmu.Line -split "\s+")[0]
            Write-Host "Reusing running emulator: $EmuSerial"
        } else {
            Write-Host "Booting AVD $AvdName..."
            Start-Process -FilePath $EmulatorExe -ArgumentList "-avd", $AvdName, "-no-snapshot-load", "-no-audio", "-gpu", "swiftshader_indirect" -WindowStyle Minimized
            $StartedEmulatorByScript = $true
            $deadline = (Get-Date).AddSeconds(120)
            while ((Get-Date) -lt $deadline) {
                $dev = (& $Adb devices | Select-String "emulator-\d+\s+device" | Select-Object -First 1)
                if ($dev) {
                    $cand = ($dev.Line -split "\s+")[0]
                    $boot = (& $Adb -s $cand shell getprop sys.boot_completed 2>$null).Trim()
                    $pm = (& $Adb -s $cand shell pm path android 2>$null).Trim()
                    if ($boot -eq "1" -and $pm -match "package:") {
                        $EmuSerial = $cand
                        & $Adb -s $EmuSerial shell wm dismiss-keyguard
                        & $Adb -s $EmuSerial shell input keyevent 82
                        break
                    }
                }
                Start-Sleep -Seconds 3
            }
            if (-not $EmuSerial) { throw "Emulator boot timed out." }
        }

        Write-Host "=== RUNNING CONNECTED TESTS ON $EmuSerial ==="
        $env:ANDROID_SERIAL = $EmuSerial
        & .\gradlew.bat :app:installSideloadDebug :fixtures:fixture-alpha:installDebug :fixtures:fixture-beta:installDebug :app:connectedSideloadDebugAndroidTest :core:database:connectedDebugAndroidTest :core:inspector:connectedDebugAndroidTest :core:tunnel:connectedDebugAndroidTest "-Pprivacychecker.enableFirestack=true" --no-daemon
        if ($LASTEXITCODE -ne 0) { throw "Emulator connected suite failed." }
    }

    # 5. Physical Poco Suite (only when explicitly requested and connected)
    if ($RunPocoSuite) {
        $poco = if ($PocoSerial) { $PocoSerial } else {
            (& $Adb devices | Select-String "^\S+\s+device$" | Where-Object { $_.Line -notmatch "^emulator-" } | Select-Object -First 1)
        }
        if (-not $poco) {
            Write-Warning "No physical Poco device attached; skipping Poco connected suite."
        } else {
            $targetSerial = if ($poco -is [string]) { $poco } else { ($poco.Line -split "\s+")[0] }
            Write-Host "=== RUNNING CONNECTED TESTS ON POCO ($targetSerial) ==="
            $env:ANDROID_SERIAL = $targetSerial
            & .\gradlew.bat :core:database:connectedDebugAndroidTest :core:inspector:connectedDebugAndroidTest :core:tunnel:connectedDebugAndroidTest "-Pprivacychecker.enableFirestack=true" --no-daemon
            if ($LASTEXITCODE -ne 0) { throw "Poco connected suite failed." }
        }
    }
} finally {
    if ($OwnedServerProc -and -not $OwnedServerProc.HasExited) {
        Stop-Process -Id $OwnedServerProc.Id -Force -ErrorAction SilentlyContinue
        Write-Host "Stopped task-owned test-endpoint server (PID $($OwnedServerProc.Id))."
    }
    if ($StartedEmulatorByScript -and -not $KeepEmulatorRunning -and $EmuSerial) {
        & $Adb -s $EmuSerial emu kill | Out-Null
        Write-Host "Stopped script-started emulator $EmuSerial."
    }
}
