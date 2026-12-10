<#
.SYNOPSIS
    Repeatable host, emulator, E2E forwarding, and physical Poco verification runner for PrivacyChecker.
#>
param(
    [ValidateSet("default", "firestack", "both")]
    [string]$EngineMode = "both",
    [switch]$RunHostSuite = $true,
    [switch]$RunEmulatorSuite = $true,
    [switch]$RunE2EForwarding = $false,
    [switch]$RunPocoSuite = $false,
    [string]$AvdName = "pc_api34_x86_64",
    [string]$PocoSerial = "",
    [string]$EndpointLanIp = "",
    [int]$HttpPort = 8080,
    [int]$HttpsPort = 8443,
    [int]$UdpPort = 9090,
    [switch]$KeepEmulatorRunning = $false,
    [switch]$DryRun = $false,
    [switch]$RunSelfTests = $false
)

$ErrorActionPreference = "Stop"

function Resolve-Jdk17 {
    $candidates = @(
        $env:JAVA_HOME,
        "$env:USERPROFILE\PrivacyCheckerTools\jdk17",
        "$env:ProgramFiles\Eclipse Adoptium\jdk-17*",
        "$env:ProgramFiles\Java\jdk-17*"
    ) | Where-Object { $_ }
    foreach ($pat in $candidates) {
        $resolved = Get-Item $pat -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($resolved -and (Test-Path "$($resolved.FullName)\bin\java.exe")) {
            return $resolved.FullName
        }
    }
    throw "JDK 17 not found. Set JAVA_HOME."
}

function Resolve-AndroidSdk {
    $candidates = @(
        $env:ANDROID_HOME,
        $env:ANDROID_SDK_ROOT,
        "$env:LOCALAPPDATA\Android\Sdk"
    ) | Where-Object { $_ }
    foreach ($c in $candidates) {
        if (Test-Path "$c\platform-tools\adb.exe") { return $c }
    }
    throw "Android SDK not found. Set ANDROID_HOME."
}

function Resolve-PythonBin {
    $cmds = Get-Command python, python3 -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike "*\WindowsApps\*" }
    if ($cmds) { return ($cmds | Select-Object -First 1).Source }
    $found = Get-ChildItem "$env:LOCALAPPDATA\Programs\Python" -Filter "python.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { return $found.FullName }
    return $null
}

function Select-TargetSerial {
    param(
        [string[]]$AdbDeviceLines,
        [string]$RequestedSerial,
        [ValidateSet("emulator", "physical")]
        [string]$Kind,
        [switch]$WaitForOnline
    )
    $parsed = foreach ($line in $AdbDeviceLines) {
        if ($line -match "^(\S+)\s+(device|unauthorized|offline)(?:\s+.*)?$") {
            [PSCustomObject]@{ Serial = $Matches[1]; State = $Matches[2] }
        }
    }
    if ($RequestedSerial) {
        $match = $parsed | Where-Object { $_.Serial -eq $RequestedSerial } | Select-Object -First 1
        if (-not $match) { throw "Requested $Kind serial '$RequestedSerial' not found in adb devices." }
        if ($match.State -ne "device") { throw "Requested $Kind '$RequestedSerial' is '$($match.State)' (must be authorized 'device')." }
        return $match.Serial
    }
    $filtered = if ($Kind -eq "emulator") {
        $parsed | Where-Object { $_.Serial -like "emulator-*" }
    } else {
        $parsed | Where-Object { $_.Serial -notlike "emulator-*" }
    }
    $unauth = $filtered | Where-Object { $_.State -ne "device" }
    $ready = @($filtered | Where-Object { $_.State -eq "device" })
    if ($ready.Count -eq 0 -and $unauth) {
        if ($WaitForOnline -and $unauth[0].State -eq "offline") { return $null }
        throw "$Kind device '$($unauth[0].Serial)' is '$($unauth[0].State)'. Authorize USB debugging on the device."
    }
    if ($ready.Count -gt 1) {
        throw "Multiple $Kind devices attached ($($ready.Serial -join ', ')). Pass an explicit serial."
    }
    if ($ready.Count -eq 0) { return $null }
    return $ready[0].Serial
}

function Test-PortInUse {
    param([int]$Port)
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(250, $false)) {
            $client.EndConnect($iar)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

if ($RunSelfTests) {
    # 1. Two emulators ambiguity test
    $twoEmus = @("emulator-5554 device", "emulator-5556 device")
    $threwMulti = $false
    try { Select-TargetSerial -AdbDeviceLines $twoEmus -Kind emulator | Out-Null } catch { $threwMulti = $true }
    if (-not $threwMulti) { throw "Self-test failed: expected ambiguity error for two emulators." }

    # 2. Unauthorized phone rejection test
    $unauthPhone = @("8TCABAIFWOZTDICI unauthorized")
    $threwUnauth = $false
    try { Select-TargetSerial -AdbDeviceLines $unauthPhone -Kind physical | Out-Null } catch { $threwUnauth = $true }
    if (-not $threwUnauth) { throw "Self-test failed: expected unauthorized phone error." }

    # 3. Port collision test
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $busyPort = $listener.LocalEndpoint.Port
    try {
        if (-not (Test-PortInUse -Port $busyPort)) { throw "Self-test failed: port collision not detected." }
    } finally {
        $listener.Stop()
    }
    Write-Host "RUNNER_SELF_TESTS_PASSED"
    exit 0
}

$PrevJavaHome = $env:JAVA_HOME
$PrevAndroidHome = $env:ANDROID_HOME
$PrevAndroidSerial = $env:ANDROID_SERIAL
$OwnedServerProc = $null
$OwnedEmulatorProc = $null
$OwnedEmulatorSerial = $null

try {
    $env:JAVA_HOME = Resolve-Jdk17
    $SdkRoot = Resolve-AndroidSdk
    $env:ANDROID_HOME = $SdkRoot
    $Adb = "$SdkRoot\platform-tools\adb.exe"
    $EmulatorExe = "$SdkRoot\emulator\emulator.exe"
    $PythonExe = Resolve-PythonBin

    Write-Host "JAVA_HOME=$($env:JAVA_HOME)"
    Write-Host "ANDROID_HOME=$SdkRoot"
    Write-Host "PYTHON=$PythonExe"

    $engineFlags = switch ($EngineMode) {
        "default" { @("false") }
        "firestack" { @("true") }
        "both" { @("false", "true") }
    }

    if ($DryRun) {
        Write-Host "DRY_RUN: engineFlags=$($engineFlags -join ','); AvdName=$AvdName; HttpPort=$HttpPort"
        exit 0
    }

    if ($RunHostSuite) {
        foreach ($fs in $engineFlags) {
            Write-Host "=== HOST SUITE (enableFirestack=$fs) ==="
            & .\gradlew.bat testDebugUnitTest :core:model:test :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :app:assembleSideloadRelease :app:assemblePlayLimitedRelease :app:lintSideloadDebug :app:lintPlayLimitedDebug "-Pprivacychecker.enableFirestack=$fs" --no-daemon
            if ($LASTEXITCODE -ne 0) { throw "Host suite failed for enableFirestack=$fs" }
        }
    }

    if ($RunEmulatorSuite -or $RunE2EForwarding -or $RunPocoSuite) {
        if (-not $PythonExe) { throw "Python not found for test-endpoint/server.py" }
        if (Test-PortInUse -Port $HttpPort) { throw "Port $HttpPort is already in use (port collision)." }
        $OwnedServerProc = Start-Process -FilePath $PythonExe -ArgumentList "tools\test-endpoint\server.py", "--http-port", $HttpPort, "--https-port", $HttpsPort, "--udp-port", $UdpPort -PassThru -WindowStyle Hidden
        $srvDeadline = (Get-Date).AddSeconds(15)
        $srvReady = $false
        while ((Get-Date) -lt $srvDeadline) {
            try {
                $st = Invoke-RestMethod "http://127.0.0.1:$HttpPort/__stats" -TimeoutSec 2
                if ($st.capabilities.http_v4) { $srvReady = $true; break }
            } catch {}
            Start-Sleep -Milliseconds 300
        }
        if (-not $srvReady) { throw "Test endpoint server failed readiness check on port $HttpPort." }
        Write-Host "Endpoint server ready on HTTP:$HttpPort UDP:$UdpPort"
    }

    if ($RunEmulatorSuite -or $RunE2EForwarding) {
        if (-not (Test-Path $EmulatorExe)) { throw "Emulator binary missing at $EmulatorExe" }
        & $EmulatorExe -accel-check
        $avds = & $EmulatorExe -list-avds
        if ($avds -notcontains $AvdName) { throw "AVD '$AvdName' not found." }

        $adbLines = & $Adb devices
        $emuSerial = Select-TargetSerial -AdbDeviceLines $adbLines -Kind emulator -WaitForOnline
        if ($emuSerial) {
            $runningAvd = (& $Adb -s $emuSerial emu avd name 2>$null | Select-Object -First 1).Trim()
            if ($runningAvd -ne $AvdName) {
                throw "Running emulator '$emuSerial' is '$runningAvd', not '$AvdName'."
            }
        } else {
            $OwnedEmulatorProc = Start-Process -FilePath $EmulatorExe -ArgumentList "-avd", $AvdName, "-no-snapshot-load", "-no-audio", "-gpu", "swiftshader_indirect" -PassThru -WindowStyle Minimized
            $deadline = (Get-Date).AddSeconds(120)
            while ((Get-Date) -lt $deadline) {
                $cand = Select-TargetSerial -AdbDeviceLines (& $Adb devices) -Kind emulator -WaitForOnline
                if ($cand) {
                    $prevEap = $ErrorActionPreference
                    $ErrorActionPreference = "Continue"
                    $boot = ((& $Adb -s $cand shell getprop sys.boot_completed 2>&1) | Out-String).Trim()
                    $pm = ((& $Adb -s $cand shell pm path android 2>&1) | Out-String).Trim()
                    $ErrorActionPreference = $prevEap
                    if ($boot -eq "1" -and $pm -match "package:") {
                        $emuSerial = $cand
                        $OwnedEmulatorSerial = $cand
                        break
                    }
                }
                Start-Sleep -Seconds 2
            }
            if (-not $emuSerial) { throw "Emulator boot timed out for '$AvdName'." }
        }
        & $Adb -s $emuSerial shell wm dismiss-keyguard | Out-Null
        & $Adb -s $emuSerial shell input keyevent 82 | Out-Null

        if ($RunEmulatorSuite) {
            $env:ANDROID_SERIAL = $emuSerial
            foreach ($fs in $engineFlags) {
                Write-Host "=== EMULATOR CONNECTED SUITE ($emuSerial, enableFirestack=$fs) ==="
                & .\gradlew.bat :app:installSideloadDebug :fixtures:fixture-alpha:installDebug :fixtures:fixture-beta:installDebug :app:connectedSideloadDebugAndroidTest :core:database:connectedDebugAndroidTest :core:inspector:connectedDebugAndroidTest :core:tunnel:connectedDebugAndroidTest "-Pprivacychecker.enableFirestack=$fs" --no-daemon --max-workers=1
                if ($LASTEXITCODE -ne 0) { throw "Emulator connected suite failed (enableFirestack=$fs)" }
            }
        }
    }

    if ($RunPocoSuite) {
        $poco = Select-TargetSerial -AdbDeviceLines (& $Adb devices) -RequestedSerial $PocoSerial -Kind physical
        if (-not $poco) { throw "No physical Poco device attached." }
        $env:ANDROID_SERIAL = $poco
        Write-Host "=== POCO LIBRARY CONNECTED SUITE ($poco) ==="
        & .\gradlew.bat :core:database:connectedDebugAndroidTest :core:inspector:connectedDebugAndroidTest :core:tunnel:connectedDebugAndroidTest "-Pprivacychecker.enableFirestack=true" --no-daemon --max-workers=1
        if ($LASTEXITCODE -ne 0) { throw "Poco connected suite failed." }
    }
} finally {
    $env:JAVA_HOME = $PrevJavaHome
    $env:ANDROID_HOME = $PrevAndroidHome
    $env:ANDROID_SERIAL = $PrevAndroidSerial
    if ($OwnedServerProc -and -not $OwnedServerProc.HasExited) {
        Stop-Process -Id $OwnedServerProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($OwnedEmulatorProc -and -not $KeepEmulatorRunning) {
        if ($OwnedEmulatorSerial) { & $Adb -s $OwnedEmulatorSerial emu kill | Out-Null }
        if (-not $OwnedEmulatorProc.HasExited) {
            Stop-Process -Id $OwnedEmulatorProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
}
