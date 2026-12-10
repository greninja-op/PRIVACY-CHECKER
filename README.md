# PrivacyChecker — Android Privacy Auditor & Local Firewall

An Android privacy auditor and local `VpnService` firewall built with native **Kotlin**, **Jetpack Compose**, **Room**, and **AOSP `apksig`**, targeting `minSdk = 29` through `compileSdk / targetSdk = 36` (with Xiaomi Poco Android 14 as the first physical-device target).

## Three Questions This App Answers

1. **What can this app access?** Inspects runtime permissions (foreground-only, approximate, selected-media), normal install-time capabilities, special access & roles (distinguishing eligible components from active privileges or `Status unavailable`), signature/privileged permissions, delegated URI grants, identifiers, and cross-app/OS blind spots. Includes Xiaomi MIUI/HyperOS (`com.lbe.security.miui` / `com.android.permission.GET_INSTALLED_APPS`) runtime visibility detection and guidance in the `sideload` flavor, plus standalone (`OpenDocument`) and cryptographically validated split-APK set (`OpenMultipleDocuments`) inspection.
2. **What did this phone actually observe?** Logs local `VpnService` flows with explicit `ConnectivityManager.getConnectionOwnerUid` attribution (`Unique owner`, `Shared UID`, `Unknown owner`, `Unavailable`), visible TLS SNI vs candidate DNS evidence, and explicit encrypted-payload/loopback blind spots.
3. **What can I stop, what might break, and how do I undo?** Deterministic default-allow rule engine (`App-offline` > `IP` > `Host/Subdomain` > `Device-wide`), temporary timers, compatibility warnings on shared endpoints, guided Baseline-vs-Rule comparison, and 1-tap Undo.

## Module Layout

- `:core:model` — Pure-Kotlin domain models, evidence provenance (`OS-reported`, `Code match`, `Observed connection`, `Developer disclosure`, `Inferred`, `Unknown`), and rule/flow schemas.
- `:core:database` — Room 2.8.5 database with bounded flow aggregation, configurable retention, clear-history, rule undo log, and `RedactedReportExporter`.
- `:core:inspector` — `PackageInventoryScanner`, Xiaomi MIUI/HyperOS visibility diagnostics, bounded pure-Kotlin `BinaryXmlManifestParser` & `DexStringScanner`, clean-room `tracker_rules.json`, and `SafeApkInspector` (with `apksig` verification for standalone and split APK sets).
- `:core:tunnel` — `FirewallRuleEngine`, `UidAttributionCache`, `PacketCodec`, `TlsClientHelloParser`, `DnsPacketParser`, `EndpointParser`, `TunnelEngine` interface, `LocalSocketProxyTunEngine` (IPv4/IPv6 TCP + UDP protected socket forwarding), `FirestackTunnelEngine` (local-only `com.celzero:firestack:8134609734@aar` gVisor/netstack engine enabled via `-Pprivacychecker.enableFirestack=true`), and `PrivacyVpnService` (`specialUse` foreground service).
- `:app` — Jetpack Compose Material 3 app with **Apps**, **Activity**, **Rules**, **Settings**, and **App Report** (`Access`, `Connections`, `Tracker code`, `Controls`).
- `:fixtures:fixture-alpha` & `:fixtures:fixture-beta` — Test fixture apps for permissions, shared endpoints, loopback blind spots, and static-only tracker markers.
- `tools/test-endpoint/server.py` — Owned dual-stack IPv4/IPv6 HTTP+UDP verification server.

## Build Variants

- `sideload`: Includes `QUERY_ALL_PACKAGES` and `com.android.permission.GET_INSTALLED_APPS` for personal sideloading on the Poco Android 14 device.
- `playLimited`: Uses targeted `<queries>` without `QUERY_ALL_PACKAGES` or `GET_INSTALLED_APPS`, pairing with SAF standalone and split-APK import for unlisted APKs.

## Reproducible Build Instructions

### Prerequisites
- **JDK 17** (`JAVA_HOME=C:\Users\adith\PrivacyCheckerTools\jdk17`)
- **Android SDK** with `platforms;android-36`, `build-tools;36.0.0`, and `platform-tools` (`ANDROID_HOME=C:\Users\adith\AppData\Local\Android\Sdk`)
- **Gradle 8.13** wrapper (`gradlew`, `gradlew.bat`, `gradle/wrapper/gradle-wrapper.jar`)

### Windows (PowerShell)
```powershell
# 1. Default build (LocalSocketProxyTunEngine), unit tests, APKs, and Android Lint
.\gradlew.bat testDebugUnitTest :core:model:test :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :fixtures:fixture-alpha:assembleDebug :fixtures:fixture-beta:assembleDebug :app:lintSideloadDebug :app:lintPlayLimitedDebug --no-daemon

# 2. Firestack build (com.celzero:firestack:8134609734@aar + SHA-256 verification + gVisor engine)
.\gradlew.bat :core:tunnel:testDebugUnitTest :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :app:assembleSideloadRelease :app:assemblePlayLimitedRelease :app:assembleSideloadDebugAndroidTest :core:database:assembleDebugAndroidTest :core:inspector:assembleDebugAndroidTest :core:tunnel:assembleDebugAndroidTest :app:lintSideloadDebug :app:lintPlayLimitedDebug "-Pprivacychecker.enableFirestack=true" --no-daemon
```

### Linux / macOS
```bash
./gradlew testDebugUnitTest :core:model:test :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :fixtures:fixture-alpha:assembleDebug :fixtures:fixture-beta:assembleDebug :app:lintSideloadDebug :app:lintPlayLimitedDebug --no-daemon
./gradlew :core:tunnel:testDebugUnitTest :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :app:assembleSideloadRelease :app:assemblePlayLimitedRelease :app:assembleSideloadDebugAndroidTest :core:database:assembleDebugAndroidTest :core:inspector:assembleDebugAndroidTest :core:tunnel:assembleDebugAndroidTest :app:lintSideloadDebug :app:lintPlayLimitedDebug -Pprivacychecker.enableFirestack=true --no-daemon
```

## Verified Build, Test, Lint, and 16 KB ELF Status

All JVM unit tests, Debug/Release APK assemblies, AndroidX `androidTest` APK assemblies, SHA-256 Firestack verification, Android Lint checks (`lintSideloadDebug`, `lintPlayLimitedDebug`, `lintVitalSideloadRelease`, `lintVitalPlayLimitedRelease`), `apksigner`, and 16 KB ELF/`zipalign` checks were executed and passed on this workstation:
- **Unit tests:** **29 tests passed (0 failures, 0 errors, 0 skipped)** across `:core:database` (5), `:core:inspector` (9, including real `ApkSigner`-signed split-APK validation and Xiaomi MIUI diagnostics), and `:core:tunnel` (15) in both default and Firestack-enabled builds.
- **Android Lint:** **0 errors** (21 dependency-version warnings only) for both `:app:lintSideloadDebug` and `:app:lintPlayLimitedDebug`, plus `lintVitalSideloadRelease` and `lintVitalPlayLimitedRelease`.
- **Generated APK Artifacts (currently on disk):**
  - Sideload debug APK: `app/build/outputs/apk/sideload/debug/app-sideload-debug.apk`
  - Play-limited debug APK: `app/build/outputs/apk/playLimited/debug/app-playLimited-debug.apk`
  - Sideload & play-limited unsigned release APKs: `app/build/outputs/apk/sideload/release/app-sideload-release-unsigned.apk`, `app/build/outputs/apk/playLimited/release/app-playLimited-release-unsigned.apk`
  - Fixture APKs: `fixtures/fixture-alpha/build/outputs/apk/debug/fixture-alpha-debug.apk`, `fixtures/fixture-beta/build/outputs/apk/debug/fixture-beta-debug.apk`
  - Instrumentation (`androidTest`) APKs ready for connected execution: `app/build/outputs/apk/androidTest/sideload/debug/app-sideload-debug-androidTest.apk`, `core/database/build/outputs/apk/androidTest/debug/database-debug-androidTest.apk`, `core/inspector/build/outputs/apk/androidTest/debug/inspector-debug-androidTest.apk`, `core/tunnel/build/outputs/apk/androidTest/debug/tunnel-debug-androidTest.apk`
- **16 KB ELF Verification:** `lib/arm64-v8a/libgojni.so`, `lib/x86_64/libgojni.so`, `lib/arm64-v8a/libandroidx.graphics.path.so`, and `lib/x86_64/libandroidx.graphics.path.so` inside the built APKs all report `PT_LOAD p_align = 0x4000` (16 KB). Firestack AAR SHA-256 verified at build time: `6423d1de8a793e191d8120a4377da57dd934c5dd04da645730ba7eee77568481`.
- **On-device / Connected Tests Status:** **PENDING** — `adb devices -l` reported 0 attached devices/emulators on this workstation. Once your Xiaomi Poco (Android 14) or emulator is connected, run `.\gradlew.bat :core:database:connectedDebugAndroidTest :core:inspector:connectedDebugAndroidTest :core:tunnel:connectedDebugAndroidTest :app:connectedSideloadDebugAndroidTest "-Pprivacychecker.enableFirestack=true"` and follow [docs/verification-plan.md](docs/verification-plan.md).
