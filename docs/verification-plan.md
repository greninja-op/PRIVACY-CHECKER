# Verification & Poco Android 14 Trial Plan

## Host Build, Unit Test, Lint & Binary Verification Record

Executed on this workstation (`JAVA_HOME=C:\Users\adith\PrivacyCheckerTools\jdk17`, `ANDROID_HOME=C:\Users\adith\AppData\Local\Android\Sdk`):

1. **Default Build (`privacychecker.enableFirestack=false`)**
   - Command:
     ```powershell
     .\gradlew.bat testDebugUnitTest :core:model:test :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :fixtures:fixture-alpha:assembleDebug :fixtures:fixture-beta:assembleDebug :app:lintSideloadDebug :app:lintPlayLimitedDebug --no-daemon
     ```
   - Result: `BUILD SUCCESSFUL` — 29 JVM unit tests passed (0 failed, 0 skipped); `lintSideloadDebug` and `lintPlayLimitedDebug` reported **0 errors, 21 warnings**.
2. **Firestack Build (`-Pprivacychecker.enableFirestack=true`, `com.celzero:firestack:8134609734@aar`)**
   - Command:
     ```powershell
     .\gradlew.bat :core:tunnel:testDebugUnitTest :app:assembleSideloadDebug :app:assemblePlayLimitedDebug :app:lintSideloadDebug :app:lintPlayLimitedDebug "-Pprivacychecker.enableFirestack=true" --no-daemon
     ```
   - Result: `BUILD SUCCESSFUL` — `verifyFirestackAarChecksum` verified SHA-256 `6423d1de8a793e191d8120a4377da57dd934c5dd04da645730ba7eee77568481`; `:core:tunnel:testDebugUnitTest` passed (15/15) and full `testDebugUnitTest` passed (29/29); `lintSideloadDebug` and `lintPlayLimitedDebug` reported **0 errors, 21 warnings**.
3. **Generated APK Artifacts & 16 KB ELF / `zipalign` / `apksigner` Checks**
   - `app/build/outputs/apk/sideload/debug/app-sideload-debug.apk` (138,868,534 bytes) — `zipalign -c -P 16 4` exit 0, `apksigner` verified; `lib/arm64-v8a/libgojni.so`, `lib/x86_64/libgojni.so`, `lib/arm64-v8a/libandroidx.graphics.path.so`, `lib/x86_64/libandroidx.graphics.path.so` all `PT_LOAD p_align = 0x4000`.
   - `app/build/outputs/apk/playLimited/debug/app-playLimited-debug.apk` (138,868,534 bytes) — `zipalign -c -P 16 4` exit 0, `apksigner` verified; same 16 KB ELF alignment.
   - `fixtures/fixture-alpha/build/outputs/apk/debug/fixture-alpha-debug.apk` (6,544,449 bytes) — `zipalign -c -P 16 4` exit 0, `apksigner` verified.
   - `fixtures/fixture-beta/build/outputs/apk/debug/fixture-beta-debug.apk` (6,467,442 bytes) — `zipalign -c -P 16 4` exit 0, `apksigner` verified.
4. **Unit Test Breakdown (29 passed, 0 failed, 0 errors, 0 skipped)**
   - `:core:database` (`RedactedReportExporterTest`: 3/3, `SignerChangePolicyTest`: 2/2): 5/5 passed
   - `:core:inspector` (`SafeApkInspectorTest`: 6/6 passed, `PackageVisibilityDiagnosticsTest`: 3/3 passed): 9/9 passed
   - `:core:tunnel` (`EndpointParserTest`: 2/2, `FirewallRuleEngineTest`: 6/6, `PacketParsersTest`: 5/5, `UidAttributionCacheTest`: 2/2): 15/15 passed
5. **Connected / Physical Device Verification Status**
   - **`adb devices -l`:** **0 devices attached** — Phases 1–5 live emulator and physical Xiaomi Poco Android 14 verification remain **PENDING** until an authorized device/emulator is attached via ADB.
   - **Prebuilt Instrumentation & Release Artifacts Ready on Disk:**
     - `app/build/outputs/apk/androidTest/sideload/debug/app-sideload-debug-androidTest.apk` (`MainActivityNavigationTest`, `PrivacyCheckerUiSmokeTest`)
     - `core/database/build/outputs/apk/androidTest/debug/database-debug-androidTest.apk`
     - `core/inspector/build/outputs/apk/androidTest/debug/inspector-debug-androidTest.apk`
     - `core/tunnel/build/outputs/apk/androidTest/debug/tunnel-debug-androidTest.apk`
     - `app/build/outputs/apk/sideload/release/app-sideload-release-unsigned.apk` & `app/build/outputs/apk/playLimited/release/app-playLimited-release-unsigned.apk` (`lintVital*Release` passed with 0 errors)
   - Once the Xiaomi Poco (Android 14) is connected via ADB, run:
     ```powershell
     .\gradlew.bat :core:database:connectedDebugAndroidTest :core:inspector:connectedDebugAndroidTest :core:tunnel:connectedDebugAndroidTest :app:connectedSideloadDebugAndroidTest "-Pprivacychecker.enableFirestack=true" --no-daemon
     ```

---

## Phase 1: Inventory & APK Inspection *(Pending Device)*
1. Install `:app` (`sideloadDebug` and `playLimitedDebug`) and `:fixtures:fixture-alpha`, `:fixtures:fixture-beta`.
2. Open **PrivacyChecker -> Apps**:
   - Confirm `sideload` lists `Fixture Alpha`, `Fixture Beta`, and user/system packages (with system filter toggle).
   - On Xiaomi Poco Android 14, verify `com.android.permission.GET_INSTALLED_APPS` / `com.lbe.security.miui` runtime prompt and guidance banner if visibility is restricted, then grant visibility and confirm installed user apps appear.
   - Confirm `playLimited` discloses targeted visibility scope in the banner and allows SAF **Import APK** (`OpenDocument`) on `fixture-beta-debug.apk` and **Import Split APKs** (`OpenMultipleDocuments`) on a matching signed base + split APK set (and rejects mismatched packageName/versionCode/signer splits).
3. Inspect `Fixture Alpha`:
   - Confirm `INTERNET` is shown under **Normal install-time permissions** (`GRANTED`) while `CAMERA` and `ACCESS_FINE_LOCATION` are shown under **Runtime permissions** (`DENIED` before prompt).
   - Open **App Details** from Controls/Access, grant `CAMERA`, press Back, and verify `onResume()` refreshes state to `GRANTED`.
4. Inspect `Fixture Beta` (installed and via SAF APK import):
   - Confirm **Tracker code** reports `Synthetic Fixture Analytics SDK` (`Code match`) even with zero network activity.
   - Confirm **Scan Scope** reports base APK scanned, splits if any, native ABIs, and `apksig` status.

## Phase 2: Forwarding & Attribution (Owned Test Endpoint) *(Pending Device)*
1. Start the owned dual-stack test server on the host:
   ```bash
   python tools/test-endpoint/server.py --http-port 8080 --udp-port 9090
   ```
2. On an Android emulator (where `10.0.2.2` reaches host loopback; on physical Poco use host LAN IP), start PrivacyChecker in **Monitor** mode.
3. In `Fixture Alpha`, set the endpoint host (`10.0.2.2` on emulator, host LAN IP on physical Poco) and tap **Call Shared Endpoint** (HTTP/TCP), **Send Encrypted HTTPS Probe** (TLS/TCP), and **Send UDP Probe**.
4. Verify:
   - `server.py` logs incoming requests.
   - PrivacyChecker **Activity** logs `com.privacychecker.fixture.alpha` with `Unique app owner` attribution and matching hit/byte counts.

## Phase 3: Blocking & Comparison *(Pending Device)*
1. Apply **App-wide offline** rule to `Fixture Alpha` in PrivacyChecker **Enforce Rules** mode.
2. Trigger `Fixture Alpha` probes and `Fixture Beta` probes:
   - Verify `server.py` receives **0** requests from `Fixture Alpha` during the blocked window.
   - Verify `Fixture Beta` succeeds and reaches `server.py`.
3. Test **Exact Host**, **Subdomain**, **IP**, **15-minute temporary rule** expiry, and **Undo**.
4. Test **Shared Endpoint Compatibility Cost**: block the shared host in `Fixture Alpha` and record in **Guided Comparison** that both useful and analytics calls break (`Feature broken`), then click **Undo**.
5. Test **UID Reuse / App Update**: uninstall `Fixture Alpha`, reinstall, and verify `PrivacyVpnService`'s `PackageReceiver` invalidates cached UID mappings; simulate signer change and verify rules pause pending reconfirmation.

## Phase 4: Blind Spots & Interruptions *(Pending Device)*
1. Tap **Loopback Blind-Spot Probe (`127.0.0.1:18080`)** in `Fixture Alpha`: verify HTTP returns `200` directly to the app while `VpnService` logs 0 loopback packets.
2. Tap **Send Encrypted HTTPS Probe (:8443)** in `FixtureAlphaActivity` (carrying `known_secret_field=alpha_tls_secret_42`): verify `VpnService` logs destination IP/port and `encryptedPayloadBlindSpotNote` explicitly states payload fields are unknown.
3. Verify `Fixture Beta` shows `Code match` for `NoOpMarker` with 0 observed connections.
4. Exercise service stop/kill, starting a competing VPN (`onRevoke()` -> state `Stopped`), Wi-Fi <-> Cellular transitions (`NetworkCallback`), Private DNS, and Always-On/Lockdown VPN settings.

## Phase 5: Xiaomi Poco (Android 14) Physical Device Trial
*Status: **PENDING** (0 devices attached via `adb devices -l`; requires authorized physical Xiaomi Poco Android 14 device + test accounts).*

Record for each app (`Instagram`, `WhatsApp`, `Facebook`):
- Device model & MIUI/HyperOS Android 14 build ID
- App version & signing digest
- Runtime & special-access permission state before test
- Network (`Wi-Fi` / `Cellular`) & observation window
- Test actions:
  1. Open app & load feed / chat list (baseline)
  2. Apply 1 candidate block or app-offline rule, repeat action, record `Working` / `Broken`
  3. Undo rule and re-test recovery
- **Epistemic Rule:** Never infer payload contents or ranking signals from domain hits, byte counts, or timing correlation.
