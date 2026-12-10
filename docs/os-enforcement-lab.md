# Optional OS Enforcement Lab (Separate from Stock Release)

The OS Enforcement Lab is an isolated workstation/emulator track designed to demonstrate OS-level enforcement boundaries without modifying or unlocking the user's stock Poco device.

## Target Environment
- **Recommended target:** AOSP Cuttlefish (`aosp-main` or `android14-release`) on a Linux x86_64/arm64 workstation with KVM, or an AOSP userdebug emulator image.
- **Stock product separation:** No OS-lab patches, fixture endpoints, or profiler bridges are shipped in `:app` production builds.

## Lab Experiments & Acceptance Protocol
1. **Per-UID Egress Policy (eBPF / ConnectivityManager):**
   - Measure active & new IPv4/IPv6 TCP and UDP connections using `fixtures:fixture-alpha` (denied UID) vs `fixtures:fixture-beta` (allowed UID) against `tools/test-endpoint/server.py`.
   - Verify policy disable restores `fixture-alpha` connectivity.
2. **Cooperative Signal Omission vs Network Denial:**
   - In `fixture-alpha` (`Cooperative ML Trace Run`), compare:
     - **UID network denial:** `android.os.Trace` (`pc_fixture:inference_run:<runId>`) still executes locally while `http_send` fails/withholds.
     - **Cooperative policy toggle:** omitting the signal at `transform_bind` or skipping `inference_run` prevents execution cleanly.
3. **Narrow Framework Mediation Prototype (e.g., Synthetic Battery Visibility):**
   - Document both `BatteryManager.getIntProperty(...)` and `Intent.ACTION_BATTERY_CHANGED` sticky broadcast paths.
   - Measure side effects and explicitly surface cached/derived fallback gaps.

## Current Status
- Stock app (`:app`) and cooperative trace fixtures (`:fixtures:fixture-alpha`) are implemented and built independently of AOSP Cuttlefish availability.
- **Verified on WSL2 AOSP Cuttlefish (`17174557/aosp_cf_x86_64_only_phone-userdebug`, Linux `6.18.58.1-microsoft-standard-WSL2` with `/dev/kvm`, `cvd` `1.57.15`):**
  - **Experiment 1 (Per-UID Egress Policy, `UID_ALPHA=10125` vs `UID_BETA=10126`):**
    - Baseline (no UID block): `CF_BASELINE_DELTA=4` (HTTP `/api/useful`, `/api/analytics`, HTTPS `/api/encrypted`, UDP `ALPHA_UDP_PROBE`, plus Beta `/api/beta-health`).
    - Per-UID egress block (`iptables`/`ip6tables -m owner --uid-owner 10125 -j REJECT`): `CF_UID_BLOCK_ALPHA_DELTA=0` while `CF_UID_BLOCK_BETA_DELTA=1` in the same window.
    - Policy disabled: `CF_RESTORE_ALPHA_DELTA=2` (Alpha connectivity restored).
  - **Experiment 2 (Local Inference Under Network Denial):**
    - Triggered `Cooperative ML Trace Run` while UID `10125` egress was rejected: `run=5cf33488 score=0.89500004 http=ConnectException`, `CF_COOP_NETWORK_DELTA=0` — confirming local computation still ran while egress was blocked.
  - **Stock App Launch:** `com.privacychecker.app.sideload/.MainActivity` launched cleanly (`938ms`).
