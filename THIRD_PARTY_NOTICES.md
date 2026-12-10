# Third-Party Notices & License Compliance

PrivacyChecker is structured as an original Kotlin/Android codebase (Apache-2.0 style clean-room implementation). No GPL or AGPL source code from reference repositories (`PCAPdroid`, `NetGuard`, `TrackerControl`, `AppManager`, `Exodus`) was copied into this repository.

## Bundled / Declared Dependencies

1. **AndroidX, Jetpack Compose, Room, Lifecycle, Navigation, Core KTX**
   - License: Apache License 2.0
   - Copyright: The Android Open Source Project

2. **Kotlin Standard Library & Kotlinx Coroutines / Serialization**
   - License: Apache License 2.0
   - Copyright: JetBrains s.r.o. and contributors

3. **Android `apksig` (`com.android.tools.build:apksig:8.11.0`)**
   - License: Apache License 2.0
   - Copyright: The Android Open Source Project
   - Usage: Safe signature verification (`ApkVerifier`) for inspected/imported standalone and split APK archives in `:core:inspector`.

4. **Celzero Firestack (`com.celzero:firestack:8134609734@aar`)** *(Optional / Enabled via `-Pprivacychecker.enableFirestack=true`)*
   - Pinned AAR SHA-256: `6423D1DE8A793E191D8120A4377DA57DD934C5DD04DA645730BA7EEE77568481`
   - License: **Mozilla Public License 2.0 (MPL-2.0)**
   - Upstream repository: `https://github.com/celzero/firestack` (pinned commit `8134609734`)
   - Transitive Go module licenses inside `firestack/go.mod`:
     - `github.com/celzero/gotrie`: MPL-2.0
     - `gvisor.dev/gvisor`: Apache-2.0
     - `golang.zx2c4.com/wireguard`, `github.com/cloudflare/odoh-go`, `github.com/jedisct1/{go-dnsstamps,xsecretbox}`, `github.com/k-sone/critbitgo`, `github.com/txthinking/{socks5,runnergroup}`, `github.com/crazy-max/xgo`, `github.com/Snawoot/{opera-proxy,go-http-digest-auth-client}`, `github.com/aead/{chacha20,poly1305}`: MIT
     - Go stdlib, `golang.org/x/*`, `github.com/miekg/dns`, `github.com/elazarl/goproxy`, `github.com/noql-net/certpool`, `github.com/cloudflare/circl`, `github.com/tailscale/depaware`, `git.schwanenlied.me/yawning/x448.git` (BSD-3-Clause/CC0): BSD-3-Clause
     - `github.com/cisco/{go-hpke,go-tls-syntax}`: BSD-2-Clause
     - `github.com/coder/websocket`: ISC
   - **MPL-2.0 Obligation:** When distributing a build with `privacychecker.enableFirestack=true` (or any modified MPL-2.0 source files from Firestack), keep MPL-2.0 notices intact and make the source code of the Firestack library (including any modifications to MPL-covered files) available under MPL-2.0.

5. **Clean-Room Tracker Ruleset (`core/inspector/src/main/assets/tracker_rules.json`)**
   - Authored cleanly for PrivacyChecker using public SDK package namespace prefixes and synthetic fixture markers (`com/privacychecker/fixture/synthetictracker/`).
   - If integrating the full Exodus Privacy database in future builds, comply with **ODbL-1.0 / DbCL-1.0** attribution and share-alike database obligations.
