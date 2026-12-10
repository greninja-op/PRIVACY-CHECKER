package com.privacychecker.core.tunnel

/**
 * Integration specification for Celzero Firestack (com.celzero:firestack:8134609734@aar, MPL-2.0).
 *
 * When `-Pprivacychecker.enableFirestack=true` is set:
 * 1. The build verifies the resolved AAR SHA-256 checksum matches [PINNED_AAR_SHA256]
 *    and bundles `jni/<abi>/libgojni.so` (16 KB ELF LOAD alignment on arm64-v8a and x86_64).
 * 2. [FirestackTunnelEngine] implements [TunnelEngine] using Firestack's local-only configuration
 *    (no remote VPN gateway, no cloud DNS override unless user-configured, system DNS via
 *    `Intra.setSystemDNS`, and `protect()`/`bind4()`/`bind6()` wired to [SocketProtector]).
 * 3. [FirewallRuleEngine] is enforced inside Firestack's `Bridge.flow()` and `Bridge.onQuery()`
 *    callbacks so allowed TCP+UDP flows are forwarded by gVisor/netstack and denied flows
 *    are rejected with readable decision reasons; `onRulesUpdated` closes newly blocked active CIDs.
 * 4. MPL-2.0 notices and transitive Go dependency inventory are maintained in THIRD_PARTY_NOTICES.md
 *    and docs/research.md.
 */
object FirestackEngineSpec {
    const val PINNED_COORDINATE = "com.celzero:firestack:8134609734@aar"
    const val PINNED_AAR_SHA256 = "6423D1DE8A793E191D8120A4377DA57DD934C5DD04DA645730BA7EEE77568481"
    const val LICENSE = "MPL-2.0"
    val isFirestackBundledInBuild: Boolean = BuildConfig.FIRESTACK_ENABLED
}
