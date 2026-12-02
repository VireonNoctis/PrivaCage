# PrivaCage

<!-- REPOSITORY-HEALTH:START -->
[![Code quality](https://github.com/VireonNoctis/PrivaCage/actions/workflows/repository-health.yml/badge.svg?branch=main)](https://github.com/VireonNoctis/PrivaCage/actions/workflows/repository-health.yml)
[![Top language](https://img.shields.io/github/languages/top/VireonNoctis/PrivaCage?style=flat-square)](https://github.com/VireonNoctis/PrivaCage)
[![Languages](https://img.shields.io/github/languages/count/VireonNoctis/PrivaCage?style=flat-square)](https://github.com/VireonNoctis/PrivaCage)
[![Automated tech stack](https://img.shields.io/badge/tech_stack-auto--detected-64748b?style=flat-square)](TECH_STACK.md)
<!-- REPOSITORY-HEALTH:END -->

**Understand what your device exposes. Block what you can. Know what you cannot.**

PrivaCage is an open-source, local-first privacy auditing project. It combines evidence-backed tracker intelligence, a bounded Android DNS filter, local APK and permission audits, encrypted configuration transfer, metadata inspection, and reversible Windows privacy-policy controls.

PrivaCage is **not** an anonymity product or a universal monitoring agent. Ordinary apps cannot reliably inspect every other app, override all OS permissions, decrypt arbitrary application traffic, or control firmware and manufacturer services. Those boundaries are part of the design—not fine print.

> **Project status: EXPERIMENTAL — Android 0.2.0-experimental.** Treat this build as a development/evaluation release, not a production security product. New platform checks require physical-device and OEM validation. The cellular warning is informational: it cannot disable 2G, identify false base stations, or inspect the modem's encryption state.

## Contents

- [Project status](#project-status)
- [Core capabilities](#core-capabilities)
- [Android DNS policy and packet engine](#android-dns-policy-and-packet-engine)
- [Tracker intelligence](#tracker-intelligence)
- [APK and permission auditing](#apk-and-permission-auditing)
- [Encrypted profiles and sync](#encrypted-profiles-and-sync)
- [Privacy-focused app alternatives](#privacy-focused-app-alternatives)
- [Windows privacy audit and hardening](#windows-privacy-audit-and-hardening)
- [Web and iOS](#web-and-ios)
- [Architecture and repository map](#architecture-and-repository-map)
- [Development and validation](#development-and-validation)
- [Security boundaries](#security-boundaries)
- [Research and contribution](#research-and-contribution)
- [License](#license)

## Project status

Features do not all have the same maturity. A coded path is not the same as a tested device behavior. The [requirements and integration matrix](docs/roadmap/requirements-matrix.md) tracks dependencies, end-to-end evidence and external gates across the full product.

| Area | Current status | What that means |
|---|---|---|
| Tracker intelligence | Expanded catalogue; schema v1 | 25 source-backed indicator records with typed domain/SDK indicators, confidence, status, review date and evidence links. Useful but not comprehensive. |
| Android DNS policy | Implemented core | Validates a restricted classic-DNS subset, normalizes host rules, and produces explicit allow/block/malformed results. |
| Guided DNS setup | Partial; local rule-planning and encrypted-save flow | Recommended and advanced profiles preview the complete hostname set, exclude review-only/SDK-only catalogue indicators, preserve manual rules, and save through the same encrypted configuration store. Saving does not start the VPN or configure OS permissions. |
| Android DNS packet engine | IPv4 + constrained IPv6 UDP-DNS path | Validates packet lengths/checksums, blocks configured names, forwards allowed queries, and builds packet responses. IPv6 extension headers, fragments and jumbograms are intentionally rejected. |
| Android VPN adapter | Early implementation; device validation pending | Routes only the configured virtual IPv4/IPv6 DNS endpoints, protects upstream sockets, supports optional DNS-over-TLS, and reports aggregate counters. It is not a general traffic VPN. |
| DNS event history and destination review | Partial; opt-in and local | Optional encrypted history is capped at 100 events with 1/7/30-day retention. Destination review groups valid forwarded DNS hostnames. A separate activity-change review compares two six-hour windows and emits conservative first-seen-in-window or query-volume cues only when the retained sample is sufficient and not at the record cap. Its foreground worker rejects overlapping reads, cancels on Activity stop, shuts down on destroy, rechecks history consent before display and ignores stale callbacks; it does not identify an initiating app or prove a connection/data transfer. |
| In-app tracker list | Bundled catalogue and explicit import | Evidence and lifecycle status are inspectable. Only active domain indicators can be added to the rule editor; the user must save the resulting rules. |
| APK static audit | Local static inspection | Reports package/version/target SDK, requested permissions, exported components, SHA-256, signer metadata, APK signature integrity and bounded DEX string matches. |
| Permission audit | Launcher-visible inventory + local drift baseline | Compares dangerous-permission declarations/grant flags only on complete scans. PR #26 caps scans at 512 declared permissions per package and 50,000 per scan; over-limit scans do not compare or replace the encrypted baseline. Exact head `3d73afd` passed all nine workflow runs; physical-device validation remains pending. No claim to see every installed/system package or live permission use. |
| Encrypted profile transfer | Android implementation + shared format | PCAGE01 passphrase-encrypted profile files use Argon2id and AES-256-GCM. This protects file contents but does not authenticate the sender. |
| E2EE sync | Rust protocol/relay and Android integration | Uses device identity, signed trust-roster state and encrypted payloads. Physical-device lifecycle, recovery and end-to-end integration still require validation. |
| Metadata inspection/scrubbing | Rust image core + Kotlin/JVM Office package adapter + Android UI | Handles JPEG, PNG and WebP plus relationship-linked Core, Extended and Custom property parts in transitional DOCX, XLSX and PPTX. OPC part names are matched case-insensitively; duplicate/colliding paths, ambiguous or external metadata relationships, mismatched content types and over-complex XML fail closed. ZIP/XML input is bounded and the separate output is independently verified. Other document content and metadata may remain. |
| Signed audit checkpoint comparison | Android + Web, local-only | Verifies both signatures, payload digests and record chains before comparing same-key, same-scope hash sequences. It cannot establish identity, trusted time or event completeness. |
| Privacy-rights drafts | Android local workflow | User-reviewed UK GDPR / California CCPA drafts and a user-guided DROP checklist. CCPA opt-out and right-to-limit use 15-business-day planning dates; delete/correct/know include separate 10-business-day acknowledgement and 45-calendar-day response planning dates with a user-recorded extension. California holidays are not modeled. DROP follow-up stores only user-reported submission/check dates in the encrypted tracker. Its local overview separates entries awaiting a submission date, within the initial 90-day status window, upcoming, due today and overdue; early checks do not postpone the initial window. Later reminders follow the source-backed 45-day / 30-day broker processing cycle. The overview is shown only when opened and contains no DROP ID or identity details; no notifications, automatic submission or deletion verification. Qualified legal review and physical-device/Keystore validation remain release gates. |
| Offline password exposure core | **Partial; Go full-range inventory verifier, Kotlin full-manifest/selected-range verifier, one-shot Android SAF snapshot adapter, experimental Android check screen, local P-256 manifest attestation, and portable Go bundle verifier on open PR #26; code-bearing head f00eabe1 passed all nine workflows on 24 November 2026; 27 November password-input privacy hardening added on PR #26 with exact-head CI pending; device validation pending; not merged** | The Go `verify-pwned-bundle` command verifies the attestation against an independently supplied signer fingerprint, then validates the exact signed manifest and every range file. The signature binds only the manifest digest; it does not authenticate HIBP, prove upstream completeness/freshness, establish trusted time, or prove the app performed a check. The JSONL manifest remains unsigned. Android Keystore hardware backing and lifecycle, physical-device/DocumentProvider behavior, and account/email breach lookup remain unverified or unimplemented. The password editor requests no personalized IME learning and is marked not important for Android Content Capture on API 29+; these controls are advisory and do not zeroize external IME/system buffers. The performance benchmark was skipped because the runner did not expose readable/writable `/dev/kvm`; no performance measurements were collected. |
| App policy review queue | Implemented on Android; device verification pending | New launcher-visible apps detected on resume; optional app-open observations require Usage Access and are bounded to the recent 24-hour window. The user saves policy URLs, opens them in the browser and records review status; PrivaCage does not fetch or upload policy text. |
| Monitoring-access review | Implemented on main through PR #25 merge commit `9853b65`; implementation head `6677751` passed all five workflow runs; performance measurement was skipped because the hosted runner lacked accessible `/dev/kvm`; physical-device/OEM validation pending. | User-triggered, local-only review of Android-reported accessibility services, active device administrators, best-effort notification-listener setting data and VPN transport on the current default network. Missing listener-setting data is unavailable, not an empty result. It is not a stalkerware diagnosis and does not identify intent or VPN ownership. |
| User-saved device privacy timeline | Partial on open PR #26; redacted JSON export added 26 November 2026; code-bearing head 2682205 and documentation head a24f642 passed all nine workflows; physical-device/OEM and Keystore lifecycle validation pending | Opt-in snapshots are saved only after a user action, encrypted locally with a dedicated Android Keystore key, and capped at 30 records / 256 KiB. The explicit export omits local record IDs and always redacts Private DNS provider hostnames; it includes only PrivaCage's own declared permission names. Exported JSON is plaintext, unsigned and not tamper-evident, and the selected provider may sync it. It is not a background event feed and does not identify who changed a setting or when. |
| Cellular downgrade warning | Experimental on open PR #26; exact head `3d73afd` passed all nine workflow runs; performance measurement skipped because hosted emulator acceleration was unavailable; physical-device/OEM/carrier validation pending | While PrivaCage is open, Android 12+ `TelephonyCallback.DisplayInfoListener` reports the packet-data network type for the default subscription; GSM 2G and legacy 2G-class types are warnings, not proof of a false base station. The check cannot read cipher state, cover every SIM/voice network, or disable 2G. Native Android settings remain the enforcement path. |
| Cellular security onboarding | Experimental on open PR #26; exact head `3d73afd` passed all nine workflow runs; physical-device/OEM and Keystore lifecycle/migration validation pending | On Android 16+ where exposed, directly reads overall Advanced Protection Mode status via the Android API and a normal install-time permission. User-reported items cover per-SIM 2G protection, native unencrypted-network alerts, updates, USB debugging, Play Protect, Theft Protection, USB Protection and optional Intrusion Logging. Also displays patch date and secure-lock signals. Version-1 choices migrate without reset; manual confirmations are not OS verification or a security score. |
| Selected sensitive-store encryption | Android implementation; device verification pending | Separate Android Keystore AES-GCM stores protect selected DNS, rights, permission-baseline, cellular-checklist, app-review and opt-in device-timeline data; not every operational preference or exported checkpoint is encrypted. PR #26 adds authenticate-and-schema-validate-before-replacement for existing ciphertext; exact head `3d73afd` passed all nine workflow runs; device Keystore lifecycle validation remains pending. |
| Alternative-app picker | 29 curated options; source-review gate and first-use guidance implemented on PR #26; exact-head CI pending; Android device verification pending | Lets users select replacements, review the exact selected source and current trade-offs before the queue opens it, and process one item at a time. Review acknowledgement is bound to a fingerprint of the catalogue entry and source; catalogue changes require review again. Download, signature verification, and installation remain with the selected source and Android. |
| Windows privacy tooling | Local Go auditor + reversible policy CLI | Read-only audit and documented, allowlisted policy changes with explicit confirmation, UAC, protected backup, verification and restore. Network isolation is separate and disruptive. |
| Web console | Svelte 5 + TypeScript, Rust/Axum API | Static console with branded 404 handling, evidence-backed tracker views, and per-client API rate limiting. It is not a live-device event ingestion dashboard. |
| iOS | Planned / constrained | Must use public APIs and approved NetworkExtension capabilities; an ordinary iOS app cannot inspect other apps' binaries or override their permissions. |

## Design language

The Android app and web console use a strict black-and-white interface, monospace ASCII labels, Braille numeral indicators, and restrained motion. Braille figures are visual presentation; accessible values remain ordinary decimal text.

## Core capabilities

### Local-first audits

- User-selected APK inspection without installing or executing the package.
- On-device permission snapshots and comparison history.
- A bundled, evidence-linked tracker catalogue.
- Optional local DNS event history, disabled by default, encrypted at rest with an AES-GCM key in Android Keystore, with bounded retention controls; recorded events include the hostname, decision, and best-effort socket-owner label.
- User-triggered DNS destination review groups valid hostnames from forwarded queries in retained encrypted history, showing first/last recorded time, query count, and tracker-catalog context. A separate activity-change review compares the previous and recent six-hour windows and reports conservative first-seen-in-window or query-volume cues only when the previous sample is sufficient and the 100-event cap has not been reached. Neither view identifies the initiating app or proves a connection/data transfer.
- Encrypted profile export/import through Android's document picker.
- Local metadata inspection and separate cleaned copies for JPEG/PNG/WebP images and transitional DOCX/XLSX/PPTX package properties. Office cleaning is not full document anonymization.
- A local encrypted app-policy review queue for launcher-visible package changes; optional app-open observations require Usage Access and use a bounded recent 24-hour window.
- A read-only, on-device status review for three named Google service/store packages, with handoff to Android's own app-info settings; it does not force-disable packages.
- A local encrypted Android cellular/security checklist with user-reported SIM 2G, native alert, update, USB-debugging and Play Protect reviews; direct patch-date and secure-lock signals remain separate from user confirmations.
- An opt-in, user-saved Android device privacy timeline with encrypted local history and an explicit redacted JSON export; exports omit record IDs and Private DNS provider hostnames, remain plaintext/unsigned, and are not a continuous device event feed.
- A partial local-only Pwned Passwords implementation on PR #26: Kotlin checks one supplied range; Go validates the full 1,048,576-file inventory and writes/verifies an unsigned JSONL manifest. Android can export a separate P-256 local attestation, and the portable `verify-pwned-bundle` command verifies that signature against an independently trusted fingerprint before checking the exact manifest and every range file. This does not authenticate HIBP or prove source completeness/freshness. The Android manifest consumer, one-shot SAF snapshot and experimental screen remain unmerged and require physical-device/provider validation.
- Windows baseline reports and policy changes that can be verified and restored.

### Principles

- **Evidence over fear:** distinguish direct observations, static indicators, inferences and unknowns.
- **No product telemetry by default:** local reports are not silently uploaded.
- **Least privilege:** elevated access is gated and explained.
- **No ghost controls:** a UI control must invoke an actual action, or its limitation must be stated.
- **Reversibility:** security-sensitive Windows changes save prior state and provide restore paths.
- **No paid placement:** alternatives and tracker entries are not sponsored rankings.
- **Accurate uncertainty:** a tracker indicator does not prove an app transmitted personal data.

## Android DNS policy and packet engine

The Android DNS policy engine, packet codecs, VPN adapter, audit models, cryptography, metadata and rights modules live together under `apps/android/main/<feature>/`, with matching tests under `apps/android/test/<feature>/`.

The guided DNS setup activity offers a recommended profile of active, high-confidence domain indicators and an advanced per-hostname selection from active catalogue records. It preserves other saved hostnames as separately editable manual rules, previews the complete unique set and upstream transport, and saves through the same encrypted configuration store used by the VPN service. It does not start the VPN or change OS-owned settings.

### What it does

1. Evaluates a restricted subset of classic DNS queries with one question and validated EDNS(0) data.
2. Matches exact domains and label-boundary subdomains rather than arbitrary string substrings.
3. Processes IPv4 UDP DNS and a constrained IPv6 UDP DNS format. It validates declared lengths and checksums and rejects unsupported packet shapes.
4. Returns a DNS REFUSED reply for a blocked hostname or forwards allowed query data through a configured upstream transport.
5. Validates upstream response structure and retries truncated upstream UDP responses over a protected TCP connection.
6. Optionally uses DNS-over-TLS for PrivaCage's upstream resolver with certificate/hostname verification and no plaintext fallback.
7. Keeps core counters aggregate-only; DNS query names and packet contents are not retained by the core engine.

The Android service routes only its virtual DNS endpoints, not all IP traffic. Upstream sockets are protected from re-entering the VPN.

### Important limits

- The client-facing path handles UDP DNS, not DNS-over-TCP initiated by apps.
- IPv6 extension headers, IPv6 fragments and jumbograms are rejected. Replies that exceed the configured 1,500-byte TUN MTU are dropped rather than silently truncated.
- This is not a general packet firewall or kill switch. It does not decode DoH/DoQ, arbitrary app tunnels, direct-IP connections, or HTTPS payloads.
- DNS-over-TLS for PrivaCage's upstream does not force unrelated apps to use that resolver.
- The engine does not reliably attribute every DNS query to its originating app.
- Routing, revocation, lifecycle, OEM differences and resolver behavior still require emulator and physical-device validation. Unit tests cannot establish device-level coverage.

Implementation notes and test commands are in [the Android DNS engine notes](apps/android/DNS.md) and [architecture guide](docs/architecture.md).

## Tracker intelligence

The canonical catalogue is `shared/tracker-db/signatures.json`; its schema is documented in [shared/tracker-db/schema.md](shared/tracker-db/schema.md).

Each record includes:

- A stable identifier, name and category.
- Typed indicators: domain hostnames and/or SDK class patterns.
- Confidence and lifecycle status: `active`, `review`, or `retired`.
- A last-reviewed date and HTTPS evidence sources.

The catalogue contains 25 indicators across analytics, behavioral analytics, advertising, crash reporting, mobile attribution and push/engagement SDKs. It is intentionally small relative to the software ecosystem.

**Interpretation rules:** domain presence identifies an endpoint, not an initiating app. SDK string presence is a static indicator, not proof of initialization or transmission. Confidence describes the indicator-to-service association, not a probability that the scanned app is malicious. The app's DNS filter cannot enforce Java/Kotlin class-name matches.

The in-app list bundles the canonical JSON. Users can inspect evidence and explicitly import active domain indicators into the DNS rule editor. Importing does not automatically save or turn them on. Review and retired entries are not bulk-imported.

The optional local DNS event-history view also compares recorded query hostnames against the bundled domain indicators. Matching is case-insensitive and label-boundary-aware (a suffix such as `tracker.example.attacker.invalid` does not match `tracker.example`). It shows catalogue status, confidence, review date and an evidence URL where available. A separate user-triggered activity-change review compares the previous and recent six-hour windows using only valid forwarded DNS observations. Its foreground UI runs one review at a time, cancels work when the Activity stops, shuts down its executor on destroy, rechecks history consent before display and ignores stale callbacks. It reports a first-seen-in-window cue when a hostname was absent from the previous window and a volume-increase cue only when the prior hostname count is at least two, the recent count is at least six, and the recent count is at least three times the prior count. At least five valid observations must exist in the previous window; a full 100-record history suppresses comparison because earlier events may have been evicted. This is a short source-scoped sample comparison, not a persistent per-app/version baseline. Each stored event also contains the DNS decision and a best-effort socket-owner label; Android's system resolver may own the observed socket, so the label may not identify the initiating app. These views are informational only: they do not change DNS rules, prove which app initiated the query, confirm a connection or data transfer, or reveal payload contents. “No match” is not a privacy/safety verdict. If the catalogue failed to load, the UI reports the lookup as unavailable instead of reporting a clean result. The opt-in history is encrypted at rest with an AES-GCM key held by Android Keystore, capped at 100 events and 256 KiB of serialized UTF-8 plaintext, and rejects oversized or malformed saved records. On first access after upgrading from a prior build, PrivaCage encrypts the legacy plaintext history and removes that old value only after the encrypted copy is confirmed stored. If the Keystore key is missing or authentication fails, it preserves the ciphertext and fails closed instead of creating a replacement key or claiming the history is empty. Retention defaults to 7 days and can be set to 24 hours, 7 days, or 30 days. Expired records are pruned when PrivaCage opens or accesses history through recording, refresh, or export; no background worker runs solely to delete history, so expiry is applied on the next app use. If stored history or any timestamp is unreadable, new events are not written over it, the history view reports the problem, pruning stops without partially deleting the remaining evidence, and export fails rather than silently omitting records; the user must explicitly clear the history to start fresh.

Validate the schema and review-freshness report with:

```sh
go -C shared/go/pcage-tools test ./...
go -C shared/go/pcage-tools run . validate-tracker --max-age-days 180
go -C shared/go/pcage-tools run . validate-app-alternatives
go -C shared/go/pcage-tools run . app-alternatives-report --max-age-days 180 --fail-stale --format json
go -C shared/go/pcage-tools run . tracker-report --format markdown

# Full local Pwned Passwords range inventory (the manifest is unsigned)
go -C shared/go/pcage-tools run . create-pwned-manifest --directory /path/to/pwned-passwords --manifest /path/out/ranges.jsonl --snapshot-date YYYY-MM-DD
# Keep the printed digest separately, then verify the directory against it
go -C shared/go/pcage-tools run . verify-pwned-manifest --directory /path/to/pwned-passwords --manifest /path/out/ranges.jsonl --expected-sha256 "$DIGEST_FROM_SEPARATE_RECORD"
# Verify a local attestation; supply the signer fingerprint through a separate trusted channel
go -C shared/go/pcage-tools run . verify-pwned-attestation --attestation /path/to/attestation.json --manifest /path/to/ranges.jsonl --trusted-public-key-sha256 "$TRUSTED_FINGERPRINT"
# Verify the signed manifest and all 1,048,576 range files as one local bundle
go -C shared/go/pcage-tools run . verify-pwned-bundle --directory /path/to/pwned-passwords --manifest /path/to/ranges.jsonl --attestation /path/to/attestation.json --trusted-public-key-sha256 "$TRUSTED_FINGERPRINT"
```

A hosts feed or a match count is not proof of tracking behavior. Candidate feed updates should be staged, sourced, reviewed and diffed before they become active rules.

## APK and permission auditing

### Static APK audit

The Android APK inspector works on a user-selected file, with a 100 MiB input limit. It reports package and version metadata, target SDK, declared permissions, exported components, SHA-256, available signer certificate fingerprints, APK signature integrity, and bounded DEX string matches against the tracker catalogue.

It does not install or execute the APK, upload it, or dynamically observe its behavior. APK signature verification confirms integrity under the supported signing checks; it does **not** prove that the publisher is reputable. A matching SDK class is not evidence that events were actually sent.

### Permission audit

The local audit lists dangerous permissions declared by launcher-visible apps and Android's exposed grant flags. A local baseline can compare subsequent complete scans and report newly requested permissions, newly granted permissions, revoked grants, and permissions no longer requested. Packages that disappear from the scan are reported separately; their disappearance is not misrepresented as permission revocation. The open PR #26 branch adds processing caps of 512 declared permissions per package and 50,000 declarations per scan. If either cap is reached, that branch marks the inventory incomplete and does not compare or replace the existing encrypted baseline. Exact-head CI passed on `3d73afd`; these additional scan caps are not yet part of main. The baseline itself remains bounded to 4 MiB, 2,000 packages and 256 dangerous permissions per package.

The audit does not use `QUERY_ALL_PACKAGES` to claim a complete device inventory. Android package visibility, work profiles, manufacturer services and privileged/headless components can limit what is visible. Permission declarations do not prove live camera, microphone or sensor use, and the grant inventory is not a network-traffic monitor.

The baseline is stored in app-private local preferences and can be cleared from the dashboard. PrivaCage does not silently revoke permissions belonging to other applications.

## Encrypted profiles and sync

### Portable `.pcage` profile

The PCAGE01 file envelope uses a fixed Argon2id v1.3 parameter set to derive a key, then AES-256-GCM with a fresh nonce and authenticated header. Android encrypts before writing the file through the Storage Access Framework. Kotlin/JVM and Rust share a known-answer test fixture.

The file contains settings, not a live traffic tunnel. It does not identify/authenticate the sender. The receiver needs both the file and passphrase, which should be conveyed through a separate trusted channel. Losing the passphrase means the export cannot be decrypted.

See [the byte-level format](docs/encrypted-profile-format.md).

### E2EE sync

The separate sync implementation uses device identity keys, signed roster state, recipient-bound encrypted profiles and an authenticated relay protocol. First trust decisions require independent fingerprint verification, and relay access metadata remains visible to the relay. A recovery bundle restores the same identity; it is not equivalent to generating a new device identity.

Sync protocol guarantees and remaining boundaries are documented in [docs/e2ee-sync-protocol.md](docs/e2ee-sync-protocol.md). Physical-device lifecycle validation remains necessary.

## Privacy-focused app alternatives

The alternative catalogue is `shared/app-alternatives/catalog.json`. It currently includes 29 curated replacements for common Google-suite and adjacent services, spanning email, cloud storage, photos, maps, browsers, search, video, calendar, notes, keyboards, authenticators, contacts, app repositories, messaging, video calls, passwords, RSS, translation and documents.

The Android screen lets a user filter by the Google app being replaced, select one or more alternatives, choose one of the source links for each item, and store a local sequential queue. First-use guidance explains that entries are suggestions rather than certifications and that Android controls installation. Before the queue opens a selected source, the user reviews the exact destination, the alternative's trade-offs, and its evidence, then explicitly acknowledges that review. The local review ledger stores only the alternative ID and a SHA-256 fingerprint over the displayed catalogue details and selected source; changing either invalidates the acknowledgement. Source destinations are validated as HTTPS URLs against an exact reviewed-host allowlist.

### Why the queue does not silently sideload APKs

The current catalogue contains reviewed store/project landing pages—not version-pinned APK artifacts with maintained SHA-256 and signing-certificate metadata. The app opens one selected source at a time, where the source controls downloads and Android preserves its normal install confirmation. A queue item's “completed” tick is a user reminder; PrivaCage does not pretend it can verify installation simply because an external page was opened.

Automatic artifact downloading should only be added with a verifiable source index, pinned release metadata, digest and signer checks, bounded downloads, redirect policy, expiry/revocation handling, and a clear Android package-installer handoff. Do not bypass Play Protect, Android installer consent, or publisher/signature checks to make the UI appear more automated. The implementation and research trade-offs are in [the privacy-suite research note](docs/research-notes/privacy-suite-expansion-2026-10-25.md).

## Google-service hardening (Android)

The Android app includes a local, read-only status audit for three exact package IDs: Google Play services, Google Services Framework, and Google Play Store. It reports the package state/version exposed by Android and opens the OS-owned app-info screen for user review. The manifest declares only those package names; it does not request broad `QUERY_ALL_PACKAGES` visibility. Android 11 and later filter package visibility unless the relevant query is declared ([Android package visibility documentation](https://developer.android.com/training/package-visibility/declaring)). Enabled-state reporting uses `PackageManager.getApplicationEnabledSetting` to honor explicit package-level overrides and consults `ApplicationInfo.enabled` only when the setting is `COMPONENT_ENABLED_STATE_DEFAULT`; unrecognized settings are reported as unavailable. API references checked 31 October 2026: [PackageManager enabled-setting API](https://developer.android.com/reference/android/content/pm/PackageManager#getApplicationEnabledSetting(java.lang.String)) and [ApplicationInfo enabled field](https://developer.android.com/reference/android/content/pm/ApplicationInfo#enabled).

This is **not** a Google-services disable switch, a network monitor, or proof that data was or was not collected. Ordinary apps cannot reliably force-disable protected system packages, and Android/OEM builds may not expose a Disable control. Android's [DevicePolicyManager package-hiding API](https://developer.android.com/reference/android/app/admin/DevicePolicyManager#setApplicationHidden(android.content.ComponentName,java.lang.String,boolean)) is restricted to a device owner, profile owner, or appropriately delegated manager; that is a separate managed-device deployment, not a permission an ordinary app can request. Disabling core components can break features such as push notifications, location, sign-in, Play Store installs/updates, payments, or integrity checks, depending on the device and apps. For a substantially different Google-services model, consider only a privacy-focused OS supported for the exact device and read its migration and compatibility guidance first; for example, [GrapheneOS documents optional sandboxed Google Play](https://grapheneos.org/faq). PrivaCage does not install or replace an operating system.

## Windows privacy audit and hardening

The Go tool under `apps/windows/main/` provides a read-only local audit and a reversible policy-hardening workflow. The read-only report covers the three firewall profiles, selected diagnostic-data and Windows App Privacy policies, adapter DNS resolver addresses, and current-user WinINET proxy-state flags. It does not print proxy hostnames/PAC URLs or claim that resolver transport is encrypted. Policy changes are limited to an allowlist and require explicit confirmation and UAC elevation; prior values are backed up under protected permissions, writes are checked, and restore verifies the recovered state.

### Profiles and policy boundaries

- **Balanced** reduces selected documented Windows privacy surfaces, including optional diagnostic data where supported, advertising ID, Activity Feed/User Activity, tailored experiences and online speech personalization. On common Pro editions, Required diagnostic data remains; the selector may be locked on supported builds.
- **Strict** includes balanced policies, disables clipboard history, applies selected Windows-app capability force-denials and disables Windows Error Reporting policy.
- **Outbound-default block** and **emergency all-program outbound isolation** are separate, high-impact actions. They can interrupt DNS, Windows Update, cloud applications, downloads and remote administration.

Microsoft documents that the “Diagnostic data off” value for the described policy is supported only on specified Enterprise, Education and Server editions; the extra diagnostic-log and dump controls apply to Windows 11 and Windows Server 2022. Local policy values can be overridden by domain policy or MDM. None of these settings guarantees zero Windows communications or controls all desktop applications, services, drivers, firmware or external network paths.

Read the [Windows tool guide](apps/windows/README.md) and [Windows privacy research](docs/research-notes/windows-privacy-hardening-2026-10-25.md) before applying changes. The separately pinned [Win11Debloat component](apps/windows/main/Win11Debloat/) is user-selected software and is not covered by the audit CLI's rollback transaction.

## Web and iOS

- `apps/web/` is a Svelte 5 + TypeScript static client with a custom branded 404 page for unknown website routes.
- `web-backend/` is a Rust/Axum API serving validated tracker catalogue data, JSON 404 responses and a bounded per-client-IP sliding-window rate limit.
- The default API limit is 120 requests per IP per 60 seconds. The in-memory limit is per process; it is not a distributed DDoS control. Reverse-proxy client IPs are trusted only when the proxy peer is explicitly listed in `PRIVACAGE_TRUSTED_PROXY_IPS` and overwrites `X-Real-IP`.
- The web client does not invent device events or claim that a tracker was observed on a user's device. Live-device pairing and event ingestion are not yet connected.
- The website remains Svelte 5. Next.js/TSX is a React framework and is not mixed into the existing Svelte component tree.
- iOS work must stay within Apple's sandbox and approved NetworkExtension entitlements. An ordinary iOS app cannot scan other apps' executable binaries or override their permissions.

## User-selected router DNS evidence

Android can review a user-authorized router/resolver export after conversion to the [PrivaCage v1 JSONL contract](docs/formats/router-dns-evidence-v1.md). This is a bounded, one-shot in-memory review, not router discovery or LAN scanning. Vendor-native formats, source authentication and physical-device/provider validation remain incomplete.

## Architecture and repository map

```text
.
├── apps/
│   ├── android/
│   │   ├── main/                  # Direct feature folders: API, audit, crypto, dns, interface, etc.
│   │   └── test/                  # Matching direct feature test folders and benchmarks
│   ├── ios/
│   │   ├── main/                  # iOS capability and implementation boundary
│   │   └── test/                  # iOS acceptance criteria; no test target yet
│   ├── web/
│   │   ├── main/                  # Direct API, audit and interface feature folders
│   │   └── test/                  # Matching direct feature test folders
│   └── windows/
│       ├── main/                  # Go CLI, package unit tests and pinned Win11Debloat
│       └── test/                  # Go black-box integration tests
├── shared/
│   ├── tracker-db/                # canonical evidence-backed tracker catalogue
│   ├── app-alternatives/          # reviewed alternative-app catalogue
│   ├── go/pcage-tools/            # tracker and Android privacy validation tools
│   ├── rust/pcage-crypto/         # portable encrypted profile implementation
│   └── rust/pcage-sync/           # sync protocol components
├── web-backend/                   # Rust/Axum tracker API
└── docs/                          # architecture, security, formats and research
```

## Development and validation

Run checks from the repository root. The commands below describe the expected test gates; do not infer passing results unless the relevant command or CI job has completed.

```sh
# Tracker catalogue and shared Go tools
go -C shared/go/pcage-tools test ./...
go -C shared/go/pcage-tools run . validate-tracker --max-age-days 180

# Android policy/packet core and app tests (JDK 17 + Gradle required)
gradle --project-dir apps/android testDebugUnitTest
gradle --project-dir apps/android testDebugUnitTest
gradle --project-dir apps/android assembleDebug

# Windows Go CLI (run on Windows for platform-specific integration coverage)
go -C apps/windows test ./...
```

The app-alternative catalogue must also be parsed by the Android validator, with tests covering unknown fields, duplicate IDs, unapproved hosts, non-HTTPS URLs and oversized input. `app-alternatives-report` gates the catalogue-level `updated_at` date and identifies affected entries; schema v1 has no per-entry source-review date, so the report explicitly cannot claim that individual URLs or trade-offs were recently re-checked. The Android VPN requires a separate emulator/physical-device smoke test for IPv4 and IPv6 routing, network transitions, resolver timeouts, service stop/revoke, and normal app connectivity.

Before a release, use the current [research notes](docs/research-notes/privacy-suite-expansion-2026-10-25.md) as a validation checklist. They separate platform-documented capabilities from assumptions and list the device tests still required.

## Security boundaries

- **OEM/system telemetry:** ordinary Android apps cannot disable privileged manufacturer, baseband, firmware or every Google Play Services behavior. A custom ROM changes the trust surface but has its own migration and compatibility costs.
- **Encrypted DNS bypass:** a DNS-only VPN does not inspect arbitrary HTTPS, DoH or DoQ traffic and does not block direct-IP connections.
- **Permission limits:** Android's own settings and package-visibility rules remain in force; iOS is substantially more restrictive.
- **Static scanning:** APK manifest metadata and DEX strings describe potential capability, not proof of execution or collection.
- **Windows policy controls:** allowed registry values and firewall settings are not a kernel filter or guarantee of zero egress. High-impact isolation can render the device temporarily unreachable.
- **Encrypted export:** profile confidentiality is protected, but the portable file does not authenticate a sender. Passphrases should be exchanged separately.
- **Deletion requests:** legal templates can draft and track requests but cannot force or technically verify deletion inside a company's systems.

## Research and contribution

Useful starting points:

- [Architecture](docs/architecture.md)
- [Security boundaries](docs/security-boundaries.md)
- [Permission matrix](docs/permission-matrix.md)
- [Android DNS policy engine](apps/android/DNS.md)
- [Tracker database schema](shared/tracker-db/schema.md)
- [Privacy-suite expansion research](docs/research-notes/privacy-suite-expansion-2026-10-25.md)
- [Next 20 engineering milestones](docs/roadmap/next-20-engineering-milestones.md)
- [Next 100 engineering milestones](docs/roadmap/next-100-engineering-milestones.md)
- [Next 100 milestones (121–220)](docs/roadmap/next-100-milestones-121-220.md)
- [Next 1,000 engineering milestones (221–1220)](docs/roadmap/next-1000/README.md)
- [Privacy-rights workflow and legal limits](docs/rights-request-workflow.md)
- [iOS companion capability boundary](apps/ios/README.md)
- [Windows privacy hardening research](docs/research-notes/windows-privacy-hardening-2026-10-25.md)
- [PrivacySentry integration assessment](docs/research/18-privacy-sentry-assessment.md)
- [Web deployment, 404 and rate-limit configuration](docs/deployment/web-console.md)

Contributions are welcome for new evidence-backed indicators, SDK signatures, documented OEM behaviors, regression tests, alternative-app reviews and platform validation results. Include authoritative evidence, the date checked, likely false positives, and the precise scope of the claim. New alternatives should include privacy trade-offs, not just a positive description; tracker indicators should not be activated solely because they appeared in an unreviewed feed.

### Research library (baseline 25 October 2026; additional note reviewed 19 November 2026)

The expanded research library documents privacy threats, evidence-backed platform boundaries, network observability, APK analysis, data-broker workflows, data minimization, safety considerations, and acceptance tests. Start with [`docs/research/README.md`](docs/research/README.md). The notes distinguish observed signals, static indicators, inference, and unavailable capabilities; they do not imply that planned features are already implemented.

## Security reporting

Do not publish details of an unpatched vulnerability involving user data or security controls in a public issue. Use GitHub's private vulnerability reporting feature if it is enabled for this repository.

## License

MIT. See [LICENSE](LICENSE).
