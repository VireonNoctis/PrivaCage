# Architecture

## Design goal

Build a local-first privacy auditor with a shared evidence format and platform-native enforcement. Shared code may normalize records and validate data; it must not erase important differences between Android, iOS, and Windows.

## Web console

The web workspace is a static Svelte 5 + TypeScript application in `apps/web/`; it is not a JavaScript server or a browser extension. Its separate `web-backend/` Rust/Axum service embeds the canonical `shared/tracker-db/signatures.json` at build time and validates its schema, identifiers, dates, hostnames, status values, and evidence before serving it.

The Rust API exposes:

- `GET /api/health` — reports service health and explicitly says the web workspace has no connected device.
- `GET /api/v1/tracker-catalog` — returns the source-backed catalogue and evidence URLs.
- `GET /api/v1/summary` — derives record/status/category counts from that catalogue.
- `GET /api/v1/capabilities` — identifies which web workspace surfaces are available, platform-local, or not connected.

All API routes, including unknown paths, pass through an in-memory per-client-IP sliding-window limiter. Defaults are 120 requests per 60 seconds, configurable using `PRIVACAGE_RATE_LIMIT_REQUESTS` and `PRIVACAGE_RATE_LIMIT_WINDOW_SECONDS`. An over-limit response is HTTP 429 with `Retry-After` and `RateLimit-Limit`, `RateLimit-Remaining` and `RateLimit-Reset` headers. The limiter bounds its client table and is local to one process; counters reset on restart and are not shared between replicas. Edge/proxy rate controls are still recommended for volumetric abuse.

By default, identity comes from the TCP peer address. `X-Real-IP` is used only when that peer is an address explicitly listed in `PRIVACAGE_TRUSTED_PROXY_IPS`; trusted proxies must overwrite that header. Never trust arbitrary forwarding headers from public clients. The API fallback returns JSON 404 responses, separately from the static website's branded `404.html`.

Catalogue metrics are not device telemetry. The web client does not invent activity events, claim that indicators were observed on a device, or state that any rules were enforced. The Android DNS history remains device-local. The web client does not pair with devices or ingest live events, but it can locally verify and compare signed checkpoint files that the user explicitly selects; those files are processed in the browser and are not uploaded by the verifier.

Platform client code is grouped under `apps/{android,ios,web,windows}/`, with each platform using `main/` and `test/` folders. Source and tests are grouped in direct feature folders under those roots instead of mirroring language package paths. The Android DNS policy engine and privacy models are part of the Android app module under `apps/android/main/`; there is no separate `android-core/` Gradle project. The Windows Go package tests that inspect unexported helpers remain beside the package in `apps/windows/main/`, while black-box integration tests live in `apps/windows/test/`. The Rust API binds to loopback by default. Production deployment should serve the static `apps/web/dist` assets, configure the host's 404 document as `404.html`, and reverse-proxy same-origin API requests to the Rust service; do not expose the unauthenticated API directly to a public interface. See `docs/deployment/web-console.md` for the Nginx example and proxy-trust requirements. No product analytics or telemetry SDK is included in the web client.

## Android app policy review observations

A local package inventory diff detects newly observed launcher-visible applications when PrivaCage next resumes. A scan fails closed and preserves the prior queue if Android omits PrivaCage's own launcher entry or returns no other launcher-visible packages; an empty result is not treated as mass-uninstall evidence. Optional app-open observation uses UsageStatsManager behind Android's user-granted Usage Access special setting. Each scan queries at most the most recent 24 hours; Android retains usage events for only a few days, so this is not a complete usage history. Resulting reminders are presented inside PrivaCage after return; the app does not create overlays on other applications. The user supplies HTTPS policy URLs, saves them locally, and opens them in the system browser. PrivaCage does not fetch, store, extract or upload policy text. The encrypted queue contains package identifiers, observation metadata, URLs and review status only.

## Android monitoring-access review

The stock Android app has a user-triggered, read-only review of four OS-exposed settings: enabled accessibility services, active device-administrator components, enabled notification-listener components, and whether the current default network reports VPN transport. It reads these through AccessibilityManager, DevicePolicyManager, the read-only Settings.Secure listener setting, and ConnectivityManager/NetworkCapabilities. The listener key is an AOSP implementation detail hidden/deprecated from the public SDK, not a stable API contract; missing values are unavailable rather than an empty list. The component-setting parser is bounded and reports malformed, truncated or unavailable observations explicitly. Results remain in memory on the review screen and are discarded when it closes. No new permission, package-visibility query, Usage Access dependency, network request, notification, or persistent record is added. The feature reports capabilities and provenance only; it does not classify intent, identify a VPN owner, diagnose stalkerware, or inspect root/system state.

## Android cellular security observer and device-security checklist

The main activity registers `TelephonyCallback.DisplayInfoListener` only while it is resumed and unregisters the callback on pause/destroy. It uses the default `TelephonyManager` subscription and reports `TelephonyDisplayInfo.getNetworkType()` as the reported packet-switched network type. The classifier distinguishes GSM 2G (GPRS/EDGE/GSM), separate legacy CDMA/1xRTT/iDEN types, other known types, unknown values and unavailable states. This is an informational warning only: it does not inspect radio cipher state, detect a false base station, observe voice-only service, cover every SIM, or change the per-SIM 2G setting. The implementation adds no phone-state or location permission, cell scan, background worker, notification, network request or radio-history store.

The separate onboarding activity reads `KeyguardManager.isDeviceSecure()` and `Build.VERSION.SECURITY_PATCH`, and on Android 16+ reads only the overall `AdvancedProtectionManager.isAdvancedProtectionEnabled()` state with the normal `QUERY_ADVANCED_PROTECTION_MODE` permission. It does not infer the state of individual bundled mitigations. User-reviewed SIM, alert, update, USB-debugging, Play Protect, Theft Protection, USB Protection and Intrusion Logging choices are explicitly user reports. The checklist is stored through the existing Android Keystore AES-GCM preference vault with its own key alias/AAD label. Schema-v1 values preserve their five prior choices during the tested JSON migration; new fields start as `NOT_REVIEWED`. Device-level Keystore migration/lifecycle validation remains outstanding. No system setting is changed by PrivaCage.

## Android user-saved device privacy timeline

The experimental stock-Android timeline is an explicit user-saved comparison, not a system event collector. Refreshing the current snapshot does not persist it; only the Save action appends an observation. The snapshot contains the device-wide location-services toggle, Wi-Fi radio enabled state, best-effort Private DNS mode/strict hostname from raw `Settings.Global` keys, current default-network VPN transport, and PrivaCage's own manifest-declared permission names. It does not read coordinates, SSIDs, scan results, other-app permissions, notification contents, sensors or clipboard data. No background polling or upload is performed.

Each observation uses the device clock and is appended in save order. Differences describe only the fields exposed by the two saved snapshots; they cannot identify an actor or the actual time of a setting change. Missing/unrecognized Private DNS values remain unknown, and a VPN transport flag does not identify the provider or prove full-device routing.

A separate explicit export uses `ACTION_CREATE_DOCUMENT` to write a bounded JSON report. It omits local record IDs, always redacts Private DNS provider hostnames, normalizes unrecognized state values, and includes only PrivaCage's own declared permission names. The preview warns that the file is plaintext, unsigned and not tamper-evident and that the chosen provider may sync it. No storage permission or persistent URI grant is added.

History is off by default and encrypted through a dedicated Android Keystore AES-256-GCM preference envelope with purpose-bound AAD. The store is capped at 30 observations / 256 KiB, with 512-character fields, 64 permission entries and 16 KiB total permission text. The oldest record is dropped when the user saves beyond the retention count; Clear removes the stored history. Physical-device/OEM and Keystore lifecycle validation remain outstanding.

## Proposed layers

1. Platform adapters collect facts exposed by supported OS APIs.
2. An evidence normalizer converts facts into typed events while retaining provenance and confidence.
3. A policy engine evaluates explicit user rules against observable attributes.
4. Enforcement adapters apply rules through supported platform controls and return a result, including failure.
5. A local event store records decisions and evidence with retention controls.
6. The UI explains results without converting guesses into facts.
7. Shared intelligence provides versioned tracker/SDK indicators with evidence URLs and review dates.

If a platform does not expose an event, show that monitoring is unavailable or limited rather than fabricating an event.

## Event model direction

Events should distinguish observed facts, static indicators, inferences, enforcement results, and unknowns. Every event should include a timestamp, platform/source, event type, relevant app identity where the OS supplies it, decision/result where applicable, and evidence provenance. Do not store packet payloads by default.

## Android DNS slice

The Android `main/dns/` feature includes a Kotlin DNS policy evaluator, IPv4 and constrained IPv6 UDP packet codecs, packet processor, validated UDP forwarder, protected TCP fallback for truncated upstream responses, and packet-to-packet coordinator. The Android app provides a user-configured `VpnService` adapter around that engine:

- The user explicitly approves VPN access and enters a numeric IPv4 resolver plus one or more domain rules.
- The service creates a TUN interface with a virtual DNS endpoint and routes only that endpoint into the interface.
- A blocking packet loop dispatches supported IPv4 or IPv6 UDP DNS packets through the policy engine, returns REFUSED replies for blocked names, and writes successful upstream responses back to the TUN.
- Upstream UDP and TCP sockets are passed to `VpnService.protect` before connecting, preventing resolver traffic from looping back into the VPN.
- A valid UDP response with the DNS TC flag triggers a TCP retry. Response identity, question, resource-record boundaries, compression pointers, and declared lengths are checked before the answer is returned.
- An upstream timeout or transport failure drops that query while keeping the tunnel active; a fabricated DNS answer is never substituted.
- Settings are stored locally. DNS query names are not recorded by default; the user may explicitly enable the bounded, encrypted local DNS history.

This is an early implementation, not release-verified. The app bundles the canonical `shared/tracker-db/signatures.json` at build time and displays status, confidence, last-reviewed date, and evidence URLs. The tracker catalogue contains 25 source-backed indicator records but is deliberately non-comprehensive. Users can explicitly import only `active` domain indicators into the local rule editor; they must then save the configuration before those domains become rules. `review` and `retired` records are excluded from bulk import, and SDK patterns are informational because DNS cannot enforce class-level indicators. The tunnel now has constrained IPv4 and IPv6 UDP DNS packet handling, routed only to the two virtual DNS endpoints. IPv6 extension headers, fragments and jumbograms are rejected; responses exceeding the configured 1500-byte TUN MTU are dropped rather than truncated. The client-facing tunnel still does not accept DNS-over-TCP connections from apps, inspect HTTPS payloads, attribute each DNS request to an app, or decode DoH/DoQ. DNS-over-TLS can be selected for PrivaCage's upstream transport, but that does not prevent other apps from bypassing the engine with their own encrypted resolver. Upstream TCP fallback is supported for truncated UDP replies. Unit tests are not a substitute for emulator/physical-device validation of routes, lifecycle, resolver interoperability and network transitions.

The guided DNS setup activity uses a pure DnsSetupPlanner over the canonical tracker catalogue. Recommended mode includes only active, high-confidence domain indicators; advanced mode accepts only selected active domain indicators. Review-only/retired records and SDK class patterns are not DNS rules. The activity previews the complete unique hostname set, combines it with separately editable manual rules, validates the exact result through LocalDnsConfigurationStore.encode, and saves through LocalDnsConfigurationStore.save. This is the same encrypted contract read by the VPN service. It does not enable the service, request VPN consent, alter Android settings, or claim per-app enforcement. A saved configuration change does not reconfigure an already-running VPN session; it takes effect after the user stops and starts the service.

The user-triggered DNS destination review reads the same encrypted history through a typed observation adapter, normalizes hostnames with the DNS catalogue classifier, and groups only forwarded DNS queries in the currently retained window. The activity-change review consumes that same typed list and compares two adjacent six-hour windows; it emits first-seen-in-window and query-volume cues only after a five-observation prior sample and suppresses all comparisons when the 100-record cap may have evicted older events. Both views omit socket-owner labels: the system resolver may own a query for another app, so neither view creates per-app baselines or claims that a DNS query became a connection or data transfer. The comparison is computed on demand and stored nowhere separately. A single-thread executor is created only after the user requests a review; overlapping reads are rejected, work is cancelled when MainActivity stops, the executor is shut down on destroy, history consent is rechecked before display, and generation checks suppress stale UI callbacks. No scheduled or persistent background worker, permission, notification or network request is added. The original observation-scope decision is recorded in [ADR 0001](DECISIONS/0001-dns-destination-review-scope.md); the comparison thresholds and fail-closed sample rules are recorded in [ADR 0003](DECISIONS/0003-dns-activity-change-review-scope.md).

The app also presents a local device-privacy snapshot using Android-exposed APIs: location-services state, Wi-Fi radio state, Private DNS mode, and whether the active default network uses a VPN. It also lists PrivaCage's own declared permissions with Android protection-level classifications. It does not read SSIDs, nearby scan results, or location coordinates, and it does not transmit the snapshot. These settings are only indicators: they cannot reveal all system/OEM telemetry or prove that traffic is fully tunneled.

The Android app's bundled tracker catalogue must be revalidated in CI whenever the shared tracker database changes. The next Android work should focus on emulator/device validation of VPN authorization, IPv4/IPv6 route behavior, packet read/write, extension-header rejection, revocation, network transitions, resolver failure, and stopping the service. A downstream TCP DNS endpoint remains unimplemented. Encrypted DNS protocols and direct-to-IP connections remain outside ordinary DNS filtering.

Do not add permission interception, fake-data injection, or arbitrary sensor monitoring until a supported API or explicitly gated rooted extension actually implements it.

## Tracker intelligence and installed-app alternatives

The shared tracker catalogue uses schema v1 in `shared/tracker-db/signatures.json`, with stable IDs, typed domain or SDK indicators, explicit confidence and lifecycle status, a human review date, and HTTPS evidence. `active` means eligible for explicit user-reviewed rules; it does not mean globally safe to block or prove runtime collection. SDK class patterns are used by static APK string scanning, not by the DNS engine. The app's Google-suite alternative screen reads `shared/app-alternatives/catalog.json`; it validates exact schema fields and HTTPS destinations against a reviewed-host allowlist, presents known trade-offs/evidence, and stores the user's queue locally. First-use onboarding explains the directory's limits. Before the sequential queue opens a selected source, the user reviews the exact URL/host, trade-offs, and evidence and explicitly acknowledges the review. A bounded local ledger stores only an alternative ID and a SHA-256 fingerprint over the complete displayed entry and selected source; catalogue edits invalidate the acknowledgement. Failure to persist the review prevents the external handoff. The queue relies on the selected source and Android for download/install; it does not silently download arbitrary APKs or pretend it verifies that installation completed.

## iOS

Use public Apple APIs and approved entitlements only. NetworkExtension design depends on entitlement approval and distribution route. The companion can explain available privacy reports and native settings but cannot inspect other apps' binaries or override their permissions.

## Windows

The Windows Go CLI in `apps/windows/main/` now supports a read-only baseline, edition-aware hardening previews, explicit apply, verify, and restore. It queries Domain/Private/Public firewall profiles and selected machine policy values through Windows PowerShell. The balanced profile targets documented diagnostic-data limits, advertising ID, Activity Feed/User Activity sharing, online speech personalization, tailored experiences, and supported Windows 11 diagnostic log/dump limits. The strict profile disables clipboard history and adds selected Windows-app capability force-denials plus Windows Error Reporting policy.

Apply is not implicit: the CLI requires `--confirm`, requests UAC elevation, and refuses to overwrite an active backup. Registry writes are limited to an allowlist and DWORD values. It snapshots prior key/value existence and the old DWORDs before changing policy, restricts the ProgramData backup directory to SYSTEM and Administrators, verifies values after writes, and attempts rollback on failure. Restore restores captured registry values and optional firewall profile state, verifies the result, and removes the backup only after successful readback. A pending backup deliberately prevents applying another profile.

Two network controls are separate from the normal privacy profiles. Default outbound Block changes the default action but does not override all explicit allow rules. Emergency isolation adds a named all-program outbound block rule, enables firewall profiles, and can immediately interrupt all networking, including DNS and Windows Update; it requires a second explicit confirmation and a local recovery path.

The audit and hardening commands make no network requests and do not upload results. A policy registry value is not proof of effective policy or observed network traffic; domain policy and MDM can replace local values. Required diagnostic data remains on common client editions and the Settings selector is locked only on supported builds; administrators or higher-priority management policy can still change it. The Diagnostic data off value is available only on Enterprise, Education, and Server editions per Microsoft's current policy documentation. Windows-app permission policies are not a universal barrier against every desktop program, service, driver, OS component, firmware route, or external network path. This is a reversible policy controller, not a kernel filter or guarantee of zero Windows communications.

## Data flow

OS evidence → typed event → policy evaluation → OS action when supported → verified result → local audit log.

For static scanning: user-selected APK → manifest/DEX inspection → signature matches and evidence → privacy label with uncertainty.

The tracker database is advisory intelligence. It does not replace platform enforcement and is not proof of runtime behavior.

## Offline password exposure lookup

The Android security core includes a local-only Pwned Passwords SHA-1 range matcher. The experimental manifest-backed entry point validates a bounded JSONL manifest against a separately retained SHA-256, requires the complete ordered prefix inventory by default, and then verifies the selected range's size, record count and digest on the same open channel used to parse suffix records. The full manifest is streamed with fixed-size buffers; the 128 MiB manifest cap and 4 KiB line cap prevent unbounded allocation. Missing or invalid manifest/range evidence returns an error, not a no-match. A zero-byte range is accepted only when the verified manifest entry declares zero bytes and records and its SHA-256 matches the empty file.

The shared four-prefix fixture is for Go/Kotlin format compatibility tests only; production verification defaults to 1,048,576 prefixes. The manifest is unsigned and the expected digest must be retained independently. This does not authenticate HIBP, prove upstream completeness/freshness, or provide email/account breach search. The Android SAF adapter accepts a user-selected manifest URI and one selected `PREFIX.txt` URI through ContentResolver streams, snapshots only those two bounded files in app-private cache, and delegates to the existing path-based verifier/matcher. It neither enumerates nor copies the full flat corpus nor persists URI grants. The user-facing PwnedPasswordCheckActivity on PR #26 selects documents with ACTION_OPEN_DOCUMENT, requests the independently retained manifest digest, and performs verification/matching on a worker with cooperative interruption checks. The Activity interrupts the worker and passes a per-check Android CancellationSignal to the ContentResolver display-name query and openAssetFileDescriptor request on explicit cancellation or loss of foreground focus. Providers that honor the signal can stop their own query/open or provider-side stream work; Android does not guarantee that every provider honors it, and an already-blocked client-side read may still delay cleanup. The provider may itself fetch remote content.

## Android offline password check screen

The experimental Android screen requires a user-selected manifest, one selected PREFIX.txt range, and a separately retained manifest SHA-256. It reads only those two documents through the Storage Access Framework and checks the full manifest plus selected range off the UI thread. It does not persist URI grants or upload files. The password editor is excluded from autofill and view-state saving, requests `IME_FLAG_NO_PERSONALIZED_LEARNING`, and is marked not important for Android Content Capture on API 29+. It is cleared before processing and on pause, and copied without a String conversion into a dedicated CharArray. The IME may ignore the learning request and still receives typed characters; external keyboard/input-method and system buffers remain outside the app's zeroization guarantee. The Activity interrupts its worker and passes a per-check Android CancellationSignal to ContentResolver metadata queries and asset-open requests on explicit cancellation or loss of foreground focus. A provider that honors the signal can stop its own query/open or stream-generation work, but an already-blocked client-side read or provider that ignores cancellation may still delay cleanup. The result is snapshot-scoped and is not an account-breach or password-strength verdict.

## Encrypted profile export

Android can export the resolver and user-configured domain rules as a versioned `.pcage` file. It derives a 256-bit key from the user passphrase with Argon2id v1.3 (19 MiB memory, 2 iterations, 1 lane), then encrypts and authenticates the payload using AES-256-GCM with a fresh 96-bit nonce. A random 128-bit salt and the nonce are stored in the header; the full header is authenticated as associated data. The full byte-level definition is in `docs/encrypted-profile-format.md`.

The file is encrypted before it is written through Android's Storage Access Framework. Import authenticates/decrypts and validates the complete profile before asking the user to replace local settings. This provides encrypted manual transfer if the passphrase is conveyed separately; it is not account sync, not a server-side messaging system, and not encryption of live DNS queries unless the user separately enables DNS-over-TLS in the VPN configuration. The sender's identity is not authenticated by this passphrase container. Kotlin/JVM and Rust now decrypt a shared known-answer vector, and the Rust crate also validates/serializes the typed profile schema before returning decrypted settings. This proves compatibility for that fixture, not a full audit. Swift/Windows implementations, sender identity, recipient key verification, key rotation, recovery, replay handling, and any network sync protocol remain unimplemented.

## Privacy properties

- No required account or backend for core functionality.
- No outbound analytics or crash-reporting SDK by default.
- Network access by PrivaCage itself must be documented and limited to explicitly requested updates or user-initiated actions.
- Rules and logs remain local unless exported by the user.
- Automatic rule updates require authenticated metadata, integrity checks, and a rollback policy.


## End-to-end encrypted sync protocol core

`shared/rust/pcage-sync` defines device identities using Ed25519 signing keys and X25519 encryption keys. Device cards expose public keys and a SHA-256 fingerprint; the receiving user must verify the fingerprint through a separate trusted channel before trusting the card. Each sync packet uses ephemeral X25519, HKDF-SHA-256, ChaCha20-Poly1305 with an authenticated header, and an Ed25519 signature. The receiver checks sender and recipient binding, signature, expiry, and AEAD authentication, then durably records the message ID before returning plaintext. The crate also creates old-key-signed rotation statements and PCAGE01-encrypted recovery bundles.

The Rust protocol core and Android JNI adapter implement device identity, encrypted packets, durable replay protection, peer-key rotation, dual-signed roster-owner key rotation, recovery bundles, and owner-signed device rosters. Owner-key transitions are bound to the existing space and exact next revision, signed by both the old and new owner keys, and accepted only after independent confirmation of the new full fingerprint plus validation of the replacement roster. Android exposes owner-key rotation export/import controls; private replacement keys remain in the protected local record. Roster updates are manually exported and imported, so revocation and owner transitions do not take effect on another installation until it imports the newer signed state. Relay member credentials may need separate administrator provisioning after rotation. The relay sees routing metadata and can deny service. iOS/Windows key-store adapters, automatic roster distribution, sequence-order enforcement, conflict resolution, and independent cryptographic review remain outstanding.


## Opaque encrypted-sync relay

`shared/rust/pcage-sync-relay` is a persistent SQLite-backed HTTP relay. It stores encrypted packet bytes as opaque payloads, indexes them by space and message ID, exposes cursor-based reads, rejects duplicate IDs, and caps each space at 10,000 non-expired messages. Message rows expire after seven days and request-nonce rows after five minutes. Expired rows are pruned at startup and by a 60-second background sweep, in addition to message access. SQLite `secure_delete=ON` is enabled for ordinary table deletions; this does not guarantee erasure from prior WAL frames, filesystem snapshots, storage backups, or copied database files. Space creation, capability rotation, and deletion require a separate admin bearer token; the relay stores SHA-256 hashes rather than raw space/member capability tokens. Public device cards and signed roster history are stored for trust validation. The relay never receives a private key or profile plaintext.

The application stores no client IP address and has no request-body/header logging middleware. It receives client connection metadata at the network layer, however, and the external TLS reverse proxy or host may log IP addresses, paths, headers, body sizes, and request timing under its own configuration. The service refuses to bind to a non-loopback address. Remote deployment requires a TLS reverse proxy on the same host forwarding to the loopback listener. The relay still sees space IDs, message IDs, timestamps, packet sizes, public device fingerprints and access patterns.


## Image and Office Open XML metadata inspection and scrubbing

The Android file-picker flow stages only the user-selected image in the app cache and calls `shared/rust/pcage-metadata` through `shared/rust/pcage-metadata-jni`. It supports JPEG, PNG, and WebP with a 100 MiB input cap. Inspection does not modify the selected file. Scrubbing writes a separate temporary copy, validates the output with a second parser pass, and offers it to the user only when no metadata recognized by the parser remains. The input file is never overwritten and no image bytes are uploaded.

The core preserves JPEG APP markers other than APP1, APP13, and COM; preserves unknown PNG/WebP extension chunks and ICC color profiles to avoid destroying potentially important rendering information; and reports those limitations explicitly. PNG chunk CRCs, WebP RIFF/chunk lengths and padding, JPEG marker boundaries, truncation, and trailing data are checked. The core does not decode pixels, prove every image decoder will render the result, or remove identifying information embedded in the visible image content. This is a format-bounded metadata scrubber, not a universal anonymizer.


## Windows customization handoff

The Windows workspace exposes two intentionally separate control surfaces:

- `apps/windows/main/` is PrivaCage's own Go implementation. Its changes stay within a documented registry/firewall allowlist, use explicit confirmation, save a rollback snapshot, and verify the requested values.
- `apps/windows/main/Win11Debloat/` is a pinned, MIT-licensed upstream Win11Debloat component. It supplies the broader Windows customization GUI/CLI, app removal, UI/registry tweaks, optional-feature changes, import/export, localization, and upstream restore/backup tooling.

The `pcage-audit debloat` command only launches the upstream entry point. It does not apply defaults, claim that all settings are reversible, or pretend that PrivaCage's policy backup can restore actions outside its own allowlist. The upstream tool may request UAC and mutate Windows after the user selects operations. Review its current documentation and choices before applying changes. CI checks out the pinned submodule and parses the PowerShell source, but parsing is not a runtime safety proof; the upstream Pester suite remains the source project's behavior test suite.


## Strict local privacy controls

The Android adapter uses `AndroidSensitivePreferenceVault` for sensitive preference stores. Each purpose has its own Android Keystore AES-256-GCM key alias and AAD label. Current covered stores include DNS resolver/rule configuration, rights-request tracker metadata, and permission-audit comparison baselines; existing DNS history, app-policy review state and sync identity use their own encrypted storage modules. Legacy plaintext migration validates the full value and commits the encrypted replacement before removing legacy keys. For an already-encrypted value, every replacement write first decrypts it with the same purpose-bound AAD and validates its existing schema; authentication or validation failure stops before a preference editor is created, preserving the previous ciphertext.

The Android release is governed by a strict no-product-telemetry policy. Repository CI scans Android build files, the manifest and main Kotlin/Java/XML source for known analytics, advertising, attribution and remote crash-reporting indicators. The check is deliberately described as static regression coverage rather than proof against platform/OEM diagnostics or unknown hand-written collection.

The `docs/privacy/` Markdown policies are packaged as Android assets and rendered by a local-only policy reader. Reading those documents does not call a remote policy endpoint. The documents are draft templates until the responsible controller identity, contact details, lawful bases, actual deployed operators and effective date are supplied and legally reviewed.


## Offline password exposure lookup (partial core on PR #26)

The pure Kotlin/JVM PwnedPasswordRangeLookup accepts a dedicated CharArray, encodes it as UTF-8, computes the SHA-1 value required by the Have I Been Pwned Pwned Passwords corpus, and reads only the corresponding five-hex-character range file from a user-supplied local directory. It opens the file through a read-only channel with symbolic-link following disabled, captures size from the opened handle, reads no more than that captured size, and rejects records beyond the 55-byte `suffix:count` format bound before decoding. Directory-mode records contain 35-character uppercase SHA-1 suffixes; the five-character prefix is selected by the `PREFIX.txt` filename. It validates the entire bounded range file before returning a match count or NOT_FOUND_IN_SNAPSHOT; a missing, empty, truncated, symbolic-link or malformed range is an error, not a negative result. The input character array and intermediate byte arrays are cleared on exit.

This verifies the manifest bytes relative to a separately retained digest and the selected range relative to its manifest entry. It does not authenticate HIBP, prove that the original upstream response was complete, or verify every range file on Android during one password lookup. The snapshot date remains an operator claim. The verifier uses local filesystem Paths; the separate SAF adapter snapshots the user-selected manifest and range into that path-based verifier, but provider/device behavior remains unvalidated. The code-bearing PR #26 head `f00eabe1` passed all nine workflows on 24 November 2026; the performance benchmark was skipped because readable/writable `/dev/kvm` was unavailable. No physical-device validation is claimed.


## Offline Pwned Passwords range inventory

The shared Go CLI can validate a complete local HIBP SHA-1 directory and emit a JSONL inventory manifest. It requires all 1,048,576 uppercase five-character prefix files, validates bounded suffix/count records, records each file's size/count/SHA-256, and writes aggregate metadata. A second command verifies the manifest against an independently retained SHA-256 and re-hashes every range file. The optional `sha1.index` is ignored as refresh metadata, not completeness evidence.

This tool is local-only and performs no download. The manifest is unsigned; the external digest is a trust anchor only when retained separately. Android verifies the complete manifest and selected range; a manifest-declared empty range is accepted only after its digest and zero-record count verify. Publisher authenticity, source completeness/freshness and email/account breach lookup remain unimplemented.


## Offline password manifest attestation (experimental on PR #26)

The Go `verify-pwned-attestation` command verifies the signature and exact manifest bytes against an independently supplied fingerprint. The `verify-pwned-bundle` command additionally passes the signed digest into the full Go manifest verifier, which checks the complete ordered 1,048,576-prefix inventory and every range-file digest. The JSONL manifest remains unsigned; the signature authenticates only the local key's statement about its digest and does not authenticate HIBP, prove upstream completeness/freshness, establish trusted time, or prove the app performed a password check. The key has no per-use user-authentication requirement, so code executing in the app process can request signatures. Hardware backing and key lifecycle remain physical-device validation items.


## California DROP follow-up overview

![California DROP follow-up data flow](diagrams/california-drop-follow-up.svg)

The Android LocalRightsRequestStore persists only two optional user-reported dates for a California DROP checklist: the date the user says they submitted the official request and the date they last checked the official profile. These fields share the existing purpose-bound AES-256-GCM rights-tracker envelope; legacy records without the fields remain readable. CaliforniaDropFollowUpPlanner derives the first suggested profile check from the 90-day initial status window and later dates from the 45-day / 30-day broker processing transition. A check made before the initial 90-day date does not restart or postpone that initial window. CaliforniaDropFollowUpOverviewBuilder validates and classifies at most 100 date-only entries into awaiting-submission, initial-window, upcoming, due-today and overdue states; its sorted review queue is connected to the existing per-entry tracker actions. The presenter never renders the local record reference. The overview is calculated only when the tracker is opened. There is no DROP API client, identifier collection, notification, background worker, or automatic submission path.


### Office Open XML package-property adapter

The Android file picker also accepts transitional DOCX, XLSX and PPTX packages. The Kotlin/JVM adapter resolves the main document and Core, Extended and Custom property parts through validated package-root relationships and content-type mappings rather than assuming fixed `docProps/` paths. OPC part names are matched case-insensitively. Duplicate/case-equivalent names, file/parent collisions, duplicate relationship IDs, multiple or external metadata relationships, missing/unlinked targets, content-type mismatches, traversal and percent-encoded internal targets fail closed. ZIP entry count, individual/aggregate expansion, compression ratio, CRC32 and XML byte, depth, element and attribute budgets are bounded. DTD/entity processing is disabled. The adapter replaces only the relationship-linked property roots, normalizes ZIP entry timestamps, copies other entry payloads, writes a separate temporary archive, reopens it and verifies zero remaining property elements before atomic publication.

![Office Open XML metadata-cleaning flow](diagrams/office-open-xml-metadata.svg)

This does not anonymize the document. Comments, tracked changes, author names in body content, custom XML, embedded files, thumbnails and other metadata may remain. Macro-enabled, encrypted, signed, strict-OOXML, PDF and unrelated ZIP packages are rejected or unsupported. Physical Android device and document-provider behavior remain verification gates.

 
## User-selected router DNS evidence (partial)

The Android user selects one document through the Storage Access Framework. A strict UTF-8 JSONL parser enforces exact schema fields, canonical UTC timestamps, hostname normalization, a 1 MiB file limit, a 5,000-event limit and a 4,096-character line limit. The presenter groups only the selected file's source-reported DNS actions and optionally adds the existing bundled catalogue's endpoint context.

This path is deliberately separate from the phone's encrypted DNS history. It does not persist the URI grant, write an event store, alter rules, make a router request, or upload data. The source label and records are unsigned user-supplied claims. A vendor-specific adapter must define and test its own mapping before a router format can be called supported. The interchange contract is [router-dns-evidence-v1.md](formats/router-dns-evidence-v1.md).
