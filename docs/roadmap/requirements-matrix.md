# PrivaCage requirements and integration matrix

**Scope:** the complete product vision in [READMEFINAL.md](../../READMEFINAL.md), reconciled with the current implementation overview, architecture, security boundaries, threat model, Android guide and research library.  
**Snapshot:** 2 December 2026. This is a living engineering matrix, not a release certificate.

This matrix prevents a feature from being considered complete merely because a class, screen or isolated test exists. Each row names the real product boundary, its dependencies, the end-to-end proof required, and the remaining external gate.

## Status vocabulary

- **Planned** — no implementation claim.
- **Partial** — a bounded slice exists; the full product requirement is not met.
- **Implemented, verification pending** — code and tests exist, but required exact-head CI or platform evidence is not complete.
- **Verified** — the named implementation, integration, tests and required platform evidence passed on the same recorded revision.
- **Blocked externally** — progress depends on an entitlement, device/OEM/carrier capability, legal review, operator permission or supported external interface that is not available to this codebase.

A row cannot become **Verified** by inference from another row, by an older commit's green CI, or by a unit test that does not exercise the stated integration.

## Shared dependency map

| ID | Shared dependency | Required contract |
|---|---|---|
| D0 | Capability and authority inventory | Every platform action declares the API, permission, entitlement, privilege tier, unsupported states and rollback path. Stock Android, managed/device-owner, root/system, iOS, Windows and web remain distinct. |
| D1 | Evidence and provenance model | Separate platform fact, observed signal, static indicator, inference, user-reported value and unavailable result. Preserve timestamp, source, confidence and limitations. |
| D2 | Bounded local data lifecycle | Explicit schema/version, record and byte caps, retention, authenticated encryption where sensitive, corruption handling, migration, clear/export semantics and no silent data replacement. |
| D3 | Domain/service contracts | UI, domain logic, storage, platform adapters and web APIs share typed inputs/results. A displayed success must correspond to an observed successful operation. |
| D4 | Consent and lifecycle | Optional observation is off by default where specified; foreground work is cancellable; Activity/service destruction invalidates stale callbacks; no hidden background collection. |
| D5 | Security boundaries | Least permissions, no unnecessary package visibility, redaction, bounded parsers, fail-closed handling, secret hygiene, provenance and tested rollback. |
| D6 | Automated verification | Unit, integration, contract, migration, negative/adversarial, UI and end-to-end tests for the actual data path. CI must be checked at the final commit SHA. |
| D7 | Platform validation | Representative Android/OEM/Keystore/carrier, Windows privilege/configuration, iOS entitlement/device and document-provider behavior are tested where relevant. |
| D8 | Legal and source governance | Current official platform/legal sources, review dates, eligibility, scope, exceptions, source licensing and qualified legal review where required. |
| D9 | Release and claims parity | README, architecture, UI copy, API behavior and release notes agree; unsupported capabilities are explicitly unavailable rather than simulated. |

## Product requirement matrix

| ID | Workstream | Current status | Dependencies | End-to-end acceptance evidence / remaining gate |
|---|---|---|---|---|
| PC-01 | Capability and authority boundaries | Partial | D0, D1, D9 | Every feature maps to a real OS/API source and privilege tier. Unsupported authority is shown as unavailable; no fake success or hidden root/system assumption. |
| PC-02 | Live activity log — observed DNS | Partial | D1–D6 | Routed DNS observations retain exact action, hostname provenance, timestamp and attribution uncertainty from packet path through encrypted history, UI and export. No syscall, sensor, clipboard or arbitrary app-API interception claim. |
| PC-03 | Normal and technical-detail (CS) views | Planned | D1, D3, D4, D6 | One normalized event model feeds both renderers; verbosity changes presentation only and never increases collection. |
| PC-04 | Android DNS policy and packet engine | Partial | D0–D6 | Rule evaluation, supported IPv4/IPv6 UDP-DNS parsing, checksums, MTU, upstream UDP/TCP fallback, DNS-over-TLS certificate validation, lifecycle, route conflicts and failure recovery pass packet and device matrices. DoH/DoQ/direct-IP and unsupported protocols remain explicit gaps. |
| PC-05 | Full-egress/per-app network kill switch | Planned | D0, D3–D7 | Do not expose a full-egress claim until all routed protocols, bypasses, per-app identity, VPN conflict, leak, lifecycle, fail-closed and recovery cases are independently tested. Current tunnel is DNS-only. |
| PC-06 | Guided DNS setup wizard | Partial | D1–D6 | Recommended/advanced selections, active-indicator filtering, preserved manual rules, complete preview, encrypted save, cancellation and reload all agree. Saving must not silently start VPN or change permissions. |
| PC-07 | Tracker intelligence catalogue | Partial | D1, D5, D6, D8 | Versioned schema, source URL/date/license, status/confidence, review freshness, diff, validation and human promotion; 25 current records are not a comprehensive global catalogue. |
| PC-08 | Privacy-focused alternative-app directory | Implemented, verification pending | D1, D3–D6, D8 | Filter and queue entries; review exact destination/evidence/trade-offs; bind acknowledgement to a fingerprint; require review again after source changes; open one source at a time. Download/signature/install remain with Android and the chosen source. Exact-head CI and device verification remain gates. |
| PC-09 | Pre-install APK privacy label | Partial | D0, D1, D3, D5, D6 | User-selected APK only; bounded manifest/DEX parsing, package/version/SDK, permissions, exported components, hash and signer integrity; static SDK/string indicators remain distinct from runtime observation. Hostile-input and device-provider tests required. |
| PC-10 | Permission audit and stock settings handoff | Partial | D0–D6 | Complete bounded scan before comparison; 512 declared permissions/package and 50,000/scan caps; cap hit blocks comparison and baseline replacement. OS-owned settings handoff must be followed by a fresh read. Physical-device/package-visibility coverage remains pending. |
| PC-11 | Cross-app AppOps mutation or fake-data injection | Blocked externally | D0, D5, D7 | Only a separate, explicitly privileged root/system/managed tier with verified API authority, per-device compatibility, independent result checks and rollback can implement this. Stock UI must not simulate it. |
| PC-12 | UK GDPR / California CCPA request drafts | Partial | D1–D3, D6, D8 | Templates are jurisdiction/right-specific; user reviews destination, scope and fields. CCPA acknowledgement and response planning dates remain distinct; business-day calculations disclose that holidays/closures are not modeled. Drafting/opening a URL is not submission. |
| PC-13 | California DROP follow-up overview | Implemented, verification pending | D1–D6, D8 | Encrypted tracker stores only user-reported submission/check dates. Overview validates bounded date-only entries, classifies awaiting submission, initial window, upcoming, due today and overdue, sorts actionable rows, hides local IDs and opens the existing per-entry actions. An early check must not delay the initial 90-day check. Exact-head CI and device/Keystore validation remain required. |
| PC-14 | Legal request delivery, receipts and outcomes | Blocked externally | D0–D3, D6, D8 | No supported DROP API is established. Do not scrape, automate identity/CAPTCHA or claim delivery/deletion. A future send path requires a documented authorized route, destination preview, explicit consent, proof of delivery, duplicate handling, encrypted receipt policy and separate user-reported/verified outcome states. |
| PC-15 | Offline password exposure check | Partial | D1–D6, D7 | Local password-only matching, exact manifest/range verification, independent signer fingerprint, bounded SAF reads, buffer lifecycle and no app network request. Attestation does not authenticate HIBP or prove corpus completeness/freshness. Device Keystore and DocumentProvider behavior remain pending; email/account lookup is absent. |
| PC-16 | Email/account breach lookup | Planned | D0, D2, D5, D8 | Requires a separately reviewed data source, privacy-preserving query protocol, explicit consent and proof that identifiers are not uploaded unexpectedly. |
| PC-17 | Consent receipt ledger | Partial | D1–D6 | Signed, hash-chained DNS checkpoints prove only the records included in that export. They do not prove every permission change or event. Verify signatures, payload digest, chain, redaction and same-key/scope comparison. |
| PC-18 | Panic mode | Planned | D0, D3–D7 | Only user-confirmed supported actions; per-action result, excluded surfaces, failure state, cancellation and recovery. No universal app shutdown or permission revocation claim. |
| PC-19 | Local anomaly alerts | Partial | D1–D6 | Current Android slice compares two six-hour windows in opt-in encrypted forwarded-DNS history; suppress when the 100-event cap may have evicted baseline or prior sample is too small. Signals are review cues, not maliciousness verdicts. Persistent per-app/version baselines, broader OS evidence and feedback lifecycle remain. |
| PC-20 | JPEG/PNG/WebP metadata inspection and cleaning | Implemented, verification pending | D1, D2, D5–D7 | Preserve original, bound parser input/output, remove only recognized metadata, verify the output independently and test malformed/truncated/oversized fixtures. Unknown chunks and identifying visual content may remain. |
| PC-21 | PDF and Office metadata cleaning | Partial | D2, D5–D7 | PR #26 resolves Core/Extended/Custom property parts through package-root relationships and matching content types, rather than fixed `docProps/` paths. It applies OPC case-insensitive part-name lookup; rejects duplicate/case-equivalent names, file/parent collisions, duplicate relationship IDs, multiple/external/unlinked/missing/mismatched metadata targets, traversal and percent-encoded internal targets; bounds ZIP expansion and XML depth/elements/attributes; checks CRC32; and independently verifies a separate output before atomic publication. Transitional DOCX/XLSX/PPTX only. Comments, revisions, body content, custom XML, embedded files, thumbnails and other metadata may remain. PDF, broader Office formats, document-provider/Office-openability and physical-device validation remain pending. |
| PC-22 | Google-service review | Implemented, verification pending | D0, D3, D6, D7 | Read-only status for the three named packages and Android-owned app-info handoff. No forced disable, traffic inspection or false package-visibility result. Device/OEM verification remains pending. |
| PC-23 | Windows privacy audit and hardening | Implemented, verification pending | D0, D2, D3, D5–D7 | Read-only audit first; allowlisted reversible policies only after explicit confirmation; backup, privilege check, apply, independent re-read and restore tests. No zero-telemetry or zero-egress guarantee. |
| PC-24 | Web tracker and signed-checkpoint console | Implemented, verification pending | D1–D6, D9 | Svelte/TypeScript UI and Rust/Axum API validate catalogue and local signed-checkpoint data; contract tests, rate limits, auth/error states and branded 404. The console is not a live-device event receiver. |
| PC-25 | Live device-to-web event ingestion | Planned | D0–D6, D9 | Requires a documented opt-in sync protocol, device identity/trust, encryption, revocation, retention and threat model. No implicit telemetry or default event upload. |
| PC-26 | App policy review queue | Implemented, verification pending | D0–D6, D7 | Detect only launcher-visible changes on PrivaCage resume; Usage Access is optional and bounded to 24 hours; policy URLs are user-supplied HTTPS and opened by the browser. No policy scraping or prompts over other apps. Device verification remains pending. |
| PC-27 | Monitoring-access review | Implemented, verification pending | D0–D6, D7 | User-triggered read-only view of OS-exposed accessibility services, device administrators, best-effort notification-listener setting and default-network VPN transport. Missing API data is unavailable, not empty; no stalkerware diagnosis or intent inference. |
| PC-28 | User-saved device privacy timeline | Partial | D1–D7 | Off by default; save only on explicit action; 30 records/256 KiB; encrypted local history; export omits record IDs and redacts Private DNS hostnames. No coordinates, SSIDs, other-app permission inventory, actor attribution or background feed. Physical-device/OEM/Keystore validation remains. |
| PC-29 | Cellular downgrade warning | Implemented, verification pending | D0, D3–D7 | Foreground Android 12+ default-subscription packet-data type only. Warning is informational; it does not read cipher state, detect false base stations, cover every SIM/voice service or disable 2G. Carrier/OEM/device matrix required. |
| PC-30 | Cellular security onboarding | Partial | D0–D7 | Distinguish OS-observed lock/patch/Advanced Protection signals from user-reported SIM and security checklist items; schema migration, encrypted persistence, reset/recovery and Keystore lifecycle need device validation. |
| PC-31 | Sensitive local store encryption and migration | Implemented, verification pending | D2, D5–D7 | Separate purpose-bound Android Keystore AES-GCM envelopes; authenticate and schema-validate existing ciphertext before replacement; test wrong/missing keys, tampering, migration, failed commit and rollback. Operational preferences and exported files are not all encrypted. |
| PC-32 | No-telemetry regression gate | Implemented, verification pending | D5, D6, D9 | CI scans manifest, Gradle and main source for known analytics/ad/attribution/crash-reporting markers. Add dependency inventory and egress review; do not claim this proves absence of every custom/OEM diagnostic path. |
| PC-33 | Terms, privacy and legal documents | Partial | D8, D9 | Packaged local documents are drafts. Resolve controller identity, contact, lawful basis, retention, effective date and qualified legal review before publication. |
| PC-34 | iOS companion | Blocked externally | D0, D3, D6–D8 | Begin with user-guided interpretation and portable utilities. Any NetworkExtension function needs approved entitlement, documented API, App Store review and physical-device validation. No cross-app binary/syscall/permission override claim. |
| PC-35 | Stalkerware and coercive-monitoring safety review | Partial | D0, D1, D3, D5–D8 | Expand only OS-exposed indicators with specialist safety review, false-positive handling, safe disclosure and non-escalating UX. Current stock slice is not a diagnosis and must not expose sensitive results unexpectedly. |
| PC-36 | Data-broker opt-out helper beyond DROP | Partial | D1–D6, D8 | Source-backed per-broker checklists and user-controlled forms; identity and destination review; no default identity-document storage or automated submission. |
| PC-37 | IoT/router evidence import | Partial | D0–D6 | Android accepts only the documented PrivaCage v1 JSONL interchange file through a user-selected SAF URI; strict UTF-8/schema/hostname/timestamp validation, 1 MiB / 5,000-event / 4,096-character-line bounds, provenance labels, grouped review and catalogue context are integrated. It is in-memory only, not merged into phone DNS history, and not uploaded. Vendor-native adapters, source authentication, completeness proof and device/provider validation remain. A phone-only VPN does not observe every LAN device. |
| PC-38 | Release gate | Planned | D0–D9 | Release requires telemetry inventory, secret scanning, input bounds, dependency/license review, rollback, provenance, accessibility, end-to-end workflows, claim/code parity and external validation records. |
| PC-39 | Advertising-ID and permission hygiene | Planned | D0, D1, D3, D6 | Show only OS-exposed state and link to official controls; reminders are not proof of rotation or revocation. |
| PC-40 | SDK/tracker dependency review | Partial | D1, D3, D5, D6, D8 | Compare selected APK hashes/catalogue revisions and explain signatures; static SDK presence is not runtime execution or exfiltration. |
| PC-41 | Local-network/IoT inventory | Planned | D0, D1, D3, D5–D7 | Explicit authorization, bounded discovery and vendor uncertainty; do not scan networks without permission or infer all traffic from DNS. |
| PC-42 | Browser fingerprinting privacy guidance | Planned | D1, D3, D8 | Explain browser-specific controls and limits; a companion app cannot change unrelated browsers. Any owned WebView changes require compatibility and measurement tests. |
| PC-43 | Smart-TV and IoT telemetry review | Planned | D1, D3, D5, D8 | Vendor-sourced settings and optional authorized router-log import; no implied device-wide visibility. |
| PC-44 | Privacy evidence and change alerts | Partial | D1–D6 | Compare only owned or OS-exposed facts: permission baselines, selected APK versions, DNS rules, signed checkpoints and saved device timeline. Each cue names source/confidence; no opaque universal privacy score. |
| PC-45 | Optional root/system extension | Blocked externally | D0, D2, D5–D7 | Separate project/tier, threat model, device compatibility, signed distribution, uninstall/recovery and reproducible tests. No root/device-owner/firmware/bootloader/OS-install operations are part of the stock app. |
| PC-46 | Full onboarding and cross-platform setup | Partial | D0, D3–D9 | Current Android DNS wizard is a bounded slice. The full target must preview every selected rule, explain permissions/authority and platform differences, preserve manual settings and recover from cancellation/failure. |

## End-to-end dependency paths

| Flow | Required path | Failure and rollback proof |
|---|---|---|
| DNS policy | UI selection → typed rule set → encrypted config → VPN lifecycle → bounded packet parser → policy result → optional encrypted event history → UI/export | Invalid/oversized packet, malformed hostname, upstream timeout, TLS failure, route conflict, VPN revocation, key loss and export failure must produce honest states without fabricated answers or silent config replacement. |
| APK privacy label | User-selected document → bounded archive/manifest parser → signature/hash verification → static indicator catalogue → comparison → evidence-labelled UI | Hostile ZIP/DEX, size cap, unsupported signature, missing package visibility and stale catalogue must be explicit; no execution or runtime claim. |
| Rights and DROP | User-reviewed template/checklist → encrypted metadata → user-reported dates → jurisdiction planner → bounded overview → selected local tracker actions → official profile opened by user | URL opening is not submission; no unsupported API; date/clock error preserves stored data; no DROP ID, identity document or inferred broker outcome. |
| Offline exposure check | One-shot SAF selection → bounded manifest/range read → digest/attestation verification → local matcher/verifier → user-visible result | No app network request; malformed or oversized input fails closed; no URI grant persistence; key/provider failure preserves data; source signature is not confused with publisher authenticity. |
| Device timeline | Explicit Save → OS-exposed adapters → normalized snapshot → bounded encrypted history → redacted preview → user-selected document provider | History remains off by default; missing APIs are unavailable; export is plaintext/unsigned; provider may sync; no background event feed. |
| Router evidence | User-authorized document selection → bounded UTF-8 JSONL parser → exact schema and provenance validation → hostname grouping/catalogue context → in-memory Android review | Unknown/duplicate fields, malformed UTF-8, unsafe hostnames, oversized files, unsupported versions and provider read errors fail the import. The source is self-asserted; no vendor signature, router identity, completeness or connection is verified. No storage, upload, URI grant or phone-history merge. |
| Windows policy | Read-only inventory → explicit policy preview → privilege/backup check → allowlisted apply → independent re-read → rollback | UAC denial, unsupported policy, partial apply and restore failure must be visible and recoverable. |
| Web console | User-facing Svelte view → typed Axum API → validated catalogue/checkpoint data → verified presentation | Auth/rate-limit/input/contract failures must not produce stale success. No live-device ingestion until separately designed and consented. |
| iOS | User-provided report or public API → capability-limited interpretation → user-confirmed action | Missing entitlement/API remains unavailable; no cross-app surveillance or settings override claim. |

## External verification gates

| Gate | Required evidence | Current limitation |
|---|---|---|
| Android device/OEM matrix | Physical devices across supported Android versions/OEMs; VPN routes, package visibility, lifecycle, special access and settings handoffs | Hosted JVM/emulator CI does not establish OEM behavior. |
| Android Keystore lifecycle | Real-device key creation, hardware backing where available, backup/restore, OS upgrade, biometric/lock changes, key invalidation and ciphertext preservation | Unit tests cannot establish hardware backing or lifecycle behavior. |
| Document providers / SAF | Local and cloud-backed providers, cancellation, revoked access, partial reads, size bounds and provider sync disclosure | A one-shot URI read does not prove all providers behave identically. |
| Cellular/carrier | Default and secondary SIM, packet-data transitions, roaming, OEM callbacks and carrier behavior | API reports packet-data type only, not radio cipher or false base stations. |
| Windows | Supported Windows versions, standard/admin accounts, UAC, policy persistence, backup and rollback | CI cannot prove every enterprise policy or OEM configuration. |
| iOS | Approved NetworkExtension entitlement, supported API, App Store review and real-device validation | No executable iOS target/entitlement evidence is present. |
| Legal | Qualified review of each jurisdiction/template, current primary sources, eligibility, exceptions, controller identity and publication fields | Research notes and date calculators are not legal advice or legal approval. |
| Tracker catalogue | Source/license review, freshness, false-positive process and human promotion | 25 records are deliberately non-comprehensive. |

## Completion gate

A requirement becomes **Verified** only when all applicable conditions hold:

1. The actual user workflow is connected from UI through domain/service and storage/platform adapter, and back to the UI.
2. Success and failure states are truthful; no placeholder, fake toggle, swallowed error or unsupported claim remains.
3. Unit, integration, contract, migration, negative/adversarial and UI/end-to-end tests cover the changed behavior.
4. The final PR head SHA has no new unresolved CI failure; exact workflow results are recorded.
5. Security, privacy, retention, permission, redaction, provenance, rollback and accessibility requirements pass.
6. Required device/OEM/carrier/entitlement/legal evidence is attached, or the feature remains **Implemented, verification pending** / **Blocked externally**.
7. README, READMEFINAL, architecture, security boundaries, threat model, platform guide and source register remain synchronized.

### Daily engineering output gate

For each engineering run, compare the exact starting and ending PR head SHAs. A day is complete only with at least **400 substantive changed code LOC**, including **250 production LOC** and **150 automated-test LOC** in that same run, plus the quality gate above. Exclude blank lines, comments, formatting, generated/vendor/lock files, snapshots, copied boilerplate, documentation, duplicate code and cosmetic churn. Record per-file counts and the method. If either minimum is missed, mark the day **INCOMPLETE** and continue meaningful work; never add filler to meet the floor.

The LOC floor is not a product-size target and does not justify unnecessary complexity. It is an output minimum for a workday, subordinate to correctness and maintainability.

## Source documents

- [READMEFINAL.md](../../READMEFINAL.md) — product vision and completion specification.
- [README.md](../../README.md) — current implementation overview.
- [Architecture](../architecture.md), [security boundaries](../security-boundaries.md), [threat model](../threat-model.md).
- [Android guide](../../apps/android/README.md).
- [Research roadmap](../research/12-roadmap.md), [verification plan](../research/13-verification-plan.md), [assumption audit](../research/14-assumption-audit.md), [source register](../research/SOURCES.md).
- [California DROP follow-up flow](../diagrams/california-drop-follow-up.svg).
