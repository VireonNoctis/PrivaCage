# PrivaCage requirement and dependency matrix

**Baseline:** 2 December 2026  
**Repository:** \`VireonNoctis/PrivaCage\`  
**Working branch:** \`fix/california-drop-consumer-entrypoint\` (existing PR #26 only)  
**Initial matrix baseline:** 202951e3cab0e86844f2b33143f6bbd3fd528c60  
**Pre-change audit head:** 59db99ec2200ac4def30f34f287b2189612fd4e9
**Current change:** bounded Android Office Open XML package-property cleaning; exact-head CI pending

This is the delivery control matrix for the product vision in [READMEFINAL.md](../READMEFINAL.md). It is deliberately evidence-led: a green CI run does not satisfy physical-device, OEM, legal, entitlement, deployment, or operator gates. Update each row when implementation, dependencies, tests, or external evidence change. Keep the product vision intact even when a platform cannot provide the requested authority.

## Status definitions

- **Planned** — no complete implementation is present.
- **Partial** — a narrower slice exists; the full requirement is not satisfied.
- **Implemented verification pending** — code and integration exist, but required exact-head tests or platform evidence remain.
- **Verified** — the named implementation, integration, and tests passed on the recorded commit; the claim is limited to that tested scope.
- **Blocked externally** — progress depends on an unavailable device, entitlement, legal review, service operator, or other authority outside this repository.

## Product capabilities

| ID | Requirement | Dependency / integration path | Status at baseline | Evidence and remaining gate |
|---|---|---|---|---|
| P01 | Recommended/advanced first-run setup with a preview of every rule | Android UI → DNS setup planner → canonical tracker catalogue + manual rules → encrypted DNS configuration store → existing DNS VPN adapter | Partial (Android DNS-only slice implemented; exact-head verification pending) | DnsSetupWizardActivity previews every unique selected hostname, resolver and transport; recommended selects active/high-confidence domain indicators; advanced selects individual active domain indicators; manual rules remain editable. It does not start the VPN, implement per-app permission controls, fake data, legal submission, or cross-platform onboarding. Full target remains incomplete. |
| P02 | Privacy-focused app-alternative directory and sequential queue | Shared catalogue → strict Android parser → filter/selection state → per-entry source review → external source → Android installer/package visibility | Implemented verification pending | 29 entries; PR #26 adds first-use guidance and review fingerprint gate. JVM contract tests and Android build must pass on the resulting head; physical-device UI/package-visibility validation remains. External installation is intentionally not automated. |
| P03 | Normal and technical-detail live activity log | OS/DNS adapters → typed evidence event → bounded local store → two formatters → UI; provenance must survive every boundary | Partial | Optional encrypted DNS history exists. Broad cross-app syscall, sensor, clipboard and API interception is not available to stock Android/iOS apps. |
| P04 | Per-app permission controls | Stock Android settings handoff and read-only audit; elevated AppOps requires a separate authorized root/system adapter and rollback | Partial | Launcher-visible permission declarations/grants and drift baseline exist; stock mutation is OS-owned. Root/system behavior is not implemented. |
| P05 | Per-app network kill switch / full-egress protection | Protocol-complete routing engine → per-app identity/policy → consent → leak tests → lifecycle/fail-closed behavior → recovery | Planned | Existing Android VPN routes only supported UDP DNS to virtual endpoints. Do not equate DNS filtering with full egress control. |
| P06 | Evidence-backed tracker and SDK intelligence | Canonical JSON → schema validator → evidence/review workflow → Android static scanner and explicit DNS rule import → web API/UI | Verified (schema and current catalogue only) | 25 records; tracker validation workflow and Rust/Go/Kotlin consumers pass current CI. Coverage, freshness, license review and runtime truth remain bounded. |
| P07 | Static APK privacy label and comparison | User-selected bounded APK → manifest/DEX parser → signature verifier → tracker catalogue → structured report/diff | Partial | Static inspection/diff exists. More hostile-input coverage and explanation remain; no execution or runtime destination claim. |
| P08 | Local legal-rights drafts and DROP checklist | Jurisdiction/request applicability → official-source template → user-reviewed draft → local metadata tracker → user-recorded receipt/outcome | Partial | UK GDPR/California CCPA drafts and user-guided DROP checklist exist. No automatic sending or company-side deletion verification. Qualified legal review remains a release gate. |
| P09 | Additional jurisdictions and data-broker opt-out | Official jurisdiction source → eligibility/exemption rules → source-backed checklist → consented submission or human handoff → local reminders | Planned | No additional jurisdiction may be added without current official sources and qualified legal review. Do not store identity documents by default. |
| P10 | Local anomaly alerts | Typed observed evidence → source-scoped rolling comparison → explainable deviation → user review; verified per-app baselines remain a separate future dependency | Partial (source-scoped DNS activity-change review added; exact-head CI pending) | Android compares adjacent six-hour windows from opt-in encrypted forwarded-DNS history. First-seen-in-window cues require at least five prior observations; volume cues require at least two prior host queries, six recent queries and a threefold increase. All comparison is suppressed at the 100-record cap. No persistent per-app/version baseline, verified app attribution, broader OS evidence, feedback lifecycle, connection or data-transfer claim is present. |
| P11 | User-saved device privacy timeline | Android public/best-effort settings adapter → typed snapshot → Keystore AES-GCM store → bounded comparison → redacted JSON export | Implemented verification pending | Opt-in only, max 30 records/256 KiB, export redacts Private DNS hostnames and omits record IDs. Physical-device/OEM and Keystore lifecycle validation remain. |
| P12 | Cellular downgrade warning and device-security onboarding | Foreground Android telephony observer → bounded classification → separate user-reported checklist → encrypted store → settings handoff | Implemented verification pending | Default-subscription packet-data signal only; not cipher/false-base-station detection or 2G enforcement. Physical device/OEM/carrier validation remains. |
| P13 | Monitoring-access and coercive-monitoring review | User-triggered OS-exposed settings → provenance-labelled read-only result → safe explanation and recovery guidance | Partial | First stock Android slice is on main via PR #25; it is not a stalkerware diagnosis. Broader coverage and safety review remain. |
| P14 | Google-services review | Exact package visibility → package state/version → Android-owned app-info handoff | Implemented verification pending | Three named packages only. No disabling or traffic inspection. OEM/device behavior remains. |
| P15 | Offline password-exposure matching | User-selected manifest/range → bounded SAF snapshot → full manifest/range verification → local CharArray matcher → optional local attestation → Go verifier | Partial | Kotlin/Go paths and shared vectors exist. Manifest/source authenticity, freshness/completeness, account/email lookup, SAF provider and Keystore lifecycle remain limited or unimplemented. |
| P16 | Consent/audit receipt ledger | Observable event source → canonical typed record → redaction → hash chain/signature → portable verifier | Partial | Signed checkpoints cover retained DNS-history export only; not every system permission or device event. |
| P17 | Panic mode | Explicit policy plan → per-action capability check → user confirmation → OS result → recovery path | Planned | No universal one-tap network shutdown. Any future action must report each actual outcome and avoid implying all apps are isolated. |
| P18 | Image metadata inspection and cleaned-copy export | Bounded JPEG/PNG/WebP parser → recognized metadata removal → independent output reparse → user-selected save | Implemented verification pending | Recognized metadata classes are tested; unknown fields/chunks and identifying visual content can remain. Device/document-provider validation remains. |
| P19 | PDF and Office metadata cleaning | Android bounded ZIP/OOXML adapter → Core/Extended/Custom property parser → separate cleaned package → independent ZIP/XML verification | Partial | PR #26 adds transitional DOCX/XLSX/PPTX package-property cleaning with bounded ZIP/XML parsing, path/duplicate/size/ratio/CRC/relationship checks, signed/macro/encrypted/unsupported package rejection, timestamp normalization and atomic output verification. Only package properties are removed; body content, comments, revisions, custom XML, embedded files, thumbnails and other metadata may remain. PDF and broader Office coverage remain planned; device/document-provider validation pending. |
| P20 | IoT/router evidence import | Explicit user authorization → bounded source-specific parser → provenance-preserving normalized records → local review | Planned | A phone-only VPN cannot observe all LAN/router traffic. No unsolicited network scan. |
| P21 | Windows privacy audit and reversible hardening | Go CLI → read-only baseline → edition-aware preview → explicit confirmation/UAC → allowlisted policy writes → readback → rollback/restore | Implemented verification pending | Windows workflow passes current CI; actual Windows edition, domain/MDM precedence and rollback behavior require supported native-device validation. |
| P22 | Web console and Rust/Axum API | Canonical tracker DB → Rust schema validation/API → Svelte client → local checkpoint verification | Implemented verification pending | Exact-head web validation passes. No live-device ingestion or pairing; production proxy/deployment validation remains. |
| P23 | Executable iOS companion | Public iOS APIs and user-provided reports → SwiftUI client; NetworkExtension only with approved entitlement/distribution | Blocked externally | Current repository contains capability notes, not an executable iOS target. Entitlement and distribution feasibility must be established before implementation claims. |

## Shared integration and data contracts

| ID | Contract / integration | Required producer → consumer path | Status at baseline | Evidence / remaining gate |
|---|---|---|---|---|
| I01 | Tracker catalogue schema v1 | \`shared/tracker-db/signatures.json\` → Go validation → Rust API/CLI → Android APK scanner and DNS import → Svelte UI | Verified (schema contract) | Exact schema, IDs, dates, status, evidence and typed indicators are validated. Catalogue completeness and freshness are not verified. |
| I02 | App-alternative catalogue schema v1 | \`shared/app-alternatives/catalog.json\` → Android strict parser → queue/review ledger → Android external handoff | Implemented verification pending | PR #26 adds content-bound review fingerprints. Source review never verifies the external artifact or installation. |
| I03 | Encrypted profile PCAGE01 | Android profile builder → Argon2id/AES-256-GCM envelope → shared format/vector checks → Android import validation | Implemented verification pending | File contents are encrypted; sender authenticity is not provided. Wrong passphrase, malformed data, bounds and migration paths require contract coverage. |
| I04 | E2EE sync packet and roster | Android Keystore identity → Rust shared sync protocol → authenticated opaque relay → peer verification/rotation/recovery | Partial | Protocol/relay and Android adapter exist. Physical Keystore lifecycle, peer interoperability, recovery and relay deployment remain. |
| I05 | Signed audit checkpoint | Android DNS-history export → signed canonical payload → Rust web verifier/comparator → local browser result | Partial | Signature/hash-chain checks exist. Independent fingerprint trust, event completeness and trusted time remain external. |
| I06 | Pwned bundle and attestation | Kotlin manifest/range verifier ↔ Go CLI using shared test vector; Android P-256 attestor → portable Go verifier | Partial | Shared vector and workflows exist. Signature authenticates only the supplied manifest digest, not HIBP provenance or completeness. |
| I07 | Rights-request record | Android builder → jurisdiction-specific planning dates → encrypted local tracker → user-confirmed receipt/outcome | Partial | No automated submission. Date rules, holidays, applicability and publication require legal review. |
| I08 | Metadata processors | Android UI → Rust/JNI image parser or Kotlin/JVM OOXML package parser → structured report → output verifier | Partial | JPEG/PNG/WebP use Rust/JNI; transitional DOCX/XLSX/PPTX use a bounded Kotlin/JVM ZIP/XML parser. Both preserve originals and require a second verification pass. PDF remains unsupported; device ABI and document-provider validation remain. |
| I09 | Windows policy backup | Go CLI → restricted backup → allowlisted registry/firewall changes → readback → restore | Implemented verification pending | CI validates supported paths; actual Windows edition and management-policy interactions remain. |
| I10 | Android source-review ledger | Catalogue entry + selected source → domain-separated SHA-256 fingerprint → bounded local JSON ledger → review gate before external handoff | Implemented verification pending | New JVM tests cover exact-source/content binding, persistence shape, stale entries and invalid ledger data; exact-head Android build/CI and physical-device interaction remain. |
| I11 | Android DNS destination review | Encrypted LocalDnsEventHistory → validated typed observations → IDN/hostname normalization → bounded grouping → tracker-domain classifier → user-triggered Android view | Partial; JVM tests and APK build passed on code head c188ee4 | Only forwarded DNS queries in the current retained 100-event window are grouped. The view omits socket-owner attribution and explicitly does not prove a connection, data transfer, or initiating app. It has no persistent per-app baseline. |
| I12 | Guided DNS setup configuration contract | Canonical tracker catalogue → DnsSetupPlanner → exact unique hostname set + manual rules → LocalDnsConfigurationStore.encode/save → VPN service configuration read | Implemented verification pending | The wizard uses the existing encrypted schema rather than a parallel store. Planner tests cover recommendation filtering, advanced selection, duplicate domains and invalid hostnames. Exact-head Android CI and physical-device UX/lifecycle verification remain. |
| I13 | Android DNS activity-change review | Encrypted LocalDnsEventHistory → typed observations → IDN/hostname validation → adjacent six-hour comparison → conservative signal thresholds → user-triggered UI | Implemented verification pending | JVM tests cover source filtering, window boundaries, minimum prior sample, per-host surge thresholds, history-cap suppression, output bounds, catalogue context and evidence limitations. Exact-head Android build/tests and physical-device screen-reader/layout review remain. This is not a persistent per-app baseline. |

## Cross-cutting privacy and security safeguards

| ID | Safeguard | Required integration points | Status at baseline | Evidence / remaining gate |
|---|---|---|---|---|
| S01 | Local-first operation and no product telemetry | Android manifest/Gradle/source, web dependencies, Windows CLI, backend requests and CI inventory | Implemented verification pending | Android marker gate exists; audit every new dependency and functional network request. OS/OEM diagnostics remain outside app control. |
| S02 | Least-privilege permissions and package visibility | Platform manifests, user-triggered OS handoffs, Usage Access consent, no broad package enumeration | Implemented verification pending | Current manifest uses specific package declarations and no QUERY_ALL_PACKAGES; review each future permission/API. |
| S03 | Bounded input, storage, and retention | All parsers, network readers, event stores, exports, queues, and API limiter | Implemented verification pending | Multiple explicit caps and hostile-input tests exist; maintain a per-boundary inventory and test exact boundaries. |
| S04 | Encryption and key lifecycle | Android Keystore stores, Rust crypto, profile/sync envelopes, backup/import paths | Implemented verification pending | AES-GCM/Argon2id and signed protocol code exist; physical hardware backing, key loss/rotation, restore and rollback remain. |
| S05 | Provenance and uncertainty | Tracker records, APK findings, DNS events, OS snapshots, user reports, exports, web UI | Partial | Evidence classes exist in parts of the product; a shared event schema and full UI propagation are not complete. |
| S06 | Redaction and export safety | DNS history/checkpoints, device timeline, password manifest, user-selected document providers | Partial | Several exports are bounded/redacted but plaintext and/or unsigned; destination providers may sync files. |
| S07 | Fail-closed behavior and recoverable errors | Parsers, VPN, stores, sync, rights tracker, Windows policy writer, UI | Partial | Many local paths preserve ciphertext/baselines and reject malformed input; end-to-end failure/recovery matrix is still required. |
| S08 | Reversible system changes | Windows policy writes and any future elevated Android adapter | Implemented verification pending | Windows has backup/readback/restore; no stock Android package-disable controls or unimplemented elevated adapter. |
| S09 | Honest capability boundaries | UI labels, README, architecture, threat model, legal copy, platform-specific screens | Partial | Existing docs explicitly limit DNS, OEM, iOS and static-scan claims; continue parity checks against every user-facing control. |
| S10 | Accessibility and complete UI states | Android Views, Svelte routes, forms, dialogs, loading/error/empty/disabled/focus states | Partial | The guided DNS wizard includes local-load, unavailable, invalid-selection, exact-preview, disabled and save-failure states. Systematic TalkBack, narrow-screen, device and browser accessibility/interaction review remains. |
| S11 | Secrets and sensitive data in logs | All platforms, build workflows, diagnostics, exports and exceptions | Implemented verification pending | Redaction and bounded diagnostics exist in parts; run secret scanning and review new error paths before release. |

## Platform capability matrix

| Platform/tier | Supported authority and current scope | Explicitly out of scope | Status |
|---|---|---|---|
| Stock Android | User-approved DNS-only VPN; launcher-visible package inventory; selected public OS settings; APK files selected by user; local Keystore storage; user-controlled settings handoffs | Universal cross-app syscalls/sensors/clipboard, arbitrary HTTPS/DoH/DoQ, direct-IP filtering, protected package disabling, baseband control | Implemented verification pending |
| Managed / device-owner Android | Only APIs actually granted by a device-owner/profile-owner deployment and tested against its management policy | Assumed authority without enrollment, silently managed controls, bypassing administrator policy | Planned / blocked externally |
| Root / system / custom-ROM Android | Separate opt-in architecture may be researched; must include threat model, supported device matrix, explicit privilege, rollback/uninstall/recovery and reproducible tests | Root acquisition, bootloader/firmware/OS installation or destructive device operations in this product workflow | Blocked externally pending separate design and device lab |
| iOS | User-provided privacy reports and public APIs; NetworkExtension only when entitlement/distribution is approved | Other-app binary inspection, arbitrary syscall interception, permission override, assumed packet tunnel entitlement | Blocked externally |
| Web | Static Svelte console, Rust/Axum tracker API, browser-local checkpoint verification | Live device ingestion/pairing, server-side collection of local device events | Implemented verification pending |
| Windows | Go read-only auditor and explicit, allowlisted, reversible policy CLI | Kernel/driver interception, universal zero-egress guarantee, overriding domain/MDM policy | Implemented verification pending |

## Verification and release gates

| ID | Verification target | Required evidence | Status at baseline |
|---|---|---|---|
| T01 | Android JVM behavior suite | `apps/android/test/**` on exact PR head | `:testDebugUnitTest` passed on code head `c188ee4` in Android DNS core, privacy suite, and Android app/DNS workflows; includes DNS destination-review regression tests. |
| T02 | Android APK build and packaging | Exact-head Android app/DNS workflow, manifest and APK build | Debug APK build and unit tests passed on code head `c188ee4`; physical-device/OEM validation remains. |
| T03 | Rust crypto and sync | Unit/contract vectors, malformed inputs, crypto workflow | Rust PCAGE crypto workflow passed; relay deployment/interoperability remains. |
| T04 | Shared Go tooling | Go tests, CLI verifier and catalogue checks | Related workflows passed; verify all tools and cross-language vectors after changes. |
| T05 | Tracker catalogue | Schema, provenance URLs, date/status constraints, Android compatibility | Exact-head tracker validation passed. |
| T06 | Web frontend/API | Svelte tests/build, Rust API integration tests, rate-limit and 404 behavior | Exact-head Web Console Validation passed; production proxy/browser validation remains. |
| T07 | Windows auditor | Go tests/build plus Windows-specific policy validation | Exact-head workflow passed; native edition/MDM rollback evidence remains. |
| T08 | Cross-language contracts | Shared vectors consumed by Kotlin/Go/Rust where formats overlap | Pwned attestation/checkpoint vectors exist; broader profile/sync parity remains. |
| T09 | Android emulator and physical devices | VPN routes/lifecycle, Keystore loss/rotation, SAF providers, telephony/OEM variations, UI accessibility | Blocked externally; hosted emulator acceleration is not equivalent to a device lab. |
| T10 | Windows native device matrix | Supported client/enterprise editions, UAC, firewall, registry, domain/MDM precedence, restore | Blocked externally pending representative Windows device/VM matrix. |
| T11 | iOS build and entitlement | Xcode build, signed target, approved NetworkExtension entitlement and distribution test | Blocked externally; no executable target or entitlement evidence. |
| T12 | Legal publication | Qualified review of templates, jurisdiction applicability, controller details, privacy policy and terms | Blocked externally; documents remain drafts. |
| T13 | Production web deployment | HTTPS, same-origin reverse proxy, trusted-proxy configuration, 404, headers, logs and rollback | Implemented verification pending; CI is not deployment evidence. |
| T14 | Release security gate | Telemetry/dependency inventory, secret scan, bounds, redaction, provenance, accessibility, rollback, claim/code parity | Partial; no single release gate yet proves all controls. |
| T15 | Guided DNS setup workflow | Planner unit tests, Android compile/APK, encrypted-store integration, MainActivity return path and save-failure handling | Implemented verification pending | DnsSetupPlannerTest covers profile filtering and selection contracts; exact-head Android app/DNS workflow must compile the activity and execute all Android JVM tests. Device UI, configuration reload after activity return and active-session restart messaging require physical-device validation. |
| T16 | DNS activity-change review | Synthetic typed history fixtures → DnsActivityChangeReview → rendered report → MainActivity action | Implemented verification pending | DnsActivityChangeReviewTest covers forwarded-only evidence, malformed hosts, adjacent windows, future/out-of-window events, insufficient and capped history, novelty and volume thresholds, bounded ordering, catalogue context, and claim wording. Exact-head Android workflows and physical-device accessibility review remain. |

## Current engineering snapshot — 30 November 2026

- Pre-change PR #26 head: `59db99ec2200ac4def30f34f287b2189612fd4e9`.
- This change adds bounded Android Office Open XML package-property cleaning to the existing metadata file workflow. It does not alter the Rust/JNI image parser or claim full document anonymization.
- Exact-head CI is pending for the new code-bearing commit. Do not mark I13, T16, or P10 verified until the Android app/DNS, Android privacy, and DNS-policy workflows complete successfully.
- Physical-device screen-reader/layout review, Android Keystore lifecycle, VPN routing, and resolver interoperability remain external validation gates.
- The performance workflow completed, but its emulator benchmark step was skipped because the hosted runner did not expose readable/writable `/dev/kvm`; no performance measurements were collected.
- This is CI evidence only. Physical Android/OEM/Keystore/VPN/SAF validation, Windows edition/MDM rollback validation, and other external gates remain separate.

## Baseline exact-head CI evidence

At \`202951e3cab0e86844f2b33143f6bbd3fd528c60\` on 29 November 2026, all nine PR-triggered workflows completed successfully:

- Validate Windows privacy baseline auditor
- Validate Android app and DNS core
- Validate tracker intelligence
- Validate portable audit checkpoint verifier
- Web Console Validation
- Repository health
- Validate Rust PCAGE crypto core
- Validate Android DNS policy core
- Validate Android privacy suite

This is repository CI evidence only. It does not satisfy the external gates above. The next update must replace this baseline with the exact commit and fresh workflow results after every code change.
