# PrivaCage router DNS evidence interchange — v1

**Status:** partial local import contract, not a vendor compatibility claim.  
**Snapshot:** 2 December 2026.

PrivaCage can review a user-selected router or resolver export only after it has been converted to this documented JSON Lines format. The Android importer does not connect to routers, scan a LAN, infer device ownership, or claim that a phone VPN sees the whole network.

![Router DNS evidence import flow](../diagrams/router-dns-evidence-import.svg)

## File contract

- UTF-8 without a byte-order mark.
- One JSON object per line; a final newline is optional. Blank lines are rejected.
- Line 1 is the header. Every following line is one DNS event.
- Maximum file size: 1 MiB.
- Maximum events: 5,000.
- Maximum line length: 4,096 characters.
- Maximum rendered preview: 24,576 characters; excess output is truncated with an explicit notice.
- Timestamps use canonical UTC ISO-8601 Instant notation ending in Z.
- Unknown fields, duplicate JSON keys, invalid hostnames, malformed UTF-8, and unsupported schema versions fail the entire import. No partial result is displayed.

### Header

    {"format":"privacage-router-dns-evidence","schema_version":1,"source_label":"Home router export","exported_at":"2026-12-02T08:30:00Z"}

Exact fields:

| Field | Type | Meaning |
|---|---|---|
| format | string | Must equal privacage-router-dns-evidence |
| schema_version | integer | Must equal 1 |
| source_label | string | User-supplied label, 1–80 safe characters |
| exported_at | string | Export timestamp in canonical UTC |

### Event

    {"type":"dns_event","observed_at":"2026-12-02T08:10:00Z","hostname":"example.org","action":"forwarded"}

Exact fields:

| Field | Type | Allowed values / meaning |
|---|---|---|
| type | string | Must equal dns_event |
| observed_at | string | Observation timestamp in canonical UTC |
| hostname | string | DNS hostname; normalized to lower-case ASCII for review |
| action | string | forwarded, blocked, or dropped, as reported by the export source |

No client IP, device ID, MAC address, application identity, payload, or arbitrary extension fields are accepted. A source that cannot omit these fields must be converted to this schema without carrying them over.

## Interpretation and trust

- The source label and every event are self-asserted. Version 1 has no signature, router identity, authenticated timestamp, or completeness proof.
- forwarded means the export source reports that a DNS request was forwarded or allowed. It does not prove a subsequent connection or data transfer.
- blocked and dropped preserve the source's labels; PrivaCage does not independently verify the router's enforcement.
- Missing records are unknown, not evidence that no activity occurred.
- Bundled tracker matches provide endpoint context only. They are not a runtime verdict and do not identify an initiating application.
- The import is a one-shot, in-memory review. It is not written to encrypted phone DNS history, included in audit exports, sent to a relay, or uploaded.
- Android uses the Storage Access Framework document picker for the user-selected file. The app does not take a persistable URI grant. Provider-specific behavior still requires device testing.
- Only this portable PrivaCage format is supported. Vendor-native router/resolver log formats are not yet implemented; no compatibility is implied.

## Android access model

The user explicitly selects one file through ACTION_OPEN_DOCUMENT and the app reads the returned URI once. Android's Storage Access Framework allows a document provider to supply the selected document without broad storage permission. PrivaCage applies its own strict size and schema limits after opening the stream.

Official reference, checked 2 December 2026: [Access documents and other files from shared storage](https://developer.android.com/training/data-storage/shared/documents-files).
