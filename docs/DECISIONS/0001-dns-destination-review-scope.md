# ADR 0001: Bound the first DNS destination review to retained local evidence

- **Status:** Accepted
- **Date:** 2026-11-29
- **Scope:** Android DNS history and user-triggered destination review

## Context

PrivaCage's optional DNS history stores a bounded set of events observed by its own DNS-only path. Android's socket-owner lookup is best-effort; the system resolver may own a query on behalf of another app. A forwarded DNS query does not prove that the queried hostname resolved, that a connection followed, or that data was transferred.

The product vision calls for explainable anomaly alerts and per-app behavior baselines. The current stock-Android evidence source cannot safely support those broader claims.

## Decision

The first review slice is a user-triggered summary over the existing encrypted DNS history:

1. Read only validated events from the current retained history.
2. Include valid hostnames from events whose DNS query was forwarded by PrivaCage.
3. Normalize hostnames using the existing IDN-aware DNS catalogue classifier.
4. Group by hostname and report the earliest/latest retained observation and forwarded-query count.
5. Add bundled tracker-catalog context as endpoint evidence, not a runtime verdict.
6. Exclude socket-owner labels and do not infer an initiating app.
7. Do not add a background worker, notification, network request, new permission, persistent baseline, or second history store.

## Consequences

- The feature is local and reuses the existing encrypted, 100-event bounded history and configured 1/7/30-day retention.
- “First observed” means earliest in the records still retained, not first-ever observation or a durable learning baseline.
- The result is a destination review, not a maliciousness score or a general anomaly detector.
- Per-app baselines require a future source with verified app attribution and version provenance. Until then, they remain unimplemented.
- Broader anomaly alerts require additional typed evidence sources, user feedback and lifecycle semantics, plus tests for false positives and cleared baselines.
- The UI must continue to state that DNS forwarding does not prove a connection or data transfer.

## Verification

The implementation is covered by apps/android/test/dns/DnsDestinationReviewTest.kt for typed event decoding, legacy action mapping, hostname normalization, forwarded-only filtering, grouping, ordering, output bounds, empty state and attribution/capability wording. Exact-head Android CI and physical-device validation are tracked separately in docs/requirements-matrix.md.
