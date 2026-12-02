# ADR 0003 — Source-scoped DNS activity-change review

**Status:** Accepted for the current Android implementation  
**Date:** 30 November 2026  
**Scope:** Stock Android, user-triggered review of opt-in retained PrivaCage DNS history

## Context

The existing destination review groups valid forwarded DNS hostnames from the encrypted local history. The broader anomaly-detection vision calls for per-app/version baselines, but the current stock-Android event source does not reliably attribute a forwarded DNS query to the initiating app. The history is also bounded to 100 events, so older observations may be evicted.

Treating the available data as a per-app baseline, or declaring a hostname first-ever, would overstate what the product can observe.

## Decision

Add an on-demand, source-scoped comparison of two adjacent six-hour windows using the existing typed LocalDnsEventHistory reader:

- Count only validated hostnames from FORWARDED events.
- Exclude blocked, dropped, diagnostic, malformed, future, and out-of-window observations.
- Require at least five valid observations in the previous window before producing any comparison signal.
- Report a first-seen-in-window cue only when the hostname is absent from the previous window.
- Report a per-host volume increase only when the previous window has at least two queries, the recent window has at least six, and the recent count is at least three times the previous count.
- Suppress all comparison signals when the retained history reaches its 100-event cap, because older baseline evidence may have been evicted.
- Bound output to 20 signals and include timestamps plus the existing tracker-catalogue context.
- Compute the report on demand and do not persist a second baseline, add a permission, send a notification, or make a network request. The user-triggered foreground read uses one owned single-thread executor, rejects overlapping requests, is cancelled when MainActivity stops, rechecks history consent before display, and shuts down when the Activity is destroyed. This is not a scheduled or persistent background worker.

## Consequences

The feature provides a deterministic, explainable review cue without implying maliciousness, app attribution, a completed connection, or data transfer. Its asynchronous UI lifecycle prevents duplicate reads and stale results from being rendered after cancellation or Activity destruction. The existing opt-in encryption and retention rules remain the data boundary.

This is not the final anomaly detector. Per-app/version baselines, reliable attribution, broader OS evidence, reversible user feedback, learning-period coverage, and a complete alert lifecycle remain unimplemented until their observation sources can be verified.

## Verification

DnsActivityChangeReviewTest covers evidence filtering, adjacent-window boundaries, future/out-of-window records, minimum sample size, novelty and volume thresholds, record-cap suppression, bounded ordering, catalogue context, and report wording. Exact-head Android CI and physical-device accessibility validation are separate gates.
