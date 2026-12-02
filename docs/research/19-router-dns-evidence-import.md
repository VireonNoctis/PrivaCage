# Router DNS evidence import — platform and trust notes

**Reviewed:** 2 December 2026  
**Scope:** Android document selection and the PrivaCage v1 portable JSONL contract.

## Android Storage Access Framework

The Android developer guide describes ACTION_OPEN_DOCUMENT as the user-mediated way to select an individual document. The selected URI is then used to perform operations on that document. PrivaCage uses this picker for one explicitly selected JSON/JSONL/text file and does not request broad storage access or persist the URI grant.

The importer reads the selected stream once, applies a 1 MiB byte limit before decoding, rejects malformed UTF-8 and duplicate/unknown JSON fields, and discards the parsed result when the Activity is destroyed. This is not a guarantee that every local or cloud-backed document provider behaves identically; provider cancellation, revocation and partial-read behavior remain physical-device validation items.

## Source and evidence trust

The v1 file format is an interchange contract, not an attestation format. The source label and records can be edited by whoever controls the file. The application does not authenticate a router, validate a vendor signature, prove that a log is complete, or infer a connection from a forwarded DNS record.

## Official source

- Android Developers, [Access documents and other files from shared storage](https://developer.android.com/training/data-storage/shared/documents-files), accessed 2 December 2026. Documents the Storage Access Framework and ACTION_OPEN_DOCUMENT user-selection flow.
