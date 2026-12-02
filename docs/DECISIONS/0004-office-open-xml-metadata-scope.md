# Decision 0004: bounded Office Open XML package-property cleaning

**Status:** Accepted for the Android experimental client  
**Date:** 2 December 2026

## Context

The product roadmap calls for format-specific document metadata cleaning, but a general document anonymizer would be misleading and unsafe. Office Open XML documents are ZIP packages containing XML parts, relationships and binary content. Package-level Core, Extended and Custom properties are distinct from document body content, comments, revisions, embedded files, custom XML and thumbnails.

## Decision

Add a Kotlin/JVM adapter for transitional DOCX, XLSX and PPTX only. It must:

- accept only a user-selected file and stage it in app-private storage;
- bound input size, entry count, individual and aggregate expanded size, XML size and compression ratio;
- reject duplicate/case-equivalent part names, file/parent path collisions, unsupported compression, encrypted, macro-enabled, digitally signed, strict-OOXML and unrelated ZIP packages;
- validate the main document relationship and content-type mapping;
- resolve Core, Extended and Custom property parts from package-root relationship types and require matching content types, rather than assuming the conventional `docProps/` locations;
- reject duplicate relationship IDs, multiple or external property relationships, missing/unlinked/mismatched targets, path traversal and percent-encoded internal relationship targets;
- verify entry sizes and CRC32 values;
- parse Core, Extended and Custom property XML with DTD/entity processing disabled and explicit depth, element-count, per-element attribute and aggregate attribute-text limits;
- preserve non-property entry payloads, normalize ZIP entry timestamps, write a separate copy and independently reopen it;
- publish only after the second parse confirms zero property elements, using an atomic move;
- describe exactly which metadata classes are removed and which document content may remain.

The existing Rust/JNI parser remains responsible for JPEG, PNG and WebP. The new adapter does not replace or weaken it.

## Consequences

The first Office slice is not full document anonymization. It does not scrub PDF, macro-enabled or signed Office files, body content, comments, revisions, custom XML, embedded files, thumbnails or all ZIP extra fields. The package adapter currently rejects percent-encoded internal relationship targets instead of implementing full URI normalization. Device/document-provider compatibility and Office application openability require physical-device validation. The roadmap remains **Partial** until those gates and broader formats are addressed.
