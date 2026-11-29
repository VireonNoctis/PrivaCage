# ADR 0002: Keep guided setup within the supported DNS policy boundary

- **Status:** Accepted
- **Date:** 2026-11-29
- **Scope:** Android first-run DNS setup and tracker-rule selection

## Context

The product vision calls for recommended and advanced setup, but its historical examples also include cross-app permission mutation, fake-data behavior, automatic legal requests and broad traffic controls. Those behaviors are not available to an ordinary stock Android application and are not implemented by the current product. A guided flow must not disguise those gaps with inert controls or claim that DNS rules provide per-app protection.

## Decision

The first guided setup slice configures only the existing DNS-only feature:

1. Recommended mode selects only active, high-confidence domain indicators from the canonical tracker catalogue.
2. Advanced mode allows individual selection from active domain indicators. Review/retired entries and SDK class patterns are excluded from catalogue-driven DNS selection.
3. Existing rules not represented by active catalogue domains remain in a separate editable manual-rule field.
4. The complete unique hostname list, numeric IPv4 resolver and upstream transport are previewed before the user confirms a save.
5. The wizard validates through LocalDnsConfigurationStore.encode and persists through LocalDnsConfigurationStore.save; it does not introduce a second settings format or store.
6. The wizard never starts the VPN, changes OS-owned settings, requests new permissions, or sends data.
7. If the stored configuration or catalogue cannot be read, editing and saving are disabled. Existing encrypted data is preserved.
8. If the VPN is already active, the UI explains that the new configuration applies only after the user stops and starts the service.

## Consequences

- This is a partial onboarding implementation, not the full READMEFINAL onboarding target.
- It provides no per-app permission toggles, AppOps shim, fake data, full-egress kill switch, automatic legal request submission, Normal/CS activity log, or iOS onboarding.
- Blocking a hostname can break app features and does not prove which app requested it or what data was sent.
- Device UI, VPN lifecycle and Keystore behavior still require physical-device validation.
