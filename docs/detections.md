# Detections

Every Farero rule ships with plain-language guidance, not just detection logic, so a
person without a SOC can act on it. Each rule's `description` holds three lines:

- **What** happened on the device.
- **Why it matters.**
- **Check** — what to look at before reacting.

For intimate-partner-violence cases, removal is not the first step. A sudden change can
tip off an abuser. Make a safety plan first (Access Now Digital Security Helpline, Echap,
a local domestic-violence service).

## First ruleset (experimental)

| Rule | Fires when | Level | ATT&CK Mobile |
|---|---|---|---|
| CA certificate installed | A new trusted CA is added | high | T1638 |
| Known-bad APK process started | A process starts from an APK on the known-bad feed | high | T1636 |
| Known stalkerware package installed | A feed-listed stalkerware package is installed | high | T1636 |
| Lockscreen brute force | 5+ failed unlocks on one device in 5 min | medium | T1461 |
| Device booted without verified boot | Boot state is not green | high | T1626 |
| Install-unknown-sources restriction removed | Sideloading is re-enabled | medium | T1629 |

Two of these (known-bad APK, known stalkerware) match against the **farero-intel IOC
feed** via Sigma placeholders, so the intel repo's output drives detection directly.

## Two tiers

- **On-device (farero-collector):** a subset of these rules runs locally for a fast,
  low-confidence "this already looks weird" signal.
- **SIEM:** the full set plus cross-device correlation for high-confidence alerts.

## Validation (planned)

Each rule gets a benign atomic test (install a test CA, toggle the restriction, force a
non-green boot in an emulator) that produces a labeled trace proving the rule fires.
No rule reaches `stable` without one.

## ATT&CK note

Technique ids are reviewed per rule. Where no mobile technique fits a signal cleanly,
the rule carries the tactic and the closest representative technique, and says so.
