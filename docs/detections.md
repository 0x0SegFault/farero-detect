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
| DNS lookup of a known stalkerware domain | An app looks up a listed stalkerware host | high | T1437.001 |
| Connection to a known stalkerware IP address | An app connects to a listed stalkerware address | high | T1437 |
| Known stalkerware package installed (app inventory) | The app scan finds a listed package | high | T1636 |
| App signed with a known stalkerware certificate | The app scan finds an app with a listed signing certificate | high | T1636 |
| Hidden app with an enabled accessibility service | A user app has no icon and an enabled accessibility service | medium | T1628.001, T1453 |
| Sideloaded app is an active device admin | A user app with no installer is a device admin | medium | T1626.001 |
| USB debugging is enabled | The posture shows adb on | low | T1458 (closest fit) |
| DNS lookup of a domain from a threat-intel feed | An app looks up a domain from your feed | high | T1437.001 |
| Connection to an IP address from a threat-intel feed | An app connects to an address from your feed | high | T1437 |
| DNS answer points to an IP address from a threat-intel feed | A DNS answer is an address from your feed | high | T1437.001 |
| App package from a threat-intel feed is installed | The app scan finds a package from your feed | high | T1636 |
| App signed with a certificate from a threat-intel feed (SHA-1 / SHA-256) | The app scan finds a signing certificate from your feed (two rules) | high | T1636 |
| Process started from an APK in a threat-intel feed | A process starts from an APK hash in your feed | high | T1636 |

Six of these match against **IOC lists** via Sigma placeholders: the known-bad APK and
known stalkerware package rules, and the four DNS, IP, package and certificate rules.
The lists come from Echap's stalkerware indicators (CC-BY-4.0) and can take farero-intel
results too.

The seven threat-feed rules match the `farero_feed_*` lists. These lists are empty
until the user imports a feed (MISP, OpenCTI/TAXII, STIX such as the MVT indicators, or a
plain list). The certificate check is two rules, because the phone cannot match one of two
fields in one rule.

The DNS and connection rules need network logging (Device Owner, API 26+). The app
inventory rules work on all Android versions. They do not fire on a `removed` event.

T1458 (Replication Through Removable Media) is the closest Mobile technique for
"adb is on". adb is the way in, not the attack itself.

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
