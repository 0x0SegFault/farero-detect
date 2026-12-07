# Android Sigma logsource taxonomy

Farero proposes a logsource taxonomy for Android so detection logic can be written once
in Sigma and translated to any backend. The goal is to get this accepted **upstream in
SigmaHQ**, so it follows Sigma conventions and avoids a private vocabulary.

## Logsource

```yaml
logsource:
  product: android
  service: <service>     # or
  category: <category>
```

A rule uses a `service`, a generic Sigma `category`, or both. The table in
[Logsources and event tags](#logsources-and-event-tags) lists every pair the pipelines know.

### `product`
Always `android`.

### `service`
Where the events come from:

| `service` | Meaning | Device requirement |
|---|---|---|
| `security_log` | `DevicePolicyManager` security logging | Managed / Device Owner |
| `logcat` | System log | `READ_LOGS` (adb-granted) |
| `intrusion_log` | Advanced Protection Intrusion Logging / MVT JSON | Consumer, forensic (after the fact) |
| `app_inventory` | The collector's scan of installed apps | None (package visibility) |
| `net_stats` | Data use per app, per day (`NetworkStatsManager`) | Device Owner |
| `posture` | Snapshot of device settings | None |
| `app_ops` | App-op uses from a bug report | None (bug report) |
| `crash_log` | Crash records and crash files from a bug report, or crash records read live from DropBox | None (bug report), or `READ_LOGS` granted with adb (live) |
| `app_removed` | Apps the battery history saw removed, from a bug report | None (bug report) |
| `input_devices` | Input devices (keyboards, touch, buttons) connected at the time of a bug report | None (bug report) |
| `bluetooth_devices` | Paired (bonded) Bluetooth devices, from dumpsys bluetooth_manager in a bug report | None (bug report) |
| `sms_backup` | Links in the SMS and MMS of an Android backup (`backup.ab`) that the user checks in the app | None (a file the user picks) |
| `usb_devices` | USB devices that connected to the phone (phone as USB host), from the system log and the kernel logs of a bug report | None (bug report) |

### `category`
Two generic Sigma categories select the DNS and connection events of `DevicePolicyManager`
network logging (Device Owner, API 26+). They are the same categories that Windows and
Linux rules use, so a community `dns_query` or `network_connection` rule can run on
Android data:

| `category` | Event `tag` | Event `source` |
|---|---|---|
| `dns_query` | `DNS_QUERY` | `network_log` (device owner), `dns_vpn` (Farero's local DNS monitor, no rights needed) |
| `network_connection` | `NETWORK_CONNECT` | `network_log` |

The event model also has a `category` field (`process`, `package`, `auth`, `admin`,
`crypto`, `network`, `media`, `system`). That field is data, not a logsource key. Do not
put those values in `logsource.category`.

### Logsources and event tags

The pipelines turn each logsource into conditions on the event `source` and, for the
v0.2 logsources, the event `tag`. So a rule does not need to repeat the tag.

| Logsource (`product: android`) | `source` condition | `tag` condition |
|---|---|---|
| `service: security_log` | `security_log` | none (the rule sets `tag`) |
| `service: logcat` | `logcat` | none |
| `service: intrusion_log` | `intrusion_log` | none |
| `category: dns_query` | `network_log`, `dns_vpn` | `DNS_QUERY` |
| `category: network_connection` | `network_log` | `NETWORK_CONNECT` |
| `service: app_inventory` | `app_inventory` | `APP_INVENTORY` |
| `service: net_stats` | `net_stats` | `APP_DATA_USAGE` |
| `service: posture` | `posture` | `DEVICE_POSTURE` |
| `service: app_ops` | `bugreport` | `APP_OP_USED` |
| `service: crash_log` | `bugreport` or `dropbox` | `SYSTEM_CRASH` |
| `service: app_removed` | `bugreport` | `APP_REMOVED` |
| `service: input_devices` | `bugreport` | `INPUT_DEVICE` |
| `service: bluetooth_devices` | `bugreport` | `BLUETOOTH_DEVICE` |
| `service: usb_devices` | `bugreport` | `USB_DEVICE` |
| `service: sms_backup` | `sms_backup` | `SMS_LINK` |

### Generic Sigma field names

For the two generic categories, the pipelines also accept the usual Sigma field names,
so community rules convert without edits:

| Sigma field | Event-model field |
|---|---|
| `QueryName` | `dns_query` |
| `QueryResults` | `resolved_ips` |
| `DestinationIp` | `dst_ip` |
| `DestinationPort` | `dst_port` |

## Fields

Rules reference the **event-model field names** directly (`tag`, `package_name`,
`apk_sha256`, `cert_subject`, `verified_boot_state`, …). The pipeline maps those names
to each backend's schema (Splunk CIM, Elastic ECS, etc.), so a rule never hard-codes a
backend field. The pipeline ships in two equivalent forms:

- [`pipeline/android.yml`](pipeline/android.yml) — a YAML pipeline for `sigma-cli -p`.
- [`pipeline/android.py`](pipeline/android.py) — the same pipeline as a pySigma plugin
  module (namespace package `sigma.pipelines`), usable by identifier (`-p farero_android`).

`sigma-cli -p` takes a YAML file or an installed plugin identifier — **not** a `.py`
file. See [`../docs/sigma-backend.md`](../docs/sigma-backend.md).

## Value placeholders (IOC feeds)

Rules that match against the farero-intel IOC feed use Sigma **value placeholders**. The
rule marks the value with the `|expand` modifier; a placeholder transformation in the
pipeline replaces it at conversion time (there is no sigma-cli flag for this). So the
rule stays small and the feed stays current:

| Placeholder | Values | Event field |
|---|---|---|
| `%farero_stalkerware_pkg%` | Stalkerware package names | `package_name` |
| `%farero_stalkerware_cert_sha1%` | SHA-1 of stalkerware signing certificates, upper-case hex | `signing_cert_sha1` |
| `%farero_stalkerware_domain%` | Stalkerware web sites, C2 and download domains | `dns_query` |
| `%farero_stalkerware_ip%` | Stalkerware C2 and download IP addresses | `dst_ip` |
| `%farero_known_bad_apk%` | SHA-256 of known stalkerware APKs | `apk_sha256` |

The names are the list names of the IOC pack `iocs/farero-iocs.json` that the phone reads.
The files in `feeds/` hold the same values, one per line, for the SIEM pipelines.

Six more placeholders are for **your own threat-intel feeds** (MISP, OpenCTI/TAXII,
STIX, plain lists). They are empty in the bundled pack: the phone fills them from the
feeds the user imports, and in a SIEM they point at your own threat-intel lookups.

| Placeholder | Values | Event field |
|---|---|---|
| `%farero_feed_domain%` | Domains | `dns_query` |
| `%farero_feed_ip%` | IP addresses | `dst_ip`, `resolved_ips` |
| `%farero_feed_package%` | Package names | `package_name` |
| `%farero_feed_cert_sha1%` | Signing certificate SHA-1, upper-case hex | `signing_cert_sha1` |
| `%farero_feed_cert_sha256%` | Signing certificate SHA-256, upper-case hex | `signing_cert_sha256` |
| `%farero_feed_apk_sha256%` | APK SHA-256 | `apk_sha256` |

`scripts/import_stix.py` and `scripts/import_misp.py` build these lists from STIX 2.1
(including MVT `.stix2` files) and MISP files.

Example rule line:

```yaml
    apk_sha256|expand: '%farero_known_bad_apk%'
```

Resolution options (see [`../docs/sigma-backend.md`](../docs/sigma-backend.md)):

- **Splunk lookup** ([`pipeline/android-ioc-splunk.yml`](pipeline/android-ioc-splunk.yml),
  `query_expression_placeholders`) — the placeholder becomes an `inputlookup` subsearch;
  the feed lives as a Splunk lookup that farero-intel refreshes. Production default.
- **Feed file** (`file_placeholders`) — inline values from a farero-intel feed file at
  convert time. Disabled by default in pySigma; needs `PYSIGMA_ALLOW_EXTERNAL_SOURCES=1`.
- **Inline vars** (`value_placeholders`) — values from the pipeline's `vars`. Useful
  for CI and tests.

## Example

```yaml
logsource:
  product: android
  service: security_log
detection:
  sel:
    tag: CERT_AUTHORITY_INSTALLED
  condition: sel
```

## Upstream status and path

`product: android` is **not** yet in the SigmaHQ taxonomy (the appendix defines
windows/linux/macos/cloud/network/application products; no mobile product or service).
Farero therefore proposes a new product. The ATT&CK tags are MITRE ATT&CK **for Mobile**
technique IDs (T1636, T1638, T1626, T1629, T1461, T1437, T1628, T1453, T1458), which `sigma check` currently flags
because pySigma bundles only the Enterprise ATT&CK dataset — a known validator gap, not
a rule error. See [`../docs/sigma-backend.md`](../docs/sigma-backend.md).

1. Ship the taxonomy + pipeline + rules here as `experimental`.
2. Validate every rule against the atomic corpus (planned) so each has a proven trace.
3. Open a PR to `SigmaHQ/sigma-specification` adding the `android` product, the
   `security_log`/`logcat`/`intrusion_log`/`app_inventory`/`net_stats`/`posture`
   services, and `dns_query`/`network_connection` for `product: android`, to the
   taxonomy appendix.
4. Publish the pipeline as a pySigma **pipeline plugin** (`pysigma-pipeline-farero`,
   namespace package `sigma.pipelines`) and list it in `SigmaHQ/pySigma-plugin-directory`.
