# The Farero detection contract (draft v1)

Farero tries to give Android detection a common, open shape, so that anyone can write a
source, a rule or an indicator feed once and run it everywhere: on the phone, on a bug
report or an AndroidQF archive, and in a SIEM. This page says what the four layers are and
where each one is written down. It is a draft: the formats can still change, and changes
are listed in the release notes.

```mermaid
flowchart LR
  src["Sources<br/>live logs · bug report · AndroidQF · DropBox"] -- "YAML parsers" --> ev["Events<br/>one event model"]
  ev -- "Sigma rules" --> al["Alerts"]
  ioc["Indicators<br/>STIX 2.1 · MISP · plain lists"] -- "indicator lists" --> al
  vul["Exploited bugs<br/>Android bulletins + CISA KEV"] -- "context fields" --> ev
```

## 1. Events: one model for every source

- Schema: [`schema/android-event.schema.json`](../schema/android-event.schema.json) (JSON
  Schema). Field list per tag: [`schema/event-model.md`](../schema/event-model.md).
- Every event has `timestamp` (UTC), `tag`, `category`, `source` and `device_id`.
- The same tag means the same thing from every source. A crash is `SYSTEM_CRASH` from a
  tombstone in a bug report, from the live DropBox reader, or from the last kernel log.
- Elastic users get ECS-style names through
  [`sigma/pipeline/android-elastic.yml`](../sigma/pipeline/android-elastic.yml).

## 2. Sources: YAML parsers, no code

- Spec: [`parsers/README.md`](../parsers/README.md). Kinds: `set`, `records`, `lines`,
  `properties`, `json_records`; field types, globs over zip entries, joins and lookups.
- Two engines read the same files and are tested to give the same events: `hunt.py`
  (Python) and the phone app (Kotlin). The parity test runs on
  [`tests/fixtures/bugreport/`](../tests/fixtures/bugreport/).
- To add a source: write a YAML file, add a made-up sample to the fixture, run
  `pytest tests`.

## 3. Behaviour: Sigma rules

- Rules are plain [Sigma](https://sigmahq.io/) with `product: android` and the services and
  categories in [`sigma/taxonomy.md`](../sigma/taxonomy.md).
- The pipelines turn them into Splunk or Elastic queries
  ([`docs/sigma-backend.md`](sigma-backend.md)).
- The phone runs a subset. A rule can run on the phone when its condition is `selection`
  or `selection and not filter` (the filter has one field: a value or a list), it uses `contains`, `startswith`, `endswith` or one
  `expand` placeholder, and a correlation is one `event_count` with one group-by
  ([`scripts/export_device_rules.py`](../scripts/export_device_rules.py) refuses the rest).
- Every rule has a test scenario in [`tests/corpus/`](../tests/corpus/): attacks where it
  must fire and normal phones where it must not ([`docs/validation.md`](validation.md)).
- Rule text says What, Why it matters and Check, in plain words, for people with no SOC.

## 4. Indicators: STIX 2.1 in, typed lists out

Any STIX 2.1 bundle works as a feed, also MISP, TAXII 2.1 (OpenCTI) and plain lists. Each
indicator becomes a value in a typed list, and each list matches one event field:

| STIX pattern | List | Event field it matches |
|---|---|---|
| `domain-name:value`, host of `url:value` | domain | `dns_query` (DNS lookups), subdomains too |
| `ipv4-addr:value`, `ipv6-addr:value` | ip | `dst_ip` (connections), `resolved_ips` (DNS answers) |
| `app:id` (MVT) | package | `package_name` (installed and removed apps) |
| `x509-certificate:hashes.'SHA-1'` / `'SHA-256'` | cert | `signing_cert_sha1` / `signing_cert_sha256` |
| `file:hashes.'SHA-256'` | apk | `apk_sha256` |

Patterns with `AND`, `FOLLOWEDBY` or ranges are skipped and counted, never half-matched.

Not yet matched: the full URL (only its host is used) and links inside messages. Android
gives no app the text of SMS or chat messages without the `READ_SMS` permission, and a bug
report does not hold them. This is an open question, not a promise.

Feeds that we may not ship (no licence) are presets: the user's own computer or phone
downloads them from the author ([`iocs/presets.yml`](../iocs/presets.yml),
`scripts/fetch_presets.py`).

## 5. Vulnerability context

[`iocs/android-vulns.json`](../iocs/android-vulns.json) lists the Android bugs exploited in
the wild (CISA KEV) with the patch level that fixes them (Android Security Bulletins, from
OSV). Built by `scripts/import_vulns.py`. Both engines add:

- to `DEVICE_POSTURE`: `exploited_fixes_missing`, its count and the CVE ids;
- to `SYSTEM_CRASH`: `crash_missing_fix` when the crashed process runs a part of Android
  (media, images, framework, Bluetooth, radio, kernel) that has one of those bugs.

A bug in one chip vendor's code (Qualcomm, Arm Mali, MediaTek, Samsung, Pixel) counts only
when the phone is known to have that vendor. A crash can never prove which bug caused it:
the alert says the crash matches.

## Build your own feed

| You have | Publish it as | Farero reads it with |
|---|---|---|
| Domains, IPs, packages, certificates, APK hashes | STIX 2.1 bundle (or MISP / TAXII) | a feed in the app, `hunt.py --iocs`, `import_stix.py` for a SIEM |
| A behaviour (powers, crashes, settings, a sequence of events) | A Sigma rule on the event model, with a corpus scenario | a pull request here, or your own SIEM |
| A new log or file to read | A YAML parser and a made-up sample | a pull request here |
