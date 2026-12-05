# Sigma backend and pipeline

How Farero rules become SIEM queries. Tested with the versions pinned in
`.github/requirements-ci.txt` (pySigma 2.4.0, sigma-cli 4.1.2, pysigma-backend-splunk 3.0.1,
pysigma-backend-elasticsearch 2.2.0).

## The one thing to know

`sigma convert -p` takes a **YAML pipeline file** or an **installed plugin identifier**.
It does not take a Python file. `sigma convert -p sigma/pipeline/android.py` fails with
"Error in parsing of a Sigma processing pipeline", because the `.py` is read as YAML.

So the pipeline ships in two equivalent forms:

- `sigma/pipeline/android.yml` — YAML, for `-p android.yml`.
- `sigma/pipeline/android.py` — the same pipeline as a pySigma plugin module, for
  `-p farero_android` once installed.

Both produce the same queries.

## Pipeline design

Two pipelines, composed by priority (lower runs first):

1. **Core taxonomy** (`android.yml`, priority 20):
   - `field_name_mapping` — maps event-model field names to backend fields
     (e.g. `apk_sha256` -> `file_hash`, `package_name` -> `app`). Rules use event-model
     names only; swap the map for another SIEM without touching a rule.
   - `add_condition` (one per logsource) — adds `farero_source=<source>`, scoped by
     logsource, so the search ties to the collector's data. For the v0.2 logsources it
     also adds `farero_tag=<tag>` (see the table in [`../sigma/taxonomy.md`](../sigma/taxonomy.md)).
   - Both scoped by `rule_conditions: logsource product: android`.

2. **IOC resolution** (`android-ioc-splunk.yml`, priority 30) — resolves the IOC-feed
   placeholders. Runs after the core map, so the output uses the mapped field name.

The rules use event-model field names only. All mapping lives in the pipeline.

### Field mapping of the v0.2 sources

Splunk uses CIM names where a CIM data model has the field (Network Resolution, Network
Traffic, Change). Elastic uses ECS where ECS has the field, and `farero.*` where it has
none. A field not in the Splunk column keeps its event-model name in Splunk.

| Event-model field | Splunk (CIM) | Elastic (ECS / farero.*) |
|---|---|---|
| `package_name` | `app` | `package.name` |
| `dns_query` | `query` | `dns.question.name` |
| `resolved_ips` | `answer` | `dns.resolved_ip` |
| `resolved_count` | `answer_count` | `farero.dns.resolved_count` |
| `dst_ip` | `dest_ip` | `destination.ip` |
| `dst_port` | `dest_port` | `destination.port` |
| `uid` | `uid` | `user.id` |
| `change` | `change_type` | `farero.app.change` |
| `app_label` | `app_label` | `farero.app.label` |
| `version_code` | `app_version` | `package.version` |
| `installer_package` | `installer` | `farero.app.installer` |
| `signing_cert_sha1` / `_sha256` | same | `farero.app.signing_cert.sha1` / `.sha256` |
| `first_install_time` | same | `package.installed` |
| `system_app`, `launcher_visible`, `accessibility_service`, `device_admin`, `notification_listener`, `input_method`, `permissions` | same | `farero.app.system`, `farero.app.<field>` |
| `network_type` | same | `farero.net_stats.network_type` |
| `rx_bytes` / `tx_bytes` | `bytes_in` / `bytes_out` | `farero.net_stats.rx_bytes` / `.tx_bytes` |
| `period_start` / `period_end` | same | `event.start` / `event.end` |
| `adb_enabled`, `developer_options`, `security_patch`, `user_ca_count`, `auto_time`, `lock_secure` | same | `farero.posture.<field>` |

Why these choices:

- `package_name` stays `package.name` on every event, also on DNS and connection events.
  On Android the app is the unit, and ECS `process.*` would suggest a process id that
  network logging does not give.
- ECS has no fields for app flags, data use per app, or device posture. So these go to
  `farero.*`, and ECS stays clean.
- The pipelines also map the generic Sigma names `QueryName`, `QueryResults`,
  `DestinationIp` and `DestinationPort`, so community `dns_query` and
  `network_connection` rules convert without edits.

### Plugin packaging

pySigma discovers pipelines as a namespace package `sigma.pipelines`. A module there
exposes a dict named `pipelines` that maps an identifier to a function returning a
`ProcessingPipeline`. `sigma.plugins.InstalledSigmaPlugins.autodiscover()` finds it; no
setuptools entry point is needed (the official sysmon plugin ships the same way).

`android.py` already defines that dict:

```python
pipelines = {
    "farero_android": android_pipeline,
    "farero_android_ioc_splunk": android_ioc_splunk_pipeline,
}
```

To build the plugin, place `android.py` at `sigma/pipelines/farero/__init__.py` in a
package `pysigma-pipeline-farero`. After `pip install`, both ids show up:

```
$ sigma list pipelines
| farero_android            | 20 | farero-android            | all | farero |
| farero_android_ioc_splunk | 30 | farero-android-ioc-splunk | all | farero |

$ sigma convert -t splunk -p farero_android -p farero_android_ioc_splunk sigma/rules/
```

This was built and tested; both paths give identical output.

## How conversion works, end to end

```
sigma convert -t splunk \
    -p sigma/pipeline/android.yml \
    -p sigma/pipeline/android-ioc-splunk.yml \
    sigma/rules/
```

1. sigma-cli parses each rule in `sigma/rules/`.
2. The pipelines apply in priority order. The core map rewrites field names and adds the
   source condition. The IOC pipeline resolves `|expand` placeholders.
3. The Splunk backend renders the query.

Sample output (real, from the command above):

```
farero_source="security_log" farero_tag="CERT_AUTHORITY_INSTALLED" action="success"
    | table cert_subject,user_id

farero_source="security_log" farero_tag="OS_STARTUP" NOT boot_state="green"
    | table boot_state,verity_mode

farero_source="security_log" farero_tag="APP_PROCESS_START"
    file_hash IN [| inputlookup farero_known_bad_apk.csv | fields file_hash]
    | table process,uid,file_hash

farero_source="network_log" farero_tag="DNS_QUERY"
    query IN [| inputlookup farero_stalkerware_domain.csv | fields query]
    | table app,query,answer

farero_source="app_inventory" farero_tag="APP_INVENTORY" NOT installer=* device_admin=true
    system_app=false NOT change_type="removed" | table app,app_label,first_install_time
```

## IOC feeds and placeholders

A rule marks an IOC match with the `|expand` modifier:

```yaml
    apk_sha256|expand: '%farero_known_bad_apk%'
```

The IOC lists come from [Echap](https://github.com/AssoEchap/stalkerware-indicators)
(CC-BY-4.0). `scripts/import_echap.py` writes them twice: as the IOC pack
`iocs/farero-iocs.json` for the phone, and as `feeds/<list name>` (one value per line)
for the SIEM. See the README for how to refresh them.

| List (placeholder) | Rule field | Splunk lookup column | Elastic enrich field |
|---|---|---|---|
| `farero_stalkerware_pkg` | `package_name` | `app` | `package.name` |
| `farero_stalkerware_cert_sha1` | `signing_cert_sha1` | `signing_cert_sha1` | `farero.app.signing_cert.sha1` |
| `farero_stalkerware_domain` | `dns_query` | `query` | `dns.question.name` |
| `farero_stalkerware_ip` | `dst_ip` | `dest_ip` | `destination.ip` |
| `farero_known_bad_apk` | `apk_sha256` | `file_hash` | `process.hash.sha256` |
| `farero_feed_domain` | `dns_query` | `query` | `dns.question.name` |
| `farero_feed_ip` | `dst_ip`, `resolved_ips` | `dest_ip`, `answer` | `destination.ip`, `dns.resolved_ip` |
| `farero_feed_package` | `package_name` | `app` | `package.name` |
| `farero_feed_cert_sha1` / `_sha256` | `signing_cert_sha1` / `_sha256` | same | `farero.app.signing_cert.sha1` / `.sha256` |
| `farero_feed_apk_sha256` | `apk_sha256` | `file_hash` | `process.hash.sha256` |

The `farero_feed_*` lists are your **own threat-intel lookups**. Farero ships no data for
them. Fill them from your threat-intel platform, or build them with
`scripts/import_stix.py` / `scripts/import_misp.py --feeds-dir <dir>` (one file per list).

`|expand` turns the value into a Sigma placeholder. It is **not** resolved by a sigma-cli
flag. A placeholder transformation in the pipeline replaces it. If no transformation
resolves a placeholder, the backend fails the conversion. Three mechanisms work:

| Mechanism | Pipeline type | Where the feed lives | Note |
|---|---|---|---|
| Splunk lookup | `query_expression_placeholders` | A Splunk lookup CSV | Production default. `android-ioc-splunk.yml`. The placeholder becomes `field IN [\| inputlookup <name> \| fields field]`. farero-intel refreshes the lookup; rules need no re-convert. |
| Ingest enrich (Elastic) | `query_expression_placeholders` | An Elastic enrich index | `android-ioc-elastic.yml`. The placeholder becomes `farero.ioc.list:<list name>`. |
| Feed file | `file_placeholders` | A feed file | Inlines values at convert time. Needs `PYSIGMA_ALLOW_EXTERNAL_SOURCES=1`. **At most 200 values** per placeholder (pySigma limit), so it does not work with the Echap lists. |
| Inline vars | `value_placeholders` | The pipeline's `vars` | Values inline in the query. Same 200-value limit. Good for tests. |

To make a Splunk lookup from a feed file, add the column name as the first line:

```sh
{ echo query; cat feeds/farero_stalkerware_domain; } > farero_stalkerware_domain.csv
```

The SIEM queries match the exact value. The phone also matches subdomains of a listed
domain. To do that in Splunk, use a lookup definition with `match_type = WILDCARD(query)`
and add `*.` entries.

The Splunk-lookup mechanism keeps the rule and the feed decoupled: the query references a
lookup by name, and farero-intel owns the lookup content.

## Elastic backend

The same rules convert to Elastic. The Elastic pipeline mirrors the Splunk one; only the
field mapping and the IOC mechanism differ.

- `android-elastic.yml` (priority 20) maps event-model fields to **ECS** where one exists
  (`apk_sha256` -> `process.hash.sha256`, `process_name` -> `process.name`, `outcome` ->
  `event.outcome`, `log_level` -> `log.level`, `device_id` -> `device.id`) and to a
  `farero.*` namespace where ECS has no mobile-security field (`farero.tag`, `farero.boot_state`,
  `farero.restriction`). Same per-service `add_condition` source markers.
- `android-ioc-elastic.yml` (priority 30) turns each IOC placeholder into
  `farero.ioc.list:<list name>`. Elastic has no query-time lookup like Splunk's
  `inputlookup`, and pySigma inlines at most 200 values per placeholder, so Elastic
  matches the IOCs at **ingest** time:
  1. Load each `feeds/<list name>` file into an enrich source index: one document per
     value, with `value`, `list` (the list name) and `family` (from `iocs/farero-iocs.json`).
  2. Make one `match` enrich policy per list, on `value`.
  3. In the ingest pipeline for Farero events, add one `enrich` processor per list on the
     field in the table above. On a match, append `list` to `farero.ioc.list` and
     `family` to `farero.ioc.family`.
  When the feeds change, reload the index and execute the policies again. The rules do
  not change. The expression is Lucene syntax, so use `-t lucene`.

```
sigma convert -t lucene \
    -p sigma/pipeline/android-elastic.yml \
    -p sigma/pipeline/android-ioc-elastic.yml \
    sigma/rules/
```

Sample output (real):

```
farero.source:security_log AND (farero.tag:CERT_AUTHORITY_INSTALLED AND event.outcome:success)

farero.source:security_log AND (farero.tag:APP_PROCESS_START AND farero.ioc.list:farero_known_bad_apk)

(farero.source:network_log AND farero.tag:DNS_QUERY) AND farero.ioc.list:farero_stalkerware_domain

(farero.source:app_inventory AND farero.tag:APP_INVENTORY) AND ((farero.app.launcher_visible:false
    AND farero.app.accessibility_service:true AND farero.app.system:false) AND (NOT farero.app.change:removed))
```

Targets: `lucene`, `eql`, `esql`, `elastalert`. Tested with `lucene`.

**Gotcha:** converting a correlation rule together with plain rules in one `lucene` run
fails with "Backend returned unexpected format <class 'list'>" — the correlation renders
as a JSON object while plain rules render as strings, and sigma-cli will not mix them in
one output. Convert the correlation rule in its own run (it produces an Elasticsearch
aggregation with a `bucket_selector`).

## Correlation rules

The lockscreen brute-force rule is a Sigma correlation rule (`type: event_count`,
`group-by`, `timespan`, `condition: {gte: 5}`). It references the base rule by its `name`
field (`farero_keyguard_auth_failure`), which is the idiomatic form.

Support is backend-specific:

- Target `splunk` **supports** it. It renders as `| bin _time span=5m | stats count as
  event_count by _time farero_device_id | search event_count >= 5`.
- Target `splunk_spl2` **does not**: "Backend does not support correlation rules." Use
  the `splunk` target for correlation.

Correlation support differs per backend, so test it on your target before you rely on it.

## Validation

`sigma check sigma/rules/` reports 0 errors. It reports 24 medium issues, all
`InvalidATTACKTagIssue`:

- The technique tags are MITRE ATT&CK **for Mobile** IDs (T1636, T1638, T1626, T1629,
  T1461, T1437, T1628, T1453, T1458). They are correct and current. pySigma bundles only the **Enterprise** ATT&CK
  dataset, so its validator does not know them.
- `attack.defense-evasion` is flagged for the same reason (the bundled tactic set is
  dated and omits it, though it is the correct SigmaHQ spelling).

These are a validator gap, not a rule defect. Conversion is not affected.

## Upstream SigmaHQ path

`product: android` is not in the SigmaHQ taxonomy today. The appendix defines
windows/linux/macos, cloud, network and application products; there is no mobile product
or service. To get Farero's taxonomy accepted:

1. **Taxonomy PR** to `SigmaHQ/sigma-specification`
   (`specification/sigma-appendix-taxonomy.md`): add product `android`, services
   `security_log`, `logcat`, `intrusion_log`, `app_inventory`, `net_stats`, `posture`,
   and categories `dns_query` and `network_connection` for `product: android`. Follow the appendix conventions (lowercase,
   underscores for spaces).
2. **Pipeline plugin**: publish `pysigma-pipeline-farero` (namespace package
   `sigma.pipelines`, a `pipelines` dict), then list it in
   `SigmaHQ/pySigma-plugin-directory` so sigma-cli can install it by name.
3. **ATT&CK Mobile**: raise the Enterprise-only validator dataset as an issue on
   pySigma. Until it carries Mobile ATT&CK, mobile technique tags will flag on
   `sigma check`. Options meanwhile: keep the correct Mobile tags and document the gap,
   or drop technique tags and keep only tactic tags.
4. **Tests and naming**: follow SigmaHQ rule, filename and title conventions
   (`sigmahq-*-convention.md`). Give each rule a proven trace (see `detections.md`,
   "Validation") before it leaves `experimental`.

The naming is deliberate: `farero_*` pipeline ids, `pysigma-pipeline-farero` package, and the
`android` product match pySigma and SigmaHQ conventions, to reduce friction on review.

## Versions tested

pySigma 2.4.0, sigma-cli 4.1.2, pysigma-backend-splunk 3.0.1,
pysigma-backend-elasticsearch 2.2.0.
