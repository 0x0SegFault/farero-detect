# Sigma backend and pipeline

How Farero rules become SIEM queries. Tested with pySigma 2.3.0, sigma-cli 4.1.1 and
pysigma-backend-splunk 3.0.1 and pysigma-backend-elasticsearch 3.0.1.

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
   - `add_condition` (one per service) — adds `farero_source=<service>`, scoped by
     logsource `service`, so the search ties to the collector's data.
   - Both scoped by `rule_conditions: logsource product: android`.

2. **IOC resolution** (`android-ioc-splunk.yml`, priority 30) — resolves the IOC-feed
   placeholders. Runs after the core map, so the output uses the mapped field name.

The event-model field vocabulary did not change. All mapping lives in the pipeline.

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
```

## IOC feeds and placeholders

A rule marks an IOC match with the `|expand` modifier:

```yaml
    apk_sha256|expand: '%farero_known_bad_apk%'
```

`|expand` turns the value into a Sigma placeholder. It is **not** resolved by a sigma-cli
flag. A placeholder transformation in the pipeline replaces it. If no transformation
resolves a placeholder, the backend fails the conversion. Three mechanisms work:

| Mechanism | Pipeline type | Where the feed lives | Note |
|---|---|---|---|
| Splunk lookup | `query_expression_placeholders` | A Splunk lookup CSV | Production default. `android-ioc-splunk.yml`. The placeholder becomes `field IN [\| inputlookup <name> \| fields field]`. farero-intel refreshes the lookup; rules need no re-convert. |
| Feed file | `file_placeholders` | A farero-intel feed file (plaintext/csv/json/yaml) | Inlines values at convert time. Disabled by default; set `PYSIGMA_ALLOW_EXTERNAL_SOURCES=1`. |
| Inline vars | `value_placeholders` | The pipeline's `vars` | Values inline in the query. Good for CI and tests. |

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
- `android-ioc-elastic.yml` (priority 30) resolves the IOC placeholders with
  `file_placeholders` (one transformation per feed file), because Elastic has no
  query-time lookup subsearch like Splunk's `inputlookup`. Feed values are **inlined at
  convert time**, so re-convert when the feed changes — or run IOC matching at ingest with
  an Elastic **enrich policy** / terms lookup and drop this pipeline. Needs
  `PYSIGMA_ALLOW_EXTERNAL_SOURCES=1`.

```
PYSIGMA_ALLOW_EXTERNAL_SOURCES=1 sigma convert -t lucene \
    -p sigma/pipeline/android-elastic.yml \
    -p sigma/pipeline/android-ioc-elastic.yml \
    sigma/rules/
```

Sample output (real):

```
farero.source:security_log AND (farero.tag:CERT_AUTHORITY_INSTALLED AND event.outcome:success)

farero.source:security_log AND (farero.tag:APP_PROCESS_START AND
    (process.hash.sha256:(<hash> OR <hash>)))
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

`sigma check sigma/rules/` reports 0 errors. It reports 8 medium issues, all
`InvalidATTACKTagIssue`:

- The technique tags are MITRE ATT&CK **for Mobile** IDs (T1636, T1638, T1626, T1629,
  T1461). They are correct and current. pySigma bundles only the **Enterprise** ATT&CK
  dataset, so its validator does not know them.
- `attack.defense-evasion` is flagged for the same reason (the bundled tactic set is
  dated and omits it, though it is the correct SigmaHQ spelling).

These are a validator gap, not a rule defect. Conversion is not affected.

## Upstream SigmaHQ path

`product: android` is not in the SigmaHQ taxonomy today. The appendix defines
windows/linux/macos, cloud, network and application products; there is no mobile product
or service. To get Farero's taxonomy accepted:

1. **Taxonomy PR** to `SigmaHQ/sigma-specification`
   (`specification/sigma-appendix-taxonomy.md`): add product `android` and services
   `security_log`, `logcat`, `intrusion_log`. Follow the appendix conventions (lowercase,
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

pySigma 2.3.0, sigma-cli 4.1.1, pysigma-backend-splunk 3.0.1, MITRE ATT&CK content v20.1.
