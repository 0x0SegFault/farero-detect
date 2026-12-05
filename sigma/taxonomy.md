# Android Sigma logsource taxonomy

Farero proposes a logsource taxonomy for Android so detection logic can be written once
in Sigma and translated to any backend. The goal is to get this accepted **upstream in
SigmaHQ**, so it follows Sigma conventions and avoids a private vocabulary.

## Logsource

```yaml
logsource:
  product: android
  service: <service>
  category: <category>   # optional
```

### `product`
Always `android`.

### `service`
Where the events come from:

| `service` | Meaning | Device requirement |
|---|---|---|
| `security_log` | `DevicePolicyManager` security logging | Managed / Device Owner |
| `logcat` | System log | `READ_LOGS` (adb-granted) |
| `intrusion_log` | Advanced Protection Intrusion Logging / MVT JSON | Consumer, forensic (after the fact) |

### `category` (optional, narrows within a service)
`process`, `package`, `auth`, `admin`, `crypto`, `network`, `media`, `system` —
the same categories as the [event model](../schema/event-model.md).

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

- `%farero_known_bad_apk%` — SHA-256 of known-bad APKs
- `%farero_known_stalkerware_pkg%` — known stalkerware package names
- `%farero_c2_domain%` — known C2 domains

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
technique IDs (T1636, T1638, T1626, T1629, T1461), which `sigma check` currently flags
because pySigma bundles only the Enterprise ATT&CK dataset — a known validator gap, not
a rule error. See [`../docs/sigma-backend.md`](../docs/sigma-backend.md).

1. Ship the taxonomy + pipeline + rules here as `experimental`.
2. Validate every rule against the atomic corpus (planned) so each has a proven trace.
3. Open a PR to `SigmaHQ/sigma-specification` adding the `android` product and the
   `security_log`/`logcat`/`intrusion_log` services to the taxonomy appendix.
4. Publish the pipeline as a pySigma **pipeline plugin** (`pysigma-pipeline-farero`,
   namespace package `sigma.pipelines`) and list it in `SigmaHQ/pySigma-plugin-directory`.
