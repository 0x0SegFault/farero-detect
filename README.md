# farero-detect

<p align="center"><img src="docs/banner.png" alt="Farero: a lighthouse at night with its beam lit, and the name FARERO" width="720"></p>

**FARERO — Forensic Android Rule Engine & Remote Observability.**
*Farero* is Spanish for the lighthouse keeper: the one who watches the light through the night and raises the alarm.

Data models, Sigma detection content, and IOC feeds for **Farero** — a FOSS toolset to
find Android spyware and detect it on managed phones. Built by CabaneLab (`0x0SegFault`).

This is one of three repos. The others: **farero-collector** (the on-device agent) and
**farero-intel** (APK → IOC analysis). They are coupled only by the data models defined here.

## What's here

```
schema/
  event-model.md            the normalized Android security event (the contract)
  android-event.schema.json  machine-readable envelope
sigma/
  taxonomy.md               the Android Sigma logsource (for upstream SigmaHQ)
  rules/                    detection rules, ATT&CK Mobile tagged
  pipeline/android.yml      pySigma pipeline (YAML): event-model fields -> SIEM schema
  pipeline/android-ioc-splunk.yml  resolves IOC-feed placeholders to Splunk lookups
  pipeline/android-elastic.yml     event-model fields -> Elastic ECS
  pipeline/android-ioc-elastic.yml inlines IOC feeds (Elastic has no lookup subsearch)
  pipeline/android.py       same pipeline as a pySigma plugin module
docs/
  detections.md            plain-language guidance per rule, two-tier model
```

## The idea

1. **One event model.** [`schema/event-model.md`](schema/event-model.md) defines
   normalized Android security events, grounded in `DevicePolicyManager` security logs,
   logcat and Intrusion Logging. farero-collector emits it; the rules match on it.
2. **Sigma, upstream.** The [logsource taxonomy](sigma/taxonomy.md) and
   [pipeline](sigma/pipeline/android.py) are built to be accepted into SigmaHQ, so the
   rules translate to any SIEM (Splunk first).
3. **IOC-driven.** Two rules match against the farero-intel IOC feed via Sigma
   placeholders, so analysis output drives detection.
4. **Two tiers.** A subset runs on-device for a fast low-signal flag; the SIEM does
   cross-device correlation.

## Try it

```sh
# Splunk
pip install sigma-cli pysigma-backend-splunk
sigma convert -t splunk \
    -p sigma/pipeline/android.yml \
    -p sigma/pipeline/android-ioc-splunk.yml \
    sigma/rules/

# Elastic (lucene; also eql / esql). IOC feeds are inlined at convert time,
# so external-source reading must be enabled.
pip install pysigma-backend-elasticsearch
PYSIGMA_ALLOW_EXTERNAL_SOURCES=1 sigma convert -t lucene \
    -p sigma/pipeline/android-elastic.yml \
    -p sigma/pipeline/android-ioc-elastic.yml \
    sigma/rules/
```

`sigma-cli -p` takes a YAML pipeline or an installed plugin identifier, not a `.py`
file. `sigma/pipeline/android.py` is the same pipeline as a pySigma plugin module; see
[`docs/sigma-backend.md`](docs/sigma-backend.md).

## Status

Early. Rules are `experimental` until each has a validating atomic trace. The data
model is the stable contract the other two repos build against.

## License

Code: EUPL-1.2 (see `LICENSE`). Rules: SigmaHQ norms (Detection Rule License / CC-BY).

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
