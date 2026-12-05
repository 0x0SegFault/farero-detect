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
  farero-iocs.schema.json    the IOC pack format
iocs/farero-iocs.json       IOC pack for the phone (Echap data, CC-BY-4.0)
feeds/                      the same IOC lists, one value per line, for the SIEM
scripts/
  export_device_rules.py    makes farero-rules.json and farero-iocs.json for the phone
  import_echap.py           refreshes iocs/ and feeds/ from Echap (by hand, not in CI)
  import_stix.py            STIX 2.1 / MVT .stix2 -> IOC pack (your own feeds)
  import_misp.py            MISP events / restSearch / feed dir -> IOC pack
sigma/
  taxonomy.md               the Android Sigma logsource (for upstream SigmaHQ)
  rules/                    detection rules, ATT&CK Mobile tagged
  pipeline/android.yml      pySigma pipeline (YAML): event-model fields -> SIEM schema
  pipeline/android-ioc-splunk.yml  resolves IOC-feed placeholders to Splunk lookups
  pipeline/android-elastic.yml     event-model fields -> Elastic ECS
  pipeline/android-ioc-elastic.yml IOC placeholders -> farero.ioc.list (ingest enrich)
  pipeline/android.py       same pipeline as a pySigma plugin module
docs/
  contract-v0.2.md         the contract shared with farero-collector
  detections.md            plain-language guidance per rule, two-tier model
```

## The idea

1. **One event model.** [`schema/event-model.md`](schema/event-model.md) defines
   normalized Android security events, grounded in `DevicePolicyManager` security logs,
   logcat and Intrusion Logging. farero-collector emits it; the rules match on it.
   Since v0.2 it also has DNS lookups and TCP connections (`DevicePolicyManager` network
   logging: Device Owner, API 26+), the installed-app inventory, data use per app, and a
   device posture snapshot.
2. **Sigma, upstream.** The [logsource taxonomy](sigma/taxonomy.md) and
   [pipeline](sigma/pipeline/android.py) are built to be accepted into SigmaHQ, so the
   rules translate to any SIEM (Splunk first).
3. **IOC-driven.** Rules match package names, signing certificates, domains, IP addresses
   and APK hashes against IOC lists via Sigma placeholders. The bundled lists come from
   [Echap](https://github.com/AssoEchap/stalkerware-indicators). Your own threat-intel
   feeds (MISP, OpenCTI, STIX, MVT) go into the `farero_feed_*` lists.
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

# Elastic (lucene). IOCs are matched at ingest time; see docs/sigma-backend.md.
pip install pysigma-backend-elasticsearch
sigma convert -t lucene \
    -p sigma/pipeline/android-elastic.yml \
    -p sigma/pipeline/android-ioc-elastic.yml \
    sigma/rules/
```

`sigma-cli -p` takes a YAML pipeline or an installed plugin identifier, not a `.py`
file. `sigma/pipeline/android.py` is the same pipeline as a pySigma plugin module; see
[`docs/sigma-backend.md`](docs/sigma-backend.md).

## Rules for the phone

```sh
python3 scripts/export_device_rules.py --collector ../farero-collector   # writes both assets
python3 scripts/export_device_rules.py --check ../farero-collector/app/src/main/assets/farero-rules.json \
    --check-iocs ../farero-collector/app/src/main/assets/farero-iocs.json
python3 -m pytest tests                                                   # needs pytest and PyYAML
```

## IOC data

The bundled IOC lists come from Echap's
[stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators), at a
pinned commit. The data is in the repository; CI does not download it.

To refresh it, run the import by hand and review the diff:

```sh
gh api repos/AssoEchap/stalkerware-indicators/commits/master --jq .sha
python3 scripts/import_echap.py --commit <sha>
python3 scripts/export_device_rules.py --collector ../farero-collector
```

The script downloads only `ioc.yaml` and `samples.csv` from GitHub. It never resolves or
contacts an IOC. It skips URLs, private addresses and shared CDN addresses, because they
would match normal traffic.

To use your own threat-intel feeds, build a pack with the same format:

```sh
python3 scripts/import_stix.py indicators.stix2 -o my-iocs.json --feeds-dir my-feeds/
python3 scripts/import_misp.py misp-feed-dir/ -o my-iocs.json --feeds-dir my-feeds/
```

The phone can import such feeds itself. For the SIEM, load the `--feeds-dir` files into
your lookups (see [`docs/sigma-backend.md`](docs/sigma-backend.md)).

## Status

Early. Rules are `experimental` until each has a validating atomic trace. The data
model is the stable contract the other two repos build against.

## License

Code: EUPL-1.2 (see `LICENSE`). Rules: SigmaHQ norms (Detection Rule License / CC-BY).

### Notice: Echap data

`iocs/farero-iocs.json` and the files in `feeds/` contain data from
[stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) by
**Echap**, licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
`scripts/import_echap.py` regroups, normalises and filters it; the Echap commit is in the
`attribution` field of the pack. Echap gives no guarantee that the data is accurate.
See [`NOTICE`](NOTICE). If this data helps you, Echap asks you to consider a donation to
an organisation that supports survivors of domestic violence.

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
