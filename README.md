# farero-detect

<p align="center"><img src="docs/banner.png" alt="Farero: a lighthouse at night with its beam lit, and the name FARERO" width="720"></p>

<p align="center">
  <a href="https://github.com/0x0SegFault/farero-detect/actions/workflows/sigma.yml"><img alt="Sigma rules check" src="https://github.com/0x0SegFault/farero-detect/actions/workflows/sigma.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence: EUPL-1.2" src="https://img.shields.io/badge/licence-EUPL--1.2-1E2A3A?style=flat-square"></a>
  <img alt="Sigma rules" src="https://img.shields.io/badge/rules-Sigma-C9A15A?style=flat-square">
  <img alt="pySigma: Splunk and Elastic" src="https://img.shields.io/badge/pySigma-Splunk%20%C2%B7%20Elastic-C9A15A?style=flat-square">
  <img alt="ATT&CK for Mobile" src="https://img.shields.io/badge/ATT%26CK-Mobile-1E2A3A?style=flat-square">
  <img alt="Indicators: STIX 2.1, MISP" src="https://img.shields.io/badge/indicators-STIX%202.1%20%C2%B7%20MISP-1E2A3A?style=flat-square">
  <img alt="Status: experimental" src="https://img.shields.io/badge/status-experimental-A8382C?style=flat-square">
  <a href="https://farero.org"><img alt="Website: farero.org" src="https://img.shields.io/badge/web-farero.org-1E2A3A?style=flat-square"></a>
</p>

**FARERO — Forensic Android Rule Engine & Remote Observability.**
*Farero* is Spanish for the lighthouse keeper: the one who watches the light through the night and raises the alarm.

farero-detect holds the event model, the Sigma rules, the pySigma pipelines and the
indicator pack of **Farero**, free and open-source threat detection for Android phones.
The same rules run on the phone (a subset, exported to the app) and in your SIEM (the full
set, converted with pySigma). Built by CabaneLab (`0x0SegFault`).

## The Farero project

| Repository | What it is |
|---|---|
| [farero-collector](https://github.com/0x0SegFault/farero-collector) | The Android app: logs, rules and indicators on the phone, forwarding to a SIEM, reports |
| **farero-detect** (this one) | The event model, the Sigma rules, the pySigma pipelines, the indicator pack and the feed importers |
| [farero-intel](https://github.com/0x0SegFault/farero-intel) | Static analysis of malicious APKs into indicators (v0.1: identity, signer, powers, hosts, STIX 2.1) |
| [farero.org](https://farero.org) | The website |

The repositories share data models, not code. This repository defines them.

```mermaid
flowchart LR
  echap["Echap indicators<br/>(CC-BY 4.0)"] --> detect
  intel["farero-intel<br/>APKs → indicators"] --> detect
  feeds["Your feeds<br/>MISP · OpenCTI · STIX"] --> collector
  detect["farero-detect<br/>event model · Sigma rules · IOC pack"] -- "device rules + IOC pack" --> collector
  detect -- "pySigma: SPL · Lucene" --> siem
  collector["farero-collector<br/>on the phone"] -- "raw log + FARERO_ALERT" --> siem["Your SIEM<br/>Splunk · Elastic"]
  collector -. "no SIEM" .-> report["Report on the phone"]
```

## A common shape for Android detection

The aim: write a source, a rule or an indicator feed once, and run it on the phone, on a
bug report or AndroidQF archive, and in a SIEM. See [docs/CONTRACT.md](docs/CONTRACT.md).

## What's here

```
schema/
  event-model.md            the normalized Android security event (the contract)
  android-event.schema.json  machine-readable envelope
  farero-iocs.schema.json    the IOC pack format
iocs/farero-iocs.json       IOC pack for the phone (Echap data, CC-BY-4.0)
iocs/mvt-indicators.json    MVT indicators for mercenary spyware, as feed lists (MIT)
iocs/android-vulns.json     Android bugs exploited in the wild, with the patch level that fixes them
iocs/presets.yml            feeds we may not ship; downloaded by you (not committed)
feeds/                      the same IOC lists, one value per line, for the SIEM
scripts/
  export_device_rules.py    makes farero-rules.json and farero-iocs.json for the phone
  import_echap.py           refreshes iocs/ and feeds/ from Echap (by hand, not in CI)
  import_mvt.py             refreshes iocs/mvt-indicators.json from mvt-indicators (by hand)
  import_stix.py            STIX 2.1 / MVT .stix2 -> IOC pack (your own feeds)
  fetch_presets.py          downloads the presets (iocs/presets.yml, e.g. Amnesty) for your own use
  import_vulns.py           refreshes iocs/android-vulns.json (Android bulletins + CISA KEV)
  import_misp.py            MISP events / restSearch / feed dir -> IOC pack
  hunt.py                   reference engine: parsers, rules and IOCs on a bug report (tests)
  verify_attestation.py     checks a key attestation chain from Farero's boot check
  validate.py               runs the rules on the test corpus, writes docs/validation.md
attestation/google-roots.json  Google key attestation roots (from android.googleapis.com)
parsers/                    YAML parsers: bug report / AndroidQF / intrusion log -> event-model events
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
  validation.md            detection results on the test corpus, per rule
tests/corpus/               attack scenarios and normal phones, written by hand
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
5. **Parsers as data.** [YAML parsers](parsers/README.md) turn an Android bug report or an
   AndroidQF archive into the same events. A one-shot hunt then runs the same rules and indicators, with no
   device owner and no adb.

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

## Test the parsers and rules (for rule writers)

To check a phone, use **Hunt** in the farero-collector app: it takes the method of
[MVT](https://github.com/mvt-project/mvt) to the phone itself, with no computer. To check a
phone on a computer, use MVT.

`scripts/hunt.py` is a test tool for this repository, not a tool to check a phone. It runs the same parsers,
rules and indicators as the app, on a bug report, an
[AndroidQF](https://github.com/mvt-project/androidqf) archive or an Android 16 intrusion log
(Advanced Protection: a `.txt` file of JSON lines, a zip of them, or a folder). We use it to write and test
parsers and rules, and the app's tests check that the phone gives the same events.

```sh
python3 scripts/hunt.py bugreport.zip                         # alerts
python3 scripts/hunt.py bugreport.zip --events events.ndjson  # and the events
python3 scripts/hunt.py bugreport.zip --iocs my-iocs.json     # with your own indicators
python3 scripts/hunt.py intrusion-logs/                       # an intrusion log folder
```

Decrypt a `.zip.age` archive first. A bug report has no security log and no network log.
An intrusion log has them (DNS lookups, connections, security events, each with its own
time), but no app list. How to write a parser:
[parsers/README.md](parsers/README.md).

## Check how a phone started (key attestation)

In farero-collector, **Hunt > Boot check** asks the secure hardware of the phone to sign a
record of how the phone started: verified boot state, bootloader lock, the key of the
system that booted and the patch levels. A hacked Android cannot change this record. Give
the person a code, ask them to type it in the app and share the file, then check it here:

```sh
python3 scripts/verify_attestation.py farero-attestation.pem --challenge 7KQ2-93LD
```

The script checks that each certificate is signed by the next one, that the chain ends at a
Google root, that Google did not revoke a certificate (it downloads Google's list; use
`--offline` to skip), that the record comes from secure hardware, that the challenge is your
code, and that boot is verified and the bootloader locked. It needs `cryptography`.
A phone that passes can still have a hacked app or a hacked Android that runs after boot:
this check is about the system that booted, not about all that runs on it.
`--update-roots` downloads the Google roots again.

## Rules for the phone

```sh
python3 scripts/export_device_rules.py --collector ../farero-collector   # writes the assets
python3 scripts/export_device_rules.py --check ../farero-collector/app/src/main/assets/farero-rules.json \
    --check-iocs ../farero-collector/app/src/main/assets/farero-iocs.json
python3 -m pytest tests                                                   # needs pytest and PyYAML
```

## Detection results

[docs/validation.md](docs/validation.md) shows, for each phone rule, which attacks it finds,
where it has a known gap and where it fires on a normal phone. The input is the corpus in
[tests/corpus/](tests/corpus/): 11 attack patterns from public reports and 3 normal phones
(personal, developer, work). Each scenario is a short YAML file of events. It holds no data
from a real person.

```sh
python3 scripts/validate.py           # check the corpus and write docs/validation.md
python3 scripts/validate.py --check   # CI: fail if a result changed and the doc is old
```

A new rule needs at least one attack scenario that makes it fire. A change that adds a false
positive on a normal phone, or that stops a rule from finding an attack, fails the tests.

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

Early. Every phone rule fires on at least one attack scenario of the corpus (see
[docs/validation.md](docs/validation.md)). Rules stay `experimental` until each one also
has a trace from a real test phone. The data
model is the stable contract the other two repos build against.

## Contributing

New rules, fixes to false positives, pipeline work and feed importers are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) first. In short:

- One rule per file in `sigma/rules/`, with a new UUID, `status: experimental`, a
  description that says what, why it matters and what to check, `falsepositives`, an
  `investigation:` list (the analyst's steps, quoted), and an ATT&CK Mobile tag. The phone
  shows these texts with each hit.
- `sigma check` and `pytest` stay green. If the rule runs on the phone, add it to
  `DEVICE_RULES` in `scripts/export_device_rules.py`, to `docs/detections.md` and add a
  scenario to `tests/corpus/` (then run `python3 scripts/validate.py`).
- Use `example.com` and `192.0.2.0/24` in tests. No real victim data, and no indicators
  from a private case without the owner's consent.

Security problems: see [SECURITY.md](SECURITY.md).

## Contact

- Email: [lacabanelab@farero.org](mailto:lacabanelab@farero.org): questions, deployment in an organisation, helplines and
  NGOs that want to test Farero, press.
- Bugs and ideas: a GitHub issue. Security problems: see [SECURITY.md](SECURITY.md).
- If you are at risk, we cannot check your phone. Contact a support service such as the
  [Access Now Digital Security Helpline](https://www.accessnow.org/help/). Do not put
  personal details in an issue or an email about a case.
- Website: [farero.org](https://farero.org/#contact).

## Licence

Code: EUPL-1.2 (see `LICENSE`). Rules: SigmaHQ norms (Detection Rule License / CC-BY).

### Notice: Echap data

`iocs/farero-iocs.json` and the files in `feeds/` contain data from
[stalkerware-indicators](https://github.com/AssoEchap/stalkerware-indicators) by
**Echap**, licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/).
`scripts/import_echap.py` regroups, normalises and filters it; the Echap commit is in the
`attribution` field of the pack. Echap gives no guarantee that the data is accurate.
See [`NOTICE`](NOTICE). If this data helps you, Echap asks you to consider a donation to
an organisation that supports survivors of domestic violence.

### Notice: MVT data

`iocs/mvt-indicators.json` contains data from
[mvt-indicators](https://github.com/mvt-project/mvt-indicators) by the **MVT project**,
under the MIT licence (Copyright (c) 2022 MVT; full text in [`NOTICE`](NOTICE)). Only the
STIX files hosted in that repository are used. Files that the MVT index takes from other
repositories (for example the Pegasus file of Amnesty International) have no licence that
lets us ship them: add them in the app as a STIX feed (**Settings → Threat-intel feeds**).

## How this was made

Farero is AI-assisted. The code was written with an AI coding assistant. The maintainer sets the requirements, reviews and tests every change, and is responsible for each release.
