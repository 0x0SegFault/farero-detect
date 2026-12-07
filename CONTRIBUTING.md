# Contributing to farero-detect

Thank you for your help. Farero rules flag phones of people who may be at risk, so a rule
must say clearly what it can mean and what it cannot prove.

## Where things go

| You want to | Go to |
|---|---|
| Add or change a detection rule, a pipeline or the event model | this repository |
| Add indicators from a public source | this repository: `iocs/`, `feeds/` and an importer in `scripts/` |
| Analyse an APK into indicators | [farero-intel](https://github.com/0x0SegFault/farero-intel) |
| Change how the app collects, matches or forwards | [farero-collector](https://github.com/0x0SegFault/farero-collector) |

## Write a rule

1. One rule per file in `sigma/rules/`. The file name says what it detects
   (`ca_certificate_installed.yml`).
2. Use a new UUID (`python3 -c "import uuid; print(uuid.uuid4())"`), `status: experimental`
   and `author: CabaneLab` or your name.
3. The `description` has three short lines: **What** happened, **Why it matters**,
   **Check**: what the reader does next. Plain English, active voice.
4. Use only fields from [`schema/event-model.md`](schema/event-model.md). If you need a
   new field, change the model first, in its own pull request.
5. Tag it with ATT&CK for Mobile (`attack.<tactic>`, `attack.t<id>`). Do not use
   deprecated techniques.
6. List real `falsepositives`. A rule with none is rarely true.
   Add `investigation:`, the analyst's steps for a hit: what to search (with the Data tab
   syntax, for example `package_name=<app>`), what evidence to keep, and how to tell a true
   hit from a false one. Quote each item, so a `: ` in the text stays text.
7. Pick the `level` for one phone, not for a fleet: `high` only when a person should act.

If the rule must run on the phone, add it to `DEVICE_RULES` in
`scripts/export_device_rules.py`. The phone runs a subset of Sigma: one selection or
`event_count` correlations. Add a scenario to `tests/corpus/` that makes the rule fire
(copy one that is close), and if the rule fires on a normal phone, list it under
`known_fp` in that phone's file. Run `python3 scripts/validate.py` to update
`docs/validation.md`. Then export to the app:

```sh
python3 scripts/export_device_rules.py --collector ../farero-collector
```

Explain the rule for analysts in [`docs/detections.md`](docs/detections.md).

## Before you open a pull request

```sh
pip install -r .github/requirements-ci.txt
sigma check --fail-on-issues --exclude attacktag sigma/rules/
python3 -m pytest -q tests
sigma convert -t splunk -p sigma/pipeline/android.yml -p sigma/pipeline/android-ioc-splunk.yml sigma/rules/
```

## Data you must not share

- No real victim data, and no logs or screenshots from a real person's phone.
- No indicators from a private investigation unless the owner allows it.
- Use `example.com`, `example.net`, `192.0.2.0/24` and `198.51.100.0/24` in tests and docs.
- Do not resolve or visit indicator domains or addresses to "check" them.

## Commits

One topic per commit. The first line says what changes, in the imperative ("Add …",
"Fix …"). The body says why.

## Conduct

Be kind and direct. Harassment, doxxing or attempts to use Farero against a person are not
accepted and lead to a ban.
