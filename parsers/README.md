# Parsers

A parser turns a part of an Android bug report into events of the
[Farero event model](../schema/event-model.md). The events then go through the same Sigma
rules and indicators as the live logs. So one rule, for example "a device admin that was
not installed from a store", works on the phone, in your SIEM and on a bug report.

Parsers are YAML files with regular expressions. No code is needed to add one.

- The reference engine is [`scripts/bugreport_hunt.py`](../scripts/bugreport_hunt.py).
- The phone app reads the same files.
- [`tests/fixtures/bugreport/`](../tests/fixtures/bugreport/) has a small made-up bug
  report for tests.

## Try it

Make a bug report: **Settings → System → Developer options → Take bug report → Full
report**. Share the `.zip` to your computer, then:

```sh
python3 scripts/bugreport_hunt.py bugreport.zip
python3 scripts/bugreport_hunt.py bugreport.zip --events events.ndjson --json
```

The script prints the event count and the alerts. `--events` writes the events as NDJSON,
for a SIEM or for `jq`.

A bug report holds personal data (app list, accounts, logs). Do not attach one to a public
issue. Use the made-up fixture to show a parser problem.

## What a bug report holds

The main file is `bugreport-*.txt`. It has sections with these headers:

- `DUMP OF SERVICE <name>:` — the output of `dumpsys <name>`. The section name is the
  full header, for example `DUMP OF SERVICE package:`.
- `------ <TITLE> (<command>) ------` — the output of a command. The section name is the
  title, for example `SYSTEM PROPERTIES`.

A section ends at the next header, or at a `------ N.NNNs was the duration of` line.

A bug report has **no** security log and **no** network log. For those, Farero needs the
device-owner or delegate rights.

## Parser file

Each file has these keys:

| Key | Required | What |
|---|---|---|
| `id` | yes | Unique id, `bugreport_<what>` |
| `title`, `description` | no | For people. Say what the parser finds and why it matters. |
| `kind` | yes | `set`, `records` or `properties` (see below) |
| `section` | `set`, `records` | The section to read |
| `block` | no | `{start, end}`: read only the lines after the first `start` match, up to the next `end` match |

### `set`: a list of package names

A set is not an event. Other parsers use it to fill a field (`lookups`).

| Key | What |
|---|---|
| `name` | Name of the set |
| `item` | Regex. Group 1 is a package name. Run on each line. |
| `line` | Optional regex. When given, `item` is run on group 1 of each matching line and can find more than one name per line. |

```yaml
id: bugreport_device_admins
section: "DUMP OF SERVICE device_policy:"
block: {start: '^\s+Enabled Device Admins \(User 0\b', end: '^\s{0,2}\S'}
kind: set
name: device_admins
item: '^\s{4}([A-Za-z0-9_.]+)/\S+:\s*$'
```

### `records`: one event per record

| Key | What |
|---|---|
| `record` | Regex for the first line of a record. Group 1 is the key. |
| `key` | The event field that gets the key, for example `package_name` |
| `fields` | Field name → regex, or a mapping (see [Fields](#fields)). Searched in the lines of the record. |
| `lookups` | Field name → set name. The field is `true` when the key is in the set. |
| `emit` | `tag`, `category`, and `set` (fixed fields) |

### `properties`: one event from many sections

Each field has its own `section`. The parser makes one event, or none if no field is found.

### Fields

A field is a regex (group 1 is the value) or a mapping:

| Key | What |
|---|---|
| `regex` | The regex. The first matching line gives the value. |
| `section` | `properties` only: the section to search |
| `type` | `str` (default), `int`, `bool01` (`1` → `true`), `contains` (`true` when the word `value` is in group 1) |
| `null_if` | Values that mean "no value", for example `['null']`. The field is then `null`, also when no line matches. |

## Rules for new parsers

- **Use event-model fields only.** If you need a new field, add it to
  [`schema/event-model.md`](../schema/event-model.md) and
  [`android-event.schema.json`](../schema/android-event.schema.json) first.
- **Add a test.** Add the made-up lines to the fixture and assert the events in
  [`tests/test_bugreport_hunt.py`](../tests/test_bugreport_hunt.py). Use `com.example.*`
  package names. Never copy lines from a real person's bug report.
- **Check the indentation on a real report.** Android versions and makers indent `dumpsys`
  output differently. Test on your own phone or an emulator, and say which in the pull
  request.
- **Python `re` syntax.** Use only what also works in Java/Kotlin regex: no `(?P<name>)`,
  no possessive or atomic groups.
