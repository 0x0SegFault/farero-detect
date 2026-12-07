# Parsers

A parser turns a part of an Android bug report or of an AndroidQF archive into events of
the [Farero event model](../schema/event-model.md). The events then go through the same
Sigma rules and indicators as the live logs. So one rule, for example "a device admin that
was not installed from a store", works on the phone, in your SIEM, on a bug report and on
an AndroidQF archive.

Parsers are YAML files with regular expressions (or JSON paths). No code is needed to add
one.

- The reference engine is [`scripts/hunt.py`](../scripts/hunt.py).
- The phone app reads the same files, exported to `farero-parsers.json`.
- [`tests/fixtures/bugreport/`](../tests/fixtures/bugreport/) has a small made-up bug
  report. [`tests/test_hunt.py`](../tests/test_hunt.py) builds a made-up AndroidQF
  archive.

| Folder | Reads |
|---|---|
| [`bugreport/`](bugreport/) | The text of a bug report. Most of these also read the `dumpsys.txt` of an AndroidQF archive, which has the same sections. |
| [`androidqf/`](androidqf/) | The other files of an [AndroidQF](https://github.com/mvt-project/androidqf) archive: `packages.json`, `getprop.txt`, `settings_global.txt` |
| [`intrusion_log/`](intrusion_log/) | The Android 16 intrusion log (Advanced Protection → Intrusion logging): JSON lines in `.txt` files, as one file, a zip or a folder. DNS lookups, connections and security-log events, with their own time. |

## Try it

```sh
adb bugreport farero-check.zip            # or: Developer options → Take bug report
python3 scripts/hunt.py farero-check.zip
python3 scripts/hunt.py androidqf.zip --events events.ndjson --json
```

The script finds the format by itself. It prints the event count and the alerts.
`--events` writes the events as NDJSON, for a SIEM or for `jq`. An AndroidQF archive
encrypted with age (`.zip.age`) must be decrypted first.

A bug report or an AndroidQF archive holds personal data (app list, accounts, logs). Do
not attach one to a public issue. Use the made-up fixtures to show a parser problem.

## What the files hold

The main file of a bug report is `bugreport-*.txt`. It and the AndroidQF `dumpsys.txt`
have sections with these headers:

- `DUMP OF SERVICE <name>:` — the output of `dumpsys <name>`. The section name is the
  full header, for example `DUMP OF SERVICE package:`.
- `------ <TITLE> (<command>) ------` — the output of a command. The section name is the
  title, for example `SYSTEM PROPERTIES`.

A section ends at the next header, or at a `------ N.NNNs was the duration of` line.

The bug report zip also holds files from the phone under `FS/`. Farero reads the crash
files in `FS/data/tombstones/` (`tombstone_00` to about `tombstone_31`, text; the `.pb`
copies are skipped). Each one starts with the time, the process, its user id, the signal
and, when Android wrote them, a `Cause:` or an `Abort message:` line.

Neither has the security log or the network log. For those, Farero needs the device-owner
or delegate rights.

**Times.** Dumps give local phone time. The engine reads the time zone from
`persist.sys.timezone` and writes every time as RFC3339 UTC. `timestamp` is the time of
the capture, or the event time when the parser sets it (for example a crash).

## Parser file

| Key | Required | What |
|---|---|---|
| `id` | yes | Unique id, `<format>_<what>` |
| `title`, `description` | no | For people. Say what the parser finds and why it matters. |
| `kind` | yes | `set`, `records`, `lines`, `properties`, `json_records` or `ndjson` |
| `files` | no | Format → file to read. Default `{bugreport: main}`. Example: `{bugreport: main, androidqf: dumpsys.txt}`. A parser with no file for a format does not run on it. A bug report file can be a zip entry name or a glob pattern (`FS/data/tombstones/tombstone_[0-9][0-9]`): the parser then runs once per matching entry, in name order. |
| `max_lines` | no | Read only the first lines of each file. For big files where the facts are at the top (crash files). |
| `section` | no | The section to read. Without it, the whole file. |
| `block` | no | `{start, end}`: only the lines after the first `start` match, up to the next `end` match |
| `emit` | not for `set` | `tag`, `category`, and `set` (fixed fields) |
| `require` | no | `properties` only: emit the event only when this field was found. Example: a kernel crash event only when the last kernel log shows a panic. |
| `join` | no | `{tag, by, fields}`: copy `fields` from the event with tag `tag` that has the same `by` field. Example: copy `system_app` from the app list to an app-op event. |

### `set`: a list of package names

A set is not an event. Other parsers use it to fill a field (`lookups`).

| Key | What |
|---|---|
| `name` | Name of the set |
| `item` | Regex. Group 1 is a package name. Run on each line. |
| `line` | Optional regex. When given, `item` is run on group 1 of each matching line and can find more than one name per line. |

### `records`: one event per record (or per item in a record)

| Key | What |
|---|---|
| `record` | Regex for the first line of a record. Group 1 is the key. |
| `key` | The event field that gets the key, for example `package_name` |
| `groups` | Optional: names for groups 2, 3, … of `record` |
| `end` | Optional regex: a line that closes the record without starting a new one |
| `fields` | Field name → regex or mapping (see [Fields](#fields)), searched in the lines of the record |
| `lookups` | Field name → set name. The field is `true` when the key is in the set. |
| `items` | Optional: one event per item inside each record. `start` (regex), `groups` (names for its groups), `only` (field → allowed values), `require` (fields that must have a value), `fields`. |

Example, one event per app and app-op ([`bugreport/appops.yml`](bugreport/appops.yml)):

```yaml
record: '^    Package (\S+):\s*$'
key: package_name
end: '^  \S'
items:
  start: '^      ([A-Z_]+) \(([a-z]+)'
  groups: [app_op, app_op_mode]
  only: {app_op: [RECORD_AUDIO, CAMERA]}
  require: [last_access_time]
  fields:
    last_access_time: {regex: 'Access: \[[a-z-]+\]\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)', type: datetime, pick: max}
    background_access: {regex: 'Access: \[(?:bg|cch)-', type: present}
```

### `lines`: one event per matching line

| Key | What |
|---|---|
| `line` | The regex |
| `groups` | Names (or `{name, type}`) for its groups, in order |
| `only` | Optional: field → allowed values |

### `properties`: one event from many places

Each field may have its own `section`, and its own `file` (format → file). The parser makes
one event, or none if no field is found.

### `json_records`: one event per item of a JSON array

| Key | What |
|---|---|
| `path` | Optional: dotted path to the array. Default: the file is the array. |
| `key` | `{path, field}`: the item value that gives the key field |
| `fields` | Field name → `{path, type, null_if}`. `path` is dotted (`files.0.sha256`) or a list of paths: the first one with a value wins. |
| `lookups` | Same as `records` |

### `ndjson`: one event per JSON line

For files with one JSON object per line, such as the intrusion log. Lines that are not
JSON, and lines seen before, are skipped.

| Key | What |
|---|---|
| `select` | The top-level key of the lines to read (`dns_event`). Paths start inside it. |
| `has` | Optional: a key the selected object must have (`adb_shell_cmd` in a `security_event`) |
| `require` | Optional: a field the event must have, or the line gives no event |
| `fields` | Same as `json_records`. A field named `timestamp` sets the event time. |

### Fields

A field is a regex (group 1 is the value) or a mapping:

| Key | What |
|---|---|
| `regex` | The regex. The first matching line gives the value. |
| `type` | `str` (default), `int`, `bool01` (`1` → `true`), `contains` (`true` when the word `value` is in group 1), `present` (`true` when any line matches), `datetime` (local `YYYY-MM-DD HH:MM:SS` → UTC), `epoch_s`, `epoch_ms` and `epoch_ns` (Unix time → RFC3339 UTC; 0 gives no value), `ip` (an address as text; Java's `host/1.2.3.4` gives `1.2.3.4`; `0.0.0.0`, `::1` and `127.0.0.1` give no value), `ip_list` (the same for each item of a list), `host` (lower case, no final dot), `outcome` (`true` → `success`, else `failure`), `older_than` (`true` when the date in group 1 is more than `days` days before the capture date) |
| `pick` | `first` (default) or `max` (the largest value of all matches, for example the last use) |
| `null_if` | Values that mean "no value", for example `['null']`. The field is then `null`, also when nothing matches. |

## Rules for new parsers

- **Use event-model fields only.** If you need a new field or tag, add it to
  [`schema/event-model.md`](../schema/event-model.md) and
  [`android-event.schema.json`](../schema/android-event.schema.json) first. Then the
  Sigma rules and the SIEM pipelines can use it.
- **Add a test.** Add made-up lines to the fixture and assert the events in
  [`tests/test_hunt.py`](../tests/test_hunt.py). Use `com.example.*` package names.
  Never copy lines from a real person's bug report.
- **Check the indentation on a real report.** Android versions and makers indent `dumpsys`
  output differently. Test on your own phone or an emulator, and say which in the pull
  request.
- **Regex syntax that works in Python and Kotlin.** No `(?P<name>)`, no possessive or
  atomic groups, no look-behind.
- **YAML keys:** do not use `on`, `off`, `yes` or `no` as keys. YAML reads them as true
  and false.
