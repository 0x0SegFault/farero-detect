# Farero event data model

The normalized Android security event. The collector (farero-collector) emits it; the
Sigma rules in this repo match on its field names; the on-device engine and the SIEM
both read it. One model, three readers.

It is grounded in logging Android actually exposes — mainly `DevicePolicyManager`
security logging on managed (Device Owner) devices, plus logcat and Intrusion Logging.

## Design rules

- **Privacy first.** `device_id` is a random per-enrollment id, never IMEI, serial,
  phone number or account. No user content in events.
- **Flat, typed fields.** Lowercase `snake_case`. A rule reads a field by its name here.
- **Stable `tag`.** The event type, normalized from the Android `SecurityLog.TAG_*`
  constant with the `TAG_` prefix dropped (e.g. `TAG_CERT_AUTHORITY_INSTALLED` →
  `CERT_AUTHORITY_INSTALLED`).

## Envelope (every event)

| Field | Type | Notes |
|---|---|---|
| `timestamp` | string (RFC3339, UTC) | Event time. |
| `event_id` | integer | Monotonic id from the security log, for ordering and dedup. |
| `tag` | string | Normalized event type (see below). |
| `category` | string | `process`, `package`, `auth`, `admin`, `crypto`, `network`, `media`, `system`. |
| `source` | string | `security_log`, `logcat`, `intrusion_log`. |
| `device_id` | string | Random per-enrollment id. Not a hardware identifier. |
| `collector_version` | string | farero-collector version that produced the event. |
| `log_level` | string | Event severity (`info`/`warn`/`error`). `security_log` only, API 34+. |

## Event types and their fields

Only the fields specific to each `tag` are listed; every event also carries the envelope.

### process
- **`APP_PROCESS_START`** — `process_name`, `pid`, `uid`, `seinfo`, `apk_sha256`
  (SHA-256 of the base APK; the key join to farero-intel IOC feeds).

### package
- **`PACKAGE_INSTALLED`** — `package_name`, `version_code`
- **`PACKAGE_UPDATED`** — `package_name`, `version_code`
- **`PACKAGE_UNINSTALLED`** — `package_name`, `version_code`

> Package events are **Android 14 (API 34)+**. On older devices, catch installs via
> `APP_PROCESS_START` (it carries `apk_sha256`). `version_code` is a 64-bit value.

### admin
- **`CERT_AUTHORITY_INSTALLED`** — `cert_subject`, `user_id`, `outcome` (`success`/`failure`)
- **`CERT_AUTHORITY_REMOVED`** — `cert_subject`, `user_id`, `outcome`
- **`USER_RESTRICTION_ADDED`** — `restriction`, `admin_package`
- **`USER_RESTRICTION_REMOVED`** — `restriction`, `admin_package`
- **`REMOTE_LOCK`** — `admin_package`
- **`ADB_SHELL_CMD`** — `command` (the shell command string)
- **`ADB_SHELL_INTERACTIVE`** — (no payload)
- **`SYNC_SEND_FILE`** — `path` (file pushed over adb; data-exfil signal)
- **`SYNC_RECV_FILE`** — `path` (file pulled over adb)
- **`CAMERA_POLICY_SET`** — `enabled`, `admin_package`

> `user_id` on the `CERT_AUTHORITY_*` events is **API 30+** (null on 28–29).

### auth
- **`KEYGUARD_DISMISS_AUTH_ATTEMPT`** — `outcome` (`success`/`failure`)
- **`KEYGUARD_DISMISSED`** — (no payload)
- **`KEYGUARD_SECURED`** — (no payload)
- **`PASSWORD_CHANGED`** — `password_complexity` (device/user credential changed)

### crypto
- **`KEY_GENERATED`** / **`KEY_IMPORT`** / **`KEY_DESTRUCTION`** — `key_alias`, `uid`, `outcome`
- **`KEY_INTEGRITY_VIOLATION`** — `key_alias`, `uid`
- **`CERT_VALIDATION_FAILURE`** — `reason`

> On `KEY_*`, `uid` is Android's process-owner field; its top bit can flag an SELinux
> label id, so it is not always a plain uid.

### network
- **`WIFI_CONNECTION`** / **`WIFI_DISCONNECTION`** — `bssid`, `reason`
- **`BLUETOOTH_CONNECTION`** / **`BLUETOOTH_DISCONNECTION`** — `address`, `reason`

> `bssid` is OS-redacted to its last 2 octets only.

### media
- **`MEDIA_MOUNT`** / **`MEDIA_UNMOUNT`** — `mount_point`, `volume_label`

### system
- **`OS_STARTUP`** — `verified_boot_state` (`green`/`yellow`/`orange`), `verity_mode`
- **`OS_SHUTDOWN`** — (no payload)
- **`WIPE_FAILURE`** — (no payload)
- **`LOGGING_STARTED`** / **`LOGGING_STOPPED`** — (no payload)
- **`LOG_BUFFER_SIZE_CRITICAL`** — (no payload)
- **`BACKUP_SERVICE_TOGGLED`** — `enabled`

> The full `SecurityLog.TAG_*` set is larger; the tags above are v1. New tags are added
> here first (as the contract), then in the collector and the rules.

See [`android-event.schema.json`](android-event.schema.json) for the machine-readable
envelope and [`../sigma/taxonomy.md`](../sigma/taxonomy.md) for the Sigma logsource.
