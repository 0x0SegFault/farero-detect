# Farero event data model

The normalized Android security event. The collector (farero-collector) emits it; the
Sigma rules in this repo match on its field names; the on-device engine and the SIEM
both read it. One model, three readers.

It is grounded in logging Android actually exposes — mainly `DevicePolicyManager`
security logging on managed (Device Owner) devices, plus logcat and Intrusion Logging.
From v0.2 it also covers DNS and connection logs, the app inventory, per-app data use and
a device posture snapshot (see [Sources](#sources)).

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
| `event_id` | integer | Monotonic id, for ordering and dedup. The security log id for `security_log`; the collector's own id for the other sources. |
| `tag` | string | Normalized event type (see below). |
| `category` | string | `process`, `package`, `auth`, `admin`, `crypto`, `network`, `media`, `system`. |
| `source` | string | `security_log`, `logcat`, `intrusion_log`, `network_log`, `app_inventory`, `net_stats`, `posture`, `bugreport`. See [Sources](#sources). |
| `device_id` | string | Random per-enrollment id. Not a hardware identifier. |
| `collector_version` | string | farero-collector version that produced the event. |
| `log_level` | string | Event severity (`info`/`warn`/`error`). `security_log` only, API 34+. |

## Sources

| `source` | What | Device requirement |
|---|---|---|
| `security_log` | `DevicePolicyManager` security logging | Device Owner |
| `logcat` | System log | `READ_LOGS` (adb-granted) |
| `intrusion_log` | Advanced Protection Intrusion Logging / MVT JSON | Consumer, forensic |
| `network_log` | `DevicePolicyManager` network logging: DNS lookups and TCP connects. The OS gives batches of at most 1200 events. | Device Owner, **API 26+** |
| `dns_vpn` | Farero's local DNS monitor: a VpnService that routes only DNS through the phone, so it sees each lookup and the app that made it (Android 10+). Same `DNS_QUERY` fields as `network_log`. The user turns it on; it takes the one VPN slot of the phone. | None (VPN dialog) |
| `dropbox` | Crash records that Android keeps (`DropBoxManager`) | `READ_LOGS`, `READ_DROPBOX_DATA` and usage access (adb grants) |
| `app_inventory` | The collector's scan of installed apps (`PackageManager`). It sends an event when it first sees an app, when the app fingerprint changes, and when the app is removed. | No admin role. To see every app on API 30+, the app needs package visibility (`QUERY_ALL_PACKAGES`). |
| `net_stats` | Data use per app, per day and per network type (`NetworkStatsManager`) | Device Owner (device-wide access) |
| `posture` | A snapshot of device settings, sent when one changes | None |
| `bugreport` | An Android bug report, read by the parsers in [`parsers/bugreport/`](../parsers/README.md). Gives `APP_INVENTORY` and `DEVICE_POSTURE` events with the same fields, so the same rules apply. `timestamp` is the time of the report. | None: the user makes the report in Developer options |

## Event types and their fields

Only the fields specific to each `tag` are listed; every event also carries the envelope.

### process
- **`APP_PROCESS_START`** — `process_name`, `pid`, `uid`, `seinfo`, `apk_sha256`
  (SHA-256 of the base APK; the key join to farero-intel IOC feeds).

### package
- **`PACKAGE_INSTALLED`** — `package_name`, `version_code`
- **`PACKAGE_UPDATED`** — `package_name`, `version_code`
- **`PACKAGE_UNINSTALLED`** — `package_name`, `version_code`

- **`APP_INVENTORY`** (source `app_inventory`) — one event per app, see the table below.

> Package events (`PACKAGE_*`) are **Android 14 (API 34)+**. On older devices, catch installs via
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
- **`BLUETOOTH_CONNECTION`** / **`BLUETOOTH_DISCONNECTION`** — `address`, `reason`; the connection also has `outcome` (Android 15+)
- **`NFC_ENABLED`** / **`NFC_DISABLED`** — (no payload, Android 15+)

### SMS backup (checked in the app)
- **`SMS_LINK`** (source `sms_backup`, category `privacy`) — `link_url`, `link_domain` (lower case), `sms_direction` (`received`, `sent`): one link in the text of an SMS or MMS of an Android backup (`backup.ab`, alone or in an AndroidQF archive). The event time is the message time. The text and the phone number are not kept.

### input devices (bug report)
- **`SECURITY_LOG_GAP`** (made by the collector) — `log_missing_events`, `log_first_id_after`: the security-log event ids jumped, so Android dropped events before Farero took them
- **`BLUETOOTH_DEVICE`** — `bt_address` (first 4 bytes hidden by Android), `bt_type`, `bt_class` (Class of Device, hex), `bt_name`, `bt_kind` (`keyboard`, `other`): a paired (bonded) device from the bug report; it stays paired after a restart
- **`USB_DEVICE`** — `usb_vendor_id`, `usb_product_id`, `usb_vidpid` (`vvvv:pppp`, system log only), `usb_manufacturer`, `usb_product`, `usb_version` (descriptor version, `bcdDevice`), `usb_source` (`logcat`, `kernel`, `last_kmsg`), `usb_log_time` (`MM-DD HH:MM:SS` as the log gives it; the event time is the bug report time)
- **`INPUT_DEVICE`** — `input_name`, `input_bus` (`0x0003` USB, `0x0005` Bluetooth), `input_vendor`, `input_product`, `keyboard`

- **`DNS_QUERY`** (source `network_log`) — `package_name`, `dns_query`, `resolved_ips`, `resolved_count`. From `dns_vpn` with blocking on, a lookup of a domain on an indicator list also has `dns_blocked` (true), `ioc_list` and `ioc_name`: Farero answered "no such name".
- **`NETWORK_CONNECT`** (source `network_log`) — `package_name`, `dst_ip`, `dst_port`
- **`APP_DATA_USAGE`** (source `net_stats`) — `package_name`, `uid`, `network_type`,
  `rx_bytes`, `tx_bytes`, `period_start`, `period_end`

> `bssid` is OS-redacted to its last 2 octets only.

> `network_log` events need a Device Owner and **API 26+**. Android logs only TCP
> `connect()` calls made through the standard socket API, and only DNS lookups made
> through the system resolver. An app that uses its own resolver (for example DNS over
> HTTPS) or raw UDP does not show up.

### privacy
- **`APP_OP_USED`** (source `bugreport`) — `package_name`, `app_op`, `app_op_mode`,
  `last_access_time`, `background_access`, and from the app list: `system_app`,
  `installer_package`. One event per app and private-data app-op (microphone, camera,
  location, SMS, contacts, call log, clipboard, screen capture, draw over apps, usage
  stats). Android keeps only the last uses, not a full history.

### media
- **`MEDIA_MOUNT`** / **`MEDIA_UNMOUNT`** — `mount_point`, `volume_label`

### system
- **`DEVICE_POSTURE`** (source `posture`) — `adb_enabled`, `developer_options`,
  `security_patch`, `security_patch_outdated`, `build_date`, `last_backup`, `user_ca_count`,
  `auto_time`, `lock_secure`
- **`OS_STARTUP`** — `verified_boot_state` (`green`/`yellow`/`orange`), `verity_mode`
- **`OS_SHUTDOWN`** — (no payload)
- **`SYSTEM_CRASH`** (source `bugreport`) — `crash_tag` (the DropBox tag). `timestamp` is the
  crash time, local phone time. One event per crash of a system process or a native crash.
  Crash files (tombstones, `crash_tag: tombstone`) add `process_name`, `uid`, `system_process`,
  `crash_signal`, `crash_code`, `crash_cause`, `crash_abort` and `crash_frame`, and the
  triage fields `crash_memory_error`, `crash_mte`, `crash_killed` and `crash_null_deref`.
  A kernel crash before the last restart (bug report LAST KMSG, or DropBox SYSTEM_LAST_KMSG) has
  `process_name: kernel`, `crash_tag` `last_kmsg` or `SYSTEM_LAST_KMSG`.
  Source `dropbox`: the same fields, read live from the DropBox crash store of the phone.
- **`APP_REMOVED`** (source `bugreport`) — `package_name`. An app that the battery history saw
  removed. It can be installed again since.
- **`APP_BATTERY_USE`** (source `bugreport`) — `uid`, `power_mah`, and `package_name`,
  `installer_package`, `system_app` from the app list.
- **`WIPE_FAILURE`** — (no payload)
- **`LOGGING_STARTED`** / **`LOGGING_STOPPED`** — (no payload)
- **`LOG_BUFFER_SIZE_CRITICAL`** — (no payload)
- **`BACKUP_SERVICE_TOGGLED`** — `enabled`

## Fields of the v0.2 sources

`DNS_QUERY` (category `network`, source `network_log`):

| Field | Type | Notes |
|---|---|---|
| `package_name` | string or null | App that made the lookup. Null or `android` for the system. |
| `dns_query` | string | Host name asked. Lower case, no trailing dot. |
| `resolved_ips` | array of string | The answers. Android keeps at most 10. |
| `resolved_count` | integer | Total number of answers. Can be more than 10. |

`NETWORK_CONNECT` (category `network`, source `network_log`):

| Field | Type | Notes |
|---|---|---|
| `package_name` | string or null | App that made the connection. |
| `dst_ip` | string | Destination address, IPv4 or IPv6 text. |
| `dst_port` | integer | Destination port. |

`APP_INVENTORY` (category `package`, source `app_inventory`):

| Field | Type | Notes |
|---|---|---|
| `change` | string | `baseline` (first scan), `new`, `changed`, `removed`. |
| `package_name` | string | |
| `app_label` | string | Name shown to the user. |
| `version_code` | integer | 64-bit. |
| `installer_package` | string or null | Null = installed by adb, or installer unknown (sideloaded). |
| `signing_cert_sha1` | string | SHA-1 of the signing certificate. Upper-case hex, no colons. Echap uses SHA-1. |
| `signing_cert_sha256` | string | SHA-256 of the signing certificate. Upper-case hex, no colons. |
| `first_install_time` | string | RFC3339, UTC. |
| `system_app` | boolean | Part of the system image. |
| `launcher_visible` | boolean | False = no launcher icon. Stalkerware often hides its icon. |
| `accessibility_service` | boolean | The app has an **enabled** accessibility service. |
| `device_admin` | boolean | The app is an active device admin. |
| `notification_listener` | boolean or null | The app has notification access. Null if unknown. |
| `sms_receiver` | boolean or null | The app has a receiver for incoming SMS. Null if unknown. |
| `call_receiver` | boolean or null | The app has a receiver for call events. Null if unknown. |
| `install_apps` | boolean or null | The app asks for the right to install other apps (REQUEST_INSTALL_PACKAGES). Null if unknown. |
| `overlay` | boolean or null | The app asks for the right to draw over other apps (SYSTEM_ALERT_WINDOW). Null if unknown. |
| `vpn_service` | boolean or null | The app has a VPN service (android.net.VpnService). Null if unknown. |
| `hce_service` | boolean or null | The app can act as an NFC card (host card emulation, HOST_APDU_SERVICE). Null if unknown. |
| `default_sms_app` | boolean or null | The app is the default SMS app (SMS role). Null if unknown. |
| `input_method` | boolean | The app is an enabled keyboard. |
| `permissions` | array of string | Sensitive permissions the app asks for, short names: `READ_SMS`, `RECORD_AUDIO`, `ACCESS_FINE_LOCATION`, `READ_CALL_LOG`, `CAMERA`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, `BIND_ACCESSIBILITY_SERVICE`, `QUERY_ALL_PACKAGES`, `READ_CONTACTS`, `PACKAGE_USAGE_STATS`, `MANAGE_EXTERNAL_STORAGE`. |

`APP_DATA_USAGE` (category `network`, source `net_stats`), one event per app, per day
and per network type:

| Field | Type | Notes |
|---|---|---|
| `package_name` | string or null | |
| `uid` | integer | App uid. |
| `network_type` | string | `wifi` or `mobile`. |
| `rx_bytes` | integer | Bytes received. |
| `tx_bytes` | integer | Bytes sent. |
| `period_start` / `period_end` | string | RFC3339, UTC. |

`DEVICE_POSTURE` (category `system`, source `posture`):

| Field | Type | Notes |
|---|---|---|
| `adb_enabled` | boolean | USB debugging is on. |
| `developer_options` | boolean | Developer options are on. |
| `security_patch` | string | Security patch level, e.g. `2026-11-05`. |
| `security_patch_outdated` | boolean | The patch level is more than 180 days older than the capture. |
| `build_date` | string | Build date of the installed system (RFC3339, UTC): the last system update. |
| `last_backup` | string | Start of the last Android backup pass (RFC3339, UTC). |
| `build_type` | string | `ro.build.type`: `user` on a normal phone; `userdebug` or `eng` is a test or modified system. |
| `user_ca_count` | integer | Number of user-installed CA certificates. |
| `user_ca_present` / `user_ca_names` | boolean / list | A user-store CA is trusted; the common names (at most 20). |
| `http_proxy` / `http_proxy_set` | string / boolean | Proxy of the network in use (host:port or PAC address). |
| `private_dns` | string | Private DNS provider name, when strict Private DNS is on. |
| `vpn_active` | boolean | A VPN of another app is on. |
| `device_owner_app` / `device_owner_other` | string / boolean | Device owner, when it is not Farero. |
| `profile_owner_apps` | list | Profile owners (for example a work profile), Farero excluded. |
| `profiles` | integer | Number of profiles of the user. |
| `auto_time` | boolean | Network time is on. |
| `lock_secure` | boolean | A PIN, pattern or password is set. |

> The full `SecurityLog.TAG_*` set is larger; the tags above are v1. New tags are added
> here first (as the contract), then in the collector and the rules.

See [`android-event.schema.json`](android-event.schema.json) for the machine-readable
envelope and [`../sigma/taxonomy.md`](../sigma/taxonomy.md) for the Sigma logsource.
