# Detections

Every Farero rule ships with plain-language guidance, not just detection logic, so a
person without a SOC can act on it. Each rule's `description` holds three lines:

- **What** happened on the device.
- **Why it matters.**
- **Check** — what to look at before reacting.

For intimate-partner-violence cases, removal is not the first step. A sudden change can
tip off an abuser. Make a safety plan first (Access Now Digital Security Helpline, Echap,
a local domestic-violence service).

## First ruleset (experimental)

| Rule | Fires when | Level | ATT&CK Mobile |
|---|---|---|---|
| CA certificate installed | A new trusted CA is added | high | T1638 |
| Known-bad APK process started | A process starts from an APK on the known-bad feed | high | T1636 |
| Known stalkerware package installed | A feed-listed stalkerware package is installed | high | T1636 |
| Lockscreen brute force | 5+ failed unlocks on one device in 5 min | medium | T1461 |
| Device booted without verified boot | Boot state is not green | high | T1626 |
| Install-unknown-sources restriction removed | Sideloading is re-enabled | medium | T1629 |
| DNS lookup of a known stalkerware domain | An app looks up a listed stalkerware host | high | T1437.001 |
| Connection to a known stalkerware IP address | An app connects to a listed stalkerware address | high | T1437 |
| Known stalkerware package installed (app inventory) | The app scan finds a listed package | high | T1636 |
| App signed with a known stalkerware certificate | The app scan finds an app with a listed signing certificate | high | T1636 |
| Hidden app with an enabled accessibility service | A user app has no icon and an enabled accessibility service | medium | T1628.001, T1453 |
| Sideloaded app is an active device admin | A user app with no installer is a device admin | medium | T1626.001 |
| USB debugging is enabled | The posture shows adb on | low | T1458 (closest fit) |
| DNS lookup of a domain from a threat-intel feed | An app looks up a domain from your feed | high | T1437.001 |
| Connection to an IP address from a threat-intel feed | An app connects to an address from your feed | high | T1437 |
| DNS answer points to an IP address from a threat-intel feed | A DNS answer is an address from your feed | high | T1437.001 |
| App package from a threat-intel feed is installed | The app scan finds a package from your feed | high | T1636 |
| App signed with a certificate from a threat-intel feed (SHA-1 / SHA-256) | The app scan finds a signing certificate from your feed (two rules) | high | T1636 |
| Process started from an APK in a threat-intel feed | A process starts from an APK hash in your feed | high | T1636 |
| App installed from a web browser | The app scan finds a new app whose installer is a browser | high | T1456 |
| Many restarts in a short time | 3+ starts of one device in 30 min | medium | T1461 |
| Keystore key failed its integrity check | `KEY_INTEGRITY_VIOLATION` | high | (defense evasion) |
| Crypto self-test failed | `CRYPTO_SELF_TEST_COMPLETED` with outcome failure | high | (defense evasion) |
| Security log stopped | `LOGGING_STOPPED` | medium | (defense evasion) |

Six of these match against **IOC lists** via Sigma placeholders: the known-bad APK and
known stalkerware package rules, and the four DNS, IP, package and certificate rules.
The lists come from Echap's stalkerware indicators (CC-BY-4.0) and can take farero-intel
results too.

The seven threat-feed rules match the `farero_feed_*` lists. These lists are empty
until the user imports a feed (MISP, OpenCTI/TAXII, STIX such as the MVT indicators, or a
plain list). The certificate check is two rules, because the phone cannot match one of two
fields in one rule.

The DNS and connection rules need network logging (Device Owner, API 26+). The app
inventory rules work on all Android versions. They do not fire on a `removed` event.

T1458 (Replication Through Removable Media) is the closest Mobile technique for
"adb is on". adb is the way in, not the attack itself.

## Exploit traces

No app can see an exploit in memory or in the kernel. Public cases show the steps around
it, and the logs keep some of them:

- **Physical access with a forensic exploit.** Amnesty International found that phones of
  a Serbian student activist and of journalists were unlocked with a Cellebrite exploit
  chain over USB (CVE-2024-53104, CVE-2024-53197, CVE-2024-50302). The timeline on the phone:
  turned on twice, emulated USB devices, root code execution, screen unlocked, restart from
  a shell, Chrome allowed to install an app, `falcon` binary copied over adb.
  ([Amnesty, Feb 2025](https://www.amnesty.org/fr/wp-content/uploads/2025/03/EUR7091182025ENGLISH.pdf);
  NoviSpy indicators in [AmnestyTech/investigations](https://github.com/AmnestyTech/investigations/tree/master/2024-12-16_serbia_novispy).)
- **Network injection and one-click links.** In Egypt, plain-HTTP pages loaded on mobile
  data were silently redirected to a one-time exploit server (Predator; Chrome V8
  CVE-2023-4762 on Android).
  ([Citizen Lab](https://citizenlab.ca/2023/09/predator-in-the-wires-ahmed-eltantawy-targeted-with-predator-spyware-after-announcing-presidential-ambitions/),
  [Google TAG](https://blog.google/threat-analysis-group/0-days-exploited-by-commercial-surveillance-vendor-in-egypt/),
  [Google GTIG 2025](https://cloud.google.com/blog/topics/threat-intelligence/intellexa-zero-day-exploits-continue).)
- **Zero-click through a messenger.** Paragon Graphite loads into legitimate apps. Citizen
  Lab notes that "the absence of a finding [...] does not mean that the phone wasn't
  successfully hacked". Farero has no rule for this today.
  ([Citizen Lab, Mar 2025](https://citizenlab.ca/research/a-first-look-at-paragons-proliferating-spyware-operations/).)

### Crash triage and installs over USB

A crash alone says little: bugs crash processes every day. What the crash looks like says
more. The tombstone parser (bug report) and the collector's live crash reader (DropBox,
rights given with adb) set four fields: `crash_memory_error` (use-after-free, overflow,
heap corruption, MTE fault), `crash_mte`, `crash_killed` (another process sent the signal:
a person or a tool) and `crash_null_deref` (most often a bug).

| Rule id | Fires when | Level |
|---|---|---|
| `farero_crash_memory_attack_surface` | A memory error in a process that reads data from outside: media, Bluetooth, NFC, radio, messaging apps, the browser sandbox | high |
| `farero_crash_mte_fault` | Memory tagging (MTE) stopped a memory error | high |
| `farero_crash_memory_system` | A memory error in a system process | medium |
| `farero_crash_burst` | 3+ crashes of one system process in 10 min, not stopped by another process | medium |
| `farero_app_adb_installed_accessibility` | An app installed with adb (initiating package `com.android.shell`) has accessibility on | high |
| `farero_app_adb_installed_notification` | The same, with notification access | high |

The two adb rules follow the NoviSpy cases: police in Serbia unlocked phones with a forensic
tool and installed spyware over adb
([Amnesty International, "A Digital Prison", December 2024](https://www.amnesty.org/en/documents/eur70/8813/2024/en/)).
The initiating package is in the bug report (`initiatingPackageName`) and in the live app
scan (Android 11 and later).

### Exploited bugs, USB and Bluetooth

| Rule id | Fires when | Level |
|---|---|---|
| `farero_posture_exploited_fix_missing` | The patch level lacks the fix of an Android bug exploited in the wild (CISA KEV and Android bulletins) | medium |
| `farero_crash_memory_missing_fix` | A memory-error crash in a part of Android with such an unfixed bug | high |
| `farero_input_usb_keyboard` | A USB keyboard is connected at the time of the bug report (BadUSB, forensic tools) | low |
| `farero_input_bluetooth_keyboard` | A Bluetooth keyboard is connected at the time of the bug report (CVE-2023-45866) | low |
| `farero_bluetooth_connect_burst` | 5+ failed Bluetooth connections in 5 min (security log, Android 15+) | medium |

Kernel crashes before the last restart (bug report LAST KMSG, DropBox `SYSTEM_LAST_KMSG`)
are `SYSTEM_CRASH` events with `process_name: kernel`, so the crash rules apply to them.
How the context is built: [CONTRACT.md](CONTRACT.md#5-vulnerability-context).

The rules above that need one event or a count run as Sigma, on the phone and in the SIEM.
These need a sequence or a missing event, so the collector runs them in code
(`shared/.../detect/ExploitTraces.kt`). They reach the SIEM as `FARERO_ALERT` events:

| Rule id | Fires when | Level |
|---|---|---|
| `farero_trace_unlock_without_auth` | First unlock after a restart, with no successful PIN, pattern or password before it, on a phone with a secure lock | high |
| `farero_trace_adb_while_locked` | adb shell or adb file copy within 6 h after a restart, before the owner unlocked the phone | high |
| `farero_trace_restart_without_shutdown` | A start with no `OS_SHUTDOWN` since the start before it (only when the logs from before the restart were read) | medium |
| `farero_trace_browser_http_new_domain` | A browser opened a port-80 connection, then within 10 s looked up a domain this phone never used before (at most once per 30 min) | low |

Limits: the security log arrives in batches, so these are not live alarms. A rooted
attacker can change what the log says. Chrome with secure DNS (DoH) does not show its
lookups in the network log. Treat each hit as a sign to check.

Next: a Chrome and WebView version below the fix of an exploited CVE, and a system
process that contacts a domain never seen before.

### Tamper checks

| Rule id | Fires when | Level |
|---|---|---|
| `farero_security_log_gap` | The security-log event ids jump: Android dropped events before Farero took them (Farero stopped or killed, or a flood of events) | medium |

`farero_logging_stopped` (above) fires when the security log is turned off.

### USB devices (bug report)

The phone writes a line when a USB device connects to it as USB host: in the system log
(`USB device attached: vidpid ... mfg/product/ver/serial ...`) and in the kernel log
(`New USB device found, idVendor=..., idProduct=..., bcdDevice=...`). Farero reads both, and
the kernel log from before the last restart. Source: Amnesty International, Cellebrite USB
exploit chain in Serbia ([EUR 70/9118/2025](https://www.amnesty.org/fr/wp-content/uploads/2025/03/EUR7091182025ENGLISH.pdf)).

| Rule id | Fires when | Level |
|---|---|---|
| `farero_usb_emulated_version` | A USB device gives the version 12.34, as every device the forensic tool emulated did | high |
| `farero_usb_exploit_chain_device` | A USB device with the vendor and product id of a device the exploit chain emulated | medium |
| `farero_usb_device_connected` | Any USB device connected to the phone as host | low |

### Paired Bluetooth devices (bug report)

`dumpsys bluetooth_manager` lists the devices paired with the phone ("Bonded devices"), with
the Class of Device. A pairing stays after a restart, so this also shows a keyboard that is
not connected when the bug report is made (the input-device rule sees only connected ones).
Android hides the first 4 bytes of each address. A Bluetooth Low Energy keyboard often gives
no Class of Device and is then not seen as a keyboard.

| Rule id | Fires when | Level |
|---|---|---|
| `farero_bluetooth_bonded_keyboard` | A paired device has the Class of Device of a keyboard | low |

Limits: the system log keeps hours, the kernel log less; the log time has no year, so the
event time is the bug report time. The vendor and product pair is only in the system log.

### Traffic interception and control (live app scan)

Any app can read these settings with no special access, so the app scan records them on
every phone: the CA certificates in the user store (AndroidCAStore), the proxy and the
Private DNS of the network in use, a VPN of another app, and the device and profile owners.

| Rule id | Fires when | Level |
|---|---|---|
| `farero_posture_user_ca` | A CA certificate is in the user store | medium |
| `farero_posture_proxy_set` | A proxy is set on the network in use | medium |
| `farero_posture_other_device_owner` | An app other than Farero is the device owner | medium |

A VPN, Private DNS and a work profile are recorded but flag nothing: they are common and
mostly good. All three rules are expected on a phone that work or school manages.

### Banking malware, NFC relay, fake apps

Live app scan and bug report (AndroidQF: from its `dumpsys.txt`). The impersonation rule
needs the app name, so only the live scan has it.

| Rule id | Fires when | Level |
|---|---|---|
| `farero_app_sideloaded_overlay_accessibility` | An app from outside a store reads the screen and asks to draw over other apps (fake login screens: Anatsa, Octo, Hook) | high |
| `farero_app_sideloaded_default_sms` | The default SMS app is not from a store | medium |
| `farero_app_sideloaded_hce` | An app from outside a store can act as an NFC card (relay tools such as NGate) | medium |
| `farero_app_sideloaded_vpn` | An app from outside a store has a VPN service | low |
| `farero_app_installer_spoofed` | The installer is an app store, but adb started the install (`adb install -i`) | high |
| `farero_app_impersonation` | The app name is WhatsApp, Signal, Telegram, Chrome, Play Store or Google Play services, on another package | high |

Limits: an NFC relay app on the victim's phone only reads the card; only the phone that
plays the card needs the service, so a clean result does not rule out NFC relay. The
installer check needs Android 11 or later.

### Links in SMS (Android backup)

The app reads an Android backup (`backup.ab`, made with `adb backup` or by AndroidQF) and
keeps only the links in the SMS and MMS texts, as MVT does with `check-backup`. The text
and the phone number are not kept.

| Rule id | Fires when | Level |
|---|---|---|
| `farero_sms_link_bad_domain` | A link goes to a domain of the built-in list (stalkerware lists, MVT indicators), or a subdomain | high |
| `farero_sms_link_feed_domain` | A link goes to a domain of one of your feeds, or a subdomain | high |

In Splunk the fields are `url` and `url_domain` (CIM Web): the IOC lookup CSV for these
rules needs a `url_domain` column. In Elastic: `url.full` and `url.domain`.

### Sequences: one step, then the next

Each step alone is common. The order and the short time between them is the sign: a
person who holds the phone sets up a spy app in a few minutes. Sigma `temporal_ordered`
correlations; the phone runs them on the live logs and on a checked file, with the time
of each event.

| Rule id | Fires when | Level |
|---|---|---|
| `farero_seq_unknown_sources_then_install` | The block on unknown sources is removed, then an app is installed within 30 minutes (security log, intrusion log) | high |
| `farero_seq_new_app_gets_accessibility` | An app from outside a store appears, then gets accessibility within 24 hours (app scan) | high |
| `farero_seq_new_app_gets_device_admin` | An app from outside a store appears, then becomes a device admin within 24 hours (app scan) | high |

"Outside a store" uses the store list of the app's Hunt: no installer (adb) and the
package installer (an APK file) both count. Limit: the app scan runs every 6 hours, and
after each install when Farero can read the security log. If the app and its new power
come before the same scan, the app shows as new with the power, and the sequence cannot
be seen; the single rules still flag it.

## Two tiers

- **On-device (farero-collector):** a subset of these rules runs locally for a fast,
  low-confidence "this already looks weird" signal.
- **SIEM:** the full set plus cross-device correlation for high-confidence alerts.

## Validation (planned)

Each rule gets a benign atomic test (install a test CA, toggle the restriction, force a
non-green boot in an emulator) that produces a labeled trace proving the rule fires.
No rule reaches `stable` without one.

## ATT&CK note

Technique ids are reviewed per rule. Where no mobile technique fits a signal cleanly,
the rule carries the tactic and the closest representative technique, and says so.
