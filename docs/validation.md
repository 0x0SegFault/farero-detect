# Detection results on the test corpus

This file is made by `scripts/validate.py`. Do not edit it by hand.

The corpus in [tests/corpus/](../tests/corpus/) has 28 attack scenarios and 4 normal phones. Each scenario is a list of events written by hand from public reports. It holds no data from a real person. The script runs the 70 device rules on each scenario with the same matcher as the phone and as `hunt.py`.

How to read the table:

- **Attacks found**: attack scenarios where the rule fires.
- **Gaps**: attack scenarios where the rule should fire but does not. Each gap has a reason below.
- **False positives**: normal phones where the rule fires. Each one has a reason below.

| Rule | Level | Attacks found | Gaps | False positives |
|---|---|---|---|---|
| `farero_cert_authority_installed`<br>CA certificate installed on managed device | high | attack_border_access | - | benign_work_phone |
| `farero_verified_boot_not_green`<br>Device booted without verified boot | high | attack_border_access | - | - |
| `farero_unknown_sources_restriction_removed`<br>Install-unknown-sources restriction removed | medium | attack_border_access, attack_quick_setup_by_hand | - | benign_slow_setup |
| `farero_keyguard_bruteforce`<br>Lockscreen brute force | medium | attack_border_access | - | - |
| `farero_pkg_install_stalkerware`<br>Known stalkerware package installed | high | attack_known_stalkerware | - | - |
| `farero_process_known_bad_apk`<br>Known-bad APK process started | high | attack_known_bad_apk | - | - |
| `farero_dns_stalkerware_domain`<br>DNS lookup of a known stalkerware domain | high | attack_known_stalkerware | - | - |
| `farero_connect_stalkerware_ip`<br>Connection to a known stalkerware IP address | high | attack_known_stalkerware | - | - |
| `farero_app_stalkerware_package`<br>Known stalkerware package installed (app inventory) | high | attack_known_stalkerware | - | - |
| `farero_app_stalkerware_cert`<br>App signed with a known stalkerware certificate | high | attack_renamed_stalkerware | - | - |
| `farero_app_hidden_accessibility`<br>Hidden app with an enabled accessibility service | medium | attack_forensic_unlock_install, attack_hidden_spy_powers | - | - |
| `farero_app_sideloaded_admin`<br>Sideloaded app is an active device admin | medium | attack_hidden_spy_powers | attack_sideload_by_file | benign_work_phone |
| `farero_posture_adb_enabled`<br>USB debugging is enabled | low | attack_adb_left_on | - | benign_developer_phone |
| `farero_input_usb_keyboard`<br>A USB keyboard is connected | low | attack_usb_bluetooth_injection | - | - |
| `farero_input_bluetooth_keyboard`<br>A Bluetooth keyboard is connected | low | attack_usb_bluetooth_injection | - | - |
| `farero_bluetooth_connect_burst`<br>Many failed Bluetooth connections in a short time | medium | attack_usb_bluetooth_injection | - | - |
| `farero_posture_exploited_fix_missing`<br>The phone lacks the fix of an Android bug that is exploited in the wild | medium | attack_old_patch_media_exploit | - | - |
| `farero_crash_memory_missing_fix`<br>Memory-safety crash in a part of Android with an exploited bug that the phone lacks the fix of | high | attack_old_patch_media_exploit | - | - |
| `farero_crash_memory_attack_surface`<br>Memory-safety crash in a process that reads data from outside | high | attack_old_patch_media_exploit, attack_zero_click_messaging | - | - |
| `farero_crash_mte_fault`<br>Memory tagging stopped a memory-safety error | high | attack_zero_click_messaging | - | - |
| `farero_crash_memory_system`<br>Memory-safety crash in a system process | medium | attack_old_patch_media_exploit, attack_zero_click_messaging | - | - |
| `farero_crash_burst`<br>Many crashes of one system process in a short time | medium | attack_zero_click_messaging | - | - |
| `farero_app_adb_installed_accessibility`<br>App installed over USB (adb) that reads the screen (accessibility) | high | attack_forensic_unlock_install | - | - |
| `farero_app_adb_installed_notification`<br>App installed over USB (adb) that reads notifications | high | attack_forensic_unlock_install | - | - |
| `farero_removed_stalkerware`<br>Known stalkerware was removed before the check | high | attack_removed_before_check | - | - |
| `farero_removed_feed_package`<br>An app from an indicator feed was removed before the check | high | attack_feed_indicators | - | - |
| `farero_posture_boot_not_green`<br>Verified boot is not green (bootloader unlocked or system changed) | medium | attack_removed_before_check | - | - |
| `farero_app_root_manager`<br>A root manager app is installed | medium | attack_removed_before_check | - | - |
| `farero_app_sideloaded_install_apps`<br>App from outside a store can install other apps | low | attack_dropper_banker | - | - |
| `farero_app_sideloaded_call_receiver`<br>App from outside a store watches calls | low | attack_dropper_banker | - | - |
| `farero_app_sideloaded_sms_receiver`<br>App from outside a store receives incoming SMS | medium | attack_dropper_banker, attack_overlay_banker | - | - |
| `farero_posture_patch_outdated`<br>Security patch is more than 6 months old | medium | attack_old_patch_media_exploit | - | - |
| `farero_posture_user_ca`<br>A CA certificate added by the user or an app is trusted | medium | attack_traffic_interception | - | benign_work_phone |
| `farero_posture_proxy_set`<br>A network proxy is set | medium | attack_traffic_interception | - | benign_work_phone |
| `farero_posture_other_device_owner`<br>Another app is the device owner | medium | attack_device_owner_takeover | - | benign_work_phone |
| `farero_crash_tombstone_system`<br>A system process crashed (crash file) | low | attack_old_patch_media_exploit, attack_zero_click_messaging | - | - |
| `farero_dns_feed_domain`<br>DNS lookup of a domain from a threat-intel feed | high | attack_feed_indicators | - | - |
| `farero_connect_feed_ip`<br>Connection to an IP address from a threat-intel feed | high | attack_feed_indicators | - | - |
| `farero_dns_feed_resolved_ip`<br>DNS answer points to an IP address from a threat-intel feed | high | attack_feed_indicators | - | - |
| `farero_app_feed_package`<br>App package from a threat-intel feed is installed | high | attack_feed_indicators | - | - |
| `farero_app_feed_cert_sha1`<br>App signed with a certificate from a threat-intel feed (SHA-1) | high | attack_feed_indicators | - | - |
| `farero_app_feed_cert_sha256`<br>App signed with a certificate from a threat-intel feed (SHA-256) | high | attack_feed_indicators | - | - |
| `farero_process_feed_apk`<br>Process started from an APK in a threat-intel feed | high | attack_feed_indicators | - | - |
| `farero_app_installed_by_browser`<br>App installed from a web browser | high | attack_browser_install | - | - |
| `farero_restart_burst`<br>Many restarts in a short time | medium | attack_border_access | - | - |
| `farero_key_integrity_violation`<br>Keystore key failed its integrity check | high | attack_exploit_traces | - | - |
| `farero_crypto_self_test_failed`<br>Crypto self-test failed | high | attack_exploit_traces | - | - |
| `farero_logging_stopped`<br>Security log stopped | medium | attack_exploit_traces | - | - |
| `farero_appop_sideloaded_mic_camera`<br>App not from a store used the microphone or camera | medium | attack_bugreport_recording | attack_sideload_by_file | benign_developer_phone |
| `farero_appop_background_mic_camera`<br>App used the microphone or camera from the background | low | attack_bugreport_recording | - | benign_personal_phone |
| `farero_crash_system_server`<br>Core Android service crashed | low | attack_exploit_traces | - | - |
| `farero_app_known_bad_apk`<br>Installed app is a known-bad APK | high | attack_known_bad_apk | - | - |
| `farero_app_feed_apk`<br>Installed app matches an APK hash from your threat feed | high | attack_feed_indicators | - | - |
| `farero_appop_sideloaded_sms`<br>App not from a store read or sent SMS | high | attack_smishing_banker | - | - |
| `farero_app_sideloaded_overlay_accessibility`<br>App from outside a store reads the screen and can draw over other apps | high | attack_overlay_banker | - | - |
| `farero_app_sideloaded_hce`<br>App from outside a store can act as an NFC bank card | medium | attack_nfc_relay | - | - |
| `farero_app_sideloaded_vpn`<br>App from outside a store has a VPN service | low | attack_fake_apps | - | - |
| `farero_app_sideloaded_default_sms`<br>The default SMS app is not from a store | medium | attack_overlay_banker | - | - |
| `farero_app_installer_spoofed`<br>App says it came from a store, but it was installed over USB (adb) | high | attack_fake_apps | - | - |
| `farero_app_impersonation`<br>App uses the name of a well-known app | high | attack_fake_apps | - | - |
| `farero_usb_emulated_version`<br>USB device with the version 12.34 (sign of an emulated device) | high | attack_usb_exploit_chain | - | - |
| `farero_usb_exploit_chain_device`<br>USB device of a kind used in a known USB exploit chain | medium | attack_usb_exploit_chain | - | - |
| `farero_usb_device_connected`<br>USB device connected to the phone | low | attack_usb_exploit_chain | - | benign_developer_phone |
| `farero_bluetooth_bonded_keyboard`<br>A Bluetooth keyboard is paired with the phone | low | attack_bluetooth_keyboard_paired | - | benign_developer_phone |
| `farero_security_log_gap`<br>Security-log events were lost | medium | attack_log_flood_gap | - | - |
| `farero_sms_link_bad_domain`<br>Link to a known spyware or stalkerware domain in an SMS | high | attack_smishing_link | - | - |
| `farero_sms_link_feed_domain`<br>Link to a threat-feed domain in an SMS | high | attack_smishing_link | - | - |
| `farero_seq_unknown_sources_then_install`<br>Unknown sources allowed, then an app installed | high | attack_quick_setup_by_hand | - | - |
| `farero_seq_new_app_gets_accessibility`<br>New app from outside a store gets accessibility | high | attack_quick_setup_by_hand | - | - |
| `farero_seq_new_app_gets_device_admin`<br>New app from outside a store gets device admin | high | attack_quick_setup_by_hand | - | - |

## Scenarios

### attack_adb_left_on (attack)

USB debugging left on. With USB debugging on, a computer can install apps and copy data when the phone is unlocked.

- Events: 1. Rules that fire: `farero_posture_adb_enabled`.
- Source: <https://developer.android.com/tools/adb>

### attack_bluetooth_keyboard_paired (attack)

A device nearby pairs as a Bluetooth keyboard. A person with short access to the phone pairs a small device that says it is a keyboard. Later, near the phone, it can type commands. The pairing stays after a restart, so the bug report lists it as a paired keyboard even when it is not connected.

- Events: 2. Rules that fire: `farero_bluetooth_bonded_keyboard`.
- Source: <https://nvd.nist.gov/vuln/detail/CVE-2023-45866>

### attack_border_access (attack)

Phone taken at a border and examined. The phone is taken away, restarted several times, unlock is tried, a root certificate is added and installs from unknown sources are allowed. One boot is from a modified system.

- Events: 10. Rules that fire: `farero_cert_authority_installed`, `farero_keyguard_bruteforce`, `farero_restart_burst`, `farero_unknown_sources_restriction_removed`, `farero_verified_boot_not_green`.
- Source: <https://www.amnesty.org/en/latest/research/2024/12/serbia-a-digital-prison-spyware-and-cellebrite-used-on-journalists-and-activists/>

### attack_browser_install (attack)

App installed by a browser after a malicious link. A link in a message opens the browser, which downloads and installs an APK. Public cases of Android spyware used this.

- Events: 1. Rules that fire: `farero_app_installed_by_browser`.
- Source: <https://citizenlab.ca/>

### attack_bugreport_recording (attack)

Bug report shows a sideloaded app that recorded in the background. Stalkerware records sound while the phone is in a pocket. Android app-ops keep the last use and the app state.

- Events: 2. Rules that fire: `farero_appop_background_mic_camera`, `farero_appop_sideloaded_mic_camera`.
- Source: <https://developer.android.com/reference/android/app/AppOpsManager>

### attack_device_owner_takeover (attack)

A monitoring app made device owner on a personal phone. After a factory reset, a person sets the phone up with a computer and makes a monitoring app the device owner with adb. The app can now read the network log and install apps without asking.

- Events: 1. Rules that fire: `farero_posture_other_device_owner`.
- Source: <https://attack.mitre.org/techniques/T1626/001/>

### attack_dropper_banker (attack)

Dropper installs a banking trojan that reads SMS and watches calls. A "PDF reader" from a link asks for the right to install apps, then installs a second app. The second app receives incoming SMS to steal login codes and watches calls, as Anatsa and SharkBot droppers did.

- Events: 2. Rules that fire: `farero_app_sideloaded_call_receiver`, `farero_app_sideloaded_install_apps`, `farero_app_sideloaded_sms_receiver`.
- Source: <https://www.threatfabric.com/blogs>
- Source: <https://docs.mvt.re/en/latest/android/methodology/>

### attack_exploit_traces (attack)

Traces around a system exploit. An exploit against a system service crashes it, a key fails its integrity check, logging stops.

- Events: 4. Rules that fire: `farero_crash_system_server`, `farero_crypto_self_test_failed`, `farero_key_integrity_violation`, `farero_logging_stopped`.
- Source: <https://securitylab.amnesty.org/>
- Source: <https://citizenlab.ca/>

### attack_fake_apps (attack)

Fake Signal, fake VPN, and an app with a faked store name. Spyware in a "Signal" app with another package name, a trojanized VPN from a fake website (Bahamut, 2022), and an app installed with "adb install -i com.android.vending" so that it looks like it came from Google Play.

- Events: 3. Rules that fire: `farero_app_impersonation`, `farero_app_installer_spoofed`, `farero_app_sideloaded_vpn`.
- Source: <https://attack.mitre.org/techniques/T1655/001/>
- Source: <https://www.eset.com/blog/en/research/bahamut-cybermercenary-group-targets-android-users-fake-vpn-apps>

### attack_feed_indicators (attack)

Hits on your own indicators (for example an MVT STIX file). A helpline imports a STIX file for a mercenary spyware campaign. The phone contacts a listed domain and runs a listed app. A listed loader app was removed before the check.

- Events: 6. Rules that fire: `farero_app_feed_apk`, `farero_app_feed_cert_sha1`, `farero_app_feed_cert_sha256`, `farero_app_feed_package`, `farero_connect_feed_ip`, `farero_dns_feed_domain`, `farero_dns_feed_resolved_ip`, `farero_process_feed_apk`, `farero_removed_feed_package`.
- Source: <https://github.com/mvt-project/mvt-indicators>

### attack_forensic_unlock_install (attack)

Spyware installed over USB after a forensic unlock. The phone is taken at a police stop or a border. A forensic tool unlocks it, USB debugging is turned on, and a spy app is installed with adb. The app reads the screen and the notifications. USB debugging is turned off again before the phone goes back to the owner.

- Events: 2. Rules that fire: `farero_app_adb_installed_accessibility`, `farero_app_adb_installed_notification`, `farero_app_hidden_accessibility`.
- Source: <https://www.amnesty.org/en/documents/eur70/8813/2024/en/>
- Source: <https://attack.mitre.org/techniques/T1458/>

### attack_hidden_spy_powers (attack)

Unknown spy app with a hidden icon, accessibility and device admin. An app on no list hides its icon, reads the screen with an accessibility service and takes device admin to block removal.

- Events: 1. Rules that fire: `farero_app_hidden_accessibility`, `farero_app_sideloaded_admin`.
- Source: <https://stopstalkerware.org/>

### attack_known_bad_apk (attack)

A known malicious APK runs, and an AndroidQF archive has its hash. The APK file hash is on a list of known samples. The security log gives the hash at process start; AndroidQF gives it in packages.json.

- Events: 2. Rules that fire: `farero_app_known_bad_apk`, `farero_process_known_bad_apk`.
- Source: <https://github.com/mvt-project/androidqf>

### attack_known_stalkerware (attack)

Known stalkerware on the phone, calling home. A partner installs a commercial stalkerware app that is on a public indicator list. It calls its server.

- Events: 4. Rules that fire: `farero_app_stalkerware_package`, `farero_connect_stalkerware_ip`, `farero_dns_stalkerware_domain`, `farero_pkg_install_stalkerware`.
- Source: <https://github.com/AssoEchap/stalkerware-indicators>

### attack_log_flood_gap (attack)

Farero is stopped while the phone is in other hands, and the log loses events. A person with the phone force-stops Farero or floods the security log, so Android drops the events of that time. When Farero reads the log again, the event numbers jump.

- Events: 1. Rules that fire: `farero_security_log_gap`.
- Source: <https://developer.android.com/reference/android/app/admin/SecurityLog.SecurityEvent#getId()>

### attack_nfc_relay (attack)

NFC relay app that acts as a bank card. A fake bank app from a link, built on an NFC relay tool, has a host card emulation service. The same app reads the victim's card when the victim holds it on the phone, and plays a card on the attacker's phone, as NGate did in 2024.

- Events: 1. Rules that fire: `farero_app_sideloaded_hce`.
- Source: <https://www.eset.com/blog/en/research/ngate-android-malware-relays-nfc-traffic-to-steal-cash>

### attack_old_patch_media_exploit (attack)

Exploit of a known hole on a phone with an old patch. The phone has not had a security update for a year. A crafted media file in a message exploits a known hole in a media service. The first tries crash the service and leave crash files.

- Events: 3. Rules that fire: `farero_crash_memory_attack_surface`, `farero_crash_memory_missing_fix`, `farero_crash_memory_system`, `farero_crash_tombstone_system`, `farero_posture_exploited_fix_missing`, `farero_posture_patch_outdated`.
- Source: <https://source.android.com/docs/security/bulletin>
- Source: <https://docs.mvt.re/en/latest/android/methodology/>

### attack_overlay_banker (attack)

Banking trojan with a fake login screen, which takes the SMS role. A fake "Security update" from a phishing SMS link gets accessibility and the right to draw over other apps. It shows a fake login screen over the banking app and becomes the default SMS app to read and hide the bank's codes, as Anatsa, Octo and Hook do.

- Events: 1. Rules that fire: `farero_app_sideloaded_default_sms`, `farero_app_sideloaded_overlay_accessibility`, `farero_app_sideloaded_sms_receiver`.
- Source: <https://attack.mitre.org/techniques/T1417/002/>
- Source: <https://attack.mitre.org/techniques/T1636/004/>

### attack_quick_setup_by_hand (attack)

Spy app put on the phone by a person who holds it, in a few minutes. The person allows apps from unknown sources, installs an APK file, then turns on accessibility and device admin for it. The steps come one after the other.

- Events: 4. Rules that fire: `farero_seq_new_app_gets_accessibility`, `farero_seq_new_app_gets_device_admin`, `farero_seq_unknown_sources_then_install`, `farero_unknown_sources_restriction_removed`.
- Source: <https://attack.mitre.org/techniques/T1629/>
- Source: <https://attack.mitre.org/techniques/T1453/>
- Source: <https://attack.mitre.org/techniques/T1626/001/>

### attack_removed_before_check (attack)

Stalkerware removed just before the check, on a rooted phone. A partner installed known stalkerware on a phone that they had rooted, then removed the app when the owner asked questions. The battery history still holds the removal. The root manager app is still there and the bootloader is unlocked.

- Events: 3. Rules that fire: `farero_app_root_manager`, `farero_posture_boot_not_green`, `farero_removed_stalkerware`.
- Source: <https://docs.mvt.re/en/latest/android/methodology/>
- Source: <https://stopstalkerware.org/>

### attack_renamed_stalkerware (attack)

Stalkerware with a new package name, same signing certificate. The vendor renames the package to avoid package-name lists. The signing certificate stays the same.

- Events: 1. Rules that fire: `farero_app_stalkerware_cert`.
- Source: <https://github.com/AssoEchap/stalkerware-indicators>

### attack_sideload_by_file (attack)

Spy app installed from an APK file with the package installer. The APK is opened from Downloads. Android records the package installer as installer, not "none".

- Events: 2. Rules that fire: none.
- Gap, `farero_app_sideloaded_admin`: The rule asks for no installer. An install from a file has the package installer as installer. The app's Hunt list catches it (not a store), the rule does not.
- Gap, `farero_appop_sideloaded_mic_camera`: Same cause.
- Source: <https://developer.android.com/reference/android/content/pm/InstallSourceInfo>

### attack_smishing_banker (attack)

Banking malware installed from a phishing SMS. A text says a parcel is waiting and links to an APK. The app is installed from the file, reads SMS to steal one-time codes and sends SMS to spread, as FluBot did.

- Events: 3. Rules that fire: `farero_appop_sideloaded_sms`.
- Source: <https://www.ncsc.gov.uk/guidance/flubot-guidance-for-text-message-scam>

### attack_smishing_link (attack)

A text with a link to a spyware domain, found in an SMS backup. A text says a parcel is waiting and links to a page on a domain that a spyware report lists. The user checks an Android backup of the SMS. Only the links are read.

- Events: 3. Rules that fire: `farero_sms_link_bad_domain`, `farero_sms_link_feed_domain`.
- Source: <https://docs.mvt.re/en/latest/android/backup/>

### attack_traffic_interception (attack)

Traffic read through a proxy and an added certificate. A person with the unlocked phone adds their own CA certificate and sets a Wi-Fi proxy to a computer they control. Apps that trust user certificates now send readable traffic to that computer.

- Events: 1. Rules that fire: `farero_posture_proxy_set`, `farero_posture_user_ca`.
- Source: <https://attack.mitre.org/techniques/T1638/>

### attack_usb_bluetooth_injection (attack)

Typing into the phone with a fake keyboard (USB and Bluetooth). A person plugs a cable that pretends to be a USB keyboard into the unlocked phone. Another device nearby tries many times to connect over Bluetooth as a keyboard, as with CVE-2023-45866 on an old patch.

- Events: 7. Rules that fire: `farero_bluetooth_connect_burst`, `farero_input_bluetooth_keyboard`, `farero_input_usb_keyboard`.
- Source: <https://nvd.nist.gov/vuln/detail/CVE-2023-45866>
- Source: <https://attack.mitre.org/techniques/T1461/>

### attack_usb_exploit_chain (attack)

Forensic tool emulates USB devices to unlock the phone. The phone is taken. A dongle emulates a hub, a webcam, sound cards and a mouse with version 12.34, to exploit bugs in the USB drivers, then the phone restarts. The bug report shows the devices in the system log and in the kernel log from before the restart, as Amnesty found in Serbia (2024).

- Events: 3. Rules that fire: `farero_usb_device_connected`, `farero_usb_emulated_version`, `farero_usb_exploit_chain_device`.
- Source: <https://www.amnesty.org/fr/wp-content/uploads/2025/03/EUR7091182025ENGLISH.pdf>

### attack_zero_click_messaging (attack)

Zero-click exploit tries through a message and a media file. A crafted message reaches the messaging app, and a crafted media file reaches the media services. The exploit fails a few times before it works. Each failed try crashes the target with a memory-safety error. On a phone with memory tagging (MTE), the hardware stops one try.

- Events: 5. Rules that fire: `farero_crash_burst`, `farero_crash_memory_attack_surface`, `farero_crash_memory_system`, `farero_crash_mte_fault`, `farero_crash_tombstone_system`.
- Source: <https://securitylab.amnesty.org/>
- Source: <https://citizenlab.ca/>
- Source: <https://source.android.com/docs/security/test/memory-safety/arm-mte>

### benign_developer_phone (benign)

A developer's phone. USB debugging is on. A USB keyboard is plugged into the phone and a Bluetooth keyboard is paired. The owner installs a camera app they build with adb. A vendor service crashes on a null pointer twice, and the owner stops a service on purpose with kill.

- Events: 8. Rules that fire: `farero_appop_sideloaded_mic_camera`, `farero_bluetooth_bonded_keyboard`, `farero_posture_adb_enabled`, `farero_usb_device_connected`.
- False positive, `farero_bluetooth_bonded_keyboard`: The owner paired a Bluetooth keyboard.
- False positive, `farero_usb_device_connected`: The owner plugs a USB keyboard into the phone.
- False positive, `farero_posture_adb_enabled`: The owner uses adb on purpose.
- False positive, `farero_appop_sideloaded_mic_camera`: The owner installed the app by adb on purpose.

### benign_personal_phone (benign)

A normal personal phone. Apps from Google Play and F-Droid, Signal from its own website, paired earbuds, a VPN and a transit card app from F-Droid, an SMS app and an app store from F-Droid, a game that crashed, a password manager with accessibility, a call app that uses the microphone in the background, one restart, two wrong PINs.

- Events: 18. Rules that fire: `farero_appop_background_mic_camera`.
- False positive, `farero_appop_background_mic_camera`: A call app records in the background during calls. The rule is low level for this reason.

### benign_slow_setup (benign)

The owner installs apps over days, from a store and from a file. A screen reader comes from a store and gets accessibility. Apps from unknown sources are allowed, but the next install is two hours later. An app from a file gets device admin two days after the install.

- Events: 6. Rules that fire: `farero_unknown_sources_restriction_removed`.
- False positive, `farero_unknown_sources_restriction_removed`: The owner allowed unknown sources. The single step flags it; the sequence rule stays quiet because the install came two hours later.

### benign_work_phone (benign)

A work phone set up by IT. The MDM agent was installed by adb as device admin and is the device owner. IT added the company root certificate and a proxy, and the work VPN is on.

- Events: 8. Rules that fire: `farero_app_sideloaded_admin`, `farero_cert_authority_installed`, `farero_posture_other_device_owner`, `farero_posture_proxy_set`, `farero_posture_user_ca`.
- False positive, `farero_app_sideloaded_admin`: An MDM agent installed by adb. The rule lists this false positive.
- False positive, `farero_cert_authority_installed`: A company certificate. Check that IT added it.
- False positive, `farero_posture_user_ca`: The same company certificate, seen in the device settings.
- False positive, `farero_posture_proxy_set`: The company proxy.
- False positive, `farero_posture_other_device_owner`: The MDM agent of the company.

## Limits

- The events are written by hand. They show the pattern of an attack, not a full real phone.
- A rule that fires here can still miss a real attack that looks different.
- A normal phone in the corpus is three typical set-ups, not all phones. Other false positives exist.
