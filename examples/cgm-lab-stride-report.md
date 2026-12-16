# CGM lab — GlucoSense CGM-3000 (worked example)

STRIDE threat model report — generated 2026-12-16 23:08

- **System:** Continuous glucose monitoring appliance: a wearable BLE sensor, an MQTT telemetry backbone, an HL7 clinical interface, and a web + bedside-kiosk console, all on one Raspberry Pi with its USB ports, Bluetooth radio and touchscreen live at the bedside.
- **Author:** SecureMED teaching example (CGM-LAB-INT)
- **Date:** 2026-08-29
- **Intended use:** A continuous glucose monitor tracks a patient's interstitial glucose every few minutes and streams it to a display and to the clinical record. Patients and clinicians rely on it for two things: hypo/hyper ALARMS that warn of a dangerous low or high, and the glucose trend used to decide insulin dosing (including automated-delivery loops). A missed low-glucose alarm or a falsely reassuring reading can lead to severe, un-treated hypoglycaemia — seizure, coma or death. This lab is a deliberately vulnerable simulation (GlucoSense CGM-3000) that teaches students to find and fix the flaws that would let an attacker read, forge or suppress that safety-critical data.
- **Environment of use:** A hospital bedside or a patient's home. The appliance sits on whatever network it is given, with its USB ports, Bluetooth radio and touchscreen within reach of anyone at the bedside. In the lab it is on a shared classroom network that every student can reach.
- **Scope:** In scope: the appliance's web/kiosk console, HL7 listener, MQTT broker and telemetry, BLE advertiser, on-device config and user store, the host privilege model, and the Pi's physical interfaces — USB host ports, the on-board Bluetooth controller and the bedside touchscreen panel. Out of scope: the physical sensor hardware and adhesive, the upstream hospital EHR/LIS itself, the lab network fabric, and any real patient.
- **Assumptions:** Networks are assumed hostile: an adversary can alter, drop and replay traffic. The network and the radio environment are hostile: any student on the lab network, and anyone within Bluetooth range, is a potential adversary. Nobody watches the bedside continuously. Clinicians act on what the display shows and cannot tell a forged reading from a real one. The Raspberry Pi OS and its packages are as shipped in the lab image.
- **Safety risk management file:** CGM-3000 Risk Management File (ISO 14971) (RMF-CGM-3000 rev A)
- **Methodology:** STRIDE per element, read as threat scenarios at the entry points and along attack chains. Rationale: STRIDE per element. The lab's flaws are interface flaws (an unauthenticated broker, a cleartext console, an open HL7 listener) and a per-element sweep finds those systematically. The physical interfaces are drawn as elements so the same method covers them. Findings a student confirms by exploiting them are scored with CVSS v4.0.
- **Security risk scale:** Built-in exploitability × impact matrix (2 of 385 threats scored with CVSS v4.0)
- **Risk acceptance:** Residual risk up to Medium is acceptable. Teaching criteria: residual Medium or below is acceptable; High and Critical have to be mitigated before the appliance could be considered for clinical use. Every threat to the alarm path is carried into the hazard analysis by its SEC-HAZ reference.

## 1. Summary

| Metric | Value |
| --- | --- |
| Elements analysed | 45 |
| Data flows | 24 |
| Trust boundaries | 4 |
| Assets | 4 |
| Threat scenarios (section 4) | 110 — 88 at entry points, 22 along attack chains |
| Individual threats in the register (section 4.4) | 385 |
| Threats handed off to the safety file (impact High through a safety function) | 196 |
| Safety-relevant elements | 22 |
| Threats with a recorded decision and residual risk | 3 |
| Threats still open | 382 |

| Security risk | Critical | High | Medium | Low | Info |
| --- | --- | --- | --- | --- | --- |
| Threat scenarios | 42 | 44 | 22 | 2 | 0 |
| Individual threats | 167 | 130 | 50 | 38 | 0 |

| Exploitability \ Impact | Low (L) | Medium (M) | High (H) |
| --- | --- | --- | --- |
| High (H) | Medium — 23 | High — 128 | Critical — 166 |
| Medium (M) | Low — 1 | Medium — 0 | High — 1 |
| Low (L) | Low — 7 | Low — 30 | Medium — 27 |


| Safety impact | What a compromise does to the patient | Threats |
| --- | --- | --- |
| Device control — Controls or actuates therapy / diagnosis | Unintended, altered or withheld therapy delivered to the patient. | 19 |
| Alarms — Generates, carries or displays alarms | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | 119 |
| Clinical data — Produces clinical data used for decisions | A clinical decision is made on wrong, stale or missing data. | 126 |
| Care delivery — Needed for timely care delivery | Care is delayed or cannot be delivered. | 8 |

| Severity | Critical | High | Medium | Low | Info |
| --- | --- | --- | --- | --- | --- |
| Threats | 167 | 130 | 50 | 38 | 0 |

| STRIDE | Property | Threats |
| --- | --- | --- |
| S — Spoofing | Authentication | 33 |
| T — Tampering | Integrity | 123 |
| R — Repudiation | Non-repudiation | 30 |
| I — Information disclosure | Confidentiality | 78 |
| D — Denial of service | Availability | 93 |
| E — Elevation of privilege | Authorisation | 28 |

## 2. Diagram inventory

### 2.1 Trust boundaries

| ID | Boundary | Trust zone | Kind | Description |
| --- | --- | --- | --- | --- |
| TB-1 | Untrusted lab network + BLE RF | Untrusted — customer or public network | Internet / DMZ perimeter | Any peer on the isolated lab LAN, and the radio space around the appliance. No control is applied here. |
| TB-2 | GlucoSense CGM-3000 appliance (Raspberry Pi 5) | Trusted — device internal components | Physical / facility | The device under test. All lab services bind 0.0.0.0 with no host firewall, and its physical interfaces — USB ports, Bluetooth radio and touch panel — are live at the bedside. |
| TB-3 | Host OS / root (SSH) | Trusted — device internal components | Privilege level | The Linux host the services run on. Root is the crown jewel (SEC-HAZ-009). |
| TB-4 | Unattended bedside (physical access) | Untrusted — customer or public network | Physical / facility | The patient bay itself. Anyone who can walk up to the appliance can touch its screen, plug into its ports and stand inside Bluetooth range, usually unobserved. |

### 2.2 Elements

| Element | Type | Description | Classification | Safety impact | Severity of harm | In boundary | Asset |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Unauthenticated network client | Entity | Any device on the lab LAN, and the student's Kali box. Anonymous until it defeats a control. | Restricted (PII / PHI / PCI) | — | not set | Untrusted lab network + BLE RF |  |
| Clinician / caregiver | Entity | Reads glucose and hypo/hyper alarms on the console and bedside kiosk, and acts on them. | Restricted (PII / PHI / PCI) | Clinical data; Alarms | Serious — injury needing professional intervention | Untrusted lab network + BLE RF |  |
| Hospital LIS / EHR interface | Entity | Upstream clinical system that queries the CGM over HL7 v2 (MLLP) for glucose results. | Restricted (PII / PHI / PCI) | — | not set | Untrusted lab network + BLE RF |  |
| Web admin console (Flask) | Process | Login, /admin maintenance token, /admin/export diagnostic download, and /kiosk/unlock. TCP 8080. Surfaces 1-4 and 8. | Restricted (PII / PHI / PCI) | Clinical data | Serious — injury needing professional intervention | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| HL7 MLLP listener | Process | Answers a well-formed QRY^Q01 for a known MRN with an ORU^R01 (PHI). Serial in MSH-3; flag in NTE. TCP 2575. Surface 5. | Restricted (PII / PHI / PCI) | Clinical data | Minor — temporary injury, no professional intervention | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| MQTT broker (mosquitto) | Process | Telemetry backbone. glucose/# carries readings + alarm state; cgm/service/# holds a retained capture flag. TCP 1883. Surface 6. | Restricted (PII / PHI / PCI) | Device control; Alarms; Clinical data | Critical — permanent impairment or life-threatening injury | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| BLE advertiser (runs as root) | Process | Non-connectable LE broadcast, company id 0xFFFF, carrying XOR-obfuscated manufacturer data. Surface 7. | Restricted (PII / PHI / PCI) | Clinical data | Minor — temporary injury, no professional intervention | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Bedside kiosk (Chromium / matchbox on DSI panel) | Process | Full-screen bedside display of glucose + alarms; unlock via POST /kiosk/unlock. Owns tty1. Surface 8. | Restricted (PII / PHI / PCI) | Alarms; Clinical data; Care delivery | Serious — injury needing professional intervention | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Host shell (biomed via SSH) | Process | SSH foothold + local privilege escalation to root. Surface 9. | Restricted (PII / PHI / PCI) | — | not set | Host OS / root (SSH) |  |
| User store (cgm.db, SQLite) | Data store | Seeded username/role/password rows queried by the login. Surface 1. | Restricted (PII / PHI / PCI) | — | not set | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Device config (cgm.conf) | Data store | Holds the MQTT credentials, the device serial (BLE key) and a maintenance token. World-readable, one dir above the report root. Surface 3. | Restricted (PII / PHI / PCI) | — | not set | GlucoSense CGM-3000 appliance (Raspberry Pi 5) | yes |
| Glucose telemetry (MQTT glucose/#, retained) | Data store | Per-patient readings and alarm state. A forged retained message persists to later subscribers. | Restricted (PII / PHI / PCI) | Clinical data; Alarms | Critical — permanent impairment or life-threatening injury | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Root filesystem / sudoers (/etc/sudoers.d, /root) | Data store | The NOPASSWD sudoers drop-in and /root/flag.txt (mode 600). Surface 9. | Confidential | — | not set | Host OS / root (SSH) |  |
| CGM sensor + BLE gateway | Entity | The wearable sensor front end that publishes legitimate glucose readings and alarm state onto glucose/#. | Restricted (PII / PHI / PCI) | Clinical data; Alarms | Critical — permanent impairment or life-threatening injury | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Patient glucose data / PHI | Asset | Per-patient readings, MRNs and demographics across HL7, MQTT and BLE. | Restricted (PII / PHI / PCI) | — | not set | GlucoSense CGM-3000 appliance (Raspberry Pi 5) | yes |
| Hypo / hyper alarm path | Asset | The end-to-end path that turns a real low or high into an alarm the clinician sees and acts on. | Restricted (PII / PHI / PCI) | Alarms; Device control | Critical — permanent impairment or life-threatening injury | GlucoSense CGM-3000 appliance (Raspberry Pi 5) | yes |
| Device & broker credentials | Asset | MQTT creds, Flask session secret, device serial, biomed SSH password. | Restricted (PII / PHI / PCI) | — | not set | GlucoSense CGM-3000 appliance (Raspberry Pi 5) | yes |
| Visitor at the bedside | Entity | A visitor, a patient, a cleaner or a contractor: unauthenticated, unsupervised, and alone with the device for minutes at a time. | Restricted (PII / PHI / PCI) | — | not set | Unattended bedside (physical access) |  |
| USB host ports (udev auto-mount) | Process | The Pi's four USB-A ports, live and unblanked at the bedside. udev auto-mounts any removable volume and the kernel binds any device that enumerates as a keyboard. Physical surface — not one of the numbered lab surfaces. | Restricted (PII / PHI / PCI) | Alarms; Care delivery | Critical — permanent impairment or life-threatening injury | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Bluetooth stack (BlueZ / bluetoothd, root) | Process | The Pi's on-board controller and the BlueZ daemon: discoverable and pairable in the lab image, and the same radio the BLE advertiser broadcasts on. Physical / RF surface — not one of the numbered lab surfaces. | Restricted (PII / PHI / PCI) | Clinical data; Alarms | Critical — permanent impairment or life-threatening injury | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |
| Touchscreen HMI (DSI panel + libinput) | Process | The 7-inch bedside touch panel: the only thing the clinician actually looks at, and the input device for the kiosk session on tty1. Physical surface — not one of the numbered lab surfaces. | Restricted (PII / PHI / PCI) | Alarms; Clinical data; Care delivery | Serious — injury needing professional intervention | GlucoSense CGM-3000 appliance (Raspberry Pi 5) |  |

### 2.3 Data flows

| ID | Flow | Source | Destination | Protocol | Encryption | Crosses boundary |
| --- | --- | --- | --- | --- | --- | --- |
| DF-1 | HTTP attack surface | Unauthenticated network client | Web admin console (Flask) (bi) | HTTP (cleartext) | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-2 | Console session | Clinician / caregiver | Web admin console (Flask) (bi) | HTTP (cleartext) | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-3 | Bedside interaction | Clinician / caregiver | Bedside kiosk (Chromium / matchbox on DSI panel) (bi) | HTTP (cleartext) | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-4 | HL7 v2 query / result (MLLP) | Hospital LIS / EHR interface | HL7 MLLP listener (bi) | HL7 / DICOM / FHIR | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-5 | Login query | Web admin console (Flask) | User store (cgm.db, SQLite) (bi) | SQL / database protocol | None (cleartext) | no |
| DF-6 | Diagnostic export / config read | Web admin console (Flask) | Device config (cgm.conf) (bi) | Other | None (cleartext) | no |
| DF-7 | Console telemetry | Web admin console (Flask) | MQTT broker (mosquitto) (bi) | MQTT | None (cleartext) | no |
| DF-8 | Legitimate glucose publish | CGM sensor + BLE gateway | MQTT broker (mosquitto) | MQTT | None (cleartext) | no |
| DF-9 | Retained telemetry | MQTT broker (mosquitto) | Glucose telemetry (MQTT glucose/#, retained) (bi) | MQTT | None (cleartext) | no |
| DF-10 | Forged-reading injection | Unauthenticated network client | MQTT broker (mosquitto) (bi) | MQTT | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-11 | Bedside display feed | MQTT broker (mosquitto) | Bedside kiosk (Chromium / matchbox on DSI panel) | MQTT | None (cleartext) | no |
| DF-12 | BLE advertisement (RF) | BLE advertiser (runs as root) | Unauthenticated network client | Bluetooth / BLE | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-13 | Rogue HL7 query | Unauthenticated network client | HL7 MLLP listener (bi) | HL7 / DICOM / FHIR | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-14 | SSH foothold | Unauthenticated network client | Host shell (biomed via SSH) (bi) | SFTP / SSH | TLS (server authenticated) | TB-1 Untrusted lab network + BLE RF, TB-3 Host OS / root (SSH) |
| DF-15 | Privilege escalation | Host shell (biomed via SSH) | Root filesystem / sudoers (/etc/sudoers.d, /root) (bi) | Other | None (cleartext) | no |
| DF-16 | USB port access | Visitor at the bedside | USB host ports (udev auto-mount) (bi) | Physical / manual transfer | None (cleartext) | TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5), TB-4 Unattended bedside (physical access) |
| DF-17 | Bluetooth pairing / GATT access | Visitor at the bedside | Bluetooth stack (BlueZ / bluetoothd, root) (bi) | Bluetooth / BLE | None (cleartext) | TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5), TB-4 Unattended bedside (physical access) |
| DF-18 | Unattended panel use | Visitor at the bedside | Touchscreen HMI (DSI panel + libinput) (bi) | Physical / manual transfer | None (cleartext) | TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5), TB-4 Unattended bedside (physical access) |
| DF-19 | Touch input / rendered display | Touchscreen HMI (DSI panel + libinput) | Bedside kiosk (Chromium / matchbox on DSI panel) (bi) | Other | None (cleartext) | no |
| DF-20 | Bedside annunciation | Touchscreen HMI (DSI panel + libinput) | Clinician / caregiver | Physical / manual transfer | None (cleartext) | TB-1 Untrusted lab network + BLE RF, TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5) |
| DF-21 | Paired HID input | Bluetooth stack (BlueZ / bluetoothd, root) | Bedside kiosk (Chromium / matchbox on DSI panel) | Bluetooth / BLE | None (cleartext) | no |
| DF-22 | Removable-media config copy | USB host ports (udev auto-mount) | Device config (cgm.conf) (bi) | Physical / manual transfer | None (cleartext) | no |
| DF-23 | Auto-mount + udev rule execution | USB host ports (udev auto-mount) | Root filesystem / sudoers (/etc/sudoers.d, /root) | Physical / manual transfer | None (cleartext) | TB-2 GlucoSense CGM-3000 appliance (Raspberry Pi 5), TB-3 Host OS / root (SSH) |
| DF-24 | HCI advertising control | BLE advertiser (runs as root) | Bluetooth stack (BlueZ / bluetoothd, root) | Other | None (cleartext) | no |

### 2.4 Attack surface and entry points

An attack starts at: **Unauthenticated network client, Visitor at the bedside**.

| Entry | Surface | Data flow | From -> to | Crosses | Why it is an entry point | Worst threats | All |
| --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | External | DF-1 HTTP attack surface | Unauthenticated network client <-> Web admin console (Flask) | TB-1, TB-2 | starts at a threat actor | T-205 Traffic on "HTTP attack surface" can be altered in transit; T-206 No end-to-end integrity on "HTTP attack surface" across a trust boundary | 7 |
| E2 | External | DF-2 Console session | Clinician / caregiver <-> Web admin console (Flask) | TB-1, TB-2 | enters from the untrusted zone | T-212 Traffic on "Console session" can be altered in transit; T-213 No end-to-end integrity on "Console session" across a trust boundary | 9 |
| E3 | External | DF-3 Bedside interaction | Clinician / caregiver <-> Bedside kiosk (Chromium / matchbox on DSI panel) | TB-1, TB-2 | enters from the untrusted zone | T-367 Unauthenticated inbound flow "Bedside interaction"; T-221 Traffic on "Bedside interaction" can be altered in transit | 13 |
| E4 | External | DF-4 HL7 v2 query / result (MLLP) | Hospital LIS / EHR interface <-> HL7 MLLP listener | TB-1, TB-2 | enters from the untrusted zone | T-369 Unauthenticated inbound flow "HL7 v2 query / result (MLLP)"; T-232 Traffic on "HL7 v2 query / result (MLLP)" can be altered in transit | 10 |
| E5 | Internal | DF-6 Diagnostic export / config read | Web admin console (Flask) <-> Device config (cgm.conf) | — | is a service / maintenance interface | T-243 Traffic on "Diagnostic export / config read" can be altered in transit; T-244 Data on "Diagnostic export / config read" is exposed in transit | 3 |
| E6 | External | DF-10 Forged-reading injection | Unauthenticated network client <-> MQTT broker (mosquitto) | TB-1, TB-2 | starts at a threat actor | T-259 Traffic on "Forged-reading injection" can be altered in transit; T-260 No end-to-end integrity on "Forged-reading injection" across a trust boundary | 13 |
| E7 | External | DF-13 Rogue HL7 query | Unauthenticated network client <-> HL7 MLLP listener | TB-1, TB-2 | starts at a threat actor | T-371 Unauthenticated inbound flow "Rogue HL7 query"; T-288 Traffic on "Rogue HL7 query" can be altered in transit | 8 |
| E8 | External | DF-14 SSH foothold | Unauthenticated network client <-> Host shell (biomed via SSH) | TB-1, TB-3 | starts at a threat actor | T-294 No end-to-end integrity on "SSH foothold" across a trust boundary; T-298 Code delivered over "SSH foothold" is not authenticated end to end | 6 |
| E9 | Internal | DF-15 Privilege escalation | Host shell (biomed via SSH) <-> Root filesystem / sudoers (/etc/sudoers.d, /root) | — | is a service / maintenance interface | T-299 Traffic on "Privilege escalation" can be altered in transit; T-302 Code delivered over "Privilege escalation" is not authenticated end to end | 4 |
| E10 | External | DF-16 USB port access | Visitor at the bedside <-> USB host ports (udev auto-mount) | TB-2, TB-4 | starts at a threat actor | T-374 Unauthenticated inbound flow "USB port access"; T-375 Privilege crosses a trust boundary into USB host ports (udev auto-mount) | 11 |
| E11 | External | DF-17 Bluetooth pairing / GATT access | Visitor at the bedside <-> Bluetooth stack (BlueZ / bluetoothd, root) | TB-2, TB-4 | starts at a threat actor | T-377 Unauthenticated inbound flow "Bluetooth pairing / GATT access"; T-378 Privilege crosses a trust boundary into Bluetooth stack (BlueZ / bluetoothd, root) | 11 |
| E12 | External | DF-18 Unattended panel use | Visitor at the bedside <-> Touchscreen HMI (DSI panel + libinput) | TB-2, TB-4 | starts at a threat actor | T-380 Unauthenticated inbound flow "Unattended panel use"; T-381 Privilege crosses a trust boundary into Touchscreen HMI (DSI panel + libinput) | 9 |
| E13 | Internal | DF-21 Paired HID input | Bluetooth stack (BlueZ / bluetoothd, root) -> Bedside kiosk (Chromium / matchbox on DSI panel) | — | is a built in but unused / dormant interface | T-383 Unauthenticated inbound flow "Paired HID input"; T-344 Traffic on "Paired HID input" can be altered in transit | 10 |
| E14 | Internal | DF-22 Removable-media config copy | USB host ports (udev auto-mount) <-> Device config (cgm.conf) | — | is a built in but unused / dormant interface | T-352 Traffic on "Removable-media config copy" can be altered in transit; T-353 Data on "Removable-media config copy" is exposed in transit | 4 |
| E15 | Internal | DF-23 Auto-mount + udev rule execution | USB host ports (udev auto-mount) -> Root filesystem / sudoers (/etc/sudoers.d, /root) | TB-2, TB-3 | crosses a boundary inside the system | T-356 Traffic on "Auto-mount + udev rule execution" can be altered in transit; T-357 No end-to-end integrity on "Auto-mount + udev rule execution" across a trust boundary | 8 |

### 2.5 Assets and why they matter

This is what was marked as an asset or flagged as security-relevant, plus what the tool derives: a data flow that carries code, or one with a control, alarm or safety-stop function. It is not a list of everything that matters - an element that is not here can still carry critical threats. Being listed changes no rating; marking an element as an asset does.

| Asset | Type | Marked | Security relevance | Worst threats | Threats | Open |
| --- | --- | --- | --- | --- | --- | --- |
| Device config (cgm.conf) | Data store | yes | Integrity | T-107 Modification of Device config (cgm.conf) would go unnoticed; T-108 Unrestricted write access to Device config (cgm.conf) | 9 | 9 |
| Glucose telemetry (MQTT glucose/#, retained) | Data store |  | Safety-critical communication | T-116 Modification of Glucose telemetry (MQTT glucose/#, retained) would go unnoticed; T-123 Clinical data at Glucose telemetry (MQTT glucose/#, retained) can be altered or substituted | 12 | 12 |
| Root filesystem / sudoers (/etc/sudoers.d, /root) | Data store |  | Updateability; Integrity | T-128 Modification of Root filesystem / sudoers (/etc/sudoers.d, /root) would go unnoticed; T-129 Unrestricted write access to Root filesystem / sudoers (/etc/sudoers.d, /root) | 8 | 8 |
| Patient glucose data / PHI | Asset | yes | not stated | T-140 Integrity of the asset Patient glucose data / PHI; T-138 Confidentiality of the asset Patient glucose data / PHI | 3 | 3 |
| Hypo / hyper alarm path | Asset | yes | Safety-critical communication | T-142 Availability of the asset Hypo / hyper alarm path; T-141 Confidentiality of the asset Hypo / hyper alarm path | 2 | 2 |
| Device & broker credentials | Asset | yes | Integrity | T-143 Confidentiality of the asset Device & broker credentials; T-144 Exposure of the secret Device & broker credentials | 3 | 3 |
| DF-3 Bedside interaction | Data flow |  | Safety-critical communication (derived) | T-221 Traffic on "Bedside interaction" can be altered in transit; T-222 No end-to-end integrity on "Bedside interaction" across a trust boundary | 11 | 11 |
| DF-8 Legitimate glucose publish | Data flow |  | Safety-critical communication (derived) | T-249 Traffic on "Legitimate glucose publish" can be altered in transit; T-252 Clinical data at Legitimate glucose publish can be altered or substituted | 7 | 7 |
| DF-10 Forged-reading injection | Data flow |  | Safety-critical communication (derived) | T-259 Traffic on "Forged-reading injection" can be altered in transit; T-260 No end-to-end integrity on "Forged-reading injection" across a trust boundary | 13 | 13 |
| DF-11 Bedside display feed | Data flow |  | Safety-critical communication (derived) | T-272 Traffic on "Bedside display feed" can be altered in transit; T-275 Alarm conditions or thresholds at Bedside display feed can be tampered with | 7 | 7 |
| DF-14 SSH foothold | Data flow |  | Updateability (derived) | T-294 No end-to-end integrity on "SSH foothold" across a trust boundary; T-298 Code delivered over "SSH foothold" is not authenticated end to end | 5 | 5 |
| DF-15 Privilege escalation | Data flow |  | Updateability (derived) | T-299 Traffic on "Privilege escalation" can be altered in transit; T-302 Code delivered over "Privilege escalation" is not authenticated end to end | 4 | 4 |
| DF-16 USB port access | Data flow |  | Updateability (derived) | T-303 Traffic on "USB port access" can be altered in transit; T-304 No end-to-end integrity on "USB port access" across a trust boundary | 8 | 8 |
| DF-19 Touch input / rendered display | Data flow |  | Safety-critical communication (derived) | T-326 Traffic on "Touch input / rendered display" can be altered in transit; T-329 Alarm conditions or thresholds at Touch input / rendered display can be tampered with | 7 | 7 |
| DF-20 Bedside annunciation | Data flow |  | Safety-critical communication (derived) | T-333 Traffic on "Bedside annunciation" can be altered in transit; T-334 No end-to-end integrity on "Bedside annunciation" across a trust boundary | 11 | 11 |
| DF-21 Paired HID input | Data flow |  | Safety-critical communication (derived) | T-344 Traffic on "Paired HID input" can be altered in transit; T-347 Commands on "Paired HID input" can be captured and replayed | 8 | 8 |
| DF-23 Auto-mount + udev rule execution | Data flow |  | Updateability (derived) | T-356 Traffic on "Auto-mount + udev rule execution" can be altered in transit; T-357 No end-to-end integrity on "Auto-mount + udev rule execution" across a trust boundary | 8 | 8 |

## 3. STRIDE coverage matrix

| Element | Type | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Unauthenticated network client | Entity | 1 | · | 2 | · | · | · |
| Clinician / caregiver | Entity | 1 | · | 1 | · | · | · |
| Hospital LIS / EHR interface | Entity | 1 | · | 1 | · | · | · |
| Web admin console (Flask) | Process | 1 | 5 | 1 | 3 | 2 | 1 |
| HL7 MLLP listener | Process | 4 | 4 | 1 | 2 | 2 | 3 |
| MQTT broker (mosquitto) | Process | 1 | 7 | 3 | 3 | 4 | 3 |
| BLE advertiser (runs as root) | Process | 2 | 4 | 1 | 2 | 2 | 3 |
| Bedside kiosk (Chromium / matchbox on DSI panel) | Process | 6 | 6 | 2 | 2 | 4 | 4 |
| Host shell (biomed via SSH) | Process | 1 | 4 | 1 | 3 | 1 | 2 |
| User store (cgm.db, SQLite) | Data store | · | 2 | 2 | 3 | 2 | · |
| Device config (cgm.conf) | Data store | · | 2 | 2 | 3 | 2 | · |
| Glucose telemetry (MQTT glucose/#, retained) | Data store | · | 3 | 3 | 2 | 4 | · |
| Root filesystem / sudoers (/etc/sudoers.d, /root) | Data store | · | 2 | 1 | 3 | 2 | · |
| CGM sensor + BLE gateway | Entity | 1 | · | 1 | · | · | · |
| Patient glucose data / PHI | Asset | · | 1 | · | 1 | 1 | · |
| Hypo / hyper alarm path | Asset | · | o | · | 1 | 1 | · |
| Device & broker credentials | Asset | · | o | · | 2 | 1 | · |
| Visitor at the bedside | Entity | 1 | · | 2 | · | · | · |
| USB host ports (udev auto-mount) | Process | 4 | 5 | 2 | 2 | 3 | 5 |
| Bluetooth stack (BlueZ / bluetoothd, root) | Process | 5 | 6 | 2 | 3 | 3 | 5 |
| Touchscreen HMI (DSI panel + libinput) | Process | 4 | 6 | 2 | 2 | 4 | 2 |
| HTTP attack surface | Data flow | · | 3 | · | 2 | 2 | · |
| Console session | Data flow | · | 4 | · | 2 | 3 | · |
| Bedside interaction | Data flow | · | 5 | · | 2 | 4 | · |
| HL7 v2 query / result (MLLP) | Data flow | · | 3 | · | 2 | 3 | · |
| Login query | Data flow | · | 1 | · | 1 | 1 | · |
| Diagnostic export / config read | Data flow | · | 1 | · | 1 | 1 | · |
| Console telemetry | Data flow | · | 1 | · | 1 | 1 | · |
| Legitimate glucose publish | Data flow | · | 3 | · | 1 | 3 | · |
| Retained telemetry | Data flow | · | 1 | · | 1 | 1 | · |
| Forged-reading injection | Data flow | · | 6 | · | 2 | 5 | · |
| Bedside display feed | Data flow | · | 3 | · | 1 | 3 | · |
| BLE advertisement (RF) | Data flow | · | 4 | · | 2 | 3 | · |
| Rogue HL7 query | Data flow | · | 2 | · | 2 | 2 | · |
| SSH foothold | Data flow | · | 2 | · | 1 | 2 | · |
| Privilege escalation | Data flow | · | 2 | · | 1 | 1 | · |
| USB port access | Data flow | · | 3 | · | 3 | 2 | · |
| Bluetooth pairing / GATT access | Data flow | · | 4 | · | 2 | 2 | · |
| Unattended panel use | Data flow | · | 2 | · | 3 | 2 | · |
| Touch input / rendered display | Data flow | · | 3 | · | 1 | 3 | · |
| Bedside annunciation | Data flow | · | 4 | · | 3 | 4 | · |
| Paired HID input | Data flow | · | 4 | · | 1 | 3 | · |
| Removable-media config copy | Data flow | · | 1 | · | 2 | 1 | · |
| Auto-mount + udev rule execution | Data flow | · | 3 | · | 3 | 2 | · |
| HCI advertising control | Data flow | · | 1 | · | 1 | 1 | · |

## 4. Threat scenarios and recommended mitigations

Every element was swept with STRIDE (section 4.4). Read one by one, that is a long list, so it is grouped here the way an attacker meets it. At each entry point, one scenario per STRIDE category covers the flow that crosses into the system and the element it lands on. Along an attack chain, the attacker first gets a foothold at an entry point and then moves along the data flows to a part no entry point reaches directly; its exploitability is one level below that foothold. Chains are how the safety parts behind the entry points stay in scope: the sequence of events of ISO 14971, and the vulnerability chaining FDA asks testing to exercise (premarket guidance V.C). A scenario takes the security risk of its worst threat; a chain takes the risk of the chain as a whole.

### 4.1 At the entry points

| Scenario | Path | Security risk | Safety | Threats |
| --- | --- | --- | --- | --- |
| **E1-S** Spoofing through E1 "HTTP attack surface" into Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) | Critical | Hand-off | T-08 Critical (SEC-HAZ-002) |
| **E1-T** Tampering through E1 "HTTP attack surface" into Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) | Critical | Hand-off | T-09 Critical (SEC-HAZ-003), T-10 Critical (SEC-HAZ-004), T-16 Critical (SEC-HAZ-006), T-17 Critical (SEC-HAZ-007), T-19 Critical (SEC-HAZ-008), T-205 High, T-206 High, T-211 High |
| **E1-R** Repudiation through E1 "HTTP attack surface" into Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) | Medium | — | T-11 Medium |
| **E1-I** Information disclosure through E1 "HTTP attack surface" into Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) | High | — | T-207 High, T-208 High, T-12 High, T-13 High, T-18 High |
| **E1-D** Denial of service through E1 "HTTP attack surface" into Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) | Critical | Hand-off | T-14 Critical (SEC-HAZ-005), T-20 Critical (SEC-HAZ-009), T-209 High, T-210 High |
| **E1-E** Elevation of privilege through E1 "HTTP attack surface" into Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) | High | — | T-15 High |
| **E2-S** Spoofing through E2 "Console session" into Web admin console (Flask) and Clinician / caregiver | E2 Console session → Web admin console (Flask) → Clinician / caregiver | Critical | Hand-off | T-08 Critical (SEC-HAZ-002), T-04 High (SEC-HAZ-001) |
| **E2-T** Tampering through E2 "Console session" into Web admin console (Flask) and Clinician / caregiver | E2 Console session → Web admin console (Flask) → Clinician / caregiver | Critical | Hand-off | T-09 Critical (SEC-HAZ-003), T-212 Critical (SEC-HAZ-124), T-213 Critical (SEC-HAZ-125), T-218 Critical (SEC-HAZ-128), T-219 Critical (SEC-HAZ-129), T-10 Critical (SEC-HAZ-004), T-16 Critical (SEC-HAZ-006), T-17 Critical (SEC-HAZ-007), T-19 Critical (SEC-HAZ-008) |
| **E2-R** Repudiation through E2 "Console session" into Web admin console (Flask) and Clinician / caregiver | E2 Console session → Web admin console (Flask) → Clinician / caregiver | Medium | — | T-11 Medium, T-05 Low |
| **E2-I** Information disclosure through E2 "Console session" into Web admin console (Flask) and Clinician / caregiver | E2 Console session → Web admin console (Flask) → Clinician / caregiver | High | — | T-214 High, T-215 High, T-12 High, T-13 High, T-18 High |
| **E2-D** Denial of service through E2 "Console session" into Web admin console (Flask) and Clinician / caregiver | E2 Console session → Web admin console (Flask) → Clinician / caregiver | Critical | Hand-off | T-216 Critical (SEC-HAZ-126), T-217 Critical (SEC-HAZ-127), T-220 Critical (SEC-HAZ-130), T-14 Critical (SEC-HAZ-005), T-20 Critical (SEC-HAZ-009) |
| **E2-E** Elevation of privilege through E2 "Console session" into Web admin console (Flask) and Clinician / caregiver | E2 Console session → Web admin console (Flask) → Clinician / caregiver | High | — | T-15 High |
| **E3-S** Spoofing through E3 "Bedside interaction" into Bedside kiosk (Chromium / matchbox on DSI panel) and Clinician / caregiver | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Clinician / caregiver | Critical | Hand-off | T-68 Critical (SEC-HAZ-043), T-69 Critical (SEC-HAZ-044), T-82 Critical (SEC-HAZ-054), T-367 Critical (SEC-HAZ-058), T-382 Critical (SEC-HAZ-060), T-04 High (SEC-HAZ-001) |
| **E3-T** Tampering through E3 "Bedside interaction" into Bedside kiosk (Chromium / matchbox on DSI panel) and Clinician / caregiver | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Clinician / caregiver | Critical | Hand-off | T-221 Critical (SEC-HAZ-131), T-222 Critical (SEC-HAZ-132), T-227 Critical (SEC-HAZ-135), T-228 Critical (SEC-HAZ-136), T-230 Critical (SEC-HAZ-138), T-70 Critical (SEC-HAZ-045), T-71 Critical (SEC-HAZ-046), T-77 Critical (SEC-HAZ-049), T-78 Critical (SEC-HAZ-050), T-80 Critical (SEC-HAZ-052), T-84 Critical (SEC-HAZ-055) |
| **E3-R** Repudiation through E3 "Bedside interaction" into Bedside kiosk (Chromium / matchbox on DSI panel) and Clinician / caregiver | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Clinician / caregiver | Medium | — | T-72 Medium, T-83 Medium, T-05 Low |
| **E3-I** Information disclosure through E3 "Bedside interaction" into Bedside kiosk (Chromium / matchbox on DSI panel) and Clinician / caregiver | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Clinician / caregiver | High | — | T-223 High, T-224 High, T-73 High, T-74 High |
| **E3-D** Denial of service through E3 "Bedside interaction" into Bedside kiosk (Chromium / matchbox on DSI panel) and Clinician / caregiver | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Clinician / caregiver | Critical | Hand-off | T-225 Critical (SEC-HAZ-133), T-226 Critical (SEC-HAZ-134), T-229 Critical (SEC-HAZ-137), T-231 Critical (SEC-HAZ-139), T-75 Critical (SEC-HAZ-047), T-81 Critical (SEC-HAZ-053), T-85 Critical (SEC-HAZ-056), T-86 Critical (SEC-HAZ-057) |
| **E3-E** Elevation of privilege through E3 "Bedside interaction" into Bedside kiosk (Chromium / matchbox on DSI panel) and Clinician / caregiver | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Clinician / caregiver | Critical | Hand-off | T-76 Critical (SEC-HAZ-048), T-79 Critical (SEC-HAZ-051), T-368 Critical (SEC-HAZ-059) |
| **E4-S** Spoofing through E4 "HL7 v2 query / result (MLLP)" into HL7 MLLP listener and Hospital LIS / EHR interface | E4 HL7 v2 query / result (MLLP) → HL7 MLLP listener → Hospital LIS / EHR interface | Critical | Hand-off | T-21 Critical (SEC-HAZ-010), T-22 Critical (SEC-HAZ-011), T-369 Critical (SEC-HAZ-018), T-06 High |
| **E4-T** Tampering through E4 "HL7 v2 query / result (MLLP)" into HL7 MLLP listener and Hospital LIS / EHR interface | E4 HL7 v2 query / result (MLLP) → HL7 MLLP listener → Hospital LIS / EHR interface | Critical | Hand-off | T-232 Critical (SEC-HAZ-140), T-233 Critical (SEC-HAZ-141), T-238 Critical (SEC-HAZ-144), T-23 Critical (SEC-HAZ-012), T-24 Critical (SEC-HAZ-013), T-30 Critical (SEC-HAZ-015), T-31 Critical (SEC-HAZ-016) |
| **E4-R** Repudiation through E4 "HL7 v2 query / result (MLLP)" into HL7 MLLP listener and Hospital LIS / EHR interface | E4 HL7 v2 query / result (MLLP) → HL7 MLLP listener → Hospital LIS / EHR interface | Medium | — | T-25 Medium, T-07 Medium |
| **E4-I** Information disclosure through E4 "HL7 v2 query / result (MLLP)" into HL7 MLLP listener and Hospital LIS / EHR interface | E4 HL7 v2 query / result (MLLP) → HL7 MLLP listener → Hospital LIS / EHR interface | High | — | T-234 High, T-235 High, T-26 High, T-27 High |
| **E4-D** Denial of service through E4 "HL7 v2 query / result (MLLP)" into HL7 MLLP listener and Hospital LIS / EHR interface | E4 HL7 v2 query / result (MLLP) → HL7 MLLP listener → Hospital LIS / EHR interface | Critical | Hand-off | T-236 Critical (SEC-HAZ-142), T-237 Critical (SEC-HAZ-143), T-239 Critical (SEC-HAZ-145), T-28 Critical (SEC-HAZ-014), T-32 Critical (SEC-HAZ-017) |
| **E4-E** Elevation of privilege through E4 "HL7 v2 query / result (MLLP)" into HL7 MLLP listener and Hospital LIS / EHR interface | E4 HL7 v2 query / result (MLLP) → HL7 MLLP listener → Hospital LIS / EHR interface | High | — | T-29 High, T-370 High |
| **E5-S** Spoofing through E5 "Diagnostic export / config read" into Device config (cgm.conf) and Web admin console (Flask) | E5 Diagnostic export / config read → Device config (cgm.conf) → Web admin console (Flask) | Critical | Hand-off | T-08 Critical (SEC-HAZ-002) |
| **E5-T** Tampering through E5 "Diagnostic export / config read" into Device config (cgm.conf) and Web admin console (Flask) | E5 Diagnostic export / config read → Device config (cgm.conf) → Web admin console (Flask) | Critical | Hand-off | T-09 Critical (SEC-HAZ-003), T-10 Critical (SEC-HAZ-004), T-16 Critical (SEC-HAZ-006), T-17 Critical (SEC-HAZ-007), T-19 Critical (SEC-HAZ-008), T-243 High, T-107 High, T-108 High |
| **E5-R** Repudiation through E5 "Diagnostic export / config read" into Device config (cgm.conf) and Web admin console (Flask) | E5 Diagnostic export / config read → Device config (cgm.conf) → Web admin console (Flask) | Medium | — | T-109 Medium, T-110 Medium, T-11 Medium |
| **E5-I** Information disclosure through E5 "Diagnostic export / config read" into Device config (cgm.conf) and Web admin console (Flask) | E5 Diagnostic export / config read → Device config (cgm.conf) → Web admin console (Flask) | High | — | T-244 High, T-111 High, T-112 High, T-115 High, T-12 High, T-13 High, T-18 High |
| **E5-D** Denial of service through E5 "Diagnostic export / config read" into Device config (cgm.conf) and Web admin console (Flask) | E5 Diagnostic export / config read → Device config (cgm.conf) → Web admin console (Flask) | Critical | Hand-off | T-14 Critical (SEC-HAZ-005), T-20 Critical (SEC-HAZ-009), T-245 High, T-113 High, T-114 High |
| **E5-E** Elevation of privilege through E5 "Diagnostic export / config read" into Device config (cgm.conf) and Web admin console (Flask) | E5 Diagnostic export / config read → Device config (cgm.conf) → Web admin console (Flask) | High | — | T-15 High |
| **E6-S** Spoofing through E6 "Forged-reading injection" into MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) | Critical | Hand-off | T-33 Critical (SEC-HAZ-020) |
| **E6-T** Tampering through E6 "Forged-reading injection" into MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) | High | Hand-off | T-49 High (SEC-HAZ-031), T-259 Critical (SEC-HAZ-152), T-260 Critical (SEC-HAZ-153), T-265 Critical (SEC-HAZ-156), T-266 Critical (SEC-HAZ-157), T-268 Critical (SEC-HAZ-159), T-270 Critical (SEC-HAZ-161), T-34 Critical (SEC-HAZ-021), T-35 Critical (SEC-HAZ-022), T-41 Critical (SEC-HAZ-025), T-42 Critical (SEC-HAZ-026), T-45 Critical (SEC-HAZ-028), T-52 Critical (SEC-HAZ-033) |
| **E6-R** Repudiation through E6 "Forged-reading injection" into MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) | Medium | — | T-36 Medium, T-48 Medium, T-51 Medium |
| **E6-I** Information disclosure through E6 "Forged-reading injection" into MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) | High | — | T-261 High, T-262 High, T-37 High, T-38 High, T-44 High |
| **E6-D** Denial of service through E6 "Forged-reading injection" into MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) | Critical | Hand-off | T-263 Critical (SEC-HAZ-154), T-264 Critical (SEC-HAZ-155), T-267 Critical (SEC-HAZ-158), T-269 Critical (SEC-HAZ-160), T-271 Critical (SEC-HAZ-162), T-39 Critical (SEC-HAZ-023), T-47 Critical (SEC-HAZ-030), T-50 Critical (SEC-HAZ-032), T-53 Critical (SEC-HAZ-034) |
| **E6-E** Elevation of privilege through E6 "Forged-reading injection" into MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) | Critical | Hand-off | T-40 Critical (SEC-HAZ-024), T-43 Critical (SEC-HAZ-027), T-46 Critical (SEC-HAZ-029) |
| **E7-S** Spoofing through E7 "Rogue HL7 query" into HL7 MLLP listener | E7 Rogue HL7 query → HL7 MLLP listener | Critical | Hand-off | T-21 Critical (SEC-HAZ-010), T-22 Critical (SEC-HAZ-011), T-371 Critical (SEC-HAZ-019) |
| **E7-T** Tampering through E7 "Rogue HL7 query" into HL7 MLLP listener | E7 Rogue HL7 query → HL7 MLLP listener | Critical | Hand-off | T-23 Critical (SEC-HAZ-012), T-24 Critical (SEC-HAZ-013), T-30 Critical (SEC-HAZ-015), T-31 Critical (SEC-HAZ-016), T-288 High, T-289 High |
| **E7-R** Repudiation through E7 "Rogue HL7 query" into HL7 MLLP listener | E7 Rogue HL7 query → HL7 MLLP listener | Medium | — | T-25 Medium |
| **E7-I** Information disclosure through E7 "Rogue HL7 query" into HL7 MLLP listener | E7 Rogue HL7 query → HL7 MLLP listener | High | — | T-290 High, T-291 High, T-26 High, T-27 High |
| **E7-D** Denial of service through E7 "Rogue HL7 query" into HL7 MLLP listener | E7 Rogue HL7 query → HL7 MLLP listener | Critical | Hand-off | T-28 Critical (SEC-HAZ-014), T-32 Critical (SEC-HAZ-017), T-292 High, T-293 High |
| **E7-E** Elevation of privilege through E7 "Rogue HL7 query" into HL7 MLLP listener | E7 Rogue HL7 query → HL7 MLLP listener | High | — | T-29 High, T-372 High |
| **E8-S** Spoofing through E8 "SSH foothold" into Host shell (biomed via SSH) | E8 SSH foothold → Host shell (biomed via SSH) | High | — | T-87 High |
| **E8-T** Tampering through E8 "SSH foothold" into Host shell (biomed via SSH) | E8 SSH foothold → Host shell (biomed via SSH) | High | — | T-294 High, T-298 High, T-88 High, T-89 High, T-95 High, T-96 High |
| **E8-R** Repudiation through E8 "SSH foothold" into Host shell (biomed via SSH) | E8 SSH foothold → Host shell (biomed via SSH) | Medium | — | T-90 Medium |
| **E8-I** Information disclosure through E8 "SSH foothold" into Host shell (biomed via SSH) | E8 SSH foothold → Host shell (biomed via SSH) | High | — | T-295 High, T-91 High, T-92 High, T-97 High |
| **E8-D** Denial of service through E8 "SSH foothold" into Host shell (biomed via SSH) | E8 SSH foothold → Host shell (biomed via SSH) | High | — | T-296 High, T-297 High, T-93 High |
| **E8-E** Elevation of privilege through E8 "SSH foothold" into Host shell (biomed via SSH) | E8 SSH foothold → Host shell (biomed via SSH) | High | — | T-94 High, T-373 High |
| **E9-S** Spoofing through E9 "Privilege escalation" into Root filesystem / sudoers (/etc/sudoers.d, /root) and Host shell (biomed via SSH) | E9 Privilege escalation → Root filesystem / sudoers (/etc/sudoers.d, /root) → Host shell (biomed via SSH) | High | — | T-87 High |
| **E9-T** Tampering through E9 "Privilege escalation" into Root filesystem / sudoers (/etc/sudoers.d, /root) and Host shell (biomed via SSH) | E9 Privilege escalation → Root filesystem / sudoers (/etc/sudoers.d, /root) → Host shell (biomed via SSH) | High | — | T-299 High, T-302 High, T-128 High, T-129 High, T-88 High, T-89 High, T-95 High, T-96 High |
| **E9-R** Repudiation through E9 "Privilege escalation" into Root filesystem / sudoers (/etc/sudoers.d, /root) and Host shell (biomed via SSH) | E9 Privilege escalation → Root filesystem / sudoers (/etc/sudoers.d, /root) → Host shell (biomed via SSH) | Medium | — | T-130 Medium, T-90 Medium |
| **E9-I** Information disclosure through E9 "Privilege escalation" into Root filesystem / sudoers (/etc/sudoers.d, /root) and Host shell (biomed via SSH) | E9 Privilege escalation → Root filesystem / sudoers (/etc/sudoers.d, /root) → Host shell (biomed via SSH) | High | — | T-300 High, T-131 High, T-132 High, T-135 High, T-91 High, T-92 High, T-97 High |
| **E9-D** Denial of service through E9 "Privilege escalation" into Root filesystem / sudoers (/etc/sudoers.d, /root) and Host shell (biomed via SSH) | E9 Privilege escalation → Root filesystem / sudoers (/etc/sudoers.d, /root) → Host shell (biomed via SSH) | High | — | T-301 High, T-133 High, T-134 High, T-93 High |
| **E9-E** Elevation of privilege through E9 "Privilege escalation" into Root filesystem / sudoers (/etc/sudoers.d, /root) and Host shell (biomed via SSH) | E9 Privilege escalation → Root filesystem / sudoers (/etc/sudoers.d, /root) → Host shell (biomed via SSH) | High | — | T-94 High |
| **E10-S** Spoofing through E10 "USB port access" into USB host ports (udev auto-mount) | E10 USB port access → USB host ports (udev auto-mount) | Critical | Hand-off | T-149 Critical (SEC-HAZ-072), T-150 Critical (SEC-HAZ-073), T-164 Critical (SEC-HAZ-084), T-374 Critical (SEC-HAZ-086) |
| **E10-T** Tampering through E10 "USB port access" into USB host ports (udev auto-mount) | E10 USB port access → USB host ports (udev auto-mount) | Critical | Hand-off | T-151 Critical (SEC-HAZ-074), T-152 Critical (SEC-HAZ-075), T-160 Critical (SEC-HAZ-080), T-161 Critical (SEC-HAZ-081), T-162 Critical (SEC-HAZ-082), T-303 High, T-304 High, T-310 High |
| **E10-R** Repudiation through E10 "USB port access" into USB host ports (udev auto-mount) | E10 USB port access → USB host ports (udev auto-mount) | Medium | — | T-153 Medium, T-165 Medium |
| **E10-I** Information disclosure through E10 "USB port access" into USB host ports (udev auto-mount) | E10 USB port access → USB host ports (udev auto-mount) | High | — | T-305 High, T-306 High, T-307 High, T-154 High, T-155 High |
| **E10-D** Denial of service through E10 "USB port access" into USB host ports (udev auto-mount) | E10 USB port access → USB host ports (udev auto-mount) | Critical | Hand-off | T-156 Critical (SEC-HAZ-076), T-163 Critical (SEC-HAZ-083), T-166 Critical (SEC-HAZ-085), T-308 High, T-309 High |
| **E10-E** Elevation of privilege through E10 "USB port access" into USB host ports (udev auto-mount) | E10 USB port access → USB host ports (udev auto-mount) | Critical | Hand-off | T-157 Critical (SEC-HAZ-077), T-158 Critical (SEC-HAZ-078), T-159 Critical (SEC-HAZ-079), T-375 Critical (SEC-HAZ-087), T-376 Critical (SEC-HAZ-088) |
| **E11-S** Spoofing through E11 "Bluetooth pairing / GATT access" into Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) | Critical | Hand-off | T-167 Critical (SEC-HAZ-089), T-168 Critical (SEC-HAZ-090), T-185 Critical (SEC-HAZ-103), T-377 Critical (SEC-HAZ-104), T-385 Critical (SEC-HAZ-107) |
| **E11-T** Tampering through E11 "Bluetooth pairing / GATT access" into Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) | Critical | Hand-off | T-169 Critical (SEC-HAZ-091), T-170 Critical (SEC-HAZ-092), T-178 Critical (SEC-HAZ-097), T-179 Critical (SEC-HAZ-098), T-181 Critical (SEC-HAZ-099), T-183 Critical (SEC-HAZ-101), T-311 High, T-312 High, T-317 High, T-318 High |
| **E11-R** Repudiation through E11 "Bluetooth pairing / GATT access" into Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) | Medium | — | T-171 Medium, T-186 Medium |
| **E11-I** Information disclosure through E11 "Bluetooth pairing / GATT access" into Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) | High | — | T-313 High, T-314 High, T-172 High, T-173 High, T-180 High |
| **E11-D** Denial of service through E11 "Bluetooth pairing / GATT access" into Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) | Critical | Hand-off | T-174 Critical (SEC-HAZ-093), T-182 Critical (SEC-HAZ-100), T-184 Critical (SEC-HAZ-102), T-315 High, T-316 High |
| **E11-E** Elevation of privilege through E11 "Bluetooth pairing / GATT access" into Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) | Critical | Hand-off | T-175 Critical (SEC-HAZ-094), T-176 Critical (SEC-HAZ-095), T-177 Critical (SEC-HAZ-096), T-378 Critical (SEC-HAZ-105), T-379 Critical (SEC-HAZ-106) |
| **E12-S** Spoofing through E12 "Unattended panel use" into Touchscreen HMI (DSI panel + libinput) | E12 Unattended panel use → Touchscreen HMI (DSI panel + libinput) | Critical | Hand-off | T-187 Critical (SEC-HAZ-108), T-188 Critical (SEC-HAZ-109), T-200 Critical (SEC-HAZ-118), T-380 Critical (SEC-HAZ-122) |
| **E12-T** Tampering through E12 "Unattended panel use" into Touchscreen HMI (DSI panel + libinput) | E12 Unattended panel use → Touchscreen HMI (DSI panel + libinput) | Critical | Hand-off | T-189 Critical (SEC-HAZ-110), T-190 Critical (SEC-HAZ-111), T-196 Critical (SEC-HAZ-114), T-197 Critical (SEC-HAZ-115), T-198 Critical (SEC-HAZ-116), T-202 Critical (SEC-HAZ-119), T-319 High, T-320 High |
| **E12-R** Repudiation through E12 "Unattended panel use" into Touchscreen HMI (DSI panel + libinput) | E12 Unattended panel use → Touchscreen HMI (DSI panel + libinput) | Medium | — | T-191 Medium, T-201 Medium |
| **E12-I** Information disclosure through E12 "Unattended panel use" into Touchscreen HMI (DSI panel + libinput) | E12 Unattended panel use → Touchscreen HMI (DSI panel + libinput) | High | — | T-321 High, T-322 High, T-323 High, T-192 High, T-193 High |
| **E12-D** Denial of service through E12 "Unattended panel use" into Touchscreen HMI (DSI panel + libinput) | E12 Unattended panel use → Touchscreen HMI (DSI panel + libinput) | Critical | Hand-off | T-194 Critical (SEC-HAZ-112), T-199 Critical (SEC-HAZ-117), T-203 Critical (SEC-HAZ-120), T-204 Critical (SEC-HAZ-121), T-324 High, T-325 High |
| **E12-E** Elevation of privilege through E12 "Unattended panel use" into Touchscreen HMI (DSI panel + libinput) | E12 Unattended panel use → Touchscreen HMI (DSI panel + libinput) | Critical | Hand-off | T-195 Critical (SEC-HAZ-113), T-381 Critical (SEC-HAZ-123) |
| **E13-S** Spoofing through E13 "Paired HID input" into Bedside kiosk (Chromium / matchbox on DSI panel) | E13 Paired HID input → Bedside kiosk (Chromium / matchbox on DSI panel) | Critical | Hand-off | T-68 Critical (SEC-HAZ-043), T-69 Critical (SEC-HAZ-044), T-82 Critical (SEC-HAZ-054), T-382 Critical (SEC-HAZ-060), T-383 Critical (SEC-HAZ-061) |
| **E13-T** Tampering through E13 "Paired HID input" into Bedside kiosk (Chromium / matchbox on DSI panel) | E13 Paired HID input → Bedside kiosk (Chromium / matchbox on DSI panel) | Critical | Hand-off | T-344 Critical (SEC-HAZ-190), T-347 Critical (SEC-HAZ-192), T-348 Critical (SEC-HAZ-193), T-349 Critical (SEC-HAZ-194), T-70 Critical (SEC-HAZ-045), T-71 Critical (SEC-HAZ-046), T-77 Critical (SEC-HAZ-049), T-78 Critical (SEC-HAZ-050), T-80 Critical (SEC-HAZ-052), T-84 Critical (SEC-HAZ-055) |
| **E13-R** Repudiation through E13 "Paired HID input" into Bedside kiosk (Chromium / matchbox on DSI panel) | E13 Paired HID input → Bedside kiosk (Chromium / matchbox on DSI panel) | Medium | — | T-72 Medium, T-83 Medium |
| **E13-I** Information disclosure through E13 "Paired HID input" into Bedside kiosk (Chromium / matchbox on DSI panel) | E13 Paired HID input → Bedside kiosk (Chromium / matchbox on DSI panel) | High | — | T-345 High, T-73 High, T-74 High |
| **E13-D** Denial of service through E13 "Paired HID input" into Bedside kiosk (Chromium / matchbox on DSI panel) | E13 Paired HID input → Bedside kiosk (Chromium / matchbox on DSI panel) | Critical | Hand-off | T-346 Critical (SEC-HAZ-191), T-350 Critical (SEC-HAZ-195), T-351 Critical (SEC-HAZ-196), T-75 Critical (SEC-HAZ-047), T-81 Critical (SEC-HAZ-053), T-85 Critical (SEC-HAZ-056), T-86 Critical (SEC-HAZ-057) |
| **E13-E** Elevation of privilege through E13 "Paired HID input" into Bedside kiosk (Chromium / matchbox on DSI panel) | E13 Paired HID input → Bedside kiosk (Chromium / matchbox on DSI panel) | Critical | Hand-off | T-76 Critical (SEC-HAZ-048), T-79 Critical (SEC-HAZ-051), T-384 Critical (SEC-HAZ-062) |
| **E14-S** Spoofing through E14 "Removable-media config copy" into Device config (cgm.conf) and USB host ports (udev auto-mount) | E14 Removable-media config copy → Device config (cgm.conf) → USB host ports (udev auto-mount) | Critical | Hand-off | T-149 Critical (SEC-HAZ-072), T-150 Critical (SEC-HAZ-073), T-164 Critical (SEC-HAZ-084) |
| **E14-T** Tampering through E14 "Removable-media config copy" into Device config (cgm.conf) and USB host ports (udev auto-mount) | E14 Removable-media config copy → Device config (cgm.conf) → USB host ports (udev auto-mount) | Critical | Hand-off | T-151 Critical (SEC-HAZ-074), T-152 Critical (SEC-HAZ-075), T-160 Critical (SEC-HAZ-080), T-161 Critical (SEC-HAZ-081), T-162 Critical (SEC-HAZ-082), T-352 High, T-107 High, T-108 High |
| **E14-R** Repudiation through E14 "Removable-media config copy" into Device config (cgm.conf) and USB host ports (udev auto-mount) | E14 Removable-media config copy → Device config (cgm.conf) → USB host ports (udev auto-mount) | Medium | — | T-109 Medium, T-110 Medium, T-153 Medium, T-165 Medium |
| **E14-I** Information disclosure through E14 "Removable-media config copy" into Device config (cgm.conf) and USB host ports (udev auto-mount) | E14 Removable-media config copy → Device config (cgm.conf) → USB host ports (udev auto-mount) | High | — | T-353 High, T-354 High, T-111 High, T-112 High, T-115 High, T-154 High, T-155 High |
| **E14-D** Denial of service through E14 "Removable-media config copy" into Device config (cgm.conf) and USB host ports (udev auto-mount) | E14 Removable-media config copy → Device config (cgm.conf) → USB host ports (udev auto-mount) | Critical | Hand-off | T-156 Critical (SEC-HAZ-076), T-163 Critical (SEC-HAZ-083), T-166 Critical (SEC-HAZ-085), T-355 High, T-113 High, T-114 High |
| **E14-E** Elevation of privilege through E14 "Removable-media config copy" into Device config (cgm.conf) and USB host ports (udev auto-mount) | E14 Removable-media config copy → Device config (cgm.conf) → USB host ports (udev auto-mount) | Critical | Hand-off | T-157 Critical (SEC-HAZ-077), T-158 Critical (SEC-HAZ-078), T-159 Critical (SEC-HAZ-079) |
| **E15-T** Tampering through E15 "Auto-mount + udev rule execution" into Root filesystem / sudoers (/etc/sudoers.d, /root) | E15 Auto-mount + udev rule execution → Root filesystem / sudoers (/etc/sudoers.d, /root) | High | — | T-356 High, T-357 High, T-363 High, T-128 High, T-129 High |
| **E15-R** Repudiation through E15 "Auto-mount + udev rule execution" into Root filesystem / sudoers (/etc/sudoers.d, /root) | E15 Auto-mount + udev rule execution → Root filesystem / sudoers (/etc/sudoers.d, /root) | Medium | — | T-130 Medium |
| **E15-I** Information disclosure through E15 "Auto-mount + udev rule execution" into Root filesystem / sudoers (/etc/sudoers.d, /root) | E15 Auto-mount + udev rule execution → Root filesystem / sudoers (/etc/sudoers.d, /root) | High | — | T-358 High, T-359 High, T-360 High, T-131 High, T-132 High, T-135 High |
| **E15-D** Denial of service through E15 "Auto-mount + udev rule execution" into Root filesystem / sudoers (/etc/sudoers.d, /root) | E15 Auto-mount + udev rule execution → Root filesystem / sudoers (/etc/sudoers.d, /root) | High | — | T-361 High, T-362 High, T-133 High, T-134 High |

### 4.2 Along attack chains

| Scenario | Path | Security risk | Safety | Threats |
| --- | --- | --- | --- | --- |
| **C1-S** Spoofing of BLE advertiser (runs as root) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) | High (M×H: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (1 step further), so one level below that foothold) | Hand-off | T-54 Critical (SEC-HAZ-035), T-55 Critical (SEC-HAZ-036) |
| **C1-T** Tampering of BLE advertiser (runs as root) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) | High (M×H: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (1 step further), so one level below that foothold) | Hand-off | T-56 Critical (SEC-HAZ-037), T-57 Critical (SEC-HAZ-038), T-65 Critical (SEC-HAZ-040), T-66 Critical (SEC-HAZ-041), T-364 Low |
| **C1-R** Repudiation of BLE advertiser (runs as root) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) | Low (M×L: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (1 step further), so one level below that foothold) | — | T-58 Medium |
| **C1-I** Information disclosure of BLE advertiser (runs as root) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) | Medium (M×M: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (1 step further), so one level below that foothold) | — | T-59 High, T-60 High, T-365 Low |
| **C1-D** Denial of service of BLE advertiser (runs as root) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) | High (M×H: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (1 step further), so one level below that foothold) | Hand-off | T-61 Critical (SEC-HAZ-039), T-67 Critical (SEC-HAZ-042), T-366 Low |
| **C1-E** Elevation of privilege of BLE advertiser (runs as root) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) | Medium (M×M: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (1 step further), so one level below that foothold) | — | T-62 High, T-63 High, T-64 High |
| **C2-T** Tampering of Glucose telemetry (MQTT glucose/#, retained) after a foothold at MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) → Glucose telemetry (MQTT glucose/#, retained) | High (M×H: needs a foothold at MQTT broker (mosquitto) first (1 step further), so one level below that foothold) | Hand-off | T-116 Medium (SEC-HAZ-063), T-123 Medium (SEC-HAZ-066), T-125 Medium (SEC-HAZ-068), T-256 Low |
| **C2-R** Repudiation of Glucose telemetry (MQTT glucose/#, retained) after a foothold at MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) → Glucose telemetry (MQTT glucose/#, retained) | Low (M×L: needs a foothold at MQTT broker (mosquitto) first (1 step further), so one level below that foothold) | — | T-117 Low, T-118 Low, T-127 Low |
| **C2-I** Information disclosure of Glucose telemetry (MQTT glucose/#, retained) after a foothold at MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) → Glucose telemetry (MQTT glucose/#, retained) | Medium (M×M: needs a foothold at MQTT broker (mosquitto) first (1 step further), so one level below that foothold) | — | T-119 Low, T-122 Low, T-257 Low |
| **C2-D** Denial of service of Glucose telemetry (MQTT glucose/#, retained) after a foothold at MQTT broker (mosquitto) | E6 Forged-reading injection → MQTT broker (mosquitto) → Glucose telemetry (MQTT glucose/#, retained) | High (M×H: needs a foothold at MQTT broker (mosquitto) first (1 step further), so one level below that foothold) | Hand-off | T-120 Medium (SEC-HAZ-064), T-121 Medium (SEC-HAZ-065), T-124 Medium (SEC-HAZ-067), T-126 Medium (SEC-HAZ-069), T-258 Low |
| **C3-T** Tampering of Bedside display feed after a foothold at Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) → MQTT broker (mosquitto) → Bedside display feed | High (M×H: needs a foothold at Web admin console (Flask) first (2 steps further), so one level below that foothold) | Hand-off | T-272 Medium (SEC-HAZ-163), T-275 Medium (SEC-HAZ-165), T-277 Medium (SEC-HAZ-167), T-246 Low |
| **C3-I** Information disclosure of Bedside display feed after a foothold at Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) → MQTT broker (mosquitto) → Bedside display feed | Medium (M×M: needs a foothold at Web admin console (Flask) first (2 steps further), so one level below that foothold) | — | T-247 Low, T-273 Low |
| **C3-D** Denial of service of Bedside display feed after a foothold at Web admin console (Flask) | E1 HTTP attack surface → Web admin console (Flask) → MQTT broker (mosquitto) → Bedside display feed | High (M×H: needs a foothold at Web admin console (Flask) first (2 steps further), so one level below that foothold) | Hand-off | T-274 Medium (SEC-HAZ-164), T-276 Medium (SEC-HAZ-166), T-278 Medium (SEC-HAZ-168), T-248 Low |
| **C4-T** Tampering of BLE advertisement (RF) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) → BLE advertisement (RF) | High (M×H: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (2 steps further), so one level below that foothold) | Hand-off | T-279 Critical (SEC-HAZ-169), T-280 Critical (SEC-HAZ-170), T-285 Critical (SEC-HAZ-173), T-286 Critical (SEC-HAZ-174), T-364 Low |
| **C4-I** Information disclosure of BLE advertisement (RF) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) → BLE advertisement (RF) | Medium (M×M: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (2 steps further), so one level below that foothold) | — | T-281 High, T-282 High, T-365 Low |
| **C4-D** Denial of service of BLE advertisement (RF) after a foothold at Bluetooth stack (BlueZ / bluetoothd, root) | E11 Bluetooth pairing / GATT access → Bluetooth stack (BlueZ / bluetoothd, root) → BLE advertiser (runs as root) → BLE advertisement (RF) | High (M×H: needs a foothold at Bluetooth stack (BlueZ / bluetoothd, root) first (2 steps further), so one level below that foothold) | Hand-off | T-283 Critical (SEC-HAZ-171), T-284 Critical (SEC-HAZ-172), T-287 Critical (SEC-HAZ-175), T-366 Low |
| **C5-T** Tampering of Touch input / rendered display after a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Touchscreen HMI (DSI panel + libinput) → Touch input / rendered display | High (M×H: needs a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) first (2 steps further), so one level below that foothold) | Hand-off | T-326 Medium (SEC-HAZ-176), T-329 Medium (SEC-HAZ-178), T-331 Medium (SEC-HAZ-180) |
| **C5-I** Information disclosure of Touch input / rendered display after a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Touchscreen HMI (DSI panel + libinput) → Touch input / rendered display | Medium (M×M: needs a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) first (2 steps further), so one level below that foothold) | — | T-327 Low |
| **C5-D** Denial of service of Touch input / rendered display after a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Touchscreen HMI (DSI panel + libinput) → Touch input / rendered display | High (M×H: needs a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) first (2 steps further), so one level below that foothold) | Hand-off | T-328 Medium (SEC-HAZ-177), T-330 Medium (SEC-HAZ-179), T-332 Medium (SEC-HAZ-181) |
| **C6-T** Tampering of Bedside annunciation after a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Touchscreen HMI (DSI panel + libinput) → Bedside annunciation | High (M×H: needs a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) first (2 steps further), so one level below that foothold) | Hand-off | T-333 Critical (SEC-HAZ-182), T-334 Critical (SEC-HAZ-183), T-340 Critical (SEC-HAZ-186), T-342 Critical (SEC-HAZ-188), T-326 Medium (SEC-HAZ-176), T-329 Medium (SEC-HAZ-178), T-331 Medium (SEC-HAZ-180) |
| **C6-I** Information disclosure of Bedside annunciation after a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Touchscreen HMI (DSI panel + libinput) → Bedside annunciation | Medium (M×M: needs a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) first (2 steps further), so one level below that foothold) | — | T-335 High, T-336 High, T-337 High, T-327 Low |
| **C6-D** Denial of service of Bedside annunciation after a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) | E3 Bedside interaction → Bedside kiosk (Chromium / matchbox on DSI panel) → Touchscreen HMI (DSI panel + libinput) → Bedside annunciation | High (M×H: needs a foothold at Bedside kiosk (Chromium / matchbox on DSI panel) first (2 steps further), so one level below that foothold) | Hand-off | T-338 Critical (SEC-HAZ-184), T-339 Critical (SEC-HAZ-185), T-341 Critical (SEC-HAZ-187), T-343 Critical (SEC-HAZ-189), T-328 Medium (SEC-HAZ-177), T-330 Medium (SEC-HAZ-179), T-332 Medium (SEC-HAZ-181) |

### 4.3 Analysed, but on no attack path

These elements were swept with STRIDE like the rest, but no entry point or chain reaches them on the diagram. Their threats stay in the register (section 4.4). If one of them is reachable in practice, draw the flow.

- **Unauthenticated network client** (Entity): T-01 High, T-02 Medium, T-03 Medium
- **Visitor at the bedside** (Entity): T-146 High, T-147 Medium, T-148 Medium
- **CGM sensor + BLE gateway** (Entity): T-136 Medium, T-137 Low
- **Legitimate glucose publish** (Data flow): T-249 Medium, T-252 Medium, T-254 Medium, T-251 Medium, T-253 Medium, T-255 Medium, T-250 Low
- **Hypo / hyper alarm path** (Asset): T-142 Medium, T-141 Low
- **User store (cgm.db, SQLite)** (Data store): T-98 Low, T-99 Low, T-102 Low, T-103 Low, T-106 Low, T-104 Low, T-105 Low, T-100 Low, T-101 Low
- **Patient glucose data / PHI** (Asset): T-140 Low, T-138 Low, T-139 Low
- **Login query** (Data flow): T-240 Low, T-241 Low, T-242 Low
- **Device & broker credentials** (Asset): T-143 Low, T-144 Low, T-145 Low

### 4.4 Threat register by element

Every threat the STRIDE-per-element sweep raised, with its rating, mitigations and decision. The scenarios above point here by threat ID.

#### Web admin console (Flask) (Process)

_Login, /admin maintenance token, /admin/export diagnostic download, and /kiosk/unlock. TCP 8080. Surfaces 1-4 and 8._

##### T-09 · [T] Untrusted input reaches Web admin console (Flask) without strict validation — **CRITICAL** · in E1-T, E2-T, E5-T

Exploitability **H** × security impact **H** (security risk taken from CVSS v4.0) · Safety hand-off: **Yes** (SEC-HAZ-003)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

**CVSS v4.0:** 9.2 (Critical) — `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` — SQL injection in the login gives an unauthenticated admin session and, via the export traversal, read of on-device secrets. Network, no auth, no interaction. Scored in the CVSS v4.0 calculator as a teaching illustration.

Input crossing into Web admin console (Flask) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-003 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

**Risk treatment:** Mitigated by design — residual **LOW** — Control: Parameterised queries and allow-list validation on every console input — Rationale: The lab fix for the login and diagnostic injection flaws. — **no verification evidence referenced**

##### T-08 · [S] Clients cannot verify they are talking to the real Web admin console (Flask) — **CRITICAL** · in E1-S, E2-S, E5-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-002)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Web admin console (Flask). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-002 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-10 · [T] Integrity of the code and configuration of Web admin console (Flask) — **CRITICAL** · in E1-T, E2-T, E5-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-004)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Web admin console (Flask) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-004 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-16 · [T] Updates to Web admin console (Flask) are installed without cryptographic authentication — **CRITICAL** · in E1-T, E2-T, E5-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-006)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Whatever is presented to Web admin console (Flask) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-006 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-17 · [T] Third-party software in Web admin console (Flask) is not traced to an SBOM — **CRITICAL** · in E1-T, E2-T, E5-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-007)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Web admin console (Flask) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-007 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-19 · [T] Clinical data at Web admin console (Flask) can be altered or substituted — **CRITICAL** · in E1-T, E2-T, E5-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-008)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Web admin console (Flask), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-008 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-14 · [D] Web admin console (Flask) has no protection against resource exhaustion — **CRITICAL** · in E1-D, E2-D, E5-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-005)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Web admin console (Flask) has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-005 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-20 · [D] Clinical data from Web admin console (Flask) may be unavailable when a decision has to be made — **CRITICAL** · in E1-D, E2-D, E5-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-009)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Web admin console (Flask) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-009 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-12 · [I] Weak authorisation over sensitive data in Web admin console (Flask) — **HIGH** · in E1-I, E2-I, E5-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Web admin console (Flask) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization · Multi-patient_

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-13 · [I] Leakage through errors, responses and telemetry from Web admin console (Flask) — **HIGH** · in E1-I, E2-I, E5-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Web admin console (Flask) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-18 · [I] A secret held by Web admin console (Flask) is the same on every device — **HIGH** · in E1-I, E2-I, E5-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The credential or key Web admin console (Flask) relies on is hardcoded, left at its default, or shared across the product line. Extracting it once - from one device, a firmware image or a manual - yields access to every device that carries it.

_Confidentiality · Cryptography · Lifecycle: Manufacturing, Deployment · Multi-patient_

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Provision a unique credential or key pair per device at manufacture; never derive keys from serial numbers or other discoverable identifiers.
- Remove hardcoded and default passwords; force a change at commissioning where a password has to exist.
- Use public-key schemes so that nothing extracted from one device authenticates as another.

##### T-15 · [E] Coarse authorisation in Web admin console (Flask) — **HIGH** · in E1-E, E2-E, E5-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

A single ownership check does not cover the whole surface: administrative endpoints, bulk or search operations, indirect references, and newly added routes tend to be missed, letting an ordinary user reach data or functions meant for someone else.

_Authorization · Authorization · Multi-patient_

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Centralise authorisation in one enforced layer rather than repeating ad-hoc checks per handler.
- Deny by default so a new route is unreachable until it is explicitly authorised.
- Test horizontal (another user's object) and vertical (an admin function) escalation explicitly.

##### T-11 · [R] Web admin console (Flask) keeps no security audit trail — **MEDIUM** · in E1-R, E2-R, E5-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; needs the account of Clinician / caregiver; via a service / maintenance interface; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Web admin console (Flask) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E1, E2, E5

**Controls already in place:** SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005).

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### MQTT broker (mosquitto) (Process)

_Telemetry backbone. glucose/# carries readings + alarm state; cgm/service/# holds a retained capture flag. TCP 1883. Surface 6._

##### T-49 · [T] Alarm conditions or thresholds at MQTT broker (mosquitto) can be tampered with — **HIGH** · in E6-T

Exploitability **H** × security impact **H** (security risk taken from CVSS v4.0) · Safety hand-off: **Yes** (SEC-HAZ-031)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

**CVSS v4.0:** 8.7 (High) — `CVSS:4.0/AV:A/AC:L/AT:N/PR:L/UI:N/VC:N/VI:H/VA:N/SC:N/SI:H/SA:H` — With a leaked broker credential, forging a retained 'in range' reading on glucose/# suppresses a genuine hypoglycaemia alarm (integrity + safety impact). Adjacent network, low privilege. Illustrative CVSS v4.0 score.

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through MQTT broker (mosquitto). An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-031 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

**Risk treatment:** Mitigated by design — residual **MEDIUM** — Control: Broker ACLs and a TLS client certificate per sensor, so only the paired sensor can publish to glucose/# — Rationale: The lab fix. A forged reading now needs the sensor's private key rather than a shared password. — Evidence: Lab retest: forged publish to glucose/# rejected

##### T-33 · [S] Clients cannot verify they are talking to the real MQTT broker (mosquitto) — **CRITICAL** · in E6-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-020)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as MQTT broker (mosquitto). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-020 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-34 · [T] Untrusted input reaches MQTT broker (mosquitto) without strict validation — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-021)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

Input crossing into MQTT broker (mosquitto) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-021 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-35 · [T] Integrity of the code and configuration of MQTT broker (mosquitto) — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-022)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that MQTT broker (mosquitto) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-022 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-41 · [T] Updates to MQTT broker (mosquitto) are installed without cryptographic authentication — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-025)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

Whatever is presented to MQTT broker (mosquitto) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-025 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-42 · [T] Third-party software in MQTT broker (mosquitto) is not traced to an SBOM — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-026)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

MQTT broker (mosquitto) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-026 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-45 · [T] Therapy parameters handled by MQTT broker (mosquitto) can be altered without detection — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-028)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through MQTT broker (mosquitto) can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-028 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

##### T-52 · [T] Clinical data at MQTT broker (mosquitto) can be altered or substituted — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-033)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through MQTT broker (mosquitto), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-033 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-39 · [D] MQTT broker (mosquitto) has no protection against resource exhaustion — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-023)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads MQTT broker (mosquitto) has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-023 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-47 · [D] Loss of MQTT broker (mosquitto) removes control of therapy — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-030)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops MQTT broker (mosquitto) responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-030 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

##### T-50 · [D] Alarm delivery through MQTT broker (mosquitto) can be blocked, delayed or flooded — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-032)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts MQTT broker (mosquitto), so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-032 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-53 · [D] Clinical data from MQTT broker (mosquitto) may be unavailable when a decision has to be made — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-034)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes MQTT broker (mosquitto) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-034 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-40 · [E] Coarse authorisation in MQTT broker (mosquitto) — **CRITICAL** · in E6-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-024)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

A single ownership check does not cover the whole surface: administrative endpoints, bulk or search operations, indirect references, and newly added routes tend to be missed, letting an ordinary user reach data or functions meant for someone else.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-024 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Centralise authorisation in one enforced layer rather than repeating ad-hoc checks per handler.
- Deny by default so a new route is unreachable until it is explicitly authorised.
- Test horizontal (another user's object) and vertical (an admin function) escalation explicitly.

##### T-43 · [E] MQTT broker (mosquitto) runs software that no longer receives security fixes — **CRITICAL** · in E6-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-027)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

Vulnerabilities in the software behind MQTT broker (mosquitto) will keep being published and will never be patched upstream. Each one is a ready-made way into the device for anyone who reads the advisory.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain, Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-027 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Plan the replacement or in-house maintenance of the component before its support ends, not after.
- Keep the design modular enough that a third-party component can be swapped.
- Until then, reduce what can reach it, and tell users what they need to know to manage the risk.

##### T-46 · [E] Therapy control functions in MQTT broker (mosquitto) are reachable without a clinical authorisation decision — **CRITICAL** · in E6-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-029)

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

A caller who is authenticated for some other purpose — a service account, a read-only integration, a patient-facing feature — can invoke the functions that change therapy, because authorisation does not separate clinical control from everything else.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-029 · Controls or actuates therapy / diagnosis**  
> **Harm:** Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving.  
> **Hazardous situation (as modelled):** A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Separate therapy-control operations behind their own authorisation, deny by default, and require a clinical role.
- Require step-up authentication or a second person for high-consequence changes.
- Log every therapy-control call with the authenticated identity and the resulting parameter change.

##### T-37 · [I] Weak authorisation over sensitive data in MQTT broker (mosquitto) — **HIGH** · in E6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

MQTT broker (mosquitto) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization · Multi-patient_

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-38 · [I] Leakage through errors, responses and telemetry from MQTT broker (mosquitto) — **HIGH** · in E6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about MQTT broker (mosquitto) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-44 · [I] A secret held by MQTT broker (mosquitto) is the same on every device — **HIGH** · in E6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The credential or key MQTT broker (mosquitto) relies on is hardcoded, left at its default, or shared across the product line. Extracting it once - from one device, a firmware image or a manual - yields access to every device that carries it.

_Confidentiality · Cryptography · Lifecycle: Manufacturing, Deployment · Multi-patient_

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Provision a unique credential or key pair per device at manufacture; never derive keys from serial numbers or other discoverable identifiers.
- Remove hardcoded and default passwords; force a change at commissioning where a password has to exist.
- Use public-key schemes so that nothing extracted from one device authenticates as another.

##### T-36 · [R] MQTT broker (mosquitto) keeps no security audit trail — **MEDIUM** · in E6-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through MQTT broker (mosquitto) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

##### T-48 · [R] Therapy changes at MQTT broker (mosquitto) cannot be reconstructed afterwards — **MEDIUM** · in E6-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no tamper-evident record tying each therapy change to an identity, a time and a patient. After an adverse event nobody can establish what the device was told to do, by whom, or whether the instruction was legitimate.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the controls or actuates therapy / diagnosis function.

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Keep an append-only therapy audit trail: identity, timestamp, previous and new value, patient context and outcome.
- Retain it for the period your vigilance and post-market surveillance obligations require.
- Make sure the device keeps this record locally even when disconnected.

##### T-51 · [R] Alarm history at MQTT broker (mosquitto) is not reliable evidence — **MEDIUM** · in E6-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at MQTT broker (mosquitto).

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

Path: Reached through E6

**Controls already in place:** allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

#### HL7 MLLP listener (Process)

_Answers a well-formed QRY^Q01 for a known MRN with an ORU^R01 (PHI). Serial in MSH-3; flag in NTE. TCP 2575. Surface 5._

##### T-21 · [S] HL7 MLLP listener accepts unauthenticated callers — **CRITICAL** · in E4-S, E7-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-010)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

Any party that can reach HL7 MLLP listener is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-010 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

##### T-22 · [S] Clients cannot verify they are talking to the real HL7 MLLP listener — **CRITICAL** · in E4-S, E7-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-011)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as HL7 MLLP listener. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-011 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-369 · [S] Unauthenticated inbound flow "HL7 v2 query / result (MLLP)" — **CRITICAL** · in E4-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-018)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

Requests arriving over "HL7 v2 query / result (MLLP)" from Hospital LIS / EHR interface carry no proof of who sent them. HL7 MLLP listener therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-018 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Via data flow: HL7 v2 query / result (MLLP)

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-371 · [S] Unauthenticated inbound flow "Rogue HL7 query" — **CRITICAL** · in E7-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-019)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

Requests arriving over "Rogue HL7 query" from Unauthenticated network client carry no proof of who sent them. HL7 MLLP listener therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-019 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Via data flow: Rogue HL7 query

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-23 · [T] Untrusted input reaches HL7 MLLP listener without strict validation — **CRITICAL** · in E4-T, E7-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-012)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Input crossing into HL7 MLLP listener is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-012 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-24 · [T] Integrity of the code and configuration of HL7 MLLP listener — **CRITICAL** · in E4-T, E7-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-013)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that HL7 MLLP listener runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-013 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-30 · [T] Updates to HL7 MLLP listener are installed without cryptographic authentication — **CRITICAL** · in E4-T, E7-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-015)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Whatever is presented to HL7 MLLP listener as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-015 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-31 · [T] Clinical data at HL7 MLLP listener can be altered or substituted — **CRITICAL** · in E4-T, E7-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-016)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through HL7 MLLP listener, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-016 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-28 · [D] HL7 MLLP listener has no protection against resource exhaustion — **CRITICAL** · in E4-D, E7-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-014)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads HL7 MLLP listener has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-014 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-32 · [D] Clinical data from HL7 MLLP listener may be unavailable when a decision has to be made — **CRITICAL** · in E4-D, E7-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-017)

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes HL7 MLLP listener unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-017 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-26 · [I] Weak authorisation over sensitive data in HL7 MLLP listener — **HIGH** · in E4-I, E7-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

HL7 MLLP listener handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization_

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-27 · [I] Leakage through errors, responses and telemetry from HL7 MLLP listener — **HIGH** · in E4-I, E7-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about HL7 MLLP listener - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-29 · [E] No effective authorisation model in HL7 MLLP listener — **HIGH** · in E4-E, E7-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

##### T-370 · [E] Privilege crosses a trust boundary into HL7 MLLP listener — **HIGH** · in E4-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

"HL7 v2 query / result (MLLP)" enters HL7 MLLP listener across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" without an authorisation decision of its own. Whatever the caller can request, HL7 MLLP listener will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation_

Via data flow: HL7 v2 query / result (MLLP)

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

##### T-372 · [E] Privilege crosses a trust boundary into HL7 MLLP listener — **HIGH** · in E7-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

"Rogue HL7 query" enters HL7 MLLP listener across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" without an authorisation decision of its own. Whatever the caller can request, HL7 MLLP listener will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation_

Via data flow: Rogue HL7 query

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

##### T-25 · [R] HL7 MLLP listener keeps no security audit trail — **MEDIUM** · in E4-R, E7-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital LIS / EHR interface; reachable directly from Unauthenticated network client; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through HL7 MLLP listener cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E4, E7

**Controls already in place:** Requires a properly MLLP-framed QRY^Q01 naming a valid MRN and NAKs the rest. But input SHAPE is not access control: no authentication, no TLS, no peer allow-list -> any HL7 speaker gets PHI, and MSH-3 leaks the BLE XOR key.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### BLE advertiser (runs as root) (Process)

_Non-connectable LE broadcast, company id 0xFFFF, carrying XOR-obfuscated manufacturer data. Surface 7._

##### T-54 · [S] BLE advertiser (runs as root) accepts unauthenticated callers — **CRITICAL** · in C1-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-035)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

Any party that can reach BLE advertiser (runs as root) is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-035 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

##### T-55 · [S] Clients cannot verify they are talking to the real BLE advertiser (runs as root) — **CRITICAL** · in C1-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-036)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as BLE advertiser (runs as root). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-036 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-56 · [T] Untrusted input reaches BLE advertiser (runs as root) without strict validation — **CRITICAL** · in C1-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-037)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Input crossing into BLE advertiser (runs as root) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-037 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-57 · [T] Integrity of the code and configuration of BLE advertiser (runs as root) — **CRITICAL** · in C1-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-038)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that BLE advertiser (runs as root) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-038 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-65 · [T] Updates to BLE advertiser (runs as root) are installed without cryptographic authentication — **CRITICAL** · in C1-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-040)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Whatever is presented to BLE advertiser (runs as root) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-040 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-66 · [T] Clinical data at BLE advertiser (runs as root) can be altered or substituted — **CRITICAL** · in C1-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-041)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through BLE advertiser (runs as root), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-041 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-61 · [D] BLE advertiser (runs as root) has no protection against resource exhaustion — **CRITICAL** · in C1-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-039)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads BLE advertiser (runs as root) has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-039 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-67 · [D] Clinical data from BLE advertiser (runs as root) may be unavailable when a decision has to be made — **CRITICAL** · in C1-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-042)

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes BLE advertiser (runs as root) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-042 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250).  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-59 · [I] Weak authorisation over sensitive data in BLE advertiser (runs as root) — **HIGH** · in C1-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

BLE advertiser (runs as root) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization_

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-60 · [I] Leakage through errors, responses and telemetry from BLE advertiser (runs as root) — **HIGH** · in C1-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about BLE advertiser (runs as root) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-62 · [E] BLE advertiser (runs as root) runs with administrative privilege — **HIGH** · in C1-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

Any code-execution or file-write bug in BLE advertiser (runs as root) immediately becomes full control of the host, because the process already holds every privilege the operating system can grant.

_Authorization · Authorization_

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Run as a dedicated unprivileged account with only the permissions the workload needs.
- Drop capabilities, use a read-only filesystem, and isolate with containers or sandboxing.
- Separate administrative functions into their own component with its own identity.

##### T-63 · [E] No effective authorisation model in BLE advertiser (runs as root) — **HIGH** · in C1-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

##### T-64 · [E] Injection into a privileged process — **HIGH** · in C1-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, BLE advertiser (runs as root) executes it, and it executes as a privileged account.

_Authorization · Code, data and execution integrity_

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.
- Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.
- Add detection for anomalous child processes and outbound connections from this component.

##### T-58 · [R] BLE advertiser (runs as root) keeps no security audit trail — **MEDIUM** · in C1-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through BLE advertiser (runs as root) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

**Controls already in place:** Payload is XOR'd rather than sent in the clear. But the key IS the device serial (low-entropy, static) which leaks from HL7 MSH-3 and cgm.conf -> trivially reversible. Obfuscation, not encryption. Service unit runs as root.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### Bedside kiosk (Chromium / matchbox on DSI panel) (Process)

_Full-screen bedside display of glucose + alarms; unlock via POST /kiosk/unlock. Owns tty1. Surface 8._

##### T-68 · [S] Bedside kiosk (Chromium / matchbox on DSI panel) accepts unauthenticated callers — **CRITICAL** · in E3-S, E13-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-043)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

Any party that can reach Bedside kiosk (Chromium / matchbox on DSI panel) is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-043 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

##### T-69 · [S] Clients cannot verify they are talking to the real Bedside kiosk (Chromium / matchbox on DSI panel) — **CRITICAL** · in E3-S, E13-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-044)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Bedside kiosk (Chromium / matchbox on DSI panel). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-044 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-82 · [S] Alarms carried by Bedside kiosk (Chromium / matchbox on DSI panel) cannot be shown to be genuine — **CRITICAL** · in E3-S, E13-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-054)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach Bedside kiosk (Chromium / matchbox on DSI panel) can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-054 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

##### T-367 · [S] Unauthenticated inbound flow "Bedside interaction" — **CRITICAL** · in E3-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-058)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

Requests arriving over "Bedside interaction" from Clinician / caregiver carry no proof of who sent them. Bedside kiosk (Chromium / matchbox on DSI panel) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-058 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Via data flow: Bedside interaction

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-382 · [S] Unauthenticated inbound flow "Touch input / rendered display" — **CRITICAL** · in E3-S, E13-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-060)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

Requests arriving over "Touch input / rendered display" from Touchscreen HMI (DSI panel + libinput) carry no proof of who sent them. Bedside kiosk (Chromium / matchbox on DSI panel) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-060 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Via data flow: Touch input / rendered display

Path: Travels on DF-19

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-383 · [S] Unauthenticated inbound flow "Paired HID input" — **CRITICAL** · in E13-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-061)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

Requests arriving over "Paired HID input" from Bluetooth stack (BlueZ / bluetoothd, root) carry no proof of who sent them. Bedside kiosk (Chromium / matchbox on DSI panel) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-061 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Via data flow: Paired HID input

Path: Travels on E13 (DF-21, internal attack surface)

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-70 · [T] Untrusted input reaches Bedside kiosk (Chromium / matchbox on DSI panel) without strict validation — **CRITICAL** · in E3-T, E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-045)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

Input crossing into Bedside kiosk (Chromium / matchbox on DSI panel) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-045 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-71 · [T] Integrity of the code and configuration of Bedside kiosk (Chromium / matchbox on DSI panel) — **CRITICAL** · in E3-T, E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-046)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Bedside kiosk (Chromium / matchbox on DSI panel) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-046 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-77 · [T] Updates to Bedside kiosk (Chromium / matchbox on DSI panel) are installed without cryptographic authentication — **CRITICAL** · in E3-T, E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-049)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

Whatever is presented to Bedside kiosk (Chromium / matchbox on DSI panel) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-049 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-78 · [T] Third-party software in Bedside kiosk (Chromium / matchbox on DSI panel) is not traced to an SBOM — **CRITICAL** · in E3-T, E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-050)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

Bedside kiosk (Chromium / matchbox on DSI panel) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-050 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-80 · [T] Alarm conditions or thresholds at Bedside kiosk (Chromium / matchbox on DSI panel) can be tampered with — **CRITICAL** · in E3-T, E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-052)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Bedside kiosk (Chromium / matchbox on DSI panel). An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-052 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-84 · [T] Clinical data at Bedside kiosk (Chromium / matchbox on DSI panel) can be altered or substituted — **CRITICAL** · in E3-T, E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-055)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Bedside kiosk (Chromium / matchbox on DSI panel), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-055 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-75 · [D] Bedside kiosk (Chromium / matchbox on DSI panel) has no protection against resource exhaustion — **CRITICAL** · in E3-D, E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-047)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data, Care delivery._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Bedside kiosk (Chromium / matchbox on DSI panel) has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-047 · Generates, carries or displays alarms · Produces clinical data used for decisions · Needed for timely care delivery**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. Care is delayed or cannot be delivered.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-81 · [D] Alarm delivery through Bedside kiosk (Chromium / matchbox on DSI panel) can be blocked, delayed or flooded — **CRITICAL** · in E3-D, E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-053)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Bedside kiosk (Chromium / matchbox on DSI panel), so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-053 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-85 · [D] Clinical data from Bedside kiosk (Chromium / matchbox on DSI panel) may be unavailable when a decision has to be made — **CRITICAL** · in E3-D, E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-056)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Bedside kiosk (Chromium / matchbox on DSI panel) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-056 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-86 · [D] Loss of Bedside kiosk (Chromium / matchbox on DSI panel) delays or prevents care — **CRITICAL** · in E3-D, E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-057)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

Bedside kiosk (Chromium / matchbox on DSI panel) is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-057 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

##### T-76 · [E] No effective authorisation model in Bedside kiosk (Chromium / matchbox on DSI panel) — **CRITICAL** · in E3-E, E13-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-048)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-048 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

##### T-79 · [E] Bedside kiosk (Chromium / matchbox on DSI panel) runs software that no longer receives security fixes — **CRITICAL** · in E3-E, E13-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-051)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Vulnerabilities in the software behind Bedside kiosk (Chromium / matchbox on DSI panel) will keep being published and will never be patched upstream. Each one is a ready-made way into the device for anyone who reads the advisory.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain, Maintenance and update_

> **Safety hand-off — SEC-HAZ-051 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Plan the replacement or in-house maintenance of the component before its support ends, not after.
- Keep the design modular enough that a third-party component can be swapped.
- Until then, reduce what can reach it, and tell users what they need to know to manage the risk.

##### T-368 · [E] Privilege crosses a trust boundary into Bedside kiosk (Chromium / matchbox on DSI panel) — **CRITICAL** · in E3-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-059)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"Bedside interaction" enters Bedside kiosk (Chromium / matchbox on DSI panel) across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" without an authorisation decision of its own. Whatever the caller can request, Bedside kiosk (Chromium / matchbox on DSI panel) will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-059 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Via data flow: Bedside interaction

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

##### T-384 · [E] Debug or dormant interface "Paired HID input" reaches Bedside kiosk (Chromium / matchbox on DSI panel) — **CRITICAL** · in E13-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-062)

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"Paired HID input" is not part of the intended use, but it is still there. Development and unused interfaces are rarely held to the access control of the clinical ones, and through this one Bluetooth stack (BlueZ / bluetoothd, root) reaches Bedside kiosk (Chromium / matchbox on DSI panel) directly.

_Authorization · Authorization · Lifecycle: Manufacturing, Deployment_

> **Safety hand-off — SEC-HAZ-062 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Via data flow: Paired HID input

Path: Travels on E13 (DF-21, internal attack surface)

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Remove or disable debug, test and unused interfaces before the product ships, and verify on a production unit that they are gone.
- Where an interface has to remain, require the same authentication and authorisation as any other entry point.
- Show that dormant functionality cannot be activated, and seal ports that should never be opened.

##### T-73 · [I] Weak authorisation over sensitive data in Bedside kiosk (Chromium / matchbox on DSI panel) — **HIGH** · in E3-I, E13-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bedside kiosk (Chromium / matchbox on DSI panel) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization_

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-74 · [I] Leakage through errors, responses and telemetry from Bedside kiosk (Chromium / matchbox on DSI panel) — **HIGH** · in E3-I, E13-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Bedside kiosk (Chromium / matchbox on DSI panel) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-72 · [R] Bedside kiosk (Chromium / matchbox on DSI panel) keeps no security audit trail — **MEDIUM** · in E3-R, E13-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Bedside kiosk (Chromium / matchbox on DSI panel) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

##### T-83 · [R] Alarm history at Bedside kiosk (Chromium / matchbox on DSI panel) is not reliable evidence — **MEDIUM** · in E3-R, E13-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Clinician / caregiver; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Bedside kiosk (Chromium / matchbox on DSI panel).

_Authenticity, which includes integrity · Event detection and logging_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

Path: Reached through E3, E13

**Controls already in place:** PIN check is server-side now (not in the page source). But /kiosk/unlock has no rate limit, lockout or delay -> all 10,000 four-digit PINs in seconds, and it returns the flag with no session.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

#### USB host ports (udev auto-mount) (Process)

_The Pi's four USB-A ports, live and unblanked at the bedside. udev auto-mounts any removable volume and the kernel binds any device that enumerates as a keyboard. Physical surface — not one of the numbered lab surfaces._

##### T-149 · [S] USB host ports (udev auto-mount) accepts unauthenticated callers — **CRITICAL** · in E10-S, E14-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-072)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Any party that can reach USB host ports (udev auto-mount) is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-072 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

##### T-150 · [S] Clients cannot verify they are talking to the real USB host ports (udev auto-mount) — **CRITICAL** · in E10-S, E14-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-073)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as USB host ports (udev auto-mount). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-073 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-164 · [S] Alarms carried by USB host ports (udev auto-mount) cannot be shown to be genuine — **CRITICAL** · in E10-S, E14-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-084)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach USB host ports (udev auto-mount) can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-084 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

##### T-374 · [S] Unauthenticated inbound flow "USB port access" — **CRITICAL** · in E10-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-086)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Requests arriving over "USB port access" from Visitor at the bedside carry no proof of who sent them. USB host ports (udev auto-mount) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-086 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Via data flow: USB port access

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-151 · [T] Untrusted input reaches USB host ports (udev auto-mount) without strict validation — **CRITICAL** · in E10-T, E14-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-074)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Input crossing into USB host ports (udev auto-mount) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-074 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-152 · [T] Integrity of the code and configuration of USB host ports (udev auto-mount) — **CRITICAL** · in E10-T, E14-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-075)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that USB host ports (udev auto-mount) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-075 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-160 · [T] Updates to USB host ports (udev auto-mount) are installed without cryptographic authentication — **CRITICAL** · in E10-T, E14-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-080)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Whatever is presented to USB host ports (udev auto-mount) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-080 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-161 · [T] Third-party software in USB host ports (udev auto-mount) is not traced to an SBOM — **CRITICAL** · in E10-T, E14-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-081)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

USB host ports (udev auto-mount) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-081 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-162 · [T] Alarm conditions or thresholds at USB host ports (udev auto-mount) can be tampered with — **CRITICAL** · in E10-T, E14-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-082)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through USB host ports (udev auto-mount). An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-082 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-156 · [D] USB host ports (udev auto-mount) has no protection against resource exhaustion — **CRITICAL** · in E10-D, E14-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-076)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Care delivery._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads USB host ports (udev auto-mount) has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-076 · Generates, carries or displays alarms · Needed for timely care delivery**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-163 · [D] Alarm delivery through USB host ports (udev auto-mount) can be blocked, delayed or flooded — **CRITICAL** · in E10-D, E14-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-083)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts USB host ports (udev auto-mount), so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-083 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-166 · [D] Loss of USB host ports (udev auto-mount) delays or prevents care — **CRITICAL** · in E10-D, E14-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-085)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

USB host ports (udev auto-mount) is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-085 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

##### T-157 · [E] USB host ports (udev auto-mount) runs with administrative privilege — **CRITICAL** · in E10-E, E14-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-077)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Any code-execution or file-write bug in USB host ports (udev auto-mount) immediately becomes full control of the host, because the process already holds every privilege the operating system can grant.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-077 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Run as a dedicated unprivileged account with only the permissions the workload needs.
- Drop capabilities, use a read-only filesystem, and isolate with containers or sandboxing.
- Separate administrative functions into their own component with its own identity.

##### T-158 · [E] No effective authorisation model in USB host ports (udev auto-mount) — **CRITICAL** · in E10-E, E14-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-078)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-078 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

##### T-159 · [E] Injection into a privileged process — **CRITICAL** · in E10-E, E14-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-079)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, USB host ports (udev auto-mount) executes it, and it executes as a privileged account.

_Authorization · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-079 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.
- Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.
- Add detection for anomalous child processes and outbound connections from this component.

##### T-375 · [E] Privilege crosses a trust boundary into USB host ports (udev auto-mount) — **CRITICAL** · in E10-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-087)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"USB port access" enters USB host ports (udev auto-mount) across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Unattended bedside (physical access)" without an authorisation decision of its own. Whatever the caller can request, USB host ports (udev auto-mount) will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-087 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Via data flow: USB port access

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

##### T-376 · [E] Debug or dormant interface "USB port access" reaches USB host ports (udev auto-mount) — **CRITICAL** · in E10-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-088)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"USB port access" is not part of the intended use, but it is still there. Development and unused interfaces are rarely held to the access control of the clinical ones, and through this one Visitor at the bedside reaches USB host ports (udev auto-mount) directly.

_Authorization · Authorization · Lifecycle: Manufacturing, Deployment_

> **Safety hand-off — SEC-HAZ-088 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-010 · Safety acceptability: decided in the safety risk management file

Via data flow: USB port access

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Remove or disable debug, test and unused interfaces before the product ships, and verify on a production unit that they are gone.
- Where an interface has to remain, require the same authentication and authorisation as any other entry point.
- Show that dormant functionality cannot be activated, and seal ports that should never be opened.

##### T-154 · [I] Weak authorisation over sensitive data in USB host ports (udev auto-mount) — **HIGH** · in E10-I, E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

USB host ports (udev auto-mount) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization_

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-155 · [I] Leakage through errors, responses and telemetry from USB host ports (udev auto-mount) — **HIGH** · in E10-I, E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about USB host ports (udev auto-mount) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-153 · [R] USB host ports (udev auto-mount) keeps no security audit trail — **MEDIUM** · in E10-R, E14-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through USB host ports (udev auto-mount) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

##### T-165 · [R] Alarm history at USB host ports (udev auto-mount) is not reliable evidence — **MEDIUM** · in E10-R, E14-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at USB host ports (udev auto-mount).

_Authenticity, which includes integrity · Event detection and logging_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

Path: Reached through E10, E14

**Controls already in place:** The enclosure is closed with two screws. Nothing else: no port blockers, no USB device authorisation (usbguard) or HID allow-list, no encryption on the SD card to stop offline imaging, and the mount helper runs from a root udev rule.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

#### Bluetooth stack (BlueZ / bluetoothd, root) (Process)

_The Pi's on-board controller and the BlueZ daemon: discoverable and pairable in the lab image, and the same radio the BLE advertiser broadcasts on. Physical / RF surface — not one of the numbered lab surfaces._

##### T-167 · [S] Bluetooth stack (BlueZ / bluetoothd, root) accepts unauthenticated callers — **CRITICAL** · in E11-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-089)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Spoofing — violates Authentication_

Any party that can reach Bluetooth stack (BlueZ / bluetoothd, root) is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-089 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

##### T-168 · [S] Clients cannot verify they are talking to the real Bluetooth stack (BlueZ / bluetoothd, root) — **CRITICAL** · in E11-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-090)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Bluetooth stack (BlueZ / bluetoothd, root). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-090 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-185 · [S] Alarms carried by Bluetooth stack (BlueZ / bluetoothd, root) cannot be shown to be genuine — **CRITICAL** · in E11-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-103)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach Bluetooth stack (BlueZ / bluetoothd, root) can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-103 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

##### T-377 · [S] Unauthenticated inbound flow "Bluetooth pairing / GATT access" — **CRITICAL** · in E11-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-104)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Spoofing — violates Authentication_

Requests arriving over "Bluetooth pairing / GATT access" from Visitor at the bedside carry no proof of who sent them. Bluetooth stack (BlueZ / bluetoothd, root) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-104 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Bluetooth pairing / GATT access

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-385 · [S] Unauthenticated inbound flow "HCI advertising control" — **CRITICAL** · in E11-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-107)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Spoofing — violates Authentication_

Requests arriving over "HCI advertising control" from BLE advertiser (runs as root) carry no proof of who sent them. Bluetooth stack (BlueZ / bluetoothd, root) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-107 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Via data flow: HCI advertising control

Path: Travels on DF-24

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-169 · [T] Untrusted input reaches Bluetooth stack (BlueZ / bluetoothd, root) without strict validation — **CRITICAL** · in E11-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-091)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Tampering — violates Integrity_

Input crossing into Bluetooth stack (BlueZ / bluetoothd, root) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-091 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-170 · [T] Integrity of the code and configuration of Bluetooth stack (BlueZ / bluetoothd, root) — **CRITICAL** · in E11-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-092)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Bluetooth stack (BlueZ / bluetoothd, root) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-092 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-178 · [T] Updates to Bluetooth stack (BlueZ / bluetoothd, root) are installed without cryptographic authentication — **CRITICAL** · in E11-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-097)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Tampering — violates Integrity_

Whatever is presented to Bluetooth stack (BlueZ / bluetoothd, root) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-097 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-179 · [T] Third-party software in Bluetooth stack (BlueZ / bluetoothd, root) is not traced to an SBOM — **CRITICAL** · in E11-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-098)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Tampering — violates Integrity_

Bluetooth stack (BlueZ / bluetoothd, root) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-098 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-181 · [T] Clinical data at Bluetooth stack (BlueZ / bluetoothd, root) can be altered or substituted — **CRITICAL** · in E11-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-099)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Bluetooth stack (BlueZ / bluetoothd, root), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-099 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-183 · [T] Alarm conditions or thresholds at Bluetooth stack (BlueZ / bluetoothd, root) can be tampered with — **CRITICAL** · in E11-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-101)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Bluetooth stack (BlueZ / bluetoothd, root). An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-101 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-174 · [D] Bluetooth stack (BlueZ / bluetoothd, root) has no protection against resource exhaustion — **CRITICAL** · in E11-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-093)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data, Alarms._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Bluetooth stack (BlueZ / bluetoothd, root) has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-093 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-182 · [D] Clinical data from Bluetooth stack (BlueZ / bluetoothd, root) may be unavailable when a decision has to be made — **CRITICAL** · in E11-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-100)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Bluetooth stack (BlueZ / bluetoothd, root) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-100 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-184 · [D] Alarm delivery through Bluetooth stack (BlueZ / bluetoothd, root) can be blocked, delayed or flooded — **CRITICAL** · in E11-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-102)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Bluetooth stack (BlueZ / bluetoothd, root), so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-102 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-175 · [E] Bluetooth stack (BlueZ / bluetoothd, root) runs with administrative privilege — **CRITICAL** · in E11-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-094)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Any code-execution or file-write bug in Bluetooth stack (BlueZ / bluetoothd, root) immediately becomes full control of the host, because the process already holds every privilege the operating system can grant.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-094 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Run as a dedicated unprivileged account with only the permissions the workload needs.
- Drop capabilities, use a read-only filesystem, and isolate with containers or sandboxing.
- Separate administrative functions into their own component with its own identity.

##### T-176 · [E] No effective authorisation model in Bluetooth stack (BlueZ / bluetoothd, root) — **CRITICAL** · in E11-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-095)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-095 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

##### T-177 · [E] Injection into a privileged process — **CRITICAL** · in E11-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-096)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, Bluetooth stack (BlueZ / bluetoothd, root) executes it, and it executes as a privileged account.

_Authorization · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-096 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.
- Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.
- Add detection for anomalous child processes and outbound connections from this component.

##### T-378 · [E] Privilege crosses a trust boundary into Bluetooth stack (BlueZ / bluetoothd, root) — **CRITICAL** · in E11-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-105)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"Bluetooth pairing / GATT access" enters Bluetooth stack (BlueZ / bluetoothd, root) across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Unattended bedside (physical access)" without an authorisation decision of its own. Whatever the caller can request, Bluetooth stack (BlueZ / bluetoothd, root) will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-105 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Bluetooth pairing / GATT access

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

##### T-379 · [E] Debug or dormant interface "Bluetooth pairing / GATT access" reaches Bluetooth stack (BlueZ / bluetoothd, root) — **CRITICAL** · in E11-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-106)

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"Bluetooth pairing / GATT access" is not part of the intended use, but it is still there. Development and unused interfaces are rarely held to the access control of the clinical ones, and through this one Visitor at the bedside reaches Bluetooth stack (BlueZ / bluetoothd, root) directly.

_Authorization · Authorization · Lifecycle: Manufacturing, Deployment_

> **Safety hand-off — SEC-HAZ-106 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Bluetooth pairing / GATT access

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Remove or disable debug, test and unused interfaces before the product ships, and verify on a production unit that they are gone.
- Where an interface has to remain, require the same authentication and authorisation as any other entry point.
- Show that dormant functionality cannot be activated, and seal ports that should never be opened.

##### T-172 · [I] Weak authorisation over sensitive data in Bluetooth stack (BlueZ / bluetoothd, root) — **HIGH** · in E11-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Bluetooth stack (BlueZ / bluetoothd, root) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization_

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-173 · [I] Leakage through errors, responses and telemetry from Bluetooth stack (BlueZ / bluetoothd, root) — **HIGH** · in E11-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Bluetooth stack (BlueZ / bluetoothd, root) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-180 · [I] Keys held by Bluetooth stack (BlueZ / bluetoothd, root) can be read out of storage — **HIGH** · in E11-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The keys are unique to the device but live in ordinary storage. Anyone with the device in their hands, a filesystem image or code execution in Bluetooth stack (BlueZ / bluetoothd, root) can copy them and impersonate this device from elsewhere.

_Confidentiality · Cryptography · Lifecycle: Manufacturing_

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Hold keys in a secure element, TPM or hardware-backed keystore so they can be used but not exported.
- Limit what a single device key can do, and be able to revoke it.

##### T-171 · [R] Bluetooth stack (BlueZ / bluetoothd, root) keeps no security audit trail — **MEDIUM** · in E11-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Bluetooth stack (BlueZ / bluetoothd, root) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

##### T-186 · [R] Alarm history at Bluetooth stack (BlueZ / bluetoothd, root) is not reliable evidence — **MEDIUM** · in E11-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Bluetooth stack (BlueZ / bluetoothd, root).

_Authenticity, which includes integrity · Event detection and logging_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

Path: Reached through E11

**Controls already in place:** Nothing hardens it. bluetoothd runs as root over D-Bus, the controller is left discoverable, pairing is Just Works with no confirmation on the panel, and no allow-list limits which HID or GATT peer may connect — so hcitool, bluetoothctl and gatttool from any laptop in range all reach it.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

#### Touchscreen HMI (DSI panel + libinput) (Process)

_The 7-inch bedside touch panel: the only thing the clinician actually looks at, and the input device for the kiosk session on tty1. Physical surface — not one of the numbered lab surfaces._

##### T-187 · [S] Touchscreen HMI (DSI panel + libinput) accepts unauthenticated callers — **CRITICAL** · in E12-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-108)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

Any party that can reach Touchscreen HMI (DSI panel + libinput) is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-108 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

##### T-188 · [S] Clients cannot verify they are talking to the real Touchscreen HMI (DSI panel + libinput) — **CRITICAL** · in E12-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-109)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Touchscreen HMI (DSI panel + libinput). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-109 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-200 · [S] Alarms carried by Touchscreen HMI (DSI panel + libinput) cannot be shown to be genuine — **CRITICAL** · in E12-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-118)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach Touchscreen HMI (DSI panel + libinput) can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-118 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

##### T-380 · [S] Unauthenticated inbound flow "Unattended panel use" — **CRITICAL** · in E12-S

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-122)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Spoofing — violates Authentication_

Requests arriving over "Unattended panel use" from Visitor at the bedside carry no proof of who sent them. Touchscreen HMI (DSI panel + libinput) therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-122 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Via data flow: Unattended panel use

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

##### T-189 · [T] Untrusted input reaches Touchscreen HMI (DSI panel + libinput) without strict validation — **CRITICAL** · in E12-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-110)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

Input crossing into Touchscreen HMI (DSI panel + libinput) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-110 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-190 · [T] Integrity of the code and configuration of Touchscreen HMI (DSI panel + libinput) — **CRITICAL** · in E12-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-111)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Touchscreen HMI (DSI panel + libinput) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-111 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-196 · [T] Updates to Touchscreen HMI (DSI panel + libinput) are installed without cryptographic authentication — **CRITICAL** · in E12-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-114)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

Whatever is presented to Touchscreen HMI (DSI panel + libinput) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-114 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-197 · [T] Third-party software in Touchscreen HMI (DSI panel + libinput) is not traced to an SBOM — **CRITICAL** · in E12-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-115)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

Touchscreen HMI (DSI panel + libinput) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-115 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-198 · [T] Alarm conditions or thresholds at Touchscreen HMI (DSI panel + libinput) can be tampered with — **CRITICAL** · in E12-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-116)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Touchscreen HMI (DSI panel + libinput). An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-116 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-202 · [T] Clinical data at Touchscreen HMI (DSI panel + libinput) can be altered or substituted — **CRITICAL** · in E12-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-119)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Touchscreen HMI (DSI panel + libinput), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-119 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-194 · [D] Touchscreen HMI (DSI panel + libinput) has no protection against resource exhaustion — **CRITICAL** · in E12-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-112)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data, Care delivery._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Touchscreen HMI (DSI panel + libinput) has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-112 · Generates, carries or displays alarms · Produces clinical data used for decisions · Needed for timely care delivery**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. Care is delayed or cannot be delivered.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-199 · [D] Alarm delivery through Touchscreen HMI (DSI panel + libinput) can be blocked, delayed or flooded — **CRITICAL** · in E12-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-117)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Touchscreen HMI (DSI panel + libinput), so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-117 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-203 · [D] Clinical data from Touchscreen HMI (DSI panel + libinput) may be unavailable when a decision has to be made — **CRITICAL** · in E12-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-120)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Touchscreen HMI (DSI panel + libinput) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-120 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-204 · [D] Loss of Touchscreen HMI (DSI panel + libinput) delays or prevents care — **CRITICAL** · in E12-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-121)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

Touchscreen HMI (DSI panel + libinput) is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-121 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

##### T-195 · [E] No effective authorisation model in Touchscreen HMI (DSI panel + libinput) — **CRITICAL** · in E12-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-113)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-113 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

##### T-381 · [E] Privilege crosses a trust boundary into Touchscreen HMI (DSI panel + libinput) — **CRITICAL** · in E12-E

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-123)

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"Unattended panel use" enters Touchscreen HMI (DSI panel + libinput) across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Unattended bedside (physical access)" without an authorisation decision of its own. Whatever the caller can request, Touchscreen HMI (DSI panel + libinput) will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-123 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Via data flow: Unattended panel use

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

##### T-192 · [I] Weak authorisation over sensitive data in Touchscreen HMI (DSI panel + libinput) — **HIGH** · in E12-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Touchscreen HMI (DSI panel + libinput) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization_

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-193 · [I] Leakage through errors, responses and telemetry from Touchscreen HMI (DSI panel + libinput) — **HIGH** · in E12-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Touchscreen HMI (DSI panel + libinput) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-191 · [R] Touchscreen HMI (DSI panel + libinput) keeps no security audit trail — **MEDIUM** · in E12-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Touchscreen HMI (DSI panel + libinput) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

##### T-201 · [R] Alarm history at Touchscreen HMI (DSI panel + libinput) is not reliable evidence — **MEDIUM** · in E12-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; needs the account of Clinician / caregiver; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Touchscreen HMI (DSI panel + libinput).

_Authenticity, which includes integrity · Event detection and logging_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

Path: Reached through E12

**Controls already in place:** None worth the name. The panel has no screen lock and no inactivity timeout, so any touch goes straight into the kiosk; long-press and multi-touch still reach the Chromium context menu and the on-screen keyboard, which makes the panel a general purpose input device rather than a fixed display.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

#### Console session (Data flow)

_Clinician reviews glucose/alarms and administers the device._

##### T-212 · [T] Traffic on "Console session" can be altered in transit — **CRITICAL** · in E2-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-124)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-124 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-213 · [T] No end-to-end integrity on "Console session" across a trust boundary — **CRITICAL** · in E2-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-125)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-125 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-218 · [T] Commands on "Console session" can be captured and replayed — **CRITICAL** · in E2-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-128)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-128 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

##### T-219 · [T] Clinical data at Console session can be altered or substituted — **CRITICAL** · in E2-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-129)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Console session, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-129 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-216 · [D] "Console session" can be flooded — **CRITICAL** · in E2-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-126)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-126 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-217 · [D] Availability of "Console session" as a dependency — **CRITICAL** · in E2-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-127)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-127 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-220 · [D] Clinical data from Console session may be unavailable when a decision has to be made — **CRITICAL** · in E2-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-130)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Console session unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-130 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-214 · [I] Data on "Console session" is exposed in transit — **HIGH** · in E2-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-215 · [I] Sensitive data leaves a trust boundary on "Console session" — **HIGH** · in E2-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### Bedside interaction (Data flow)

_Clinician glances at the kiosk and unlocks it at the bedside._

##### T-221 · [T] Traffic on "Bedside interaction" can be altered in transit — **CRITICAL** · in E3-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-131)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-131 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-222 · [T] No end-to-end integrity on "Bedside interaction" across a trust boundary — **CRITICAL** · in E3-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-132)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-132 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-227 · [T] Commands on "Bedside interaction" can be captured and replayed — **CRITICAL** · in E3-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-135)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-135 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

##### T-228 · [T] Alarm conditions or thresholds at Bedside interaction can be tampered with — **CRITICAL** · in E3-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-136)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Bedside interaction. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-136 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-230 · [T] Clinical data at Bedside interaction can be altered or substituted — **CRITICAL** · in E3-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-138)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Bedside interaction, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-138 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-225 · [D] "Bedside interaction" can be flooded — **CRITICAL** · in E3-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-133)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-133 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-226 · [D] Availability of "Bedside interaction" as a dependency — **CRITICAL** · in E3-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-134)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-134 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-229 · [D] Alarm delivery through Bedside interaction can be blocked, delayed or flooded — **CRITICAL** · in E3-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-137)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Bedside interaction, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-137 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-231 · [D] Clinical data from Bedside interaction may be unavailable when a decision has to be made — **CRITICAL** · in E3-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-139)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Bedside interaction unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-139 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-223 · [I] Data on "Bedside interaction" is exposed in transit — **HIGH** · in E3-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-224 · [I] Sensitive data leaves a trust boundary on "Bedside interaction" — **HIGH** · in E3-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### HL7 v2 query / result (MLLP) (Data flow)

_QRY^Q01 in, ORU^R01 with PHI out. Cleartext, unauthenticated._

##### T-232 · [T] Traffic on "HL7 v2 query / result (MLLP)" can be altered in transit — **CRITICAL** · in E4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-140)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-140 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-233 · [T] No end-to-end integrity on "HL7 v2 query / result (MLLP)" across a trust boundary — **CRITICAL** · in E4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-141)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-141 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-238 · [T] Clinical data at HL7 v2 query / result (MLLP) can be altered or substituted — **CRITICAL** · in E4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-144)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through HL7 v2 query / result (MLLP), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-144 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-236 · [D] "HL7 v2 query / result (MLLP)" can be flooded — **CRITICAL** · in E4-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-142)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-142 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-237 · [D] Availability of "HL7 v2 query / result (MLLP)" as a dependency — **CRITICAL** · in E4-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-143)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-143 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-239 · [D] Clinical data from HL7 v2 query / result (MLLP) may be unavailable when a decision has to be made — **CRITICAL** · in E4-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-145)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes HL7 v2 query / result (MLLP) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-145 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-005 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-234 · [I] Data on "HL7 v2 query / result (MLLP)" is exposed in transit — **HIGH** · in E4-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-235 · [I] Sensitive data leaves a trust boundary on "HL7 v2 query / result (MLLP)" — **HIGH** · in E4-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Hospital LIS / EHR interface; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E4 (DF-4, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### Forged-reading injection (Data flow)

_With the leaked cred: WRITE glucose/# (forge 'IN_RANGE') and READ cgm/service/# (flag). READ glucose/# denied._

##### T-259 · [T] Traffic on "Forged-reading injection" can be altered in transit — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-152)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-152 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-260 · [T] No end-to-end integrity on "Forged-reading injection" across a trust boundary — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-153)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-153 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-265 · [T] Commands on "Forged-reading injection" can be captured and replayed — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-156)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-156 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

##### T-266 · [T] Therapy parameters handled by Forged-reading injection can be altered without detection — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-157)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Forged-reading injection can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-157 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

##### T-268 · [T] Alarm conditions or thresholds at Forged-reading injection can be tampered with — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-159)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Forged-reading injection. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-159 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-270 · [T] Clinical data at Forged-reading injection can be altered or substituted — **CRITICAL** · in E6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-161)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Forged-reading injection, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-161 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-263 · [D] "Forged-reading injection" can be flooded — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-154)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-154 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-264 · [D] Availability of "Forged-reading injection" as a dependency — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-155)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Alarms, Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-155 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-267 · [D] Loss of Forged-reading injection removes control of therapy — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-158)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Forged-reading injection responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-158 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

##### T-269 · [D] Alarm delivery through Forged-reading injection can be blocked, delayed or flooded — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-160)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Forged-reading injection, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-160 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-271 · [D] Clinical data from Forged-reading injection may be unavailable when a decision has to be made — **CRITICAL** · in E6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-162)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Forged-reading injection unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-162 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-261 · [I] Data on "Forged-reading injection" is exposed in transit — **HIGH** · in E6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-262 · [I] Sensitive data leaves a trust boundary on "Forged-reading injection" — **HIGH** · in E6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### BLE advertisement (RF) (Data flow)

_Non-connectable broadcast of XOR-obfuscated manufacturer data (company id 0xFFFF)._

##### T-279 · [T] Traffic on "BLE advertisement (RF)" can be altered in transit — **CRITICAL** · in C4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-169)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-169 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-280 · [T] No end-to-end integrity on "BLE advertisement (RF)" across a trust boundary — **CRITICAL** · in C4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-170)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-170 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-285 · [T] "BLE advertisement (RF)" relies on the security of the wireless link alone — **CRITICAL** · in C4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-173)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Pairing and link encryption are the only protection on this flow. A weakness in the radio protocol or its stack - and they are found regularly - leaves nothing underneath to protect what the device receives.

_Authenticity, which includes integrity · Cryptography · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-173 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Add application-layer authentication and integrity beneath the link, so the payload is protected whatever happens to the radio protocol.
- Use the strongest pairing mode the protocol offers and refuse to fall back to a weaker one.
- Reject connections the device has not been explicitly paired or provisioned for.

##### T-286 · [T] Clinical data at BLE advertisement (RF) can be altered or substituted — **CRITICAL** · in C4-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-174)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through BLE advertisement (RF), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-174 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-283 · [D] "BLE advertisement (RF)" can be flooded — **CRITICAL** · in C4-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-171)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-171 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-284 · [D] Availability of "BLE advertisement (RF)" as a dependency — **CRITICAL** · in C4-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-172)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-172 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-287 · [D] Clinical data from BLE advertisement (RF) may be unavailable when a decision has to be made — **CRITICAL** · in C4-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-175)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes BLE advertisement (RF) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-175 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-281 · [I] Data on "BLE advertisement (RF)" is exposed in transit — **HIGH** · in C4-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-282 · [I] Sensitive data leaves a trust boundary on "BLE advertisement (RF)" — **HIGH** · in C4-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### Bedside annunciation (Data flow)

_What the clinician actually sees and hears at the bedside: current glucose, trend, and the hypo / hyper alarm._

##### T-333 · [T] Traffic on "Bedside annunciation" can be altered in transit — **CRITICAL** · in C6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-182)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-182 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-334 · [T] No end-to-end integrity on "Bedside annunciation" across a trust boundary — **CRITICAL** · in C6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-183)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-183 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-340 · [T] Alarm conditions or thresholds at Bedside annunciation can be tampered with — **CRITICAL** · in C6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-186)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Bedside annunciation. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-186 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-342 · [T] Clinical data at Bedside annunciation can be altered or substituted — **CRITICAL** · in C6-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-188)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Bedside annunciation, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-188 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-338 · [D] "Bedside annunciation" can be flooded — **CRITICAL** · in C6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-184)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-184 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-339 · [D] Availability of "Bedside annunciation" as a dependency — **CRITICAL** · in C6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-185)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Alarms, Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-185 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-341 · [D] Alarm delivery through Bedside annunciation can be blocked, delayed or flooded — **CRITICAL** · in C6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-187)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Bedside annunciation, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-187 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-343 · [D] Clinical data from Bedside annunciation may be unavailable when a decision has to be made — **CRITICAL** · in C6-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-189)

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Bedside annunciation unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-189 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-335 · [I] Data on "Bedside annunciation" is exposed in transit — **HIGH** · in C6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-336 · [I] Sensitive data leaves a trust boundary on "Bedside annunciation" — **HIGH** · in C6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-337 · [I] Sensitive data moved by file share or physical transfer — **HIGH** · in C6-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; needs the account of Clinician / caregiver; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.

_Confidentiality · Confidentiality_

Path: Crosses TB-1, TB-2 via DF-20

**Recommended mitigations:**
- Replace manual transfer with an authenticated, logged interface.
- Encrypt media and files at rest, and track custody.
- Set an expiry on the copy and verify deletion.

#### Paired HID input (Data flow)

_A Bluetooth keyboard paired from outside the bay types into the kiosk session exactly as the bedside user would._

##### T-344 · [T] Traffic on "Paired HID input" can be altered in transit — **CRITICAL** · in E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-190)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-190 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-347 · [T] Commands on "Paired HID input" can be captured and replayed — **CRITICAL** · in E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-192)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-192 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

##### T-348 · [T] "Paired HID input" relies on the security of the wireless link alone — **CRITICAL** · in E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-193)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Pairing and link encryption are the only protection on this flow. A weakness in the radio protocol or its stack - and they are found regularly - leaves nothing underneath to protect what the device receives.

_Authenticity, which includes integrity · Cryptography · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-193 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Add application-layer authentication and integrity beneath the link, so the payload is protected whatever happens to the radio protocol.
- Use the strongest pairing mode the protocol offers and refuse to fall back to a weaker one.
- Reject connections the device has not been explicitly paired or provisioned for.

##### T-349 · [T] Alarm conditions or thresholds at Paired HID input can be tampered with — **CRITICAL** · in E13-T

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-194)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Paired HID input. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-194 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-346 · [D] Availability of "Paired HID input" as a dependency — **CRITICAL** · in E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-191)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms, Care delivery._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-191 · Generates, carries or displays alarms · Needed for timely care delivery**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-350 · [D] Alarm delivery through Paired HID input can be blocked, delayed or flooded — **CRITICAL** · in E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-195)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Paired HID input, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-195 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-351 · [D] Loss of Paired HID input delays or prevents care — **CRITICAL** · in E13-D

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-196)

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

Paired HID input is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-196 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

##### T-345 · [I] Data on "Paired HID input" is exposed in transit — **HIGH** · in E13-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: within radio range (Bluetooth / BLE); cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on E13 (DF-21, internal attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### Unauthenticated network client (Entity)

_Any device on the lab LAN, and the student's Kali box. Anonymous until it defeats a control._

##### T-01 · [S] No proof of identity for Unauthenticated network client — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; within radio range (Bluetooth / BLE); via a service / maintenance interface; no authentication. Impact: Restricted or Confidential data._

_Spoofing — violates Authentication_

Nothing establishes that a request really comes from Unauthenticated network client. An attacker on the network, or anyone who can reach the interface, can act as Unauthenticated network client and every downstream decision made about that identity is worthless.

_Authenticity, which includes integrity · Authentication_

Path: Reached through E1, E6, E7, E8

**Recommended mitigations:**
- Require authentication before any state-changing or data-returning operation.
- Prefer federated identity (OIDC/SAML) or client certificates over hand-rolled schemes.
- Bind the session to the authenticated identity and re-check it on every request, not just at login.

##### T-02 · [R] Actions by Unauthenticated network client are not attributable — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; within radio range (Bluetooth / BLE); via a service / maintenance interface; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Unauthenticated network client did. Unauthenticated network client can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E1, E6, E7, E8

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

##### T-03 · [R] Anonymous actor touches sensitive data — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; within radio range (Bluetooth / BLE); via a service / maintenance interface; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Unauthenticated network client is untrusted and unidentified, yet the interaction involves sensitive data. Nothing can be attributed to a specific person, so abuse is invisible and disputes are unresolvable.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E1, E6, E7, E8

**Recommended mitigations:**
- Require identification before sensitive data is reached, even if the rest of the flow stays anonymous.
- If anonymity is a requirement, minimise what sensitive data is exposed on the anonymous path.

#### Hospital LIS / EHR interface (Entity)

_Upstream clinical system that queries the CGM over HL7 v2 (MLLP) for glucose results._

##### T-06 · [S] No proof of identity for Hospital LIS / EHR interface — **HIGH** · in E4-S

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Spoofing — violates Authentication_

Nothing establishes that a request really comes from Hospital LIS / EHR interface. An attacker on the network, or anyone who can reach the interface, can act as Hospital LIS / EHR interface and every downstream decision made about that identity is worthless.

_Authenticity, which includes integrity · Authentication · Multi-patient_

Path: Reached through E4

**Recommended mitigations:**
- Require authentication before any state-changing or data-returning operation.
- Prefer federated identity (OIDC/SAML) or client certificates over hand-rolled schemes.
- Bind the session to the authenticated identity and re-check it on every request, not just at login.

##### T-07 · [R] Actions by Hospital LIS / EHR interface are not attributable — **MEDIUM** · in E4-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Hospital LIS / EHR interface did. Hospital LIS / EHR interface can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E4

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

#### Host shell (biomed via SSH) (Process)

_SSH foothold + local privilege escalation to root. Surface 9._

##### T-87 · [S] Clients cannot verify they are talking to the real Host shell (biomed via SSH) — **HIGH** · in E8-S, E9-S

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Host shell (biomed via SSH). Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

##### T-88 · [T] Untrusted input reaches Host shell (biomed via SSH) without strict validation — **HIGH** · in E8-T, E9-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

Input crossing into Host shell (biomed via SSH) is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

##### T-89 · [T] Integrity of the code and configuration of Host shell (biomed via SSH) — **HIGH** · in E8-T, E9-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Host shell (biomed via SSH) runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

##### T-95 · [T] Updates to Host shell (biomed via SSH) are installed without cryptographic authentication — **HIGH** · in E8-T, E9-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

Whatever is presented to Host shell (biomed via SSH) as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

##### T-96 · [T] Third-party software in Host shell (biomed via SSH) is not traced to an SBOM — **HIGH** · in E8-T, E9-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

Host shell (biomed via SSH) is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

##### T-91 · [I] Weak authorisation over sensitive data in Host shell (biomed via SSH) — **HIGH** · in E8-I, E9-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Host shell (biomed via SSH) handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

##### T-92 · [I] Leakage through errors, responses and telemetry from Host shell (biomed via SSH) — **HIGH** · in E8-I, E9-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Host shell (biomed via SSH) - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

##### T-97 · [I] A secret held by Host shell (biomed via SSH) is the same on every device — **HIGH** · in E8-I, E9-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The credential or key Host shell (biomed via SSH) relies on is hardcoded, left at its default, or shared across the product line. Extracting it once - from one device, a firmware image or a manual - yields access to every device that carries it.

_Confidentiality · Cryptography · Lifecycle: Manufacturing, Deployment · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Provision a unique credential or key pair per device at manufacture; never derive keys from serial numbers or other discoverable identifiers.
- Remove hardcoded and default passwords; force a change at commissioning where a password has to exist.
- Use public-key schemes so that nothing extracted from one device authenticates as another.

**Risk treatment:** Transferred to the user (disclosed in labeling) — residual **HIGH** (above the acceptance threshold) — Rationale: Operators are told to change the SSH password at commissioning. Nothing enforces it, so the risk stays with every site that does not.

##### T-93 · [D] Host shell (biomed via SSH) has no protection against resource exhaustion — **HIGH** · in E8-D, E9-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Host shell (biomed via SSH) has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

##### T-94 · [E] Coarse authorisation in Host shell (biomed via SSH) — **HIGH** · in E8-E, E9-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

A single ownership check does not cover the whole surface: administrative endpoints, bulk or search operations, indirect references, and newly added routes tend to be missed, letting an ordinary user reach data or functions meant for someone else.

_Authorization · Authorization · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Centralise authorisation in one enforced layer rather than repeating ad-hoc checks per handler.
- Deny by default so a new route is unreachable until it is explicitly authorised.
- Test horizontal (another user's object) and vertical (an admin function) escalation explicitly.

##### T-373 · [E] Service access over "SSH foothold" into Host shell (biomed via SSH) lacks strong authentication — **HIGH** · in E8-E

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys; alters what the device does, with no safety function reached._

_Elevation of privilege — violates Authorisation_

"SSH foothold" exists for maintenance and carries the privilege that goes with it, yet nothing stronger than a shared or single-factor credential stands in front of it. Service credentials are passed between people, written down and rarely changed.

_Authorization · Authentication · Lifecycle: Maintenance and update · Multi-patient_

Via data flow: SSH foothold

Path: Crosses TB-1, TB-3 via E8 (DF-14, external attack surface)

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Require multi-factor or certificate-based authentication for service and maintenance access.
- Issue service credentials per person and per device, time-limited, and revoke them when no longer needed.
- Log every service session and make an open one visible at the device.

##### T-90 · [R] Host shell (biomed via SSH) keeps no security audit trail — **MEDIUM** · in E8-R, E9-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Host shell (biomed via SSH) cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E8, E9

**Controls already in place:** biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root.

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### Visitor at the bedside (Entity)

_A visitor, a patient, a cleaner or a contractor: unauthenticated, unsupervised, and alone with the device for minutes at a time._

##### T-146 · [S] No proof of identity for Visitor at the bedside — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; needs unsupervised physical access; within radio range (Bluetooth / BLE); no authentication. Impact: Restricted or Confidential data._

_Spoofing — violates Authentication_

Nothing establishes that a request really comes from Visitor at the bedside. An attacker on the network, or anyone who can reach the interface, can act as Visitor at the bedside and every downstream decision made about that identity is worthless.

_Authenticity, which includes integrity · Authentication_

Path: Reached through E10, E11, E12

**Recommended mitigations:**
- Require authentication before any state-changing or data-returning operation.
- Prefer federated identity (OIDC/SAML) or client certificates over hand-rolled schemes.
- Bind the session to the authenticated identity and re-check it on every request, not just at login.

##### T-147 · [R] Actions by Visitor at the bedside are not attributable — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; needs unsupervised physical access; within radio range (Bluetooth / BLE); no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Visitor at the bedside did. Visitor at the bedside can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E10, E11, E12

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

##### T-148 · [R] Anonymous actor touches sensitive data — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; needs unsupervised physical access; within radio range (Bluetooth / BLE); no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Visitor at the bedside is untrusted and unidentified, yet the interaction involves sensitive data. Nothing can be attributed to a specific person, so abuse is invisible and disputes are unresolvable.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E10, E11, E12

**Recommended mitigations:**
- Require identification before sensitive data is reached, even if the rest of the flow stays anonymous.
- If anonymity is a requirement, minimise what sensitive data is exposed on the anonymous path.

#### Device config (cgm.conf) (Data store)

_Holds the MQTT credentials, the device serial (BLE key) and a maintenance token. World-readable, one dir above the report root. Surface 3._

##### T-107 · [T] Modification of Device config (cgm.conf) would go unnoticed — **HIGH** · in E5-T, E14-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

Nothing proves that the contents of Device config (cgm.conf) are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.

_Authenticity, which includes integrity · Code, data and execution integrity_

Path: Reached through E5, E14

**Recommended mitigations:**
- Record a signed hash or use append-only / WORM storage for records that must not change.
- Keep a separate change history rather than updating rows in place for critical records.
- Alert on direct writes that bypass the application path.

##### T-108 · [T] Unrestricted write access to Device config (cgm.conf) — **HIGH** · in E5-T, E14-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

Write access to Device config (cgm.conf) is not meaningfully constrained, so any component or person who reaches it can change or delete any record, regardless of what they were supposed to be able to do.

_Authorization · Authorization_

Path: Reached through E5, E14

**Recommended mitigations:**
- Give each service its own database identity with only the tables and verbs it needs.
- Separate read-only and read-write credentials; keep schema-change rights out of the application account.
- Restrict network access to the store to the components that legitimately use it.

##### T-111 · [I] Sensitive data stored unencrypted in Device config (cgm.conf) — **HIGH** · in E5-I, E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

The contents of Device config (cgm.conf) are readable to anyone who obtains the underlying media, a snapshot, a backup file, or an over-privileged account - none of which requires breaking the application at all.

_Confidentiality · Cryptography_

Path: Reached through E5, E14

**Recommended mitigations:**
- Encrypt at rest with keys held in a managed KMS, separated from the data.
- Encrypt sensitive fields individually so a database dump alone is not enough.
- Cover snapshots, replicas and backups with the same protection.

##### T-112 · [I] Weak access control on Device config (cgm.conf) — **HIGH** · in E5-I, E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Access to Device config (cgm.conf) depends on a shared or absent credential, so its whole contents are exposed to anyone who reaches it on the network or finds the credential in a config file, image layer or repository.

_Confidentiality · Authentication_

Path: Reached through E5, E14

**Recommended mitigations:**
- Use per-service identities issued and rotated by the platform (IAM roles, workload identity).
- Deny public network access by default; require private networking or an explicit allow-list.
- Check object-storage buckets and shares for anonymous or over-broad grants.

##### T-115 · [I] Sensitive data in Device config (cgm.conf) outlives the device's time in service — **HIGH** · in E5-I, E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

When the device is returned, repaired, resold or thrown away, Device config (cgm.conf) still holds patient data and credentials. Whoever handles it next has the device in their hands and all the time they need.

_Confidentiality · Confidentiality · Lifecycle: Decommission_

Path: Reached through E5, E14

**Recommended mitigations:**
- Provide a sanitisation function that erases data and credentials, and say how to use it in the labeling.
- Encrypt with a key that can be destroyed, so erasure does not depend on overwriting every block.
- Revoke the device's identity and credentials on the server side when it leaves service.

##### T-113 · [D] Loss of Device config (cgm.conf) may be unrecoverable — **HIGH** · in E5-D, E14-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

Deletion or corruption of Device config (cgm.conf) - by ransomware, a bad migration, or an angry account with delete rights - has no proven recovery path. Untested backups routinely turn out to be unusable at exactly the wrong moment.

_Availability · Resiliency and recovery_

Path: Reached through E5, E14

**Recommended mitigations:**
- Keep offline or immutable copies that the production credentials cannot delete.
- Restore-test on a schedule and record the achieved recovery time.
- Enable soft delete / versioning and require approval for bulk deletes.

##### T-114 · [D] Resource exhaustion against Device config (cgm.conf) — **HIGH** · in E5-D, E14-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make Device config (cgm.conf) unavailable without any need to break into it.

_Availability · Resiliency and recovery_

Path: Reached through E5, E14

**Recommended mitigations:**
- Set quotas, growth alerts and retention/archival policies.
- Bound query cost and result size; add timeouts and connection limits.

##### T-109 · [R] No access log for Device config (cgm.conf) — **MEDIUM** · in E5-R, E14-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Reads and writes against Device config (cgm.conf) are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E5, E14

**Recommended mitigations:**
- Enable native database or object-store audit logging for reads as well as writes.
- Send audit records to a separate account or system so the same compromise cannot erase them.

##### T-110 · [R] Regulated records in Device config (cgm.conf) without a full audit trail — **MEDIUM** · in E5-R, E14-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Device config (cgm.conf) holds regulated personal data but cannot produce a tamper-evident record of who accessed which record. Beyond the security problem, this is usually a direct compliance failure and makes breach notification impossible to scope.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E5, E14

**Recommended mitigations:**
- Enable per-record access auditing with tamper-evident storage and defined retention.
- Review audit trails routinely rather than only after an incident.
- Map the retention period to the regulation that applies (e.g. HIPAA, GDPR).

#### Root filesystem / sudoers (/etc/sudoers.d, /root) (Data store)

_The NOPASSWD sudoers drop-in and /root/flag.txt (mode 600). Surface 9._

##### T-128 · [T] Modification of Root filesystem / sudoers (/etc/sudoers.d, /root) would go unnoticed — **HIGH** · in E9-T, E15-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

Nothing proves that the contents of Root filesystem / sudoers (/etc/sudoers.d, /root) are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.

_Authenticity, which includes integrity · Code, data and execution integrity_

Path: Reached through E9, E15

**Recommended mitigations:**
- Record a signed hash or use append-only / WORM storage for records that must not change.
- Keep a separate change history rather than updating rows in place for critical records.
- Alert on direct writes that bypass the application path.

##### T-129 · [T] Unrestricted write access to Root filesystem / sudoers (/etc/sudoers.d, /root) — **HIGH** · in E9-T, E15-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

Write access to Root filesystem / sudoers (/etc/sudoers.d, /root) is not meaningfully constrained, so any component or person who reaches it can change or delete any record, regardless of what they were supposed to be able to do.

_Authorization · Authorization_

Path: Reached through E9, E15

**Recommended mitigations:**
- Give each service its own database identity with only the tables and verbs it needs.
- Separate read-only and read-write credentials; keep schema-change rights out of the application account.
- Restrict network access to the store to the components that legitimately use it.

##### T-131 · [I] Sensitive data stored unencrypted in Root filesystem / sudoers (/etc/sudoers.d, /root) — **HIGH** · in E9-I, E15-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

The contents of Root filesystem / sudoers (/etc/sudoers.d, /root) are readable to anyone who obtains the underlying media, a snapshot, a backup file, or an over-privileged account - none of which requires breaking the application at all.

_Confidentiality · Cryptography_

Path: Reached through E9, E15

**Recommended mitigations:**
- Encrypt at rest with keys held in a managed KMS, separated from the data.
- Encrypt sensitive fields individually so a database dump alone is not enough.
- Cover snapshots, replicas and backups with the same protection.

##### T-132 · [I] Weak access control on Root filesystem / sudoers (/etc/sudoers.d, /root) — **HIGH** · in E9-I, E15-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Access to Root filesystem / sudoers (/etc/sudoers.d, /root) depends on a shared or absent credential, so its whole contents are exposed to anyone who reaches it on the network or finds the credential in a config file, image layer or repository.

_Confidentiality · Authentication_

Path: Reached through E9, E15

**Recommended mitigations:**
- Use per-service identities issued and rotated by the platform (IAM roles, workload identity).
- Deny public network access by default; require private networking or an explicit allow-list.
- Check object-storage buckets and shares for anonymous or over-broad grants.

##### T-135 · [I] Sensitive data in Root filesystem / sudoers (/etc/sudoers.d, /root) outlives the device's time in service — **HIGH** · in E9-I, E15-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

When the device is returned, repaired, resold or thrown away, Root filesystem / sudoers (/etc/sudoers.d, /root) still holds patient data and credentials. Whoever handles it next has the device in their hands and all the time they need.

_Confidentiality · Confidentiality · Lifecycle: Decommission_

Path: Reached through E9, E15

**Recommended mitigations:**
- Provide a sanitisation function that erases data and credentials, and say how to use it in the labeling.
- Encrypt with a key that can be destroyed, so erasure does not depend on overwriting every block.
- Revoke the device's identity and credentials on the server side when it leaves service.

##### T-133 · [D] Loss of Root filesystem / sudoers (/etc/sudoers.d, /root) may be unrecoverable — **HIGH** · in E9-D, E15-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

Deletion or corruption of Root filesystem / sudoers (/etc/sudoers.d, /root) - by ransomware, a bad migration, or an angry account with delete rights - has no proven recovery path. Untested backups routinely turn out to be unusable at exactly the wrong moment.

_Availability · Resiliency and recovery_

Path: Reached through E9, E15

**Recommended mitigations:**
- Keep offline or immutable copies that the production credentials cannot delete.
- Restore-test on a schedule and record the achieved recovery time.
- Enable soft delete / versioning and require approval for bulk deletes.

##### T-134 · [D] Resource exhaustion against Root filesystem / sudoers (/etc/sudoers.d, /root) — **HIGH** · in E9-D, E15-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make Root filesystem / sudoers (/etc/sudoers.d, /root) unavailable without any need to break into it.

_Availability · Resiliency and recovery_

Path: Reached through E9, E15

**Recommended mitigations:**
- Set quotas, growth alerts and retention/archival policies.
- Bound query cost and result size; add timeouts and connection limits.

##### T-130 · [R] No access log for Root filesystem / sudoers (/etc/sudoers.d, /root) — **MEDIUM** · in E9-R, E15-R

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Reads and writes against Root filesystem / sudoers (/etc/sudoers.d, /root) are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E9, E15

**Recommended mitigations:**
- Enable native database or object-store audit logging for reads as well as writes.
- Send audit records to a separate account or system so the same compromise cannot erase them.

#### HTTP attack surface (Data flow)

_SQLi login, cookie forgery + IDOR, path traversal, rate-limit bypass, kiosk unlock._

##### T-205 · [T] Traffic on "HTTP attack surface" can be altered in transit — **HIGH** · in E1-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-206 · [T] No end-to-end integrity on "HTTP attack surface" across a trust boundary — **HIGH** · in E1-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-211 · [T] Commands on "HTTP attack surface" can be captured and replayed — **HIGH** · in E1-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

##### T-207 · [I] Data on "HTTP attack surface" is exposed in transit — **HIGH** · in E1-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-208 · [I] Sensitive data leaves a trust boundary on "HTTP attack surface" — **HIGH** · in E1-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-209 · [D] "HTTP attack surface" can be flooded — **HIGH** · in E1-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-210 · [D] Availability of "HTTP attack surface" as a dependency — **HIGH** · in E1-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Diagnostic export / config read (Data flow)

_/admin/export joins the filename with no containment -> traversal._

##### T-243 · [T] Traffic on "Diagnostic export / config read" can be altered in transit — **HIGH** · in E5-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on E5 (DF-6, internal attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-244 · [I] Data on "Diagnostic export / config read" is exposed in transit — **HIGH** · in E5-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on E5 (DF-6, internal attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-245 · [D] Availability of "Diagnostic export / config read" as a dependency — **HIGH** · in E5-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on E5 (DF-6, internal attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Rogue HL7 query (Data flow)

_Any HL7 speaker crafts a valid QRY^Q01 and receives PHI + serial._

##### T-288 · [T] Traffic on "Rogue HL7 query" can be altered in transit — **HIGH** · in E7-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-289 · [T] No end-to-end integrity on "Rogue HL7 query" across a trust boundary — **HIGH** · in E7-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-290 · [I] Data on "Rogue HL7 query" is exposed in transit — **HIGH** · in E7-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-291 · [I] Sensitive data leaves a trust boundary on "Rogue HL7 query" — **HIGH** · in E7-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "GlucoSense CGM-3000 appliance (Raspberry Pi 5)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-292 · [D] "Rogue HL7 query" can be flooded — **HIGH** · in E7-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-293 · [D] Availability of "Rogue HL7 query" as a dependency — **HIGH** · in E7-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; cleartext on a network assumed hostile; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Crosses TB-1, TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### SSH foothold (Data flow)

_Password-auth SSH; biomed's password is dictionary-crackable._

##### T-294 · [T] No end-to-end integrity on "SSH foothold" across a trust boundary — **HIGH** · in E8-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-1, TB-3 via E8 (DF-14, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-298 · [T] Code delivered over "SSH foothold" is not authenticated end to end — **HIGH** · in E8-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

Path: Crosses TB-1, TB-3 via E8 (DF-14, external attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

##### T-295 · [I] Sensitive data leaves a trust boundary on "SSH foothold" — **HIGH** · in E8-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Untrusted lab network + BLE RF" / "Host OS / root (SSH)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-1, TB-3 via E8 (DF-14, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-296 · [D] "SSH foothold" can be flooded — **HIGH** · in E8-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-1, TB-3 via E8 (DF-14, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-297 · [D] Availability of "SSH foothold" as a dependency — **HIGH** · in E8-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from Unauthenticated network client; via a service / maintenance interface. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-1, TB-3 via E8 (DF-14, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Privilege escalation (Data flow)

_NOPASSWD sudo on /usr/bin/awk (GTFOBins) spawns a root shell._

##### T-299 · [T] Traffic on "Privilege escalation" can be altered in transit — **HIGH** · in E9-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on E9 (DF-15, internal attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-302 · [T] Code delivered over "Privilege escalation" is not authenticated end to end — **HIGH** · in E9-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

Path: Travels on E9 (DF-15, internal attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

##### T-300 · [I] Data on "Privilege escalation" is exposed in transit — **HIGH** · in E9-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on E9 (DF-15, internal attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-301 · [D] Availability of "Privilege escalation" as a dependency — **HIGH** · in E9-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on E9 (DF-15, internal attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### USB port access (Data flow)

_BadUSB keystroke injection, auto-mounted mass storage, a bootable stick, and imaging the SD card off the device._

##### T-303 · [T] Traffic on "USB port access" can be altered in transit — **HIGH** · in E10-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-304 · [T] No end-to-end integrity on "USB port access" across a trust boundary — **HIGH** · in E10-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-310 · [T] Code delivered over "USB port access" is not authenticated end to end — **HIGH** · in E10-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

##### T-305 · [I] Data on "USB port access" is exposed in transit — **HIGH** · in E10-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-306 · [I] Sensitive data leaves a trust boundary on "USB port access" — **HIGH** · in E10-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Unattended bedside (physical access)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-307 · [I] Sensitive data moved by file share or physical transfer — **HIGH** · in E10-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.

_Confidentiality · Confidentiality_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Replace manual transfer with an authenticated, logged interface.
- Encrypt media and files at rest, and track custody.
- Set an expiry on the copy and verify deletion.

##### T-308 · [D] "USB port access" can be flooded — **HIGH** · in E10-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-309 · [D] Availability of "USB port access" as a dependency — **HIGH** · in E10-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-4 via E10 (DF-16, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Bluetooth pairing / GATT access (Data flow)

_Just Works pairing of an HID keyboard, GATT enumeration of the advertiser, and RF flooding of the controller — all from outside the bay._

##### T-311 · [T] Traffic on "Bluetooth pairing / GATT access" can be altered in transit — **HIGH** · in E11-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-312 · [T] No end-to-end integrity on "Bluetooth pairing / GATT access" across a trust boundary — **HIGH** · in E11-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-317 · [T] Commands on "Bluetooth pairing / GATT access" can be captured and replayed — **HIGH** · in E11-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

##### T-318 · [T] "Bluetooth pairing / GATT access" relies on the security of the wireless link alone — **HIGH** · in E11-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

Pairing and link encryption are the only protection on this flow. A weakness in the radio protocol or its stack - and they are found regularly - leaves nothing underneath to protect what the device receives.

_Authenticity, which includes integrity · Cryptography · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Add application-layer authentication and integrity beneath the link, so the payload is protected whatever happens to the radio protocol.
- Use the strongest pairing mode the protocol offers and refuse to fall back to a weaker one.
- Reject connections the device has not been explicitly paired or provisioned for.

##### T-313 · [I] Data on "Bluetooth pairing / GATT access" is exposed in transit — **HIGH** · in E11-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-314 · [I] Sensitive data leaves a trust boundary on "Bluetooth pairing / GATT access" — **HIGH** · in E11-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Unattended bedside (physical access)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-315 · [D] "Bluetooth pairing / GATT access" can be flooded — **HIGH** · in E11-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-316 · [D] Availability of "Bluetooth pairing / GATT access" as a dependency — **HIGH** · in E11-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; within radio range (Bluetooth / BLE); one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-4 via E11 (DF-17, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Unattended panel use (Data flow)

_Anyone in the bay can read the panel and drive it: kiosk PIN guessing, gesture escape to the browser, on-screen keyboard._

##### T-319 · [T] Traffic on "Unattended panel use" can be altered in transit — **HIGH** · in E12-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-320 · [T] No end-to-end integrity on "Unattended panel use" across a trust boundary — **HIGH** · in E12-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-321 · [I] Data on "Unattended panel use" is exposed in transit — **HIGH** · in E12-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-322 · [I] Sensitive data leaves a trust boundary on "Unattended panel use" — **HIGH** · in E12-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Unattended bedside (physical access)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-323 · [I] Sensitive data moved by file share or physical transfer — **HIGH** · in E12-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.

_Confidentiality · Confidentiality_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Replace manual transfer with an authenticated, logged interface.
- Encrypt media and files at rest, and track custody.
- Set an expiry on the copy and verify deletion.

##### T-324 · [D] "Unattended panel use" can be flooded — **HIGH** · in E12-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-325 · [D] Availability of "Unattended panel use" as a dependency — **HIGH** · in E12-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from Visitor at the bedside; needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-4 via E12 (DF-18, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Removable-media config copy (Data flow)

_Diagnostic dumps written to a USB stick and config restored from one — the device serial and the MQTT credentials travel with them._

##### T-352 · [T] Traffic on "Removable-media config copy" can be altered in transit — **HIGH** · in E14-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on E14 (DF-22, internal attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-353 · [I] Data on "Removable-media config copy" is exposed in transit — **HIGH** · in E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on E14 (DF-22, internal attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-354 · [I] Sensitive data moved by file share or physical transfer — **HIGH** · in E14-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.

_Confidentiality · Confidentiality_

Path: Travels on E14 (DF-22, internal attack surface)

**Recommended mitigations:**
- Replace manual transfer with an authenticated, logged interface.
- Encrypt media and files at rest, and track custody.
- Set an expiry on the copy and verify deletion.

##### T-355 · [D] Availability of "Removable-media config copy" as a dependency — **HIGH** · in E14-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on E14 (DF-22, internal attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Auto-mount + udev rule execution (Data flow)

_Mount helpers and udev rules run as root the moment a device enumerates, so removable media reaches the root filesystem without anyone logging in._

##### T-356 · [T] Traffic on "Auto-mount + udev rule execution" can be altered in transit — **HIGH** · in E15-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-357 · [T] No end-to-end integrity on "Auto-mount + udev rule execution" across a trust boundary — **HIGH** · in E15-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

##### T-363 · [T] Code delivered over "Auto-mount + udev rule execution" is not authenticated end to end — **HIGH** · in E15-T

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

##### T-358 · [I] Data on "Auto-mount + udev rule execution" is exposed in transit — **HIGH** · in E15-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-359 · [I] Sensitive data leaves a trust boundary on "Auto-mount + udev rule execution" — **HIGH** · in E15-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "GlucoSense CGM-3000 appliance (Raspberry Pi 5)" / "Host OS / root (SSH)". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

##### T-360 · [I] Sensitive data moved by file share or physical transfer — **HIGH** · in E15-I

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.

_Confidentiality · Confidentiality_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Replace manual transfer with an authenticated, logged interface.
- Encrypt media and files at rest, and track custody.
- Set an expiry on the copy and verify deletion.

##### T-361 · [D] "Auto-mount + udev rule execution" can be flooded — **HIGH** · in E15-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

##### T-362 · [D] Availability of "Auto-mount + udev rule execution" as a dependency — **HIGH** · in E15-D

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Crosses TB-2, TB-3 via E15 (DF-23, internal attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Clinician / caregiver (Entity)

_Reads glucose and hypo/hyper alarms on the console and bedside kiosk, and acts on them._

##### T-04 · [S] Single-factor credentials for a high-value identity — **HIGH** · in E2-S, E3-S

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-001)

_Exploitability: needs unsupervised physical access; one step behind a trust boundary. Impact: can affect patient safety: Clinical data, Alarms._

_Spoofing — violates Authentication_

A stolen, phished, reused or brute-forced password is enough to fully impersonate Clinician / caregiver. Because this identity is privileged or reaches sensitive data, one credential compromise is one full breach.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-001 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The clinician doses insulin and responds to lows based on what the console/kiosk shows. Wrong or missing readings and suppressed alarms lead to a wrong or withheld clinical decision.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Reached through E2, E3

**Recommended mitigations:**
- Require multi-factor authentication, phishing-resistant (WebAuthn/FIDO2) for administrators.
- Add credential-stuffing defences: breached-password checks, lockout or progressive delays.
- Alert on logins from new devices, locations or impossible travel.

##### T-05 · [R] Actions by Clinician / caregiver are not attributable — **LOW** · in E2-R, E3-R

Exploitability **M** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Clinician / caregiver did. Clinician / caregiver can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E2, E3

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

#### CGM sensor + BLE gateway (Entity)

_The wearable sensor front end that publishes legitimate glucose readings and alarm state onto glucose/#._

##### T-136 · [S] Single-factor credentials for a high-value identity — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-070)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data, Alarms._

_Spoofing — violates Authentication_

A stolen, phished, reused or brute-forced password is enough to fully impersonate CGM sensor + BLE gateway. Because this identity is privileged or reaches sensitive data, one credential compromise is one full breach.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-070 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Source of truth for glucose and alarms; the value a forged reading has to be told apart from.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Require multi-factor authentication, phishing-resistant (WebAuthn/FIDO2) for administrators.
- Add credential-stuffing defences: breached-password checks, lockout or progressive delays.
- Alert on logins from new devices, locations or impossible travel.

##### T-137 · [R] Actions by CGM sensor + BLE gateway are not attributable — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what CGM sensor + BLE gateway did. CGM sensor + BLE gateway can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

#### Glucose telemetry (MQTT glucose/#, retained) (Data store)

_Per-patient readings and alarm state. A forged retained message persists to later subscribers._

##### T-116 · [T] Modification of Glucose telemetry (MQTT glucose/#, retained) would go unnoticed — **MEDIUM** · in C2-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-063)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data, Alarms._

_Tampering — violates Integrity_

Nothing proves that the contents of Glucose telemetry (MQTT glucose/#, retained) are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-063 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Record a signed hash or use append-only / WORM storage for records that must not change.
- Keep a separate change history rather than updating rows in place for critical records.
- Alert on direct writes that bypass the application path.

##### T-123 · [T] Clinical data at Glucose telemetry (MQTT glucose/#, retained) can be altered or substituted — **MEDIUM** · in C2-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-066)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Glucose telemetry (MQTT glucose/#, retained), or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-066 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-125 · [T] Alarm conditions or thresholds at Glucose telemetry (MQTT glucose/#, retained) can be tampered with — **MEDIUM** · in C2-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-068)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Glucose telemetry (MQTT glucose/#, retained). An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-068 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-120 · [D] Loss of Glucose telemetry (MQTT glucose/#, retained) may be unrecoverable — **MEDIUM** · in C2-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-064)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data, Alarms._

_Denial of service — violates Availability_

Deletion or corruption of Glucose telemetry (MQTT glucose/#, retained) - by ransomware, a bad migration, or an angry account with delete rights - has no proven recovery path. Untested backups routinely turn out to be unusable at exactly the wrong moment.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-064 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Keep offline or immutable copies that the production credentials cannot delete.
- Restore-test on a schedule and record the achieved recovery time.
- Enable soft delete / versioning and require approval for bulk deletes.

##### T-121 · [D] Resource exhaustion against Glucose telemetry (MQTT glucose/#, retained) — **MEDIUM** · in C2-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-065)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data, Alarms._

_Denial of service — violates Availability_

Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make Glucose telemetry (MQTT glucose/#, retained) unavailable without any need to break into it.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-065 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Set quotas, growth alerts and retention/archival policies.
- Bound query cost and result size; add timeouts and connection limits.

##### T-124 · [D] Clinical data from Glucose telemetry (MQTT glucose/#, retained) may be unavailable when a decision has to be made — **MEDIUM** · in C2-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-067)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Glucose telemetry (MQTT glucose/#, retained) unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-067 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-126 · [D] Alarm delivery through Glucose telemetry (MQTT glucose/#, retained) can be blocked, delayed or flooded — **MEDIUM** · in C2-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-069)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Glucose telemetry (MQTT glucose/#, retained), so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-069 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-011 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-119 · [I] Sensitive data stored unencrypted in Glucose telemetry (MQTT glucose/#, retained) — **LOW** · in C2-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

The contents of Glucose telemetry (MQTT glucose/#, retained) are readable to anyone who obtains the underlying media, a snapshot, a backup file, or an over-privileged account - none of which requires breaking the application at all.

_Confidentiality · Cryptography_

**Recommended mitigations:**
- Encrypt at rest with keys held in a managed KMS, separated from the data.
- Encrypt sensitive fields individually so a database dump alone is not enough.
- Cover snapshots, replicas and backups with the same protection.

##### T-122 · [I] Sensitive data in Glucose telemetry (MQTT glucose/#, retained) outlives the device's time in service — **LOW** · in C2-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

When the device is returned, repaired, resold or thrown away, Glucose telemetry (MQTT glucose/#, retained) still holds patient data and credentials. Whoever handles it next has the device in their hands and all the time they need.

_Confidentiality · Confidentiality · Lifecycle: Decommission_

**Recommended mitigations:**
- Provide a sanitisation function that erases data and credentials, and say how to use it in the labeling.
- Encrypt with a key that can be destroyed, so erasure does not depend on overwriting every block.
- Revoke the device's identity and credentials on the server side when it leaves service.

##### T-117 · [R] No access log for Glucose telemetry (MQTT glucose/#, retained) — **LOW** · in C2-R

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Reads and writes against Glucose telemetry (MQTT glucose/#, retained) are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Enable native database or object-store audit logging for reads as well as writes.
- Send audit records to a separate account or system so the same compromise cannot erase them.

##### T-118 · [R] Regulated records in Glucose telemetry (MQTT glucose/#, retained) without a full audit trail — **LOW** · in C2-R

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Glucose telemetry (MQTT glucose/#, retained) holds regulated personal data but cannot produce a tamper-evident record of who accessed which record. Beyond the security problem, this is usually a direct compliance failure and makes breach notification impossible to scope.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Enable per-record access auditing with tamper-evident storage and defined retention.
- Review audit trails routinely rather than only after an incident.
- Map the retention period to the regulation that applies (e.g. HIPAA, GDPR).

##### T-127 · [R] Alarm history at Glucose telemetry (MQTT glucose/#, retained) is not reliable evidence — **LOW** · in C2-R

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Glucose telemetry (MQTT glucose/#, retained).

_Authenticity, which includes integrity · Event detection and logging_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

#### Legitimate glucose publish (Data flow)

_Real readings + alarm state onto glucose/<patient>._

##### T-249 · [T] Traffic on "Legitimate glucose publish" can be altered in transit — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-146)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data, Alarms._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-146 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-8

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-252 · [T] Clinical data at Legitimate glucose publish can be altered or substituted — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-148)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Legitimate glucose publish, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-148 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-8

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-254 · [T] Alarm conditions or thresholds at Legitimate glucose publish can be tampered with — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-150)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Legitimate glucose publish. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-150 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-8

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-251 · [D] Availability of "Legitimate glucose publish" as a dependency — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-147)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data, Alarms._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-147 · Produces clinical data used for decisions · Generates, carries or displays alarms**  
> **Harm:** A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-8

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-253 · [D] Clinical data from Legitimate glucose publish may be unavailable when a decision has to be made — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-149)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Legitimate glucose publish unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-149 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-8

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-255 · [D] Alarm delivery through Legitimate glucose publish can be blocked, delayed or flooded — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-151)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Legitimate glucose publish, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-151 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-8

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-250 · [I] Data on "Legitimate glucose publish" is exposed in transit — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-8

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### Bedside display feed (Data flow)

_Glucose + alarm state pushed to the kiosk._

##### T-272 · [T] Traffic on "Bedside display feed" can be altered in transit — **MEDIUM** · in C3-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-163)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-163 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-11

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-275 · [T] Alarm conditions or thresholds at Bedside display feed can be tampered with — **MEDIUM** · in C3-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-165)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Bedside display feed. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-165 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-11

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-277 · [T] Clinical data at Bedside display feed can be altered or substituted — **MEDIUM** · in C3-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-167)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Bedside display feed, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-167 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-11

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-274 · [D] Availability of "Bedside display feed" as a dependency — **MEDIUM** · in C3-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-164)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms, Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-164 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-11

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-276 · [D] Alarm delivery through Bedside display feed can be blocked, delayed or flooded — **MEDIUM** · in C3-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-166)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Bedside display feed, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-166 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-11

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-278 · [D] Clinical data from Bedside display feed may be unavailable when a decision has to be made — **MEDIUM** · in C3-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-168)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Bedside display feed unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-168 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-008 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-11

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-273 · [I] Data on "Bedside display feed" is exposed in transit — **LOW** · in C3-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-11

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### Touch input / rendered display (Data flow)

_Touch events into the kiosk session on tty1, and the glucose trend and alarm view rendered back to the panel._

##### T-326 · [T] Traffic on "Touch input / rendered display" can be altered in transit — **MEDIUM** · in C5-T, C6-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-176)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms, Clinical data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-176 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-19

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-329 · [T] Alarm conditions or thresholds at Touch input / rendered display can be tampered with — **MEDIUM** · in C5-T, C6-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-178)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Touch input / rendered display. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-178 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-19

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

##### T-331 · [T] Clinical data at Touch input / rendered display can be altered or substituted — **MEDIUM** · in C5-T, C6-T

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-180)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Touch input / rendered display, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-180 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-19

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

##### T-328 · [D] Availability of "Touch input / rendered display" as a dependency — **MEDIUM** · in C5-D, C6-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-177)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms, Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-177 · Generates, carries or displays alarms · Produces clinical data used for decisions**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-19

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

##### T-330 · [D] Alarm delivery through Touch input / rendered display can be blocked, delayed or flooded — **MEDIUM** · in C5-D, C6-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-179)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Touch input / rendered display, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-179 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-19

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

##### T-332 · [D] Clinical data from Touch input / rendered display may be unavailable when a decision has to be made — **MEDIUM** · in C5-D, C6-D

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-181)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Touch input / rendered display unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-181 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-19

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

##### T-327 · [I] Data on "Touch input / rendered display" is exposed in transit — **LOW** · in C5-I, C6-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-19

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### Hypo / hyper alarm path (Asset)

_The end-to-end path that turns a real low or high into an alarm the clinician sees and acts on._

##### T-142 · [D] Availability of the asset Hypo / hyper alarm path — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-071)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms, Device control._

_Denial of service — violates Availability_

This asset is business- or safety-critical. Loss of access to it - destruction, encryption by ransomware, or an outage of whatever provides it - is a top-level business consequence, not just a technical one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-071 · Generates, carries or displays alarms · Controls or actuates therapy / diagnosis**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** If a real hypoglycaemia alarm is suppressed (by a forged reading or a frozen display), the last warning before harm is gone.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: SEC-HAZ-001, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Define the acceptable downtime and data loss (RTO/RPO) and test against them.
- Keep an independent recovery path that a single compromise cannot reach.
- Document the manual fallback that runs while the asset is unavailable.

##### T-141 · [I] Confidentiality of the asset Hypo / hyper alarm path — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Hypo / hyper alarm path is a protected asset carrying sensitive value. Every element that stores, carries or can reach it inherits its classification - and it is usually the elements nobody thought of (exports, reports, caches, test data) that expose it.

_Confidentiality · Confidentiality_

**Recommended mitigations:**
- Trace every element that touches this asset and confirm each one carries the same classification.
- Look for the secondary copies: exports, analytics, test fixtures, screenshots, support tooling.
- Define who is allowed to see it and review that list.

#### User store (cgm.db, SQLite) (Data store)

_Seeded username/role/password rows queried by the login. Surface 1._

##### T-98 · [T] Modification of User store (cgm.db, SQLite) would go unnoticed — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

Nothing proves that the contents of User store (cgm.db, SQLite) are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.

_Authenticity, which includes integrity · Code, data and execution integrity_

**Recommended mitigations:**
- Record a signed hash or use append-only / WORM storage for records that must not change.
- Keep a separate change history rather than updating rows in place for critical records.
- Alert on direct writes that bypass the application path.

##### T-99 · [T] Unrestricted write access to User store (cgm.db, SQLite) — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

Write access to User store (cgm.db, SQLite) is not meaningfully constrained, so any component or person who reaches it can change or delete any record, regardless of what they were supposed to be able to do.

_Authorization · Authorization_

**Recommended mitigations:**
- Give each service its own database identity with only the tables and verbs it needs.
- Separate read-only and read-write credentials; keep schema-change rights out of the application account.
- Restrict network access to the store to the components that legitimately use it.

##### T-102 · [I] Sensitive data stored unencrypted in User store (cgm.db, SQLite) — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

The contents of User store (cgm.db, SQLite) are readable to anyone who obtains the underlying media, a snapshot, a backup file, or an over-privileged account - none of which requires breaking the application at all.

_Confidentiality · Cryptography_

**Recommended mitigations:**
- Encrypt at rest with keys held in a managed KMS, separated from the data.
- Encrypt sensitive fields individually so a database dump alone is not enough.
- Cover snapshots, replicas and backups with the same protection.

##### T-103 · [I] Weak access control on User store (cgm.db, SQLite) — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Access to User store (cgm.db, SQLite) depends on a shared or absent credential, so its whole contents are exposed to anyone who reaches it on the network or finds the credential in a config file, image layer or repository.

_Confidentiality · Authentication_

**Recommended mitigations:**
- Use per-service identities issued and rotated by the platform (IAM roles, workload identity).
- Deny public network access by default; require private networking or an explicit allow-list.
- Check object-storage buckets and shares for anonymous or over-broad grants.

##### T-106 · [I] Sensitive data in User store (cgm.db, SQLite) outlives the device's time in service — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

When the device is returned, repaired, resold or thrown away, User store (cgm.db, SQLite) still holds patient data and credentials. Whoever handles it next has the device in their hands and all the time they need.

_Confidentiality · Confidentiality · Lifecycle: Decommission_

**Recommended mitigations:**
- Provide a sanitisation function that erases data and credentials, and say how to use it in the labeling.
- Encrypt with a key that can be destroyed, so erasure does not depend on overwriting every block.
- Revoke the device's identity and credentials on the server side when it leaves service.

##### T-104 · [D] Loss of User store (cgm.db, SQLite) may be unrecoverable — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

Deletion or corruption of User store (cgm.db, SQLite) - by ransomware, a bad migration, or an angry account with delete rights - has no proven recovery path. Untested backups routinely turn out to be unusable at exactly the wrong moment.

_Availability · Resiliency and recovery_

**Recommended mitigations:**
- Keep offline or immutable copies that the production credentials cannot delete.
- Restore-test on a schedule and record the achieved recovery time.
- Enable soft delete / versioning and require approval for bulk deletes.

##### T-105 · [D] Resource exhaustion against User store (cgm.db, SQLite) — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make User store (cgm.db, SQLite) unavailable without any need to break into it.

_Availability · Resiliency and recovery_

**Recommended mitigations:**
- Set quotas, growth alerts and retention/archival policies.
- Bound query cost and result size; add timeouts and connection limits.

##### T-100 · [R] No access log for User store (cgm.db, SQLite) — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Reads and writes against User store (cgm.db, SQLite) are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Enable native database or object-store audit logging for reads as well as writes.
- Send audit records to a separate account or system so the same compromise cannot erase them.

##### T-101 · [R] Regulated records in User store (cgm.db, SQLite) without a full audit trail — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

User store (cgm.db, SQLite) holds regulated personal data but cannot produce a tamper-evident record of who accessed which record. Beyond the security problem, this is usually a direct compliance failure and makes breach notification impossible to scope.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Enable per-record access auditing with tamper-evident storage and defined retention.
- Review audit trails routinely rather than only after an incident.
- Map the retention period to the regulation that applies (e.g. HIPAA, GDPR).

#### Patient glucose data / PHI (Asset)

_Per-patient readings, MRNs and demographics across HL7, MQTT and BLE._

##### T-140 · [T] Integrity of the asset Patient glucose data / PHI — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

If Patient glucose data / PHI can be altered without detection, decisions made from it are wrong in a way nobody notices. Corruption of a valuable record is often more damaging, and much harder to spot, than its disclosure.

_Authenticity, which includes integrity · Code, data and execution integrity_

**Recommended mitigations:**
- Establish an authoritative source and reconcile copies against it.
- Keep a tamper-evident history of changes with attribution.

##### T-138 · [I] Confidentiality of the asset Patient glucose data / PHI — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Patient glucose data / PHI is a protected asset carrying sensitive value. Every element that stores, carries or can reach it inherits its classification - and it is usually the elements nobody thought of (exports, reports, caches, test data) that expose it.

_Confidentiality · Confidentiality_

**Recommended mitigations:**
- Trace every element that touches this asset and confirm each one carries the same classification.
- Look for the secondary copies: exports, analytics, test fixtures, screenshots, support tooling.
- Define who is allowed to see it and review that list.

##### T-139 · [D] Availability of the asset Patient glucose data / PHI — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

This asset is business- or safety-critical. Loss of access to it - destruction, encryption by ransomware, or an outage of whatever provides it - is a top-level business consequence, not just a technical one.

_Availability · Resiliency and recovery_

**Recommended mitigations:**
- Define the acceptable downtime and data loss (RTO/RPO) and test against them.
- Keep an independent recovery path that a single compromise cannot reach.
- Document the manual fallback that runs while the asset is unavailable.

#### Login query (Data flow)

_String-built SELECT against the user table (SQLi)._

##### T-240 · [T] Traffic on "Login query" can be altered in transit — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on DF-5

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-241 · [I] Data on "Login query" is exposed in transit — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-5

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-242 · [D] Availability of "Login query" as a dependency — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on DF-5

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Console telemetry (Data flow)

_Console reads current glucose/alarm state to display._

##### T-246 · [T] Traffic on "Console telemetry" can be altered in transit — **LOW** · in C3-T

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on DF-7

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-247 · [I] Data on "Console telemetry" is exposed in transit — **LOW** · in C3-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-7

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-248 · [D] Availability of "Console telemetry" as a dependency — **LOW** · in C3-D

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on DF-7

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Retained telemetry (Data flow)

_Broker persists the latest retained reading/alarm per topic._

##### T-256 · [T] Traffic on "Retained telemetry" can be altered in transit — **LOW** · in C2-T

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on DF-9

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-257 · [I] Data on "Retained telemetry" is exposed in transit — **LOW** · in C2-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-9

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-258 · [D] Availability of "Retained telemetry" as a dependency — **LOW** · in C2-D

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on DF-9

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### HCI advertising control (Data flow)

_The advertiser drives the same controller through BlueZ, so whoever owns bluetoothd owns what the device broadcasts._

##### T-364 · [T] Traffic on "HCI advertising control" can be altered in transit — **LOW** · in C1-T, C4-T

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

Path: Travels on DF-24

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

##### T-365 · [I] Data on "HCI advertising control" is exposed in transit — **LOW** · in C1-I, C4-I

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-24

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

##### T-366 · [D] Availability of "HCI advertising control" as a dependency — **LOW** · in C1-D, C4-D

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

Path: Travels on DF-24

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### Device & broker credentials (Asset)

_MQTT creds, Flask session secret, device serial, biomed SSH password._

##### T-143 · [I] Confidentiality of the asset Device & broker credentials — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Device & broker credentials is a protected asset carrying sensitive value. Every element that stores, carries or can reach it inherits its classification - and it is usually the elements nobody thought of (exports, reports, caches, test data) that expose it.

_Confidentiality · Confidentiality · Multi-patient_

**Recommended mitigations:**
- Trace every element that touches this asset and confirm each one carries the same classification.
- Look for the secondary copies: exports, analytics, test fixtures, screenshots, support tooling.
- Define who is allowed to see it and review that list.

##### T-144 · [I] Exposure of the secret Device & broker credentials — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Secrets leak through source control, build logs, container images, environment dumps, error pages and backups. A leaked secret hands over every privilege it grants, and its use by an attacker is indistinguishable from legitimate use.

_Confidentiality · Cryptography · Lifecycle: Manufacturing · Multi-patient_

**Recommended mitigations:**
- Hold secrets in a managed secret store; inject at runtime, never bake into images or repos.
- Rotate on a schedule and immediately on suspicion; make rotation cheap enough to actually do.
- Scan repositories, logs and images for secret material continuously.

##### T-145 · [D] Availability of the asset Device & broker credentials — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

This asset is business- or safety-critical. Loss of access to it - destruction, encryption by ransomware, or an outage of whatever provides it - is a top-level business consequence, not just a technical one.

_Availability · Resiliency and recovery · Multi-patient_

**Recommended mitigations:**
- Define the acceptable downtime and data loss (RTO/RPO) and test against them.
- Keep an independent recovery path that a single compromise cannot reach.
- Document the manual fallback that runs while the asset is unavailable.

## 5. Safety hand-off

Security risk and patient safety risk are kept in two separate processes, each with its own scoring and its own acceptance decision, connected by a documented hand-off (FDA premarket cybersecurity guidance, February 2026, section V.A.2; AAMI TIR57:2016/(R)2023 and ANSI/AAMI SW96:2023). Security risk is rated here on exploitability and security impact, not on probability, and the severity of harm never changes it. Patient safety is the most severe kind of security impact, so a threat that can reach a safety function is rated High impact and handed off to the ISO 14971 safety risk management file as a cause of a hazardous situation. There, because no one can estimate how likely an attack is, the exploit is assumed to occur (worst case), the severity of harm is assessed, and the acceptability of the safety risk is decided.

Each row is a security threat whose impact is High because it can reach a safety function. It goes into the safety risk management file (CGM-3000 Risk Management File (ISO 14971), RMF-CGM-3000 rev A) as a cause of the hazardous situation shown. No probability is given: the exploit is assumed to occur.

| Hand-off ref | Threat | Element | Hazardous situation | Harm | Severity of harm (ISO 14971) | Probability | Safety file ref | Safety acceptability | Security risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SEC-HAZ-001 | T-04 [S] Single-factor credentials for a high-value identity | Clinician / caregiver | The clinician doses insulin and responds to lows based on what the console/kiosk shows. Wrong or missing readings and suppressed alarms lead to a wrong or withheld clinical decision. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-004 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-002 | T-08 [S] Clients cannot verify they are talking to the real Web admin console (Flask) | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-003 | T-09 [T] Untrusted input reaches Web admin console (Flask) without strict validation | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-004 | T-10 [T] Integrity of the code and configuration of Web admin console (Flask) | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-005 | T-14 [D] Web admin console (Flask) has no protection against resource exhaustion | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-006 | T-16 [T] Updates to Web admin console (Flask) are installed without cryptographic authentication | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-007 | T-17 [T] Third-party software in Web admin console (Flask) is not traced to an SBOM | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-008 | T-19 [T] Clinical data at Web admin console (Flask) can be altered or substituted | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-009 | T-20 [D] Clinical data from Web admin console (Flask) may be unavailable when a decision has to be made | Web admin console (Flask) | The console is where a clinician reads glucose trends and acknowledges alarms; a compromise that alters what it shows biases a dosing decision. | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-010 | T-21 [S] HL7 MLLP listener accepts unauthenticated callers | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-011 | T-22 [S] Clients cannot verify they are talking to the real HL7 MLLP listener | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-012 | T-23 [T] Untrusted input reaches HL7 MLLP listener without strict validation | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-013 | T-24 [T] Integrity of the code and configuration of HL7 MLLP listener | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-014 | T-28 [D] HL7 MLLP listener has no protection against resource exhaustion | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-015 | T-30 [T] Updates to HL7 MLLP listener are installed without cryptographic authentication | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-016 | T-31 [T] Clinical data at HL7 MLLP listener can be altered or substituted | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-017 | T-32 [D] Clinical data from HL7 MLLP listener may be unavailable when a decision has to be made | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | Treatment is delayed, or a decision is made without information that was available yesterday. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-018 | T-369 [S] Unauthenticated inbound flow "HL7 v2 query / result (MLLP)" | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-019 | T-371 [S] Unauthenticated inbound flow "Rogue HL7 query" | HL7 MLLP listener | Discloses per-patient glucose results and the device serial to any HL7 speaker; wrong or leaked results can misinform a downstream clinical decision. | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-020 | T-33 [S] Clients cannot verify they are talking to the real MQTT broker (mosquitto) | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-021 | T-34 [T] Untrusted input reaches MQTT broker (mosquitto) without strict validation | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-022 | T-35 [T] Integrity of the code and configuration of MQTT broker (mosquitto) | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-023 | T-39 [D] MQTT broker (mosquitto) has no protection against resource exhaustion | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-024 | T-40 [E] Coarse authorisation in MQTT broker (mosquitto) | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-025 | T-41 [T] Updates to MQTT broker (mosquitto) are installed without cryptographic authentication | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-026 | T-42 [T] Third-party software in MQTT broker (mosquitto) is not traced to an SBOM | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-027 | T-43 [E] MQTT broker (mosquitto) runs software that no longer receives security fixes | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-028 | T-45 [T] Therapy parameters handled by MQTT broker (mosquitto) can be altered without detection | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-029 | T-46 [E] Therapy control functions in MQTT broker (mosquitto) are reachable without a clinical authorisation decision | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-030 | T-47 [D] Loss of MQTT broker (mosquitto) removes control of therapy | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-031 | T-49 [T] Alarm conditions or thresholds at MQTT broker (mosquitto) can be tampered with | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-032 | T-50 [D] Alarm delivery through MQTT broker (mosquitto) can be blocked, delayed or flooded | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-033 | T-52 [T] Clinical data at MQTT broker (mosquitto) can be altered or substituted | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-034 | T-53 [D] Clinical data from MQTT broker (mosquitto) may be unavailable when a decision has to be made | MQTT broker (mosquitto) | A recovered credential can WRITE glucose/# even though it cannot READ it: a forged 'IN_RANGE' reading masks a true hypoglycaemia, suppresses its alarm, and drives an automated-delivery / dosing decision toward under-treatment. | Treatment is delayed, or a decision is made without information that was available yesterday. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-035 | T-54 [S] BLE advertiser (runs as root) accepts unauthenticated callers | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-036 | T-55 [S] Clients cannot verify they are talking to the real BLE advertiser (runs as root) | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-037 | T-56 [T] Untrusted input reaches BLE advertiser (runs as root) without strict validation | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-038 | T-57 [T] Integrity of the code and configuration of BLE advertiser (runs as root) | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-039 | T-61 [D] BLE advertiser (runs as root) has no protection against resource exhaustion | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-040 | T-65 [T] Updates to BLE advertiser (runs as root) are installed without cryptographic authentication | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-041 | T-66 [T] Clinical data at BLE advertiser (runs as root) can be altered or substituted | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-042 | T-67 [D] Clinical data from BLE advertiser (runs as root) may be unavailable when a decision has to be made | BLE advertiser (runs as root) | Broadcasts patient-linked data over the air. Confidentiality only here, but the process runs as root, so its compromise is a host compromise (CWE-250). | Treatment is delayed, or a decision is made without information that was available yesterday. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-043 | T-68 [S] Bedside kiosk (Chromium / matchbox on DSI panel) accepts unauthenticated callers | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-044 | T-69 [S] Clients cannot verify they are talking to the real Bedside kiosk (Chromium / matchbox on DSI panel) | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-045 | T-70 [T] Untrusted input reaches Bedside kiosk (Chromium / matchbox on DSI panel) without strict validation | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-046 | T-71 [T] Integrity of the code and configuration of Bedside kiosk (Chromium / matchbox on DSI panel) | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-047 | T-75 [D] Bedside kiosk (Chromium / matchbox on DSI panel) has no protection against resource exhaustion | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. Care is delayed or cannot be delivered. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-048 | T-76 [E] No effective authorisation model in Bedside kiosk (Chromium / matchbox on DSI panel) | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-049 | T-77 [T] Updates to Bedside kiosk (Chromium / matchbox on DSI panel) are installed without cryptographic authentication | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-050 | T-78 [T] Third-party software in Bedside kiosk (Chromium / matchbox on DSI panel) is not traced to an SBOM | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-051 | T-79 [E] Bedside kiosk (Chromium / matchbox on DSI panel) runs software that no longer receives security fixes | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-052 | T-80 [T] Alarm conditions or thresholds at Bedside kiosk (Chromium / matchbox on DSI panel) can be tampered with | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-053 | T-81 [D] Alarm delivery through Bedside kiosk (Chromium / matchbox on DSI panel) can be blocked, delayed or flooded | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-054 | T-82 [S] Alarms carried by Bedside kiosk (Chromium / matchbox on DSI panel) cannot be shown to be genuine | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-055 | T-84 [T] Clinical data at Bedside kiosk (Chromium / matchbox on DSI panel) can be altered or substituted | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-056 | T-85 [D] Clinical data from Bedside kiosk (Chromium / matchbox on DSI panel) may be unavailable when a decision has to be made | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-057 | T-86 [D] Loss of Bedside kiosk (Chromium / matchbox on DSI panel) delays or prevents care | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-058 | T-367 [S] Unauthenticated inbound flow "Bedside interaction" | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-059 | T-368 [E] Privilege crosses a trust boundary into Bedside kiosk (Chromium / matchbox on DSI panel) | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-060 | T-382 [S] Unauthenticated inbound flow "Touch input / rendered display" | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-061 | T-383 [S] Unauthenticated inbound flow "Paired HID input" | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-062 | T-384 [E] Debug or dormant interface "Paired HID input" reaches Bedside kiosk (Chromium / matchbox on DSI panel) | Bedside kiosk (Chromium / matchbox on DSI panel) | The bedside display is a clinician's at-a-glance view of glucose and alarms; if it is unlocked, frozen or shows the wrong patient, a low can be missed at the bedside. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-063 | T-116 [T] Modification of Glucose telemetry (MQTT glucose/#, retained) would go unnoticed | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-064 | T-120 [D] Loss of Glucose telemetry (MQTT glucose/#, retained) may be unrecoverable | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-065 | T-121 [D] Resource exhaustion against Glucose telemetry (MQTT glucose/#, retained) | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-066 | T-123 [T] Clinical data at Glucose telemetry (MQTT glucose/#, retained) can be altered or substituted | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-067 | T-124 [D] Clinical data from Glucose telemetry (MQTT glucose/#, retained) may be unavailable when a decision has to be made | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | Treatment is delayed, or a decision is made without information that was available yesterday. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-068 | T-125 [T] Alarm conditions or thresholds at Glucose telemetry (MQTT glucose/#, retained) can be tampered with | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-069 | T-126 [D] Alarm delivery through Glucose telemetry (MQTT glucose/#, retained) can be blocked, delayed or flooded | Glucose telemetry (MQTT glucose/#, retained) | The reading and alarm state a clinician or automated-delivery loop consumes. If it can be written with no integrity control, a fabricated 'in range' value hides a real low. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-070 | T-136 [S] Single-factor credentials for a high-value identity | CGM sensor + BLE gateway | Source of truth for glucose and alarms; the value a forged reading has to be told apart from. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-071 | T-142 [D] Availability of the asset Hypo / hyper alarm path | Hypo / hyper alarm path | If a real hypoglycaemia alarm is suppressed (by a forged reading or a frozen display), the last warning before harm is gone. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Unintended, altered or withheld therapy delivered to the patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-072 | T-149 [S] USB host ports (udev auto-mount) accepts unauthenticated callers | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-073 | T-150 [S] Clients cannot verify they are talking to the real USB host ports (udev auto-mount) | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-074 | T-151 [T] Untrusted input reaches USB host ports (udev auto-mount) without strict validation | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-075 | T-152 [T] Integrity of the code and configuration of USB host ports (udev auto-mount) | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-076 | T-156 [D] USB host ports (udev auto-mount) has no protection against resource exhaustion | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-077 | T-157 [E] USB host ports (udev auto-mount) runs with administrative privilege | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-078 | T-158 [E] No effective authorisation model in USB host ports (udev auto-mount) | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-079 | T-159 [E] Injection into a privileged process | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-080 | T-160 [T] Updates to USB host ports (udev auto-mount) are installed without cryptographic authentication | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-081 | T-161 [T] Third-party software in USB host ports (udev auto-mount) is not traced to an SBOM | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-082 | T-162 [T] Alarm conditions or thresholds at USB host ports (udev auto-mount) can be tampered with | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-083 | T-163 [D] Alarm delivery through USB host ports (udev auto-mount) can be blocked, delayed or flooded | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-084 | T-164 [S] Alarms carried by USB host ports (udev auto-mount) cannot be shown to be genuine | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-085 | T-166 [D] Loss of USB host ports (udev auto-mount) delays or prevents care | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-086 | T-374 [S] Unauthenticated inbound flow "USB port access" | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-087 | T-375 [E] Privilege crosses a trust boundary into USB host ports (udev auto-mount) | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-088 | T-376 [E] Debug or dormant interface "USB port access" reaches USB host ports (udev auto-mount) | USB host ports (udev auto-mount) | A USB device that types (BadUSB HID) is the bedside operator: it can silence alarms, edit thresholds in cgm.conf or kill the kiosk, and because the mount helper runs as root, removable media is also a path to persistent control of the alarm path. Nothing at the bedside tells a charging cable from an attack. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-010 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-089 | T-167 [S] Bluetooth stack (BlueZ / bluetoothd, root) accepts unauthenticated callers | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-090 | T-168 [S] Clients cannot verify they are talking to the real Bluetooth stack (BlueZ / bluetoothd, root) | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-091 | T-169 [T] Untrusted input reaches Bluetooth stack (BlueZ / bluetoothd, root) without strict validation | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-092 | T-170 [T] Integrity of the code and configuration of Bluetooth stack (BlueZ / bluetoothd, root) | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-093 | T-174 [D] Bluetooth stack (BlueZ / bluetoothd, root) has no protection against resource exhaustion | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-094 | T-175 [E] Bluetooth stack (BlueZ / bluetoothd, root) runs with administrative privilege | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-095 | T-176 [E] No effective authorisation model in Bluetooth stack (BlueZ / bluetoothd, root) | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-096 | T-177 [E] Injection into a privileged process | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-097 | T-178 [T] Updates to Bluetooth stack (BlueZ / bluetoothd, root) are installed without cryptographic authentication | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-098 | T-179 [T] Third-party software in Bluetooth stack (BlueZ / bluetoothd, root) is not traced to an SBOM | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-099 | T-181 [T] Clinical data at Bluetooth stack (BlueZ / bluetoothd, root) can be altered or substituted | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-100 | T-182 [D] Clinical data from Bluetooth stack (BlueZ / bluetoothd, root) may be unavailable when a decision has to be made | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | Treatment is delayed, or a decision is made without information that was available yesterday. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-101 | T-183 [T] Alarm conditions or thresholds at Bluetooth stack (BlueZ / bluetoothd, root) can be tampered with | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-102 | T-184 [D] Alarm delivery through Bluetooth stack (BlueZ / bluetoothd, root) can be blocked, delayed or flooded | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-103 | T-185 [S] Alarms carried by Bluetooth stack (BlueZ / bluetoothd, root) cannot be shown to be genuine | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-104 | T-377 [S] Unauthenticated inbound flow "Bluetooth pairing / GATT access" | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-105 | T-378 [E] Privilege crosses a trust boundary into Bluetooth stack (BlueZ / bluetoothd, root) | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-106 | T-379 [E] Debug or dormant interface "Bluetooth pairing / GATT access" reaches Bluetooth stack (BlueZ / bluetoothd, root) | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-107 | T-385 [S] Unauthenticated inbound flow "HCI advertising control" | Bluetooth stack (BlueZ / bluetoothd, root) | A keyboard paired from the corridor is an unauthenticated console at the bedside, a rogue GATT client can read the patient-linked advertisement, and flooding the controller drops the sensor link — so glucose stops updating and the hypo alarm never annunciates. | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-108 | T-187 [S] Touchscreen HMI (DSI panel + libinput) accepts unauthenticated callers | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-109 | T-188 [S] Clients cannot verify they are talking to the real Touchscreen HMI (DSI panel + libinput) | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-110 | T-189 [T] Untrusted input reaches Touchscreen HMI (DSI panel + libinput) without strict validation | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-111 | T-190 [T] Integrity of the code and configuration of Touchscreen HMI (DSI panel + libinput) | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-112 | T-194 [D] Touchscreen HMI (DSI panel + libinput) has no protection against resource exhaustion | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. Care is delayed or cannot be delivered. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-113 | T-195 [E] No effective authorisation model in Touchscreen HMI (DSI panel + libinput) | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-114 | T-196 [T] Updates to Touchscreen HMI (DSI panel + libinput) are installed without cryptographic authentication | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-115 | T-197 [T] Third-party software in Touchscreen HMI (DSI panel + libinput) is not traced to an SBOM | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-116 | T-198 [T] Alarm conditions or thresholds at Touchscreen HMI (DSI panel + libinput) can be tampered with | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-117 | T-199 [D] Alarm delivery through Touchscreen HMI (DSI panel + libinput) can be blocked, delayed or flooded | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-118 | T-200 [S] Alarms carried by Touchscreen HMI (DSI panel + libinput) cannot be shown to be genuine | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-119 | T-202 [T] Clinical data at Touchscreen HMI (DSI panel + libinput) can be altered or substituted | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-120 | T-203 [D] Clinical data from Touchscreen HMI (DSI panel + libinput) may be unavailable when a decision has to be made | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-121 | T-204 [D] Loss of Touchscreen HMI (DSI panel + libinput) delays or prevents care | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-122 | T-380 [S] Unauthenticated inbound flow "Unattended panel use" | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-123 | T-381 [E] Privilege crosses a trust boundary into Touchscreen HMI (DSI panel + libinput) | Touchscreen HMI (DSI panel + libinput) | This panel is where a hypo alarm is seen at the bedside. Left on another screen, frozen, dimmed, unlocked by PIN guessing or driven by an injected input device, the alarm is annunciated to nobody and the low is missed. It also shows the patient's name and readings to whoever is standing in the bay. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-124 | T-212 [T] Traffic on "Console session" can be altered in transit | Console session | not described | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-125 | T-213 [T] No end-to-end integrity on "Console session" across a trust boundary | Console session | not described | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-126 | T-216 [D] "Console session" can be flooded | Console session | not described | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-127 | T-217 [D] Availability of "Console session" as a dependency | Console session | not described | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-128 | T-218 [T] Commands on "Console session" can be captured and replayed | Console session | not described | A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-129 | T-219 [T] Clinical data at Console session can be altered or substituted | Console session | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-130 | T-220 [D] Clinical data from Console session may be unavailable when a decision has to be made | Console session | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-002 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-131 | T-221 [T] Traffic on "Bedside interaction" can be altered in transit | Bedside interaction | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-132 | T-222 [T] No end-to-end integrity on "Bedside interaction" across a trust boundary | Bedside interaction | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-133 | T-225 [D] "Bedside interaction" can be flooded | Bedside interaction | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-134 | T-226 [D] Availability of "Bedside interaction" as a dependency | Bedside interaction | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-135 | T-227 [T] Commands on "Bedside interaction" can be captured and replayed | Bedside interaction | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-136 | T-228 [T] Alarm conditions or thresholds at Bedside interaction can be tampered with | Bedside interaction | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-137 | T-229 [D] Alarm delivery through Bedside interaction can be blocked, delayed or flooded | Bedside interaction | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-138 | T-230 [T] Clinical data at Bedside interaction can be altered or substituted | Bedside interaction | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-139 | T-231 [D] Clinical data from Bedside interaction may be unavailable when a decision has to be made | Bedside interaction | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-140 | T-232 [T] Traffic on "HL7 v2 query / result (MLLP)" can be altered in transit | HL7 v2 query / result (MLLP) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-141 | T-233 [T] No end-to-end integrity on "HL7 v2 query / result (MLLP)" across a trust boundary | HL7 v2 query / result (MLLP) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-142 | T-236 [D] "HL7 v2 query / result (MLLP)" can be flooded | HL7 v2 query / result (MLLP) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-143 | T-237 [D] Availability of "HL7 v2 query / result (MLLP)" as a dependency | HL7 v2 query / result (MLLP) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-144 | T-238 [T] Clinical data at HL7 v2 query / result (MLLP) can be altered or substituted | HL7 v2 query / result (MLLP) | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-145 | T-239 [D] Clinical data from HL7 v2 query / result (MLLP) may be unavailable when a decision has to be made | HL7 v2 query / result (MLLP) | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-005 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-146 | T-249 [T] Traffic on "Legitimate glucose publish" can be altered in transit | Legitimate glucose publish | not described | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-147 | T-251 [D] Availability of "Legitimate glucose publish" as a dependency | Legitimate glucose publish | not described | A clinical decision is made on wrong, stale or missing data. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-148 | T-252 [T] Clinical data at Legitimate glucose publish can be altered or substituted | Legitimate glucose publish | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-149 | T-253 [D] Clinical data from Legitimate glucose publish may be unavailable when a decision has to be made | Legitimate glucose publish | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-150 | T-254 [T] Alarm conditions or thresholds at Legitimate glucose publish can be tampered with | Legitimate glucose publish | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-151 | T-255 [D] Alarm delivery through Legitimate glucose publish can be blocked, delayed or flooded | Legitimate glucose publish | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-152 | T-259 [T] Traffic on "Forged-reading injection" can be altered in transit | Forged-reading injection | not described | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-153 | T-260 [T] No end-to-end integrity on "Forged-reading injection" across a trust boundary | Forged-reading injection | not described | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-154 | T-263 [D] "Forged-reading injection" can be flooded | Forged-reading injection | not described | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-155 | T-264 [D] Availability of "Forged-reading injection" as a dependency | Forged-reading injection | not described | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-156 | T-265 [T] Commands on "Forged-reading injection" can be captured and replayed | Forged-reading injection | not described | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-157 | T-266 [T] Therapy parameters handled by Forged-reading injection can be altered without detection | Forged-reading injection | not described | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-158 | T-267 [D] Loss of Forged-reading injection removes control of therapy | Forged-reading injection | not described | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-159 | T-268 [T] Alarm conditions or thresholds at Forged-reading injection can be tampered with | Forged-reading injection | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-160 | T-269 [D] Alarm delivery through Forged-reading injection can be blocked, delayed or flooded | Forged-reading injection | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-161 | T-270 [T] Clinical data at Forged-reading injection can be altered or substituted | Forged-reading injection | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-162 | T-271 [D] Clinical data from Forged-reading injection may be unavailable when a decision has to be made | Forged-reading injection | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-001, RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-163 | T-272 [T] Traffic on "Bedside display feed" can be altered in transit | Bedside display feed | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-164 | T-274 [D] Availability of "Bedside display feed" as a dependency | Bedside display feed | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-165 | T-275 [T] Alarm conditions or thresholds at Bedside display feed can be tampered with | Bedside display feed | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-166 | T-276 [D] Alarm delivery through Bedside display feed can be blocked, delayed or flooded | Bedside display feed | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-167 | T-277 [T] Clinical data at Bedside display feed can be altered or substituted | Bedside display feed | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-168 | T-278 [D] Clinical data from Bedside display feed may be unavailable when a decision has to be made | Bedside display feed | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-008 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-169 | T-279 [T] Traffic on "BLE advertisement (RF)" can be altered in transit | BLE advertisement (RF) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-170 | T-280 [T] No end-to-end integrity on "BLE advertisement (RF)" across a trust boundary | BLE advertisement (RF) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-171 | T-283 [D] "BLE advertisement (RF)" can be flooded | BLE advertisement (RF) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-172 | T-284 [D] Availability of "BLE advertisement (RF)" as a dependency | BLE advertisement (RF) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-173 | T-285 [T] "BLE advertisement (RF)" relies on the security of the wireless link alone | BLE advertisement (RF) | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-174 | T-286 [T] Clinical data at BLE advertisement (RF) can be altered or substituted | BLE advertisement (RF) | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-175 | T-287 [D] Clinical data from BLE advertisement (RF) may be unavailable when a decision has to be made | BLE advertisement (RF) | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-176 | T-326 [T] Traffic on "Touch input / rendered display" can be altered in transit | Touch input / rendered display | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-177 | T-328 [D] Availability of "Touch input / rendered display" as a dependency | Touch input / rendered display | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-178 | T-329 [T] Alarm conditions or thresholds at Touch input / rendered display can be tampered with | Touch input / rendered display | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-179 | T-330 [D] Alarm delivery through Touch input / rendered display can be blocked, delayed or flooded | Touch input / rendered display | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-180 | T-331 [T] Clinical data at Touch input / rendered display can be altered or substituted | Touch input / rendered display | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-181 | T-332 [D] Clinical data from Touch input / rendered display may be unavailable when a decision has to be made | Touch input / rendered display | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-182 | T-333 [T] Traffic on "Bedside annunciation" can be altered in transit | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-183 | T-334 [T] No end-to-end integrity on "Bedside annunciation" across a trust boundary | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-184 | T-338 [D] "Bedside annunciation" can be flooded | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-185 | T-339 [D] Availability of "Bedside annunciation" as a dependency | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. A clinical decision is made on wrong, stale or missing data. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-186 | T-340 [T] Alarm conditions or thresholds at Bedside annunciation can be tampered with | Bedside annunciation | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-187 | T-341 [D] Alarm delivery through Bedside annunciation can be blocked, delayed or flooded | Bedside annunciation | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-188 | T-342 [T] Clinical data at Bedside annunciation can be altered or substituted | Bedside annunciation | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-189 | T-343 [D] Clinical data from Bedside annunciation may be unavailable when a decision has to be made | Bedside annunciation | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-190 | T-344 [T] Traffic on "Paired HID input" can be altered in transit | Paired HID input | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-191 | T-346 [D] Availability of "Paired HID input" as a dependency | Paired HID input | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-192 | T-347 [T] Commands on "Paired HID input" can be captured and replayed | Paired HID input | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-193 | T-348 [T] "Paired HID input" relies on the security of the wireless link alone | Paired HID input | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-194 | T-349 [T] Alarm conditions or thresholds at Paired HID input can be tampered with | Paired HID input | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-195 | T-350 [D] Alarm delivery through Paired HID input can be blocked, delayed or flooded | Paired HID input | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-196 | T-351 [D] Loss of Paired HID input delays or prevents care | Paired HID input | not described | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | SEC-HAZ-011 | Decided in the safety risk management file | CRITICAL |

### 5.2 Breaks in the safety trace

| Element | Type | What is missing |
| --- | --- | --- |
| Unauthenticated network client | Entity | Patient safety impact has not been assessed for this element. |
| Hospital LIS / EHR interface | Entity | Patient safety impact has not been assessed for this element. |
| Host shell (biomed via SSH) | Process | Patient safety impact has not been assessed for this element. |
| User store (cgm.db, SQLite) | Data store | Patient safety impact has not been assessed for this element. |
| Device config (cgm.conf) | Data store | Patient safety impact has not been assessed for this element. |
| Root filesystem / sudoers (/etc/sudoers.d, /root) | Data store | Patient safety impact has not been assessed for this element. |
| Patient glucose data / PHI | Asset | Patient safety impact has not been assessed for this element. |
| Device & broker credentials | Asset | Patient safety impact has not been assessed for this element. |
| Visitor at the bedside | Entity | Patient safety impact has not been assessed for this element. |
| HTTP attack surface | Data flow | Patient safety impact has not been assessed for this element. |
| Login query | Data flow | Patient safety impact has not been assessed for this element. |
| Diagnostic export / config read | Data flow | Patient safety impact has not been assessed for this element. |
| Console telemetry | Data flow | Patient safety impact has not been assessed for this element. |
| Retained telemetry | Data flow | Patient safety impact has not been assessed for this element. |
| Rogue HL7 query | Data flow | Patient safety impact has not been assessed for this element. |
| SSH foothold | Data flow | Patient safety impact has not been assessed for this element. |
| Privilege escalation | Data flow | Patient safety impact has not been assessed for this element. |
| USB port access | Data flow | Patient safety impact has not been assessed for this element. |
| Bluetooth pairing / GATT access | Data flow | Patient safety impact has not been assessed for this element. |
| Unattended panel use | Data flow | Patient safety impact has not been assessed for this element. |
| Removable-media config copy | Data flow | Patient safety impact has not been assessed for this element. |
| Auto-mount + udev rule execution | Data flow | Patient safety impact has not been assessed for this element. |
| HCI advertising control | Data flow | Patient safety impact has not been assessed for this element. |

## 6. Coverage gaps

| Element | Type | Unanswered categories |
| --- | --- | --- |
| Unauthenticated network client | Entity | Safety-relevant functions, Worst-case severity of harm, Hazardous situation |
| Hospital LIS / EHR interface | Entity | Safety-relevant functions, Worst-case severity of harm, Hazardous situation |
| Host shell (biomed via SSH) | Process | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| User store (cgm.db, SQLite) | Data store | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Device config (cgm.conf) | Data store | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Root filesystem / sudoers (/etc/sudoers.d, /root) | Data store | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Patient glucose data / PHI | Asset | Safety-relevant functions, Worst-case severity of harm, Hazardous situation |
| Device & broker credentials | Asset | Safety-relevant functions, Worst-case severity of harm, Hazardous situation |
| Visitor at the bedside | Entity | Safety-relevant functions, Worst-case severity of harm, Hazardous situation |
| HTTP attack surface | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Console session | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Bedside interaction | Data flow | Software safety class (IEC 62304), Hazardous situation |
| HL7 v2 query / result (MLLP) | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Login query | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Diagnostic export / config read | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Console telemetry | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Legitimate glucose publish | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Retained telemetry | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Forged-reading injection | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Bedside display feed | Data flow | Software safety class (IEC 62304), Hazardous situation |
| BLE advertisement (RF) | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Rogue HL7 query | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| SSH foothold | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Privilege escalation | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| USB port access | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Bluetooth pairing / GATT access | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Unattended panel use | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Touch input / rendered display | Data flow | Hazardous situation |
| Bedside annunciation | Data flow | Hazardous situation |
| Paired HID input | Data flow | Hazardous situation |
| Removable-media config copy | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Auto-mount + udev rule execution | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| HCI advertising control | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |

## 7. Security architecture views

The four views FDA asks for (section V.B.2). The diagram is the picture for all of them; these tables are the text.

### 7.1 Global system view

| Path | From -> to | Carries | Protocol | Interface | Authentication | Encryption | Integrity | Replay protection |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| HTTP attack surface | Unauthenticated network client <-> Web admin console (Flask) | Data, Commands | HTTP (cleartext) (HTTP/1.1, tcp/5000) | In use for the intended use | Username + password | None (cleartext) | None | None |
| Console session | Clinician / caregiver <-> Web admin console (Flask) | Data, Commands | HTTP (cleartext) (HTTP/1.1, tcp/5000) | In use for the intended use | Username + password | None (cleartext) | None | None |
| Bedside interaction | Clinician / caregiver <-> Bedside kiosk (Chromium / matchbox on DSI panel) | Data, Commands | HTTP (cleartext) (HTTP/1.1 on localhost, kiosk browser) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| HL7 v2 query / result (MLLP) | Hospital LIS / EHR interface <-> HL7 MLLP listener | Data | HL7 / DICOM / FHIR (HL7 v2 over MLLP, tcp/2575) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| Login query | Web admin console (Flask) <-> User store (cgm.db, SQLite) | Data | SQL / database protocol (SQLite file access) | In use for the intended use | Shared secret or API key | None (cleartext) | None | Not applicable — not a replayable channel |
| Diagnostic export / config read | Web admin console (Flask) <-> Device config (cgm.conf) | Data | Other (Local file read) | Service / maintenance only | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Console telemetry | Web admin console (Flask) <-> MQTT broker (mosquitto) | Data | MQTT (MQTT 3.1.1, tcp/1883) | In use for the intended use | Username + password | None (cleartext) | None | None |
| Legitimate glucose publish | CGM sensor + BLE gateway -> MQTT broker (mosquitto) | Data | MQTT (MQTT 3.1.1, tcp/1883, topic glucose/#) | In use for the intended use | Username + password | None (cleartext) | None | None |
| Retained telemetry | MQTT broker (mosquitto) <-> Glucose telemetry (MQTT glucose/#, retained) | Data | MQTT (Retained messages on glucose/#) | In use for the intended use | Username + password | None (cleartext) | None | Not applicable — not a replayable channel |
| Forged-reading injection | Unauthenticated network client <-> MQTT broker (mosquitto) | Data, Commands | MQTT (MQTT 3.1.1, tcp/1883) | In use for the intended use | Username + password | None (cleartext) | None | None |
| Bedside display feed | MQTT broker (mosquitto) -> Bedside kiosk (Chromium / matchbox on DSI panel) | Data | MQTT (MQTT 3.1.1 subscription) | In use for the intended use | Username + password | None (cleartext) | None | None |
| BLE advertisement (RF) | BLE advertiser (runs as root) -> Unauthenticated network client | Data | Bluetooth / BLE (BLE advertising, 2.4 GHz channels 37-39) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| Rogue HL7 query | Unauthenticated network client <-> HL7 MLLP listener | Data | HL7 / DICOM / FHIR (HL7 v2 over MLLP, tcp/2575) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| SSH foothold | Unauthenticated network client <-> Host shell (biomed via SSH) | Code, Commands | SFTP / SSH (SSH-2, tcp/22) | Service / maintenance only | Username + password | TLS (server authenticated) | Transport (TLS) only | Cryptographic nonce / session-bound |
| Privilege escalation | Host shell (biomed via SSH) <-> Root filesystem / sudoers (/etc/sudoers.d, /root) | Code, Commands | Other (sudo on the local host) | Service / maintenance only | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| USB port access | Visitor at the bedside <-> USB host ports (udev auto-mount) | Data, Code | Physical / manual transfer (USB host ports: mass storage and HID) | Built in but unused / dormant | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Bluetooth pairing / GATT access | Visitor at the bedside <-> Bluetooth stack (BlueZ / bluetoothd, root) | Data, Commands | Bluetooth / BLE (Bluetooth pairing and GATT) | Built in but unused / dormant | None / anonymous | None (cleartext) | None | None |
| Unattended panel use | Visitor at the bedside <-> Touchscreen HMI (DSI panel + libinput) | Commands | Physical / manual transfer (Capacitive touch panel) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Touch input / rendered display | Touchscreen HMI (DSI panel + libinput) <-> Bedside kiosk (Chromium / matchbox on DSI panel) | Data, Commands | Other (libinput events in, DSI display out) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Bedside annunciation | Touchscreen HMI (DSI panel + libinput) -> Clinician / caregiver | Data | Physical / manual transfer (Visual display and audible alarm) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Paired HID input | Bluetooth stack (BlueZ / bluetoothd, root) -> Bedside kiosk (Chromium / matchbox on DSI panel) | Commands | Bluetooth / BLE (Bluetooth HID profile) | Built in but unused / dormant | None / anonymous | None (cleartext) | None | None |
| Removable-media config copy | USB host ports (udev auto-mount) <-> Device config (cgm.conf) | Data | Physical / manual transfer (Mounted mass-storage volume) | Built in but unused / dormant | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Auto-mount + udev rule execution | USB host ports (udev auto-mount) -> Root filesystem / sudoers (/etc/sudoers.d, /root) | Code | Physical / manual transfer (udev rules run on device insertion) | Built in but unused / dormant | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| HCI advertising control | BLE advertiser (runs as root) -> Bluetooth stack (BlueZ / bluetoothd, root) | Commands | Other (HCI between advertiser and controller) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |

### 7.2 Multi-patient harm view

| Element | Type | Safety impact | Severity of harm | Threats | Controls in place |
| --- | --- | --- | --- | --- | --- |
| Hospital LIS / EHR interface | Entity | — | not set | 2 | none recorded |
| Web admin console (Flask) | Process | Clinical data | Serious — injury needing professional intervention | 13 | SQLite-backed login with a STRONG admin password, a server-side kiosk PIN, and a 5-failure/5-min login lockout. But: the SQL is string-built (SQLi auth bypass), /admin/export joins the path with no containment (traversal leaks cgm.conf), the lockout is keyed on the spoofable X-Forwarded-For header, and app.secret_key is a rockyou word (forgeable session -> IDOR on /patient/1001-1005). |
| MQTT broker (mosquitto) | Process | Device control; Alarms; Clinical data | Critical — permanent impairment or life-threatening injury | 21 | allow_anonymous false + a password + a per-topic ACL (least privilege attempted). But the password (glucose123) leaks via the config traversal and is weak; the ACL grants cgmpub WRITE on glucose/# with no READ -> eavesdrop denied but forged-reading INJECTION allowed; and cgm/service/# is readable, exposing a retained flag. |
| Host shell (biomed via SSH) | Process | — | not set | 12 | biomed was removed from the sudo group. But its password is a rockyou word (sunshine, dictionary-crackable over password-auth SSH) and there is a NOPASSWD sudo rule on /usr/bin/awk (GTFOBins) -> instant root. |
| Device & broker credentials | Asset | — | not set | 3 | none recorded |
| SSH foothold | Data flow | — | not set | 5 | none recorded |

Scale is recorded, not scored. Multi-patient threats with a High security impact:

| Threat | Element | Security risk | Exploitability × impact | Safety hand-off |
| --- | --- | --- | --- | --- |
| T-09 [T] Untrusted input reaches Web admin console (Flask) without strict validation | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-003 |
| T-49 [T] Alarm conditions or thresholds at MQTT broker (mosquitto) can be tampered with | MQTT broker (mosquitto) | HIGH | H × H | SEC-HAZ-031 |
| T-08 [S] Clients cannot verify they are talking to the real Web admin console (Flask) | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-002 |
| T-33 [S] Clients cannot verify they are talking to the real MQTT broker (mosquitto) | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-020 |
| T-10 [T] Integrity of the code and configuration of Web admin console (Flask) | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-004 |
| T-16 [T] Updates to Web admin console (Flask) are installed without cryptographic authentication | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-006 |
| T-17 [T] Third-party software in Web admin console (Flask) is not traced to an SBOM | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-007 |
| T-19 [T] Clinical data at Web admin console (Flask) can be altered or substituted | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-008 |
| T-34 [T] Untrusted input reaches MQTT broker (mosquitto) without strict validation | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-021 |
| T-35 [T] Integrity of the code and configuration of MQTT broker (mosquitto) | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-022 |
| T-41 [T] Updates to MQTT broker (mosquitto) are installed without cryptographic authentication | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-025 |
| T-42 [T] Third-party software in MQTT broker (mosquitto) is not traced to an SBOM | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-026 |
| T-45 [T] Therapy parameters handled by MQTT broker (mosquitto) can be altered without detection | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-028 |
| T-52 [T] Clinical data at MQTT broker (mosquitto) can be altered or substituted | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-033 |
| T-14 [D] Web admin console (Flask) has no protection against resource exhaustion | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-005 |
| T-20 [D] Clinical data from Web admin console (Flask) may be unavailable when a decision has to be made | Web admin console (Flask) | CRITICAL | H × H | SEC-HAZ-009 |
| T-39 [D] MQTT broker (mosquitto) has no protection against resource exhaustion | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-023 |
| T-47 [D] Loss of MQTT broker (mosquitto) removes control of therapy | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-030 |
| T-50 [D] Alarm delivery through MQTT broker (mosquitto) can be blocked, delayed or flooded | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-032 |
| T-53 [D] Clinical data from MQTT broker (mosquitto) may be unavailable when a decision has to be made | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-034 |
| T-40 [E] Coarse authorisation in MQTT broker (mosquitto) | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-024 |
| T-43 [E] MQTT broker (mosquitto) runs software that no longer receives security fixes | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-027 |
| T-46 [E] Therapy control functions in MQTT broker (mosquitto) are reachable without a clinical authorisation decision | MQTT broker (mosquitto) | CRITICAL | H × H | SEC-HAZ-029 |

### 7.3 Updatability and patchability view

| Code-carrying path | From -> to | Protocol | Authentication | Integrity of the code | Crosses |
| --- | --- | --- | --- | --- | --- |
| SSH foothold | Unauthenticated network client -> Host shell (biomed via SSH) | SFTP / SSH | Username + password | Transport (TLS) only | Untrusted lab network + BLE RF, Host OS / root (SSH) |
| Privilege escalation | Host shell (biomed via SSH) -> Root filesystem / sudoers (/etc/sudoers.d, /root) | Other | None / anonymous | None | no boundary |
| USB port access | Visitor at the bedside -> USB host ports (udev auto-mount) | Physical / manual transfer | None / anonymous | None | GlucoSense CGM-3000 appliance (Raspberry Pi 5), Unattended bedside (physical access) |
| Auto-mount + udev rule execution | USB host ports (udev auto-mount) -> Root filesystem / sudoers (/etc/sudoers.d, /root) | Physical / manual transfer | None / anonymous | None | GlucoSense CGM-3000 appliance (Raspberry Pi 5), Host OS / root (SSH) |

| Software | Origin | Support status | Update mechanism | SBOM reference |
| --- | --- | --- | --- | --- |
| Web admin console (Flask) | Mixed — includes third-party components | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| HL7 MLLP listener | Proprietary (manufacturer-developed) | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| MQTT broker (mosquitto) | Open source | No longer maintained (end of support) | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| BLE advertiser (runs as root) | Proprietary (manufacturer-developed) | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| Bedside kiosk (Chromium / matchbox on DSI panel) | Open source | No longer maintained (end of support) | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| Host shell (biomed via SSH) | Open source | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| USB host ports (udev auto-mount) | Open source | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| Bluetooth stack (BlueZ / bluetoothd, root) | Open source | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |
| Touchscreen HMI (DSI panel + libinput) | Open source | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | **missing** |

### 7.4 Security use case views

| Use case | Elements and paths involved | Safety impact | Threats | Open |
| --- | --- | --- | --- | --- |
| Viewing glucose data | Clinician / caregiver, Web admin console (Flask), Bedside kiosk (Chromium / matchbox on DSI panel), Patient glucose data / PHI, Touchscreen HMI (DSI panel + libinput), Console session, Bedside interaction, Console telemetry, Bedside display feed, Touch input / rendered display, Bedside annunciation | Clinical data; Alarms; Care delivery | 110 | 109 |
| Alarming | Clinician / caregiver, MQTT broker (mosquitto), Bedside kiosk (Chromium / matchbox on DSI panel), Glucose telemetry (MQTT glucose/#, retained), Hypo / hyper alarm path, Touchscreen HMI (DSI panel + libinput), Bedside interaction, Legitimate glucose publish, Retained telemetry, Bedside display feed, Touch input / rendered display, Bedside annunciation | Clinical data; Alarms; Device control; Care delivery | 127 | 126 |
| Reporting results to the EHR | Hospital LIS / EHR interface, HL7 MLLP listener, Patient glucose data / PHI, HL7 v2 query / result (MLLP) | Clinical data | 29 | 29 |
| Device administration | Web admin console (Flask), Host shell (biomed via SSH), User store (cgm.db, SQLite), Device config (cgm.conf), Root filesystem / sudoers (/etc/sudoers.d, /root), Device & broker credentials, USB host ports (udev auto-mount), Console session, Login query, Diagnostic export / config read, SSH foothold, Privilege escalation | Clinical data; Alarms; Care delivery | 99 | 97 |
| Glucose monitoring | MQTT broker (mosquitto), BLE advertiser (runs as root), Glucose telemetry (MQTT glucose/#, retained), CGM sensor + BLE gateway, Bluetooth stack (BlueZ / bluetoothd, root), Legitimate glucose publish, Retained telemetry, BLE advertisement (RF), HCI advertising control | Device control; Alarms; Clinical data | 95 | 94 |
| Software update | Host shell (biomed via SSH), Root filesystem / sudoers (/etc/sudoers.d, /root), SSH foothold, Privilege escalation | — | 29 | 28 |

**Safety-relevant, but in no use case:** Forged-reading injection, Paired HID input.

## 8. Cybersecurity risk assessment

Pre-mitigation risk is read from the exploitability × security impact matrix (or is the CVSS v4.0 band where one was entered). Security risk is rated on exploitability and impact, not on a probability of occurrence. The residual security risk is re-rated with the same matrix, usually by lowering exploitability; impact only drops when a control removes the path to the safety function.

Security risk and patient safety risk are kept in two separate processes, each with its own scoring and its own acceptance decision, connected by a documented hand-off (FDA premarket cybersecurity guidance, February 2026, section V.A.2; AAMI TIR57:2016/(R)2023 and ANSI/AAMI SW96:2023). Security risk is rated here on exploitability and security impact, not on probability, and the severity of harm never changes it. Patient safety is the most severe kind of security impact, so a threat that can reach a safety function is rated High impact and handed off to the ISO 14971 safety risk management file as a cause of a hazardous situation. There, because no one can estimate how likely an attack is, the exploit is assumed to occur (worst case), the severity of harm is assessed, and the acceptability of the safety risk is decided. The acceptance criteria below are for security risk only; safety acceptability for the 196 handed-off threats is decided in the safety risk management file and recorded here as the safety disposition.

**Acceptance criteria:** residual security risk up to Medium is acceptable. Teaching criteria: residual Medium or below is acceptable; High and Critical have to be mitigated before the appliance could be considered for clinical use. Every threat to the alarm path is carried into the hazard analysis by its SEC-HAZ reference.

| Decision | Threats |
| --- | --- |
| Open — no decision recorded | 382 |
| Mitigated by design | 2 |
| Transferred to the user (disclosed in labeling) | 1 |

**Residual risk above the acceptance threshold:** T-97.

**Mitigated, but no verification evidence referenced:** T-09.

| Threat | Element | Risk | E × I | Pre-mitigation | Safety hand-off | Decision | Control / rationale | Residual | Evidence | Safety disposition |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T-09 | Web admin console (Flask) | [T] Untrusted input reaches Web admin console (Flask) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-003) | Mitigated by design | Parameterised queries and allow-list validation on every console input — The lab fix for the login and diagnostic injection flaws. | LOW | **missing** | Decided in the safety risk management file |
| T-49 | MQTT broker (mosquitto) | [T] Alarm conditions or thresholds at MQTT broker (mosquitto) can be tampered with | H × H | HIGH | Yes (SEC-HAZ-031) | Mitigated by design | Broker ACLs and a TLS client certificate per sensor, so only the paired sensor can publish to glucose/# — The lab fix. A forged reading now needs the sensor's private key rather than a shared password. | MEDIUM | Lab retest: forged publish to glucose/# rejected | Decided in the safety risk management file |
| T-08 | Web admin console (Flask) | [S] Clients cannot verify they are talking to the real Web admin console (Flask) | H × H | CRITICAL | Yes (SEC-HAZ-002) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-21 | HL7 MLLP listener | [S] HL7 MLLP listener accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-010) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-22 | HL7 MLLP listener | [S] Clients cannot verify they are talking to the real HL7 MLLP listener | H × H | CRITICAL | Yes (SEC-HAZ-011) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-33 | MQTT broker (mosquitto) | [S] Clients cannot verify they are talking to the real MQTT broker (mosquitto) | H × H | CRITICAL | Yes (SEC-HAZ-020) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-54 | BLE advertiser (runs as root) | [S] BLE advertiser (runs as root) accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-035) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-55 | BLE advertiser (runs as root) | [S] Clients cannot verify they are talking to the real BLE advertiser (runs as root) | H × H | CRITICAL | Yes (SEC-HAZ-036) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-68 | Bedside kiosk (Chromium / matchbox on DSI panel) | [S] Bedside kiosk (Chromium / matchbox on DSI panel) accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-043) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-69 | Bedside kiosk (Chromium / matchbox on DSI panel) | [S] Clients cannot verify they are talking to the real Bedside kiosk (Chromium / matchbox on DSI panel) | H × H | CRITICAL | Yes (SEC-HAZ-044) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-82 | Bedside kiosk (Chromium / matchbox on DSI panel) | [S] Alarms carried by Bedside kiosk (Chromium / matchbox on DSI panel) cannot be shown to be genuine | H × H | CRITICAL | Yes (SEC-HAZ-054) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-149 | USB host ports (udev auto-mount) | [S] USB host ports (udev auto-mount) accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-072) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-150 | USB host ports (udev auto-mount) | [S] Clients cannot verify they are talking to the real USB host ports (udev auto-mount) | H × H | CRITICAL | Yes (SEC-HAZ-073) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-164 | USB host ports (udev auto-mount) | [S] Alarms carried by USB host ports (udev auto-mount) cannot be shown to be genuine | H × H | CRITICAL | Yes (SEC-HAZ-084) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-167 | Bluetooth stack (BlueZ / bluetoothd, root) | [S] Bluetooth stack (BlueZ / bluetoothd, root) accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-089) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-168 | Bluetooth stack (BlueZ / bluetoothd, root) | [S] Clients cannot verify they are talking to the real Bluetooth stack (BlueZ / bluetoothd, root) | H × H | CRITICAL | Yes (SEC-HAZ-090) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-185 | Bluetooth stack (BlueZ / bluetoothd, root) | [S] Alarms carried by Bluetooth stack (BlueZ / bluetoothd, root) cannot be shown to be genuine | H × H | CRITICAL | Yes (SEC-HAZ-103) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-187 | Touchscreen HMI (DSI panel + libinput) | [S] Touchscreen HMI (DSI panel + libinput) accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-108) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-188 | Touchscreen HMI (DSI panel + libinput) | [S] Clients cannot verify they are talking to the real Touchscreen HMI (DSI panel + libinput) | H × H | CRITICAL | Yes (SEC-HAZ-109) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-200 | Touchscreen HMI (DSI panel + libinput) | [S] Alarms carried by Touchscreen HMI (DSI panel + libinput) cannot be shown to be genuine | H × H | CRITICAL | Yes (SEC-HAZ-118) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-367 | Bedside kiosk (Chromium / matchbox on DSI panel) | [S] Unauthenticated inbound flow "Bedside interaction" | H × H | CRITICAL | Yes (SEC-HAZ-058) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-369 | HL7 MLLP listener | [S] Unauthenticated inbound flow "HL7 v2 query / result (MLLP)" | H × H | CRITICAL | Yes (SEC-HAZ-018) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-371 | HL7 MLLP listener | [S] Unauthenticated inbound flow "Rogue HL7 query" | H × H | CRITICAL | Yes (SEC-HAZ-019) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-374 | USB host ports (udev auto-mount) | [S] Unauthenticated inbound flow "USB port access" | H × H | CRITICAL | Yes (SEC-HAZ-086) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-377 | Bluetooth stack (BlueZ / bluetoothd, root) | [S] Unauthenticated inbound flow "Bluetooth pairing / GATT access" | H × H | CRITICAL | Yes (SEC-HAZ-104) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-380 | Touchscreen HMI (DSI panel + libinput) | [S] Unauthenticated inbound flow "Unattended panel use" | H × H | CRITICAL | Yes (SEC-HAZ-122) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-382 | Bedside kiosk (Chromium / matchbox on DSI panel) | [S] Unauthenticated inbound flow "Touch input / rendered display" | H × H | CRITICAL | Yes (SEC-HAZ-060) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-383 | Bedside kiosk (Chromium / matchbox on DSI panel) | [S] Unauthenticated inbound flow "Paired HID input" | H × H | CRITICAL | Yes (SEC-HAZ-061) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-385 | Bluetooth stack (BlueZ / bluetoothd, root) | [S] Unauthenticated inbound flow "HCI advertising control" | H × H | CRITICAL | Yes (SEC-HAZ-107) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-10 | Web admin console (Flask) | [T] Integrity of the code and configuration of Web admin console (Flask) | H × H | CRITICAL | Yes (SEC-HAZ-004) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-16 | Web admin console (Flask) | [T] Updates to Web admin console (Flask) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-006) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-17 | Web admin console (Flask) | [T] Third-party software in Web admin console (Flask) is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-007) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-19 | Web admin console (Flask) | [T] Clinical data at Web admin console (Flask) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-008) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-23 | HL7 MLLP listener | [T] Untrusted input reaches HL7 MLLP listener without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-012) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-24 | HL7 MLLP listener | [T] Integrity of the code and configuration of HL7 MLLP listener | H × H | CRITICAL | Yes (SEC-HAZ-013) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-30 | HL7 MLLP listener | [T] Updates to HL7 MLLP listener are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-015) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-31 | HL7 MLLP listener | [T] Clinical data at HL7 MLLP listener can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-016) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-34 | MQTT broker (mosquitto) | [T] Untrusted input reaches MQTT broker (mosquitto) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-021) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-35 | MQTT broker (mosquitto) | [T] Integrity of the code and configuration of MQTT broker (mosquitto) | H × H | CRITICAL | Yes (SEC-HAZ-022) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-41 | MQTT broker (mosquitto) | [T] Updates to MQTT broker (mosquitto) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-025) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-42 | MQTT broker (mosquitto) | [T] Third-party software in MQTT broker (mosquitto) is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-026) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-45 | MQTT broker (mosquitto) | [T] Therapy parameters handled by MQTT broker (mosquitto) can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-028) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-52 | MQTT broker (mosquitto) | [T] Clinical data at MQTT broker (mosquitto) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-033) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-56 | BLE advertiser (runs as root) | [T] Untrusted input reaches BLE advertiser (runs as root) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-037) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-57 | BLE advertiser (runs as root) | [T] Integrity of the code and configuration of BLE advertiser (runs as root) | H × H | CRITICAL | Yes (SEC-HAZ-038) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-65 | BLE advertiser (runs as root) | [T] Updates to BLE advertiser (runs as root) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-040) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-66 | BLE advertiser (runs as root) | [T] Clinical data at BLE advertiser (runs as root) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-041) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-70 | Bedside kiosk (Chromium / matchbox on DSI panel) | [T] Untrusted input reaches Bedside kiosk (Chromium / matchbox on DSI panel) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-045) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-71 | Bedside kiosk (Chromium / matchbox on DSI panel) | [T] Integrity of the code and configuration of Bedside kiosk (Chromium / matchbox on DSI panel) | H × H | CRITICAL | Yes (SEC-HAZ-046) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-77 | Bedside kiosk (Chromium / matchbox on DSI panel) | [T] Updates to Bedside kiosk (Chromium / matchbox on DSI panel) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-049) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-78 | Bedside kiosk (Chromium / matchbox on DSI panel) | [T] Third-party software in Bedside kiosk (Chromium / matchbox on DSI panel) is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-050) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-80 | Bedside kiosk (Chromium / matchbox on DSI panel) | [T] Alarm conditions or thresholds at Bedside kiosk (Chromium / matchbox on DSI panel) can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-052) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-84 | Bedside kiosk (Chromium / matchbox on DSI panel) | [T] Clinical data at Bedside kiosk (Chromium / matchbox on DSI panel) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-055) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-151 | USB host ports (udev auto-mount) | [T] Untrusted input reaches USB host ports (udev auto-mount) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-074) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-152 | USB host ports (udev auto-mount) | [T] Integrity of the code and configuration of USB host ports (udev auto-mount) | H × H | CRITICAL | Yes (SEC-HAZ-075) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-160 | USB host ports (udev auto-mount) | [T] Updates to USB host ports (udev auto-mount) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-080) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-161 | USB host ports (udev auto-mount) | [T] Third-party software in USB host ports (udev auto-mount) is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-081) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-162 | USB host ports (udev auto-mount) | [T] Alarm conditions or thresholds at USB host ports (udev auto-mount) can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-082) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-169 | Bluetooth stack (BlueZ / bluetoothd, root) | [T] Untrusted input reaches Bluetooth stack (BlueZ / bluetoothd, root) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-091) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-170 | Bluetooth stack (BlueZ / bluetoothd, root) | [T] Integrity of the code and configuration of Bluetooth stack (BlueZ / bluetoothd, root) | H × H | CRITICAL | Yes (SEC-HAZ-092) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-178 | Bluetooth stack (BlueZ / bluetoothd, root) | [T] Updates to Bluetooth stack (BlueZ / bluetoothd, root) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-097) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-179 | Bluetooth stack (BlueZ / bluetoothd, root) | [T] Third-party software in Bluetooth stack (BlueZ / bluetoothd, root) is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-098) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-181 | Bluetooth stack (BlueZ / bluetoothd, root) | [T] Clinical data at Bluetooth stack (BlueZ / bluetoothd, root) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-099) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-183 | Bluetooth stack (BlueZ / bluetoothd, root) | [T] Alarm conditions or thresholds at Bluetooth stack (BlueZ / bluetoothd, root) can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-101) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-189 | Touchscreen HMI (DSI panel + libinput) | [T] Untrusted input reaches Touchscreen HMI (DSI panel + libinput) without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-110) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-190 | Touchscreen HMI (DSI panel + libinput) | [T] Integrity of the code and configuration of Touchscreen HMI (DSI panel + libinput) | H × H | CRITICAL | Yes (SEC-HAZ-111) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-196 | Touchscreen HMI (DSI panel + libinput) | [T] Updates to Touchscreen HMI (DSI panel + libinput) are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-114) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-197 | Touchscreen HMI (DSI panel + libinput) | [T] Third-party software in Touchscreen HMI (DSI panel + libinput) is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-115) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-198 | Touchscreen HMI (DSI panel + libinput) | [T] Alarm conditions or thresholds at Touchscreen HMI (DSI panel + libinput) can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-116) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-202 | Touchscreen HMI (DSI panel + libinput) | [T] Clinical data at Touchscreen HMI (DSI panel + libinput) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-119) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-212 | Console session | [T] Traffic on "Console session" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-124) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-213 | Console session | [T] No end-to-end integrity on "Console session" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-125) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-218 | Console session | [T] Commands on "Console session" can be captured and replayed | H × H | CRITICAL | Yes (SEC-HAZ-128) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-219 | Console session | [T] Clinical data at Console session can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-129) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-221 | Bedside interaction | [T] Traffic on "Bedside interaction" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-131) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-222 | Bedside interaction | [T] No end-to-end integrity on "Bedside interaction" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-132) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-227 | Bedside interaction | [T] Commands on "Bedside interaction" can be captured and replayed | H × H | CRITICAL | Yes (SEC-HAZ-135) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-228 | Bedside interaction | [T] Alarm conditions or thresholds at Bedside interaction can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-136) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-230 | Bedside interaction | [T] Clinical data at Bedside interaction can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-138) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-232 | HL7 v2 query / result (MLLP) | [T] Traffic on "HL7 v2 query / result (MLLP)" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-140) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-233 | HL7 v2 query / result (MLLP) | [T] No end-to-end integrity on "HL7 v2 query / result (MLLP)" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-141) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-238 | HL7 v2 query / result (MLLP) | [T] Clinical data at HL7 v2 query / result (MLLP) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-144) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-259 | Forged-reading injection | [T] Traffic on "Forged-reading injection" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-152) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-260 | Forged-reading injection | [T] No end-to-end integrity on "Forged-reading injection" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-153) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-265 | Forged-reading injection | [T] Commands on "Forged-reading injection" can be captured and replayed | H × H | CRITICAL | Yes (SEC-HAZ-156) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-266 | Forged-reading injection | [T] Therapy parameters handled by Forged-reading injection can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-157) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-268 | Forged-reading injection | [T] Alarm conditions or thresholds at Forged-reading injection can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-159) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-270 | Forged-reading injection | [T] Clinical data at Forged-reading injection can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-161) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-279 | BLE advertisement (RF) | [T] Traffic on "BLE advertisement (RF)" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-169) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-280 | BLE advertisement (RF) | [T] No end-to-end integrity on "BLE advertisement (RF)" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-170) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-285 | BLE advertisement (RF) | [T] "BLE advertisement (RF)" relies on the security of the wireless link alone | H × H | CRITICAL | Yes (SEC-HAZ-173) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-286 | BLE advertisement (RF) | [T] Clinical data at BLE advertisement (RF) can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-174) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-333 | Bedside annunciation | [T] Traffic on "Bedside annunciation" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-182) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-334 | Bedside annunciation | [T] No end-to-end integrity on "Bedside annunciation" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-183) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-340 | Bedside annunciation | [T] Alarm conditions or thresholds at Bedside annunciation can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-186) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-342 | Bedside annunciation | [T] Clinical data at Bedside annunciation can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-188) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-344 | Paired HID input | [T] Traffic on "Paired HID input" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-190) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-347 | Paired HID input | [T] Commands on "Paired HID input" can be captured and replayed | H × H | CRITICAL | Yes (SEC-HAZ-192) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-348 | Paired HID input | [T] "Paired HID input" relies on the security of the wireless link alone | H × H | CRITICAL | Yes (SEC-HAZ-193) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-349 | Paired HID input | [T] Alarm conditions or thresholds at Paired HID input can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-194) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-14 | Web admin console (Flask) | [D] Web admin console (Flask) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-005) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-20 | Web admin console (Flask) | [D] Clinical data from Web admin console (Flask) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-009) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-28 | HL7 MLLP listener | [D] HL7 MLLP listener has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-014) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-32 | HL7 MLLP listener | [D] Clinical data from HL7 MLLP listener may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-017) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-39 | MQTT broker (mosquitto) | [D] MQTT broker (mosquitto) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-023) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-47 | MQTT broker (mosquitto) | [D] Loss of MQTT broker (mosquitto) removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-030) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-50 | MQTT broker (mosquitto) | [D] Alarm delivery through MQTT broker (mosquitto) can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-032) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-53 | MQTT broker (mosquitto) | [D] Clinical data from MQTT broker (mosquitto) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-034) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-61 | BLE advertiser (runs as root) | [D] BLE advertiser (runs as root) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-039) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-67 | BLE advertiser (runs as root) | [D] Clinical data from BLE advertiser (runs as root) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-042) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-75 | Bedside kiosk (Chromium / matchbox on DSI panel) | [D] Bedside kiosk (Chromium / matchbox on DSI panel) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-047) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-81 | Bedside kiosk (Chromium / matchbox on DSI panel) | [D] Alarm delivery through Bedside kiosk (Chromium / matchbox on DSI panel) can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-053) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-85 | Bedside kiosk (Chromium / matchbox on DSI panel) | [D] Clinical data from Bedside kiosk (Chromium / matchbox on DSI panel) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-056) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-86 | Bedside kiosk (Chromium / matchbox on DSI panel) | [D] Loss of Bedside kiosk (Chromium / matchbox on DSI panel) delays or prevents care | H × H | CRITICAL | Yes (SEC-HAZ-057) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-156 | USB host ports (udev auto-mount) | [D] USB host ports (udev auto-mount) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-076) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-163 | USB host ports (udev auto-mount) | [D] Alarm delivery through USB host ports (udev auto-mount) can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-083) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-166 | USB host ports (udev auto-mount) | [D] Loss of USB host ports (udev auto-mount) delays or prevents care | H × H | CRITICAL | Yes (SEC-HAZ-085) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-174 | Bluetooth stack (BlueZ / bluetoothd, root) | [D] Bluetooth stack (BlueZ / bluetoothd, root) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-093) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-182 | Bluetooth stack (BlueZ / bluetoothd, root) | [D] Clinical data from Bluetooth stack (BlueZ / bluetoothd, root) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-100) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-184 | Bluetooth stack (BlueZ / bluetoothd, root) | [D] Alarm delivery through Bluetooth stack (BlueZ / bluetoothd, root) can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-102) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-194 | Touchscreen HMI (DSI panel + libinput) | [D] Touchscreen HMI (DSI panel + libinput) has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-112) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-199 | Touchscreen HMI (DSI panel + libinput) | [D] Alarm delivery through Touchscreen HMI (DSI panel + libinput) can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-117) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-203 | Touchscreen HMI (DSI panel + libinput) | [D] Clinical data from Touchscreen HMI (DSI panel + libinput) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-120) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-204 | Touchscreen HMI (DSI panel + libinput) | [D] Loss of Touchscreen HMI (DSI panel + libinput) delays or prevents care | H × H | CRITICAL | Yes (SEC-HAZ-121) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-216 | Console session | [D] "Console session" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-126) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-217 | Console session | [D] Availability of "Console session" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-127) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-220 | Console session | [D] Clinical data from Console session may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-130) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-225 | Bedside interaction | [D] "Bedside interaction" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-133) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-226 | Bedside interaction | [D] Availability of "Bedside interaction" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-134) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-229 | Bedside interaction | [D] Alarm delivery through Bedside interaction can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-137) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-231 | Bedside interaction | [D] Clinical data from Bedside interaction may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-139) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-236 | HL7 v2 query / result (MLLP) | [D] "HL7 v2 query / result (MLLP)" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-142) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-237 | HL7 v2 query / result (MLLP) | [D] Availability of "HL7 v2 query / result (MLLP)" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-143) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-239 | HL7 v2 query / result (MLLP) | [D] Clinical data from HL7 v2 query / result (MLLP) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-145) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-263 | Forged-reading injection | [D] "Forged-reading injection" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-154) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-264 | Forged-reading injection | [D] Availability of "Forged-reading injection" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-155) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-267 | Forged-reading injection | [D] Loss of Forged-reading injection removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-158) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-269 | Forged-reading injection | [D] Alarm delivery through Forged-reading injection can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-160) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-271 | Forged-reading injection | [D] Clinical data from Forged-reading injection may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-162) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-283 | BLE advertisement (RF) | [D] "BLE advertisement (RF)" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-171) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-284 | BLE advertisement (RF) | [D] Availability of "BLE advertisement (RF)" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-172) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-287 | BLE advertisement (RF) | [D] Clinical data from BLE advertisement (RF) may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-175) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-338 | Bedside annunciation | [D] "Bedside annunciation" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-184) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-339 | Bedside annunciation | [D] Availability of "Bedside annunciation" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-185) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-341 | Bedside annunciation | [D] Alarm delivery through Bedside annunciation can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-187) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-343 | Bedside annunciation | [D] Clinical data from Bedside annunciation may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-189) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-346 | Paired HID input | [D] Availability of "Paired HID input" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-191) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-350 | Paired HID input | [D] Alarm delivery through Paired HID input can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-195) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-351 | Paired HID input | [D] Loss of Paired HID input delays or prevents care | H × H | CRITICAL | Yes (SEC-HAZ-196) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-40 | MQTT broker (mosquitto) | [E] Coarse authorisation in MQTT broker (mosquitto) | H × H | CRITICAL | Yes (SEC-HAZ-024) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-43 | MQTT broker (mosquitto) | [E] MQTT broker (mosquitto) runs software that no longer receives security fixes | H × H | CRITICAL | Yes (SEC-HAZ-027) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-46 | MQTT broker (mosquitto) | [E] Therapy control functions in MQTT broker (mosquitto) are reachable without a clinical authorisation decision | H × H | CRITICAL | Yes (SEC-HAZ-029) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-76 | Bedside kiosk (Chromium / matchbox on DSI panel) | [E] No effective authorisation model in Bedside kiosk (Chromium / matchbox on DSI panel) | H × H | CRITICAL | Yes (SEC-HAZ-048) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-79 | Bedside kiosk (Chromium / matchbox on DSI panel) | [E] Bedside kiosk (Chromium / matchbox on DSI panel) runs software that no longer receives security fixes | H × H | CRITICAL | Yes (SEC-HAZ-051) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-157 | USB host ports (udev auto-mount) | [E] USB host ports (udev auto-mount) runs with administrative privilege | H × H | CRITICAL | Yes (SEC-HAZ-077) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-158 | USB host ports (udev auto-mount) | [E] No effective authorisation model in USB host ports (udev auto-mount) | H × H | CRITICAL | Yes (SEC-HAZ-078) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-159 | USB host ports (udev auto-mount) | [E] Injection into a privileged process | H × H | CRITICAL | Yes (SEC-HAZ-079) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-175 | Bluetooth stack (BlueZ / bluetoothd, root) | [E] Bluetooth stack (BlueZ / bluetoothd, root) runs with administrative privilege | H × H | CRITICAL | Yes (SEC-HAZ-094) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-176 | Bluetooth stack (BlueZ / bluetoothd, root) | [E] No effective authorisation model in Bluetooth stack (BlueZ / bluetoothd, root) | H × H | CRITICAL | Yes (SEC-HAZ-095) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-177 | Bluetooth stack (BlueZ / bluetoothd, root) | [E] Injection into a privileged process | H × H | CRITICAL | Yes (SEC-HAZ-096) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-195 | Touchscreen HMI (DSI panel + libinput) | [E] No effective authorisation model in Touchscreen HMI (DSI panel + libinput) | H × H | CRITICAL | Yes (SEC-HAZ-113) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-368 | Bedside kiosk (Chromium / matchbox on DSI panel) | [E] Privilege crosses a trust boundary into Bedside kiosk (Chromium / matchbox on DSI panel) | H × H | CRITICAL | Yes (SEC-HAZ-059) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-375 | USB host ports (udev auto-mount) | [E] Privilege crosses a trust boundary into USB host ports (udev auto-mount) | H × H | CRITICAL | Yes (SEC-HAZ-087) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-376 | USB host ports (udev auto-mount) | [E] Debug or dormant interface "USB port access" reaches USB host ports (udev auto-mount) | H × H | CRITICAL | Yes (SEC-HAZ-088) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-378 | Bluetooth stack (BlueZ / bluetoothd, root) | [E] Privilege crosses a trust boundary into Bluetooth stack (BlueZ / bluetoothd, root) | H × H | CRITICAL | Yes (SEC-HAZ-105) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-379 | Bluetooth stack (BlueZ / bluetoothd, root) | [E] Debug or dormant interface "Bluetooth pairing / GATT access" reaches Bluetooth stack (BlueZ / bluetoothd, root) | H × H | CRITICAL | Yes (SEC-HAZ-106) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-381 | Touchscreen HMI (DSI panel + libinput) | [E] Privilege crosses a trust boundary into Touchscreen HMI (DSI panel + libinput) | H × H | CRITICAL | Yes (SEC-HAZ-123) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-384 | Bedside kiosk (Chromium / matchbox on DSI panel) | [E] Debug or dormant interface "Paired HID input" reaches Bedside kiosk (Chromium / matchbox on DSI panel) | H × H | CRITICAL | Yes (SEC-HAZ-062) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-01 | Unauthenticated network client | [S] No proof of identity for Unauthenticated network client | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-06 | Hospital LIS / EHR interface | [S] No proof of identity for Hospital LIS / EHR interface | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-87 | Host shell (biomed via SSH) | [S] Clients cannot verify they are talking to the real Host shell (biomed via SSH) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-146 | Visitor at the bedside | [S] No proof of identity for Visitor at the bedside | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-88 | Host shell (biomed via SSH) | [T] Untrusted input reaches Host shell (biomed via SSH) without strict validation | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-89 | Host shell (biomed via SSH) | [T] Integrity of the code and configuration of Host shell (biomed via SSH) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-95 | Host shell (biomed via SSH) | [T] Updates to Host shell (biomed via SSH) are installed without cryptographic authentication | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-96 | Host shell (biomed via SSH) | [T] Third-party software in Host shell (biomed via SSH) is not traced to an SBOM | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-107 | Device config (cgm.conf) | [T] Modification of Device config (cgm.conf) would go unnoticed | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-108 | Device config (cgm.conf) | [T] Unrestricted write access to Device config (cgm.conf) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-128 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [T] Modification of Root filesystem / sudoers (/etc/sudoers.d, /root) would go unnoticed | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-129 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [T] Unrestricted write access to Root filesystem / sudoers (/etc/sudoers.d, /root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-205 | HTTP attack surface | [T] Traffic on "HTTP attack surface" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-206 | HTTP attack surface | [T] No end-to-end integrity on "HTTP attack surface" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-211 | HTTP attack surface | [T] Commands on "HTTP attack surface" can be captured and replayed | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-243 | Diagnostic export / config read | [T] Traffic on "Diagnostic export / config read" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-288 | Rogue HL7 query | [T] Traffic on "Rogue HL7 query" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-289 | Rogue HL7 query | [T] No end-to-end integrity on "Rogue HL7 query" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-294 | SSH foothold | [T] No end-to-end integrity on "SSH foothold" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-298 | SSH foothold | [T] Code delivered over "SSH foothold" is not authenticated end to end | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-299 | Privilege escalation | [T] Traffic on "Privilege escalation" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-302 | Privilege escalation | [T] Code delivered over "Privilege escalation" is not authenticated end to end | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-303 | USB port access | [T] Traffic on "USB port access" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-304 | USB port access | [T] No end-to-end integrity on "USB port access" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-310 | USB port access | [T] Code delivered over "USB port access" is not authenticated end to end | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-311 | Bluetooth pairing / GATT access | [T] Traffic on "Bluetooth pairing / GATT access" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-312 | Bluetooth pairing / GATT access | [T] No end-to-end integrity on "Bluetooth pairing / GATT access" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-317 | Bluetooth pairing / GATT access | [T] Commands on "Bluetooth pairing / GATT access" can be captured and replayed | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-318 | Bluetooth pairing / GATT access | [T] "Bluetooth pairing / GATT access" relies on the security of the wireless link alone | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-319 | Unattended panel use | [T] Traffic on "Unattended panel use" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-320 | Unattended panel use | [T] No end-to-end integrity on "Unattended panel use" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-352 | Removable-media config copy | [T] Traffic on "Removable-media config copy" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-356 | Auto-mount + udev rule execution | [T] Traffic on "Auto-mount + udev rule execution" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-357 | Auto-mount + udev rule execution | [T] No end-to-end integrity on "Auto-mount + udev rule execution" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-363 | Auto-mount + udev rule execution | [T] Code delivered over "Auto-mount + udev rule execution" is not authenticated end to end | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-12 | Web admin console (Flask) | [I] Weak authorisation over sensitive data in Web admin console (Flask) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-13 | Web admin console (Flask) | [I] Leakage through errors, responses and telemetry from Web admin console (Flask) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-18 | Web admin console (Flask) | [I] A secret held by Web admin console (Flask) is the same on every device | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-26 | HL7 MLLP listener | [I] Weak authorisation over sensitive data in HL7 MLLP listener | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-27 | HL7 MLLP listener | [I] Leakage through errors, responses and telemetry from HL7 MLLP listener | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-37 | MQTT broker (mosquitto) | [I] Weak authorisation over sensitive data in MQTT broker (mosquitto) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-38 | MQTT broker (mosquitto) | [I] Leakage through errors, responses and telemetry from MQTT broker (mosquitto) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-44 | MQTT broker (mosquitto) | [I] A secret held by MQTT broker (mosquitto) is the same on every device | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-59 | BLE advertiser (runs as root) | [I] Weak authorisation over sensitive data in BLE advertiser (runs as root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-60 | BLE advertiser (runs as root) | [I] Leakage through errors, responses and telemetry from BLE advertiser (runs as root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-73 | Bedside kiosk (Chromium / matchbox on DSI panel) | [I] Weak authorisation over sensitive data in Bedside kiosk (Chromium / matchbox on DSI panel) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-74 | Bedside kiosk (Chromium / matchbox on DSI panel) | [I] Leakage through errors, responses and telemetry from Bedside kiosk (Chromium / matchbox on DSI panel) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-91 | Host shell (biomed via SSH) | [I] Weak authorisation over sensitive data in Host shell (biomed via SSH) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-92 | Host shell (biomed via SSH) | [I] Leakage through errors, responses and telemetry from Host shell (biomed via SSH) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-97 | Host shell (biomed via SSH) | [I] A secret held by Host shell (biomed via SSH) is the same on every device | H × M | HIGH | No | Transferred to the user (disclosed in labeling) | Operators are told to change the SSH password at commissioning. Nothing enforces it, so the risk stays with every site that does not. | HIGH (above threshold) |  | n/a |
| T-111 | Device config (cgm.conf) | [I] Sensitive data stored unencrypted in Device config (cgm.conf) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-112 | Device config (cgm.conf) | [I] Weak access control on Device config (cgm.conf) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-115 | Device config (cgm.conf) | [I] Sensitive data in Device config (cgm.conf) outlives the device's time in service | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-131 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [I] Sensitive data stored unencrypted in Root filesystem / sudoers (/etc/sudoers.d, /root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-132 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [I] Weak access control on Root filesystem / sudoers (/etc/sudoers.d, /root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-135 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [I] Sensitive data in Root filesystem / sudoers (/etc/sudoers.d, /root) outlives the device's time in service | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-154 | USB host ports (udev auto-mount) | [I] Weak authorisation over sensitive data in USB host ports (udev auto-mount) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-155 | USB host ports (udev auto-mount) | [I] Leakage through errors, responses and telemetry from USB host ports (udev auto-mount) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-172 | Bluetooth stack (BlueZ / bluetoothd, root) | [I] Weak authorisation over sensitive data in Bluetooth stack (BlueZ / bluetoothd, root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-173 | Bluetooth stack (BlueZ / bluetoothd, root) | [I] Leakage through errors, responses and telemetry from Bluetooth stack (BlueZ / bluetoothd, root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-180 | Bluetooth stack (BlueZ / bluetoothd, root) | [I] Keys held by Bluetooth stack (BlueZ / bluetoothd, root) can be read out of storage | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-192 | Touchscreen HMI (DSI panel + libinput) | [I] Weak authorisation over sensitive data in Touchscreen HMI (DSI panel + libinput) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-193 | Touchscreen HMI (DSI panel + libinput) | [I] Leakage through errors, responses and telemetry from Touchscreen HMI (DSI panel + libinput) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-207 | HTTP attack surface | [I] Data on "HTTP attack surface" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-208 | HTTP attack surface | [I] Sensitive data leaves a trust boundary on "HTTP attack surface" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-214 | Console session | [I] Data on "Console session" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-215 | Console session | [I] Sensitive data leaves a trust boundary on "Console session" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-223 | Bedside interaction | [I] Data on "Bedside interaction" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-224 | Bedside interaction | [I] Sensitive data leaves a trust boundary on "Bedside interaction" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-234 | HL7 v2 query / result (MLLP) | [I] Data on "HL7 v2 query / result (MLLP)" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-235 | HL7 v2 query / result (MLLP) | [I] Sensitive data leaves a trust boundary on "HL7 v2 query / result (MLLP)" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-244 | Diagnostic export / config read | [I] Data on "Diagnostic export / config read" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-261 | Forged-reading injection | [I] Data on "Forged-reading injection" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-262 | Forged-reading injection | [I] Sensitive data leaves a trust boundary on "Forged-reading injection" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-281 | BLE advertisement (RF) | [I] Data on "BLE advertisement (RF)" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-282 | BLE advertisement (RF) | [I] Sensitive data leaves a trust boundary on "BLE advertisement (RF)" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-290 | Rogue HL7 query | [I] Data on "Rogue HL7 query" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-291 | Rogue HL7 query | [I] Sensitive data leaves a trust boundary on "Rogue HL7 query" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-295 | SSH foothold | [I] Sensitive data leaves a trust boundary on "SSH foothold" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-300 | Privilege escalation | [I] Data on "Privilege escalation" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-305 | USB port access | [I] Data on "USB port access" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-306 | USB port access | [I] Sensitive data leaves a trust boundary on "USB port access" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-307 | USB port access | [I] Sensitive data moved by file share or physical transfer | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-313 | Bluetooth pairing / GATT access | [I] Data on "Bluetooth pairing / GATT access" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-314 | Bluetooth pairing / GATT access | [I] Sensitive data leaves a trust boundary on "Bluetooth pairing / GATT access" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-321 | Unattended panel use | [I] Data on "Unattended panel use" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-322 | Unattended panel use | [I] Sensitive data leaves a trust boundary on "Unattended panel use" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-323 | Unattended panel use | [I] Sensitive data moved by file share or physical transfer | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-335 | Bedside annunciation | [I] Data on "Bedside annunciation" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-336 | Bedside annunciation | [I] Sensitive data leaves a trust boundary on "Bedside annunciation" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-337 | Bedside annunciation | [I] Sensitive data moved by file share or physical transfer | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-345 | Paired HID input | [I] Data on "Paired HID input" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-353 | Removable-media config copy | [I] Data on "Removable-media config copy" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-354 | Removable-media config copy | [I] Sensitive data moved by file share or physical transfer | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-358 | Auto-mount + udev rule execution | [I] Data on "Auto-mount + udev rule execution" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-359 | Auto-mount + udev rule execution | [I] Sensitive data leaves a trust boundary on "Auto-mount + udev rule execution" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-360 | Auto-mount + udev rule execution | [I] Sensitive data moved by file share or physical transfer | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-93 | Host shell (biomed via SSH) | [D] Host shell (biomed via SSH) has no protection against resource exhaustion | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-113 | Device config (cgm.conf) | [D] Loss of Device config (cgm.conf) may be unrecoverable | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-114 | Device config (cgm.conf) | [D] Resource exhaustion against Device config (cgm.conf) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-133 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [D] Loss of Root filesystem / sudoers (/etc/sudoers.d, /root) may be unrecoverable | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-134 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [D] Resource exhaustion against Root filesystem / sudoers (/etc/sudoers.d, /root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-209 | HTTP attack surface | [D] "HTTP attack surface" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-210 | HTTP attack surface | [D] Availability of "HTTP attack surface" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-245 | Diagnostic export / config read | [D] Availability of "Diagnostic export / config read" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-292 | Rogue HL7 query | [D] "Rogue HL7 query" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-293 | Rogue HL7 query | [D] Availability of "Rogue HL7 query" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-296 | SSH foothold | [D] "SSH foothold" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-297 | SSH foothold | [D] Availability of "SSH foothold" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-301 | Privilege escalation | [D] Availability of "Privilege escalation" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-308 | USB port access | [D] "USB port access" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-309 | USB port access | [D] Availability of "USB port access" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-315 | Bluetooth pairing / GATT access | [D] "Bluetooth pairing / GATT access" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-316 | Bluetooth pairing / GATT access | [D] Availability of "Bluetooth pairing / GATT access" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-324 | Unattended panel use | [D] "Unattended panel use" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-325 | Unattended panel use | [D] Availability of "Unattended panel use" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-355 | Removable-media config copy | [D] Availability of "Removable-media config copy" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-361 | Auto-mount + udev rule execution | [D] "Auto-mount + udev rule execution" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-362 | Auto-mount + udev rule execution | [D] Availability of "Auto-mount + udev rule execution" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-15 | Web admin console (Flask) | [E] Coarse authorisation in Web admin console (Flask) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-29 | HL7 MLLP listener | [E] No effective authorisation model in HL7 MLLP listener | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-62 | BLE advertiser (runs as root) | [E] BLE advertiser (runs as root) runs with administrative privilege | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-63 | BLE advertiser (runs as root) | [E] No effective authorisation model in BLE advertiser (runs as root) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-64 | BLE advertiser (runs as root) | [E] Injection into a privileged process | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-94 | Host shell (biomed via SSH) | [E] Coarse authorisation in Host shell (biomed via SSH) | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-370 | HL7 MLLP listener | [E] Privilege crosses a trust boundary into HL7 MLLP listener | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-372 | HL7 MLLP listener | [E] Privilege crosses a trust boundary into HL7 MLLP listener | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-373 | Host shell (biomed via SSH) | [E] Service access over "SSH foothold" into Host shell (biomed via SSH) lacks strong authentication | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-04 | Clinician / caregiver | [S] Single-factor credentials for a high-value identity | M × H | HIGH | Yes (SEC-HAZ-001) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-02 | Unauthenticated network client | [R] Actions by Unauthenticated network client are not attributable | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-03 | Unauthenticated network client | [R] Anonymous actor touches sensitive data | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-07 | Hospital LIS / EHR interface | [R] Actions by Hospital LIS / EHR interface are not attributable | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-11 | Web admin console (Flask) | [R] Web admin console (Flask) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-25 | HL7 MLLP listener | [R] HL7 MLLP listener keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-36 | MQTT broker (mosquitto) | [R] MQTT broker (mosquitto) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-48 | MQTT broker (mosquitto) | [R] Therapy changes at MQTT broker (mosquitto) cannot be reconstructed afterwards | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-51 | MQTT broker (mosquitto) | [R] Alarm history at MQTT broker (mosquitto) is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-58 | BLE advertiser (runs as root) | [R] BLE advertiser (runs as root) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-72 | Bedside kiosk (Chromium / matchbox on DSI panel) | [R] Bedside kiosk (Chromium / matchbox on DSI panel) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-83 | Bedside kiosk (Chromium / matchbox on DSI panel) | [R] Alarm history at Bedside kiosk (Chromium / matchbox on DSI panel) is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-90 | Host shell (biomed via SSH) | [R] Host shell (biomed via SSH) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-109 | Device config (cgm.conf) | [R] No access log for Device config (cgm.conf) | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-110 | Device config (cgm.conf) | [R] Regulated records in Device config (cgm.conf) without a full audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-130 | Root filesystem / sudoers (/etc/sudoers.d, /root) | [R] No access log for Root filesystem / sudoers (/etc/sudoers.d, /root) | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-147 | Visitor at the bedside | [R] Actions by Visitor at the bedside are not attributable | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-148 | Visitor at the bedside | [R] Anonymous actor touches sensitive data | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-153 | USB host ports (udev auto-mount) | [R] USB host ports (udev auto-mount) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-165 | USB host ports (udev auto-mount) | [R] Alarm history at USB host ports (udev auto-mount) is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-171 | Bluetooth stack (BlueZ / bluetoothd, root) | [R] Bluetooth stack (BlueZ / bluetoothd, root) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-186 | Bluetooth stack (BlueZ / bluetoothd, root) | [R] Alarm history at Bluetooth stack (BlueZ / bluetoothd, root) is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-191 | Touchscreen HMI (DSI panel + libinput) | [R] Touchscreen HMI (DSI panel + libinput) keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-201 | Touchscreen HMI (DSI panel + libinput) | [R] Alarm history at Touchscreen HMI (DSI panel + libinput) is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-136 | CGM sensor + BLE gateway | [S] Single-factor credentials for a high-value identity | L × H | MEDIUM | Yes (SEC-HAZ-070) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-116 | Glucose telemetry (MQTT glucose/#, retained) | [T] Modification of Glucose telemetry (MQTT glucose/#, retained) would go unnoticed | L × H | MEDIUM | Yes (SEC-HAZ-063) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-123 | Glucose telemetry (MQTT glucose/#, retained) | [T] Clinical data at Glucose telemetry (MQTT glucose/#, retained) can be altered or substituted | L × H | MEDIUM | Yes (SEC-HAZ-066) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-125 | Glucose telemetry (MQTT glucose/#, retained) | [T] Alarm conditions or thresholds at Glucose telemetry (MQTT glucose/#, retained) can be tampered with | L × H | MEDIUM | Yes (SEC-HAZ-068) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-249 | Legitimate glucose publish | [T] Traffic on "Legitimate glucose publish" can be altered in transit | L × H | MEDIUM | Yes (SEC-HAZ-146) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-252 | Legitimate glucose publish | [T] Clinical data at Legitimate glucose publish can be altered or substituted | L × H | MEDIUM | Yes (SEC-HAZ-148) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-254 | Legitimate glucose publish | [T] Alarm conditions or thresholds at Legitimate glucose publish can be tampered with | L × H | MEDIUM | Yes (SEC-HAZ-150) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-272 | Bedside display feed | [T] Traffic on "Bedside display feed" can be altered in transit | L × H | MEDIUM | Yes (SEC-HAZ-163) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-275 | Bedside display feed | [T] Alarm conditions or thresholds at Bedside display feed can be tampered with | L × H | MEDIUM | Yes (SEC-HAZ-165) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-277 | Bedside display feed | [T] Clinical data at Bedside display feed can be altered or substituted | L × H | MEDIUM | Yes (SEC-HAZ-167) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-326 | Touch input / rendered display | [T] Traffic on "Touch input / rendered display" can be altered in transit | L × H | MEDIUM | Yes (SEC-HAZ-176) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-329 | Touch input / rendered display | [T] Alarm conditions or thresholds at Touch input / rendered display can be tampered with | L × H | MEDIUM | Yes (SEC-HAZ-178) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-331 | Touch input / rendered display | [T] Clinical data at Touch input / rendered display can be altered or substituted | L × H | MEDIUM | Yes (SEC-HAZ-180) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-120 | Glucose telemetry (MQTT glucose/#, retained) | [D] Loss of Glucose telemetry (MQTT glucose/#, retained) may be unrecoverable | L × H | MEDIUM | Yes (SEC-HAZ-064) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-121 | Glucose telemetry (MQTT glucose/#, retained) | [D] Resource exhaustion against Glucose telemetry (MQTT glucose/#, retained) | L × H | MEDIUM | Yes (SEC-HAZ-065) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-124 | Glucose telemetry (MQTT glucose/#, retained) | [D] Clinical data from Glucose telemetry (MQTT glucose/#, retained) may be unavailable when a decision has to be made | L × H | MEDIUM | Yes (SEC-HAZ-067) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-126 | Glucose telemetry (MQTT glucose/#, retained) | [D] Alarm delivery through Glucose telemetry (MQTT glucose/#, retained) can be blocked, delayed or flooded | L × H | MEDIUM | Yes (SEC-HAZ-069) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-142 | Hypo / hyper alarm path | [D] Availability of the asset Hypo / hyper alarm path | L × H | MEDIUM | Yes (SEC-HAZ-071) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-251 | Legitimate glucose publish | [D] Availability of "Legitimate glucose publish" as a dependency | L × H | MEDIUM | Yes (SEC-HAZ-147) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-253 | Legitimate glucose publish | [D] Clinical data from Legitimate glucose publish may be unavailable when a decision has to be made | L × H | MEDIUM | Yes (SEC-HAZ-149) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-255 | Legitimate glucose publish | [D] Alarm delivery through Legitimate glucose publish can be blocked, delayed or flooded | L × H | MEDIUM | Yes (SEC-HAZ-151) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-274 | Bedside display feed | [D] Availability of "Bedside display feed" as a dependency | L × H | MEDIUM | Yes (SEC-HAZ-164) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-276 | Bedside display feed | [D] Alarm delivery through Bedside display feed can be blocked, delayed or flooded | L × H | MEDIUM | Yes (SEC-HAZ-166) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-278 | Bedside display feed | [D] Clinical data from Bedside display feed may be unavailable when a decision has to be made | L × H | MEDIUM | Yes (SEC-HAZ-168) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-328 | Touch input / rendered display | [D] Availability of "Touch input / rendered display" as a dependency | L × H | MEDIUM | Yes (SEC-HAZ-177) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-330 | Touch input / rendered display | [D] Alarm delivery through Touch input / rendered display can be blocked, delayed or flooded | L × H | MEDIUM | Yes (SEC-HAZ-179) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-332 | Touch input / rendered display | [D] Clinical data from Touch input / rendered display may be unavailable when a decision has to be made | L × H | MEDIUM | Yes (SEC-HAZ-181) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-05 | Clinician / caregiver | [R] Actions by Clinician / caregiver are not attributable | M × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-98 | User store (cgm.db, SQLite) | [T] Modification of User store (cgm.db, SQLite) would go unnoticed | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-99 | User store (cgm.db, SQLite) | [T] Unrestricted write access to User store (cgm.db, SQLite) | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-140 | Patient glucose data / PHI | [T] Integrity of the asset Patient glucose data / PHI | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-240 | Login query | [T] Traffic on "Login query" can be altered in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-246 | Console telemetry | [T] Traffic on "Console telemetry" can be altered in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-256 | Retained telemetry | [T] Traffic on "Retained telemetry" can be altered in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-364 | HCI advertising control | [T] Traffic on "HCI advertising control" can be altered in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-102 | User store (cgm.db, SQLite) | [I] Sensitive data stored unencrypted in User store (cgm.db, SQLite) | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-103 | User store (cgm.db, SQLite) | [I] Weak access control on User store (cgm.db, SQLite) | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-106 | User store (cgm.db, SQLite) | [I] Sensitive data in User store (cgm.db, SQLite) outlives the device's time in service | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-119 | Glucose telemetry (MQTT glucose/#, retained) | [I] Sensitive data stored unencrypted in Glucose telemetry (MQTT glucose/#, retained) | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-122 | Glucose telemetry (MQTT glucose/#, retained) | [I] Sensitive data in Glucose telemetry (MQTT glucose/#, retained) outlives the device's time in service | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-138 | Patient glucose data / PHI | [I] Confidentiality of the asset Patient glucose data / PHI | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-141 | Hypo / hyper alarm path | [I] Confidentiality of the asset Hypo / hyper alarm path | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-143 | Device & broker credentials | [I] Confidentiality of the asset Device & broker credentials | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-144 | Device & broker credentials | [I] Exposure of the secret Device & broker credentials | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-241 | Login query | [I] Data on "Login query" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-247 | Console telemetry | [I] Data on "Console telemetry" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-250 | Legitimate glucose publish | [I] Data on "Legitimate glucose publish" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-257 | Retained telemetry | [I] Data on "Retained telemetry" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-273 | Bedside display feed | [I] Data on "Bedside display feed" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-327 | Touch input / rendered display | [I] Data on "Touch input / rendered display" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-365 | HCI advertising control | [I] Data on "HCI advertising control" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-104 | User store (cgm.db, SQLite) | [D] Loss of User store (cgm.db, SQLite) may be unrecoverable | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-105 | User store (cgm.db, SQLite) | [D] Resource exhaustion against User store (cgm.db, SQLite) | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-139 | Patient glucose data / PHI | [D] Availability of the asset Patient glucose data / PHI | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-145 | Device & broker credentials | [D] Availability of the asset Device & broker credentials | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-242 | Login query | [D] Availability of "Login query" as a dependency | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-248 | Console telemetry | [D] Availability of "Console telemetry" as a dependency | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-258 | Retained telemetry | [D] Availability of "Retained telemetry" as a dependency | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-100 | User store (cgm.db, SQLite) | [R] No access log for User store (cgm.db, SQLite) | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-101 | User store (cgm.db, SQLite) | [R] Regulated records in User store (cgm.db, SQLite) without a full audit trail | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-117 | Glucose telemetry (MQTT glucose/#, retained) | [R] No access log for Glucose telemetry (MQTT glucose/#, retained) | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-118 | Glucose telemetry (MQTT glucose/#, retained) | [R] Regulated records in Glucose telemetry (MQTT glucose/#, retained) without a full audit trail | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-127 | Glucose telemetry (MQTT glucose/#, retained) | [R] Alarm history at Glucose telemetry (MQTT glucose/#, retained) is not reliable evidence | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-137 | CGM sensor + BLE gateway | [R] Actions by CGM sensor + BLE gateway are not attributable | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-366 | HCI advertising control | [D] Availability of "HCI advertising control" as a dependency | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |

## 9. FDA premarket alignment

How this threat model lines up with FDA's "Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions" (February 2026). A reading aid for assembling a submission, not a finding of compliance.

### 9.1 Security objectives (section IV.B)

| Objective | Threats | Open |
| --- | --- | --- |
| Authenticity, which includes integrity | 163 | 161 |
| Authorization | 38 | 38 |
| Availability | 93 | 93 |
| Confidentiality | 69 | 68 |
| Secure and timely updatability and patchability | 22 | 22 |

### 9.2 Security control categories (section V.B.1, Appendix 1)

| Control category | Guidance | Threats | Open |
| --- | --- | --- | --- |
| Authentication | Appendix 1.A | 56 | 56 |
| Authorization | Appendix 1.B | 34 | 34 |
| Cryptography | Appendix 1.C | 58 | 57 |
| Code, data and execution integrity | Appendix 1.D | 58 | 56 |
| Confidentiality | Appendix 1.E | 34 | 34 |
| Event detection and logging | Appendix 1.F | 30 | 30 |
| Resiliency and recovery | Appendix 1.G | 93 | 93 |
| Firmware and software updates | Appendix 1.H | 22 | 22 |

### 9.3 Lifecycle coverage (section V.A.1)

| Stage | Threats | Considerations recorded |
| --- | --- | --- |
| Supply chain | 18 | Raspberry Pi OS, mosquitto, Flask, BlueZ and Chromium are all third-party. The lab image pins old versions on purpose, and there is no SBOM. |
| Manufacturing | 8 | Every appliance is flashed from one image: the same SSH password, broker credential and web admin account on each. |
| Deployment | 15 | Dropped onto the hospital or home network as it is. Nothing forces a credential change or closes unused services. |
| Interoperation | 44 | HL7 v2 over MLLP to the LIS / EHR, MQTT to subscribers, BLE to the sensor. |
| Maintenance and update | 16 | Patched by hand over SSH by biomed. There is no update server and nothing is signed. |
| Decommission | 4 | none recorded |

### 9.4 What this model states

| Expected of the threat model | Guidance | Status | Detail |
| --- | --- | --- | --- |
| Intended use | IV.B | Stated | Stated. |
| Environment of use | IV.B | Stated | Stated. |
| Assumptions about the system and its environment | V.A.1 | Stated | Stated. |
| Network assumed hostile | V.A.1 | Stated | Analysed on the assumption that an adversary can alter, drop and replay traffic. |
| Rationale for the threat modeling methodology | V.A.1 | Stated | Stated. |
| Trust boundaries and security context | V.B | Stated | 4 drawn. |
| Lifecycle risks beyond the design | V.A.1 | Stated | 6 of 6 lifecycle stages have a recorded consideration or a threat raised. |
| Risk acceptance criteria | V.A.2 | Stated | Residual risk up to "Medium" is acceptable. |
| Pre- and post-mitigation risk for every threat | V.A.2 | Partial | 3 of 385 threats have a recorded decision and residual risk; 382 are open. |
| Controls traced to test evidence | V.C | Partial | 1 mitigated threat has no verification evidence referenced. |
| Security risks traced into the safety risk assessment | V.A.2 | Missing | 23 breaks in the safety trace (section 5.2). |
| Multi-patient harm view | V.B.2(b) | Stated | 6 elements can affect multiple devices or patients at once. |
| Updatability and patchability view | V.B.2(c) | Stated | 4 code-carrying paths modelled. |
| Security use case views | V.B.2(d) | Partial | 6 use cases defined; 2 safety-relevant elements belong to none. |
| Software traced to the SBOM | V.A.4, Appendix 2 | Missing | 0 of 9 processes reference an SBOM entry. |

### 9.5 What sits outside the threat model

| Document | Guidance | What it holds |
| --- | --- | --- |
| Software bill of materials | V.A.4, VII.C.3 | A machine-readable SBOM with each component's level of support and end-of-support date. The SBOM references in section 7.3 point into it. |
| Vulnerability assessment | V.A.4 | Known vulnerabilities in the device and its components, including the CISA Known Exploited Vulnerabilities catalogue, each with a safety and security risk assessment. |
| Unresolved anomalies | V.A.5 | Software anomalies present at submission, assessed for whether a threat could trigger them deliberately. |
| Cybersecurity testing | V.C | Security requirement, threat mitigation, vulnerability and penetration test reports. The evidence references in section 8 point into them. |
| Measures and metrics | V.A.6 | Share of vulnerabilities patched, time from identification to patch, and time from patch to deployment in the field. |
| Labeling | VI.A | What users need to configure, operate, update and decommission the device securely, including any risk transferred to them. |
| Cybersecurity management plan | VI.B, VII.C.1 | How vulnerabilities will be monitored, disclosed and patched after release. |

## Appendix A · STRIDE reference

| Letter | Threat | Property violated | Definition | Applies to |
| --- | --- | --- | --- | --- |
| S | Spoofing | Authentication | Pretending to be something or someone else - a user, a process, a machine or a service. | Entity, Process |
| T | Tampering | Integrity | Modifying data or code without authorisation, in memory, on disk or on the wire. | Process, Data store, Data flow, Asset |
| R | Repudiation | Non-repudiation | Claiming not to have performed an action, when the system cannot prove otherwise. | Entity, Process, Data store |
| I | Information disclosure | Confidentiality | Exposing information to people who are not authorised to see it. | Process, Data store, Data flow, Asset |
| D | Denial of service | Availability | Absorbing or destroying the resources needed to provide the service. | Process, Data store, Data flow, Asset |
| E | Elevation of privilege | Authorisation | Doing something you are not permitted to do, or gaining capabilities you were never granted. | Process |

## Appendix B · How security risk was rated

Security risk scale in force: **Built-in exploitability × impact matrix** — Security risk = exploitability × security impact. Severity of harm is used only for the safety hand-off.

Security risk and patient safety risk are kept in two separate processes, each with its own scoring and its own acceptance decision, connected by a documented hand-off (FDA premarket cybersecurity guidance, February 2026, section V.A.2; AAMI TIR57:2016/(R)2023 and ANSI/AAMI SW96:2023). Security risk is rated here on exploitability and security impact, not on probability, and the severity of harm never changes it. Patient safety is the most severe kind of security impact, so a threat that can reach a safety function is rated High impact and handed off to the ISO 14971 safety risk management file as a cause of a hazardous situation. There, because no one can estimate how likely an attack is, the exploit is assumed to occur (worst case), the severity of harm is assessed, and the acceptability of the safety risk is decided.

Each threat gets an exploitability and a security impact (High, Medium or Low) and the security risk is read from the matrix. Exploitability starts from the access the diagram implies, rises to High for no or default credentials on a reachable element or cleartext on a network assumed hostile, and drops one level for strong authentication or mutual TLS on the path; an assessor can override it per threat with a rationale. Scale (one patient or many) is recorded, not scored.

| Exploitability | Meaning |
| --- | --- |
| High (H) | Reachable by an untrusted actor, a threat actor, the network, radio range or casual physical access, using free tools and public information. |
| Medium (M) | Needs a prior step, an authenticated low-privilege account, unsupervised physical access, or common tools plus some knowledge. |
| Low (L) | Needs insider access, specialist equipment or a long chain of steps. |

| Security impact | Meaning |
| --- | --- |
| High (H) | Can affect patient safety: the element has a safety function the STRIDE category reaches. Handed off to the safety risk management file. |
| Medium (M) | Exposure or alteration of Restricted or Confidential data or credentials, or loss of a device function with no safety effect. |
| Low (L) | No meaningful effect on the patient, the data or the function. |

| Exploitability \ Impact | Low (L) | Medium (M) | High (H) |
| --- | --- | --- | --- |
| High (H) | Medium | High | Critical |
| Medium (M) | Low | Medium | High |
| Low (L) | Low | Low | Medium |

STRIDE categories that reach a safety function: Device control — S, T, D, E; Alarms — S, T, D, E; Safety stop — S, T, D, E; Clinical data — S, T, D; Care delivery — D.

CVSS v4.0 assessments override the matrix rating where present; the safety hand-off is still decided from the diagram. Vectors are validated against the CVSS v4.0 specification; scores are entered from the NVD calculator (https://nvd.nist.gov/vuln-metrics/cvss/v4-calculator).
