# Connected infusion pump (worked example)

STRIDE threat model report — generated 2026-12-16 04:18

- **System:** Large-volume infusion pump with hospital connectivity and a vendor cloud service
- **Author:** Teaching example
- **Date:** 2026-08-11
- **Intended use:** Continuous and bolus intravenous delivery of medication to adult and paediatric inpatients, programmed at the bedside or by auto-programming from the EHR, under the supervision of clinical staff.
- **Environment of use:** Acute-care wards and intensive care. The pump joins the hospital's clinical Wi-Fi alongside other vendors' devices and general IT. The hospital runs that network, not the manufacturer, and segmentation cannot be relied on. Pumps move between wards and are within reach of patients and visitors.
- **Scope:** In scope: the pump controller and its dose-limit interlock, the alarm path to the nurse call system, the hospital gateway, the drug library service and the vendor telemetry cloud. Out of scope: the EHR itself, hospital network infrastructure, and physical security of the ward.
- **Assumptions:** Networks are assumed hostile: an adversary can alter, drop and replay traffic. The hospital network is hostile. Clinical staff follow the programming workflow but cannot detect a value altered in transit. The EHR and the nurse call system belong to other manufacturers and are treated as untrusted peers. A visitor can reach the pump's ports unobserved for minutes at a time.
- **Safety risk management file:** Infusion Pump Risk Management File (ISO 14971) (RMF-IP-2200 rev C)
- **Methodology:** STRIDE per element. Rationale: STRIDE per element on a data flow diagram. The pump's cybersecurity risks arise at its interfaces, and a per-element sweep gives a coverage argument a reviewer can follow and repeat. Each safety-relevant function is also analysed for the hazard a compromise creates, so the result feeds the ISO 14971 file. Security risk is rated per threat on exploitability × security impact, kept apart from the safety risk in that file, with CVSS v4.0 where a vector has been worked out.
- **Security risk scale:** Built-in exploitability × impact matrix (1 of 231 threats scored with CVSS v4.0)
- **Risk acceptance:** Residual risk up to Medium is acceptable. Security risk is scored before mitigation by the model and after mitigation by the security lead. Residual Medium or below is acceptable. High needs sign-off. Critical is not acceptable. Every threat handed off to the safety file is carried into RMF-IP-2200 by its SEC-HAZ reference, where the safety lead decides safety acceptability with the exploit assumed to occur.

## 1. Summary

| Metric | Value |
| --- | --- |
| Elements analysed | 29 |
| Data flows | 16 |
| Trust boundaries | 3 |
| Assets | 4 |
| Threats identified | 231 |
| Threats handed off to the safety file (impact High through a safety function) | 161 |
| Safety-relevant elements | 24 |
| Threats with a recorded decision and residual risk | 5 |
| Threats still open | 226 |

| Security risk | Critical | High | Medium | Low | Info |
| --- | --- | --- | --- | --- | --- |
| Threats | 122 | 51 | 44 | 14 | 0 |

| Exploitability \ Impact | Low (L) | Medium (M) | High (H) |
| --- | --- | --- | --- |
| High (H) | Medium — 22 | High — 31 | Critical — 121 |
| Medium (M) | Low — 5 | Medium — 3 | High — 20 |
| Low (L) | Low — 4 | Low — 5 | Medium — 19 |


| Safety impact | What a compromise does to the patient | Threats |
| --- | --- | --- |
| Device control — Controls or actuates therapy / diagnosis | Unintended, altered or withheld therapy delivered to the patient. | 71 |
| Alarms — Generates, carries or displays alarms | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | 53 |
| Safety stop — Implements a safety stop, interlock or limit | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | 54 |
| Clinical data — Produces clinical data used for decisions | A clinical decision is made on wrong, stale or missing data. | 10 |
| Care delivery — Needed for timely care delivery | Care is delayed or cannot be delivered. | 7 |

| Severity | Critical | High | Medium | Low | Info |
| --- | --- | --- | --- | --- | --- |
| Threats | 122 | 51 | 44 | 14 | 0 |

| STRIDE | Property | Threats |
| --- | --- | --- |
| S — Spoofing | Authentication | 25 |
| T — Tampering | Integrity | 72 |
| R — Repudiation | Non-repudiation | 17 |
| I — Information disclosure | Confidentiality | 37 |
| D — Denial of service | Availability | 60 |
| E — Elevation of privilege | Authorisation | 20 |

## 2. Diagram inventory

### 2.1 Trust boundaries

| ID | Boundary | Trust zone | Kind | Description |
| --- | --- | --- | --- | --- |
| TB-1 | Pump enclosure (device) | Trusted — device internal components | Machine / process boundary | The physical device: firmware, actuator and local user interface. |
| TB-2 | Hospital network | Untrusted — customer or public network | Network segment | The clinical network the pump joins over Wi-Fi. |
| TB-3 | Vendor cloud | External — manufacturer-managed infrastructure | Third-party or vendor | Manufacturer-operated telemetry and fleet management service. |

### 2.2 Elements

| Element | Type | Description | Classification | Safety impact | Severity of harm | In boundary | Asset |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Pump controller | Process | Firmware that computes and drives the infusion rate. | Restricted (PII / PHI / PCI) | Device control | Catastrophic — patient death | Pump enclosure (device) | yes |
| Dose limit interlock | Process | Independent hard-limit check before actuation. | Internal | Safety stop | Catastrophic — patient death | Pump enclosure (device) | yes |
| Alarm manager | Process | Detects alarm conditions and annunciates locally and remotely. | Confidential | Alarms | Critical — permanent impairment or life-threatening injury | Pump enclosure (device) |  |
| Drug library (on device) | Data store | Dose limits and concentrations per medication. | Internal | Safety stop | Catastrophic — patient death | Pump enclosure (device) | yes |
| Nurse (bedside) | Entity | Programmes the infusion at the pump and responds to alarms. | Restricted (PII / PHI / PCI) | Device control; Care delivery | Serious — injury needing professional intervention | Hospital network |  |
| Biomed / service tech | Entity | Services the pump and updates the drug library. | Internal | Safety stop | Catastrophic — patient death | Hospital network |  |
| Hospital gateway | Process | Bridges pumps to hospital systems and the vendor cloud. | Restricted (PII / PHI / PCI) | Device control; Alarms; Care delivery | Critical — permanent impairment or life-threatening injury | Hospital network |  |
| Nurse call system | Process | Escalates device alarms to staff handsets. | Confidential | Alarms; Care delivery | Critical — permanent impairment or life-threatening injury | Hospital network |  |
| Vendor fleet service | Process | Telemetry, drug library distribution and firmware updates. | Restricted (PII / PHI / PCI) | Safety stop; Device control | Catastrophic — patient death | Vendor cloud |  |
| Telemetry & event store | Data store | Infusion events, alarms and device logs. | Restricted (PII / PHI / PCI) | Clinical data | Minor — temporary injury, no professional intervention | Vendor cloud |  |
| Patient | Asset | — | Restricted (PII / PHI / PCI) | Device control; Care delivery | Catastrophic — patient death | Vendor cloud | yes |
| External threat actor | Entity | On the internet, or on the hospital network after an initial foothold. | Public | — | not set | — |  |
| Hospital network services | Entity | DNS, DHCP and NTP that the gateway and pumps rely on. | Internal | Care delivery | Serious — injury needing professional intervention | Hospital network |  |

### 2.3 Data flows

| ID | Flow | Source | Destination | Protocol | Encryption | Crosses boundary |
| --- | --- | --- | --- | --- | --- | --- |
| DF-1 | Programme infusion | Nurse (bedside) | Pump controller | Other | None (cleartext) | TB-1 Pump enclosure (device), TB-2 Hospital network |
| DF-2 | Auto-programming order | Hospital gateway | Pump controller | HTTP (cleartext) | None (cleartext) | TB-1 Pump enclosure (device), TB-2 Hospital network |
| DF-3 | Firmware and library push | Hospital gateway | Pump controller | HTTP (cleartext) | None (cleartext) | TB-1 Pump enclosure (device), TB-2 Hospital network |
| DF-4 | Requested rate check | Pump controller | Dose limit interlock (bi) | Other | None (cleartext) | no |
| DF-5 | Dose limits | Drug library (on device) | Dose limit interlock | Other | None (cleartext) | no |
| DF-6 | Alarm conditions | Pump controller | Alarm manager | Other | None (cleartext) | no |
| DF-7 | Remote alarm escalation | Alarm manager | Nurse call system | HTTP (cleartext) | None (cleartext) | TB-1 Pump enclosure (device), TB-2 Hospital network |
| DF-8 | Drug library update | Biomed / service tech | Drug library (on device) | SMB / NFS file share | None (cleartext) | TB-1 Pump enclosure (device), TB-2 Hospital network |
| DF-9 | Drug library & firmware distribution | Vendor fleet service | Hospital gateway | HTTPS / TLS | TLS (server authenticated) | TB-2 Hospital network, TB-3 Vendor cloud |
| DF-10 | Device telemetry | Hospital gateway | Vendor fleet service | HTTPS / TLS | TLS (server authenticated) | TB-2 Hospital network, TB-3 Vendor cloud |
| DF-11 | Store events | Vendor fleet service | Telemetry & event store | HTTPS / TLS | TLS (server authenticated) | no |
| DF-12 | Bedside annunciation | Alarm manager | Nurse (bedside) | Physical / manual transfer | None (cleartext) | TB-1 Pump enclosure (device), TB-2 Hospital network |
| DF-13 | Spoofed DNS, DHCP and NTP replies | External threat actor | Hospital network services | Other | None (cleartext) | TB-2 Hospital network |
| DF-14 | Name, address and time service | Hospital network services | Hospital gateway | Other | None (cleartext) | no |
| DF-15 | Rogue device on the clinical Wi-Fi | External threat actor | Hospital gateway | Other | None (cleartext) | TB-2 Hospital network |
| DF-16 | Attacks on the fleet API | External threat actor | Vendor fleet service | HTTPS / TLS | TLS (server authenticated) | TB-3 Vendor cloud |

### 2.4 Attack surface and entry points

An attack starts at: **External threat actor**.

| Entry | Surface | Data flow | From -> to | Crosses | Why it is an entry point | Worst threats | All |
| --- | --- | --- | --- | --- | --- | --- | --- |
| E1 | External | DF-1 Programme infusion | Nurse (bedside) -> Pump controller | TB-1, TB-2 | enters from the untrusted zone | T-118 Traffic on "Programme infusion" can be altered in transit; T-119 No end-to-end integrity on "Programme infusion" across a trust boundary | 8 |
| E2 | External | DF-2 Auto-programming order | Hospital gateway -> Pump controller | TB-1, TB-2 | enters from the untrusted zone | T-219 Unauthenticated inbound flow "Auto-programming order"; T-126 Traffic on "Auto-programming order" can be altered in transit | 11 |
| E3 | External | DF-3 Firmware and library push | Hospital gateway -> Pump controller | TB-1, TB-2 | enters from the untrusted zone | T-135 Traffic on "Firmware and library push" can be altered in transit; T-136 No end-to-end integrity on "Firmware and library push" across a trust boundary | 11 |
| E4 | External | DF-8 Drug library update | Biomed / service tech -> Drug library (on device) | TB-1, TB-2 | enters from the untrusted zone | T-168 Traffic on "Drug library update" can be altered in transit; T-169 No end-to-end integrity on "Drug library update" across a trust boundary | 8 |
| E5 | External | DF-9 Drug library & firmware distribution | Vendor fleet service -> Hospital gateway | TB-2, TB-3 | enters from the external zone | T-176 No end-to-end integrity on "Drug library & firmware distribution" across a trust boundary; T-179 Code delivered over "Drug library & firmware distribution" is not authenticated end to end | 9 |
| E6 | External | DF-10 Device telemetry | Hospital gateway -> Vendor fleet service | TB-2, TB-3 | enters from the untrusted zone | T-184 No end-to-end integrity on "Device telemetry" across a trust boundary; T-188 Clinical data at Device telemetry can be altered or substituted | 6 |
| E7 | External | DF-13 Spoofed DNS, DHCP and NTP replies | External threat actor -> Hospital network services | TB-2 | starts at a threat actor | T-203 "Spoofed DNS, DHCP and NTP replies" can be flooded; T-204 Availability of "Spoofed DNS, DHCP and NTP replies" as a dependency | 5 |
| E8 | External | DF-15 Rogue device on the clinical Wi-Fi | External threat actor -> Hospital gateway | TB-2 | starts at a threat actor | T-228 Unauthenticated inbound flow "Rogue device on the clinical Wi-Fi"; T-229 Privilege crosses a trust boundary into Hospital gateway | 8 |
| E9 | External | DF-16 Attacks on the fleet API | External threat actor -> Vendor fleet service | TB-3 | starts at a threat actor | T-230 Unauthenticated inbound flow "Attacks on the fleet API"; T-231 Privilege crosses a trust boundary into Vendor fleet service | 6 |

### 2.5 Assets and why they matter

This is what was marked as an asset or flagged as security-relevant, plus what the tool derives: a data flow that carries code, or one with a control, alarm or safety-stop function. It is not a list of everything that matters - an element that is not here can still carry critical threats. Being listed changes no rating; marking an element as an asset does.

| Asset | Type | Marked | Security relevance | Worst threats | Threats | Open |
| --- | --- | --- | --- | --- | --- | --- |
| Pump controller | Process | yes | not stated | T-14 Therapy parameters handled by Pump controller can be altered without detection; T-01 Clients cannot verify they are talking to the real Pump controller | 20 | 19 |
| Dose limit interlock | Process | yes | Integrity | T-18 Dose limit interlock accepts unauthenticated callers; T-19 Clients cannot verify they are talking to the real Dose limit interlock | 14 | 13 |
| Drug library (on device) | Data store | yes | Integrity | T-45 Modification of Drug library (on device) would go unnoticed; T-46 Unrestricted write access to Drug library (on device) | 6 | 6 |
| Hospital gateway | Process |  | Updateability | T-55 Hospital gateway accepts unauthenticated callers; T-56 Clients cannot verify they are talking to the real Hospital gateway | 29 | 28 |
| Vendor fleet service | Process |  | Updateability | T-90 Clients cannot verify they are talking to the real Vendor fleet service; T-230 Unauthenticated inbound flow "Attacks on the fleet API" | 14 | 14 |
| Patient | Asset | yes | not stated | T-113 Integrity of the asset Patient; T-112 Availability of the asset Patient | 3 | 3 |
| DF-1 Programme infusion | Data flow |  | Safety-critical communication (derived) | T-118 Traffic on "Programme infusion" can be altered in transit; T-119 No end-to-end integrity on "Programme infusion" across a trust boundary | 8 | 8 |
| DF-2 Auto-programming order | Data flow |  | Safety-critical communication (derived) | T-126 Traffic on "Auto-programming order" can be altered in transit; T-127 No end-to-end integrity on "Auto-programming order" across a trust boundary | 9 | 9 |
| DF-3 Firmware and library push | Data flow |  | Updateability (derived); Safety-critical communication (derived) | T-135 Traffic on "Firmware and library push" can be altered in transit; T-136 No end-to-end integrity on "Firmware and library push" across a trust boundary | 10 | 10 |
| DF-4 Requested rate check | Data flow |  | Safety-critical communication (derived) | T-145 Traffic on "Requested rate check" can be altered in transit; T-148 Safety limits or interlock configuration at Requested rate check can be modified | 5 | 5 |
| DF-5 Dose limits | Data flow |  | Safety-critical communication (derived) | T-150 Traffic on "Dose limits" can be altered in transit; T-153 Safety limits or interlock configuration at Dose limits can be modified | 5 | 5 |
| DF-6 Alarm conditions | Data flow |  | Safety-critical communication (derived) | T-155 Traffic on "Alarm conditions" can be altered in transit; T-158 Alarm conditions or thresholds at Alarm conditions can be tampered with | 5 | 5 |
| DF-7 Remote alarm escalation | Data flow |  | Safety-critical communication (derived) | T-160 Traffic on "Remote alarm escalation" can be altered in transit; T-161 No end-to-end integrity on "Remote alarm escalation" across a trust boundary | 8 | 8 |
| DF-8 Drug library update | Data flow |  | Updateability (derived); Safety-critical communication (derived) | T-168 Traffic on "Drug library update" can be altered in transit; T-169 No end-to-end integrity on "Drug library update" across a trust boundary | 8 | 8 |
| DF-9 Drug library & firmware distribution | Data flow |  | Updateability (derived); Safety-critical communication (derived) | T-176 No end-to-end integrity on "Drug library & firmware distribution" across a trust boundary; T-179 Code delivered over "Drug library & firmware distribution" is not authenticated end to end | 8 | 8 |
| DF-12 Bedside annunciation | Data flow |  | Safety-critical communication (derived) | T-191 Traffic on "Bedside annunciation" can be altered in transit; T-192 No end-to-end integrity on "Bedside annunciation" across a trust boundary | 9 | 9 |

## 3. STRIDE coverage matrix

| Element | Type | S | T | R | I | D | E |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Pump controller | Process | 3 | 4 | 2 | 3 | 2 | 6 |
| Dose limit interlock | Process | 4 | 4 | 1 | 1 | 2 | 2 |
| Alarm manager | Process | 4 | 4 | 2 | 3 | 2 | 1 |
| Drug library (on device) | Data store | · | 3 | 1 | 1 | 1 | · |
| Nurse (bedside) | Entity | 1 | · | 1 | · | · | · |
| Biomed / service tech | Entity | 1 | · | 1 | · | · | · |
| Hospital gateway | Process | 6 | 6 | 3 | 3 | 4 | 7 |
| Nurse call system | Process | 2 | 3 | 1 | 1 | 3 | 1 |
| Vendor fleet service | Process | 2 | 4 | 1 | 3 | 1 | 3 |
| Telemetry & event store | Data store | · | 2 | 2 | 2 | 3 | · |
| Patient | Asset | · | 1 | · | 1 | 1 | · |
| External threat actor | Entity | 1 | · | 1 | · | · | · |
| Hospital network services | Entity | 1 | · | 1 | · | · | · |
| Programme infusion | Data flow | · | 3 | · | 2 | 3 | · |
| Auto-programming order | Data flow | · | 4 | · | 2 | 3 | · |
| Firmware and library push | Data flow | · | 5 | · | 1 | 4 | · |
| Requested rate check | Data flow | · | 2 | · | 1 | 2 | · |
| Dose limits | Data flow | · | 2 | · | 1 | 2 | · |
| Alarm conditions | Data flow | · | 2 | · | 1 | 2 | · |
| Remote alarm escalation | Data flow | · | 3 | · | 2 | 3 | · |
| Drug library update | Data flow | · | 4 | · | 1 | 3 | · |
| Drug library & firmware distribution | Data flow | · | 4 | · | o | 4 | · |
| Device telemetry | Data flow | · | 2 | · | 1 | 3 | · |
| Store events | Data flow | · | o | · | o | 1 | · |
| Bedside annunciation | Data flow | · | 3 | · | 3 | 3 | · |
| Spoofed DNS, DHCP and NTP replies | Data flow | · | 2 | · | 1 | 2 | · |
| Name, address and time service | Data flow | · | 1 | · | 1 | 2 | · |
| Rogue device on the clinical Wi-Fi | Data flow | · | 3 | · | 1 | 2 | · |
| Attacks on the fleet API | Data flow | · | 1 | · | 1 | 2 | · |

## 4. Threats and recommended mitigations

### Pump controller (Process)

_Firmware that computes and drives the infusion rate._

#### T-14 · [T] Therapy parameters handled by Pump controller can be altered without detection — **CRITICAL**

Exploitability **H** × security impact **H** (security risk taken from CVSS v4.0) · Safety hand-off: **Yes** (SEC-HAZ-010)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

**CVSS v4.0:** 9.4 (Critical) — `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:N/VI:H/VA:H/SC:N/SI:H/SA:H/S:P/AU:Y` — Scored with the clinical engineering team; S:P set because the subsequent system impact is the patient.

Dose, rate, duration, energy or programme values passing through Pump controller can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-010 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-01 · [S] Clients cannot verify they are talking to the real Pump controller — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-001)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Pump controller. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-001 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

#### T-13 · [S] Therapy commands to Pump controller are not proven to come from a legitimate source — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-009)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Spoofing — violates Authentication_

An attacker who can reach Pump controller issues therapy or actuation commands that the device accepts as clinical instructions, because nothing distinguishes them from the real controller or clinician.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-009 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended therapy is delivered to the patient — wrong dose, wrong rate, wrong energy, or delivery to the wrong patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file — RC-021 added for HAZ-002; residual safety risk acceptable per RMF-IP-2200 rev C

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Authenticate every command source cryptographically (mutual TLS, signed commands); network position is not identity.
- Bind commands to a session, a patient context and a monotonic sequence number so replayed or injected commands are rejected.
- Require confirmation at the device for changes that increase delivered therapy.

**Risk treatment:** Mitigated by design — residual **MEDIUM** — Control: SR-021 therapy commands signed by the gateway and verified at the pump; SR-022 confirmation at the pump for any rate increase — Rationale: A spoofed command is rejected at the pump, so exploitability falls from H to L; impact stays H because the pump still acts on gateway commands. What remains is a compromised gateway signing key. — Evidence: TC-SEC-041; PT-2026-02 §5.1 — Safety disposition: RC-021 added for HAZ-002; residual safety risk acceptable per RMF-IP-2200 rev C

#### T-219 · [S] Unauthenticated inbound flow "Auto-programming order" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-013)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Spoofing — violates Authentication_

Requests arriving over "Auto-programming order" from Hospital gateway carry no proof of who sent them. Pump controller therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-013 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Auto-programming order

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-02 · [T] Untrusted input reaches Pump controller without strict validation — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-002)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Input crossing into Pump controller is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-002 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

#### T-03 · [T] Integrity of the code and configuration of Pump controller — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-003)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Pump controller runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-003 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

#### T-11 · [T] Updates to Pump controller are installed without cryptographic authentication — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-008)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Whatever is presented to Pump controller as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-008 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

#### T-07 · [D] Pump controller has no protection against resource exhaustion — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-004)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Pump controller has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-004 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

#### T-16 · [D] Loss of Pump controller removes control of therapy — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-012)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Pump controller responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-012 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

#### T-08 · [E] Pump controller holds a broadly privileged service account — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-005)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

Compromising Pump controller yields whatever that shared service account can reach - typically far more than this component needs, and often across other systems that trust the same identity.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-005 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Give the component its own identity scoped to exactly the resources and verbs it uses.
- Split high-privilege operations (schema changes, bulk export, key access) into a separate component or job.
- Review the account's permissions on a schedule and alert on privilege changes.

#### T-09 · [E] Coarse authorisation in Pump controller — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-006)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

A single ownership check does not cover the whole surface: administrative endpoints, bulk or search operations, indirect references, and newly added routes tend to be missed, letting an ordinary user reach data or functions meant for someone else.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-006 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Centralise authorisation in one enforced layer rather than repeating ad-hoc checks per handler.
- Deny by default so a new route is unreachable until it is explicitly authorised.
- Test horizontal (another user's object) and vertical (an admin function) escalation explicitly.

#### T-10 · [E] Injection into a privileged process — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-007)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, Pump controller executes it, and it executes as a privileged account.

_Authorization · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-007 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.
- Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.
- Add detection for anomalous child processes and outbound connections from this component.

#### T-15 · [E] Therapy control functions in Pump controller are reachable without a clinical authorisation decision — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-011)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

A caller who is authenticated for some other purpose — a service account, a read-only integration, a patient-facing feature — can invoke the functions that change therapy, because authorisation does not separate clinical control from everything else.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-011 · Controls or actuates therapy / diagnosis**  
> **Harm:** Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Separate therapy-control operations behind their own authorisation, deny by default, and require a clinical role.
- Require step-up authentication or a second person for high-consequence changes.
- Log every therapy-control call with the authenticated identity and the resulting parameter change.

#### T-220 · [E] Privilege crosses a trust boundary into Pump controller — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-014)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

"Auto-programming order" enters Pump controller across the trust boundary "Pump enclosure (device)" / "Hospital network" without an authorisation decision of its own. Whatever the caller can request, Pump controller will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-014 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Auto-programming order

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

#### T-221 · [E] Privilege crosses a trust boundary into Pump controller — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-015)

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; cleartext on a network assumed hostile; default or shared credentials. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

"Firmware and library push" enters Pump controller across the trust boundary "Pump enclosure (device)" / "Hospital network" without an authorisation decision of its own. Whatever the caller can request, Pump controller will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-015 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-001, HAZ-004, RC-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Firmware and library push

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

#### T-05 · [I] Weak authorisation over sensitive data in Pump controller — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Pump controller handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization · Multi-patient_

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

#### T-06 · [I] Leakage through errors, responses and telemetry from Pump controller — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Pump controller - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

#### T-12 · [I] A secret held by Pump controller is the same on every device — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The credential or key Pump controller relies on is hardcoded, left at its default, or shared across the product line. Extracting it once - from one device, a firmware image or a manual - yields access to every device that carries it.

_Confidentiality · Cryptography · Lifecycle: Manufacturing, Deployment · Multi-patient_

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Provision a unique credential or key pair per device at manufacture; never derive keys from serial numbers or other discoverable identifiers.
- Remove hardcoded and default passwords; force a change at commissioning where a password has to exist.
- Use public-key schemes so that nothing extracted from one device authenticates as another.

#### T-04 · [R] Pump controller keeps no security audit trail — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Pump controller cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### T-17 · [R] Therapy changes at Pump controller cannot be reconstructed afterwards — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no tamper-evident record tying each therapy change to an identity, a time and a patient. After an adverse event nobody can establish what the device was told to do, by whom, or whether the instruction was legitimate.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the controls or actuates therapy / diagnosis function.

Path: Reached through E1, E2, E3

**Recommended mitigations:**
- Keep an append-only therapy audit trail: identity, timestamp, previous and new value, patient context and outcome.
- Retain it for the period your vigilance and post-market surveillance obligations require.
- Make sure the device keeps this record locally even when disconnected.

### Dose limit interlock (Process)

_Independent hard-limit check before actuation._

#### T-18 · [S] Dose limit interlock accepts unauthenticated callers — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-016)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Spoofing — violates Authentication_

Any party that can reach Dose limit interlock is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-016 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

#### T-19 · [S] Clients cannot verify they are talking to the real Dose limit interlock — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-017)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Dose limit interlock. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-017 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

#### T-222 · [S] Unauthenticated inbound flow "Requested rate check" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-026)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Spoofing — violates Authentication_

Requests arriving over "Requested rate check" from Pump controller carry no proof of who sent them. Dose limit interlock therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-026 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Via data flow: Requested rate check

Path: Travels on DF-4

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-223 · [S] Unauthenticated inbound flow "Dose limits" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-027)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Spoofing — violates Authentication_

Requests arriving over "Dose limits" from Drug library (on device) carry no proof of who sent them. Dose limit interlock therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-027 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

Via data flow: Dose limits

Path: Travels on DF-5

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-20 · [T] Untrusted input reaches Dose limit interlock without strict validation — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-018)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

Input crossing into Dose limit interlock is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-018 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

#### T-21 · [T] Integrity of the code and configuration of Dose limit interlock — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-019)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Dose limit interlock runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain_

> **Safety hand-off — SEC-HAZ-019 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

#### T-26 · [T] Updates to Dose limit interlock are installed without cryptographic authentication — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-022)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

Whatever is presented to Dose limit interlock as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-022 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

#### T-27 · [T] Safety limits or interlock configuration at Dose limit interlock can be modified — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-023)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Dose limit interlock can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-023 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file — Open in RMF-IP-2200: HAZ-009 awaiting the signed drug library (release 2.1)

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

**Risk treatment:** Mitigated by design — residual **HIGH** (above the acceptance threshold) — Control: SR-030 absolute hard limit in firmware that no drug library entry can widen — Rationale: Library tampering is bounded by the firmware limit, so exploitability falls from H to M, but soft limits can still be widened until the signed drug library ships in release 2.1. — **no verification evidence referenced** — Safety disposition: Open in RMF-IP-2200: HAZ-009 awaiting the signed drug library (release 2.1)

#### T-24 · [D] Dose limit interlock has no protection against resource exhaustion — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-020)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Dose limit interlock has, taking it down for everyone.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-020 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

#### T-29 · [D] The safety stop in Dose limit interlock may not run when it is needed — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-025)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Dose limit interlock. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-025 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-25 · [E] No effective authorisation model in Dose limit interlock — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-021)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-021 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

#### T-28 · [E] The safety stop in Dose limit interlock can be overridden without proper authority — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-024)

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Safety stop._

_Elevation of privilege — violates Authorisation_

Override, service, maintenance or "clinical justification" paths that disable the interlock are reachable by a caller who should not have them — a normal user, a service tool, or anything that has learned the shared override credential.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-024 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective stop is bypassed and the patient is exposed to exactly the hazard it was implemented to control.  
> **Hazardous situation (as modelled):** This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011, RC-012 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Require a distinct, strongly authenticated role for any override, with per-use authorisation rather than a mode that stays on.
- Make overrides time-boxed and self-expiring, and annunciate continuously while one is active.
- Log every override with identity, reason and duration, and review them as a safety signal.
- Remove service backdoors and default maintenance credentials from production devices.

#### T-22 · [R] Dose limit interlock keeps no security audit trail — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Dose limit interlock cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### T-23 · [I] Leakage through errors, responses and telemetry from Dose limit interlock — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Dose limit interlock - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment_

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

### Alarm manager (Process)

_Detects alarm conditions and annunciates locally and remotely._

#### T-30 · [S] Alarm manager accepts unauthenticated callers — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-028)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Any party that can reach Alarm manager is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-028 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

#### T-31 · [S] Clients cannot verify they are talking to the real Alarm manager — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-029)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Alarm manager. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-029 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

#### T-43 · [S] Alarms carried by Alarm manager cannot be shown to be genuine — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-037)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach Alarm manager can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-037 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

#### T-224 · [S] Unauthenticated inbound flow "Alarm conditions" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-038)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Requests arriving over "Alarm conditions" from Pump controller carry no proof of who sent them. Alarm manager therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-038 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

Via data flow: Alarm conditions

Path: Travels on DF-6

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-32 · [T] Untrusted input reaches Alarm manager without strict validation — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-030)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Input crossing into Alarm manager is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-030 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

#### T-33 · [T] Integrity of the code and configuration of Alarm manager — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-031)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Alarm manager runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-031 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

#### T-39 · [T] Updates to Alarm manager are installed without cryptographic authentication — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-034)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Whatever is presented to Alarm manager as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-034 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.
- Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.
- Require an authenticated, authorised user or server before an update is offered at all.

#### T-41 · [T] Alarm conditions or thresholds at Alarm manager can be tampered with — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-035)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Alarm manager. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-035 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

#### T-37 · [D] Alarm manager has no protection against resource exhaustion — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-032)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Alarm manager has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-032 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

#### T-42 · [D] Alarm delivery through Alarm manager can be blocked, delayed or flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-036)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Alarm manager, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-036 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file — RC-014 (local annunciation) verified; residual safety risk acceptable per RMF-IP-2200 rev C

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

**Risk treatment:** Mitigated by compensating control — residual **MEDIUM** — Control: Audible and visual annunciation at the pump does not depend on the network path — Rationale: Remote escalation can still be blocked; the bedside alarm cannot. Exploitability of a missed alarm falls to L. — Evidence: TC-ALM-112 — Safety disposition: RC-014 (local annunciation) verified; residual safety risk acceptable per RMF-IP-2200 rev C

#### T-38 · [E] No effective authorisation model in Alarm manager — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-033)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-033 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

#### T-35 · [I] Weak authorisation over sensitive data in Alarm manager — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Alarm manager handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization · Multi-patient_

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

#### T-36 · [I] Leakage through errors, responses and telemetry from Alarm manager — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Alarm manager - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

#### T-40 · [I] A secret held by Alarm manager is the same on every device — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The credential or key Alarm manager relies on is hardcoded, left at its default, or shared across the product line. Extracting it once - from one device, a firmware image or a manual - yields access to every device that carries it.

_Confidentiality · Cryptography · Lifecycle: Manufacturing, Deployment · Multi-patient_

**Recommended mitigations:**
- Provision a unique credential or key pair per device at manufacture; never derive keys from serial numbers or other discoverable identifiers.
- Remove hardcoded and default passwords; force a change at commissioning where a password has to exist.
- Use public-key schemes so that nothing extracted from one device authenticates as another.

#### T-34 · [R] Alarm manager keeps no security audit trail — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Alarm manager cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### T-44 · [R] Alarm history at Alarm manager is not reliable evidence — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; on the internal network, which is assumed hostile; default or shared credentials. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Alarm manager.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

### Hospital gateway (Process)

_Bridges pumps to hospital systems and the vendor cloud._

#### T-55 · [S] Hospital gateway accepts unauthenticated callers — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-045)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Spoofing — violates Authentication_

Any party that can reach Hospital gateway is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-045 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Authenticate every caller, including internal service-to-service calls.
- Use mutual TLS or signed service tokens between internal components.
- Do not rely on network position alone as proof of identity.

#### T-56 · [S] Clients cannot verify they are talking to the real Hospital gateway — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-046)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Hospital gateway. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-046 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

#### T-70 · [S] Therapy commands to Hospital gateway are not proven to come from a legitimate source — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-056)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Spoofing — violates Authentication_

An attacker who can reach Hospital gateway issues therapy or actuation commands that the device accepts as clinical instructions, because nothing distinguishes them from the real controller or clinician.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-056 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended therapy is delivered to the patient — wrong dose, wrong rate, wrong energy, or delivery to the wrong patient.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Authenticate every command source cryptographically (mutual TLS, signed commands); network position is not identity.
- Bind commands to a session, a patient context and a monotonic sequence number so replayed or injected commands are rejected.
- Require confirmation at the device for changes that increase delivered therapy.

#### T-77 · [S] Alarms carried by Hospital gateway cannot be shown to be genuine — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-062)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach Hospital gateway can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-062 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

#### T-227 · [S] Unauthenticated inbound flow "Name, address and time service" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-065)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Spoofing — violates Authentication_

Requests arriving over "Name, address and time service" from Hospital network services carry no proof of who sent them. Hospital gateway therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-065 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Via data flow: Name, address and time service

Path: Travels on DF-14

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-228 · [S] Unauthenticated inbound flow "Rogue device on the clinical Wi-Fi" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-066)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Spoofing — violates Authentication_

Requests arriving over "Rogue device on the clinical Wi-Fi" from External threat actor carry no proof of who sent them. Hospital gateway therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-066 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Via data flow: Rogue device on the clinical Wi-Fi

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-57 · [T] Untrusted input reaches Hospital gateway without strict validation — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-047)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Tampering — violates Integrity_

Input crossing into Hospital gateway is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-047 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

#### T-58 · [T] Integrity of the code and configuration of Hospital gateway — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-048)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Hospital gateway runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-048 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

#### T-66 · [T] Hospital gateway can be rolled back to a vulnerable release — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-053)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Tampering — violates Integrity_

An older image of Hospital gateway is still validly signed. An attacker who can present it reinstates every vulnerability that later releases fixed, without breaking any signature check.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-053 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Enforce a monotonic version counter held where the update itself cannot rewrite it.
- Allow a downgrade only through separately signed downgrade metadata, and log it.
- Make the installed version visible to the operator and in the audit trail.

#### T-67 · [T] Third-party software in Hospital gateway is not traced to an SBOM — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-054)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Tampering — violates Integrity_

Hospital gateway is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-054 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.
- Record each component's level of support and end-of-support date alongside it.
- Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.

#### T-71 · [T] Therapy parameters handled by Hospital gateway can be altered without detection — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-057)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Hospital gateway can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-057 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-75 · [T] Alarm conditions or thresholds at Hospital gateway can be tampered with — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-060)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Hospital gateway. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-060 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

#### T-62 · [D] Hospital gateway has no protection against resource exhaustion — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-049)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms, Care delivery._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Hospital gateway has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-049 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms · Needed for timely care delivery**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

#### T-73 · [D] Loss of Hospital gateway removes control of therapy — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-059)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Hospital gateway responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-059 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

#### T-76 · [D] Alarm delivery through Hospital gateway can be blocked, delayed or flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-061)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Hospital gateway, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-061 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

#### T-79 · [D] Loss of Hospital gateway delays or prevents care — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-063)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

Hospital gateway is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-063 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

#### T-63 · [E] No effective authorisation model in Hospital gateway — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-050)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-050 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Introduce roles or policies with deny-by-default, evaluated server-side.
- Separate administrative endpoints and require step-up authentication for them.
- Log every authorisation denial - a burst of denials is an attack in progress.

#### T-64 · [E] Hospital gateway holds a broadly privileged service account — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-051)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

Compromising Hospital gateway yields whatever that shared service account can reach - typically far more than this component needs, and often across other systems that trust the same identity.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-051 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Give the component its own identity scoped to exactly the resources and verbs it uses.
- Split high-privilege operations (schema changes, bulk export, key access) into a separate component or job.
- Review the account's permissions on a schedule and alert on privilege changes.

#### T-65 · [E] Injection into a privileged process — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-052)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, Hospital gateway executes it, and it executes as a privileged account.

_Authorization · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-052 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.
- Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.
- Add detection for anomalous child processes and outbound connections from this component.

#### T-68 · [E] Hospital gateway runs software that no longer receives security fixes — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-055)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

Vulnerabilities in the software behind Hospital gateway will keep being published and will never be patched upstream. Each one is a ready-made way into the device for anyone who reads the advisory.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Supply chain, Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-055 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Plan the replacement or in-house maintenance of the component before its support ends, not after.
- Keep the design modular enough that a third-party component can be swapped.
- Until then, reduce what can reach it, and tell users what they need to know to manage the risk.

**Risk treatment:** Transferred to the user (disclosed in labeling) — residual **HIGH** (above the acceptance threshold) — Rationale: The gateway OS image is past end of support. Hospitals are told to isolate it on its own VLAN (IFU §9.3) until the 3.0 image ships.

#### T-72 · [E] Therapy control functions in Hospital gateway are reachable without a clinical authorisation decision — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-058)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Elevation of privilege — violates Authorisation_

A caller who is authenticated for some other purpose — a service account, a read-only integration, a patient-facing feature — can invoke the functions that change therapy, because authorisation does not separate clinical control from everything else.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-058 · Controls or actuates therapy / diagnosis**  
> **Harm:** Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Reached through E5, E8

**Recommended mitigations:**
- Separate therapy-control operations behind their own authorisation, deny by default, and require a clinical role.
- Require step-up authentication or a second person for high-consequence changes.
- Log every therapy-control call with the authenticated identity and the resulting parameter change.

#### T-226 · [E] Privilege crosses a trust boundary into Hospital gateway — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-064)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

"Drug library & firmware distribution" enters Hospital gateway across the trust boundary "Hospital network" / "Vendor cloud" without an authorisation decision of its own. Whatever the caller can request, Hospital gateway will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-064 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Via data flow: Drug library & firmware distribution

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

#### T-229 · [E] Privilege crosses a trust boundary into Hospital gateway — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-067)

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: can affect patient safety: Device control, Alarms._

_Elevation of privilege — violates Authorisation_

"Rogue device on the clinical Wi-Fi" enters Hospital gateway across the trust boundary "Hospital network" without an authorisation decision of its own. Whatever the caller can request, Hospital gateway will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-067 · Controls or actuates therapy / diagnosis · Generates, carries or displays alarms**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004, HAZ-007 · Safety acceptability: decided in the safety risk management file

Via data flow: Rogue device on the clinical Wi-Fi

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

#### T-60 · [I] Weak authorisation over sensitive data in Hospital gateway — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Hospital gateway handles sensitive data without a robust access decision on each object and function. A caller can request another user's record by changing an identifier, or reach a function that was only ever meant for staff.

_Authorization · Authorization · Multi-patient_

Path: Reached through E5, E8

**Recommended mitigations:**
- Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.
- Check object-level ownership, not just that the caller is logged in.
- Cover the negative cases in tests: another tenant's id, a guessed id, a removed role.

#### T-61 · [I] Leakage through errors, responses and telemetry from Hospital gateway — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Hospital gateway - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

Path: Reached through E5, E8

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

#### T-69 · [I] Keys held by Hospital gateway can be read out of storage — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The keys are unique to the device but live in ordinary storage. Anyone with the device in their hands, a filesystem image or code execution in Hospital gateway can copy them and impersonate this device from elsewhere.

_Confidentiality · Cryptography · Lifecycle: Manufacturing · Multi-patient_

Path: Reached through E5, E8

**Recommended mitigations:**
- Hold keys in a secure element, TPM or hardware-backed keystore so they can be used but not exported.
- Limit what a single device key can do, and be able to revoke it.

#### T-59 · [R] Hospital gateway keeps no security audit trail — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Actions taken by or through Hospital gateway cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E5, E8

**Recommended mitigations:**
- Log authentication, authorisation decisions, and every change to data or configuration.
- Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.
- Forward logs off the host to storage the process cannot rewrite.

#### T-74 · [R] Therapy changes at Hospital gateway cannot be reconstructed afterwards — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no tamper-evident record tying each therapy change to an identity, a time and a patient. After an adverse event nobody can establish what the device was told to do, by whom, or whether the instruction was legitimate.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the controls or actuates therapy / diagnosis function.

Path: Reached through E5, E8

**Recommended mitigations:**
- Keep an append-only therapy audit trail: identity, timestamp, previous and new value, patient context and outcome.
- Retain it for the period your vigilance and post-market surveillance obligations require.
- Make sure the device keeps this record locally even when disconnected.

#### T-78 · [R] Alarm history at Hospital gateway is not reliable evidence — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; reachable directly from External threat actor; on the internal network, which is assumed hostile; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Hospital gateway.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

Path: Reached through E5, E8

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

### Vendor fleet service (Process)

_Telemetry, drug library distribution and firmware updates._

#### T-90 · [S] Clients cannot verify they are talking to the real Vendor fleet service — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-077)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop, Device control._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Vendor fleet service. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-077 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

#### T-230 · [S] Unauthenticated inbound flow "Attacks on the fleet API" — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-085)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor; no authentication. Impact: can affect patient safety: Safety stop, Device control._

_Spoofing — violates Authentication_

Requests arriving over "Attacks on the fleet API" from External threat actor carry no proof of who sent them. Vendor fleet service therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-085 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Attacks on the fleet API

Path: Crosses TB-3 via E9 (DF-16, external attack surface)

**Recommended mitigations:**
- Authenticate the flow itself: mutual TLS, a signed service token or a request signature.
- Reject requests whose identity cannot be verified rather than defaulting to a shared identity.
- Do not treat "it came from inside the network" as authentication.

#### T-91 · [T] Untrusted input reaches Vendor fleet service without strict validation — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-078)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop, Device control._

_Tampering — violates Integrity_

Input crossing into Vendor fleet service is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-078 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

#### T-92 · [T] Integrity of the code and configuration of Vendor fleet service — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-079)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop, Device control._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Vendor fleet service runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-079 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

#### T-98 · [T] Safety limits or interlock configuration at Vendor fleet service can be modified — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-082)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Vendor fleet service can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-082 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-100 · [T] Therapy parameters handled by Vendor fleet service can be altered without detection — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-084)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Vendor fleet service can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-084 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-99 · [D] The safety stop in Vendor fleet service may not run when it is needed — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-083)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Vendor fleet service. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-083 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-95 · [E] Vendor fleet service holds a broadly privileged service account — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-080)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop, Device control._

_Elevation of privilege — violates Authorisation_

Compromising Vendor fleet service yields whatever that shared service account can reach - typically far more than this component needs, and often across other systems that trust the same identity.

_Authorization · Authorization · Multi-patient_

> **Safety hand-off — SEC-HAZ-080 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Give the component its own identity scoped to exactly the resources and verbs it uses.
- Split high-privilege operations (schema changes, bulk export, key access) into a separate component or job.
- Review the account's permissions on a schedule and alert on privilege changes.

#### T-96 · [E] Injection into a privileged process — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-081)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: can affect patient safety: Safety stop, Device control._

_Elevation of privilege — violates Authorisation_

Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, Vendor fleet service executes it, and it executes as a privileged account.

_Authorization · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-081 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Reached through E6, E9

**Recommended mitigations:**
- Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.
- Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.
- Add detection for anomalous child processes and outbound connections from this component.

#### T-231 · [E] Privilege crosses a trust boundary into Vendor fleet service — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-086)

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor; no authentication. Impact: can affect patient safety: Safety stop, Device control._

_Elevation of privilege — violates Authorisation_

"Attacks on the fleet API" enters Vendor fleet service across the trust boundary "Vendor cloud" without an authorisation decision of its own. Whatever the caller can request, Vendor fleet service will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-086 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Via data flow: Attacks on the fleet API

Path: Crosses TB-3 via E9 (DF-16, external attack surface)

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

#### T-93 · [I] Leakage through errors, responses and telemetry from Vendor fleet service — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Vendor fleet service - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

Path: Reached through E6, E9

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

#### T-94 · [I] Regulated data may be copied into logs by Vendor fleet service — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

Vendor fleet service handles regulated data and logs heavily. Logs are usually held longer, replicated further and read by more people than the primary store, so they quietly become a second, less protected copy of the sensitive data.

_Confidentiality · Confidentiality · Multi-patient_

Path: Reached through E6, E9

**Recommended mitigations:**
- Redact or tokenise identifiers and payloads before they are written to logs.
- Apply the same classification, access control and retention to logs as to the primary store.
- Review log sinks (aggregators, crash reporters, APM vendors) as part of the data flow.

#### T-97 · [I] Keys held by Vendor fleet service can be read out of storage — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: Restricted or Confidential data; credentials or keys._

_Information disclosure — violates Confidentiality_

The keys are unique to the device but live in ordinary storage. Anyone with the device in their hands, a filesystem image or code execution in Vendor fleet service can copy them and impersonate this device from elsewhere.

_Confidentiality · Cryptography · Lifecycle: Manufacturing · Multi-patient_

Path: Reached through E6, E9

**Recommended mitigations:**
- Hold keys in a secure element, TPM or hardware-backed keystore so they can be used but not exported.
- Limit what a single device key can do, and be able to revoke it.

#### T-101 · [R] Therapy changes at Vendor fleet service cannot be reconstructed afterwards — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no tamper-evident record tying each therapy change to an identity, a time and a patient. After an adverse event nobody can establish what the device was told to do, by whom, or whether the instruction was legitimate.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the controls or actuates therapy / diagnosis function.

Path: Reached through E6, E9

**Recommended mitigations:**
- Keep an append-only therapy audit trail: identity, timestamp, previous and new value, patient context and outcome.
- Retain it for the period your vigilance and post-market surveillance obligations require.
- Make sure the device keeps this record locally even when disconnected.

### Auto-programming order (Data flow)

_Pharmacy order pushed to the pump from the EHR._

#### T-126 · [T] Traffic on "Auto-programming order" can be altered in transit — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-100)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography · Multi-patient_

> **Safety hand-off — SEC-HAZ-100 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-127 · [T] No end-to-end integrity on "Auto-programming order" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-101)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-101 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-132 · [T] Commands on "Auto-programming order" can be captured and replayed — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-104)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-104 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

#### T-133 · [T] Therapy parameters handled by Auto-programming order can be altered without detection — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-105)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Auto-programming order can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-105 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-130 · [D] "Auto-programming order" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-102)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-102 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-131 · [D] Availability of "Auto-programming order" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-103)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-103 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-134 · [D] Loss of Auto-programming order removes control of therapy — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-106)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Auto-programming order responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-106 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-004 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

#### T-128 · [I] Data on "Auto-programming order" is exposed in transit — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography · Multi-patient_

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### T-129 · [I] Sensitive data leaves a trust boundary on "Auto-programming order" — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Pump enclosure (device)" / "Hospital network". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-1, TB-2 via E2 (DF-2, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

### Firmware and library push (Data flow)

_Firmware images and drug libraries relayed from the vendor to each pump._

#### T-135 · [T] Traffic on "Firmware and library push" can be altered in transit — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-107)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Safety stop._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography · Multi-patient_

> **Safety hand-off — SEC-HAZ-107 · Controls or actuates therapy / diagnosis · Implements a safety stop, interlock or limit**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-136 · [T] No end-to-end integrity on "Firmware and library push" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-108)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Safety stop._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-108 · Controls or actuates therapy / diagnosis · Implements a safety stop, interlock or limit**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-140 · [T] Code delivered over "Firmware and library push" is not authenticated end to end — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-111)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Safety stop._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-111 · Controls or actuates therapy / diagnosis · Implements a safety stop, interlock or limit**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

#### T-141 · [T] Therapy parameters handled by Firmware and library push can be altered without detection — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-112)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Firmware and library push can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-112 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-143 · [T] Safety limits or interlock configuration at Firmware and library push can be modified — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-114)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Firmware and library push can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-114 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-138 · [D] "Firmware and library push" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-109)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Safety stop._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-109 · Controls or actuates therapy / diagnosis · Implements a safety stop, interlock or limit**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-139 · [D] Availability of "Firmware and library push" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-110)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control, Safety stop._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-110 · Controls or actuates therapy / diagnosis · Implements a safety stop, interlock or limit**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-142 · [D] Loss of Firmware and library push removes control of therapy — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-113)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Firmware and library push responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-113 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

#### T-144 · [D] The safety stop in Firmware and library push may not run when it is needed — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-115)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Firmware and library push. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-115 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> **Hazardous situation (as modelled):** Whatever arrives here becomes the software that drives the pump and the limits that constrain it.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-137 · [I] Data on "Firmware and library push" is exposed in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography · Multi-patient_

Path: Crosses TB-1, TB-2 via E3 (DF-3, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Remote alarm escalation (Data flow)

_Alarms forwarded to staff handsets._

#### T-160 · [T] Traffic on "Remote alarm escalation" can be altered in transit — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-128)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-128 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-161 · [T] No end-to-end integrity on "Remote alarm escalation" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-129)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-129 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-166 · [T] Alarm conditions or thresholds at Remote alarm escalation can be tampered with — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-132)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Remote alarm escalation. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-132 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

#### T-164 · [D] "Remote alarm escalation" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-130)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-130 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-165 · [D] Availability of "Remote alarm escalation" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-131)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-131 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-167 · [D] Alarm delivery through Remote alarm escalation can be blocked, delayed or flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-133)

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Remote alarm escalation, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-133 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

#### T-162 · [I] Data on "Remote alarm escalation" is exposed in transit — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### T-163 · [I] Sensitive data leaves a trust boundary on "Remote alarm escalation" — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: one step behind a trust boundary; cleartext on a network assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Pump enclosure (device)" / "Hospital network". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

### Drug library update (Data flow)

_Service tooling writes new dose limits to the pump._

#### T-168 · [T] Traffic on "Drug library update" can be altered in transit — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-134)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-134 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-169 · [T] No end-to-end integrity on "Drug library update" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-135)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-135 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-173 · [T] Code delivered over "Drug library update" is not authenticated end to end — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-138)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update_

> **Safety hand-off — SEC-HAZ-138 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

#### T-174 · [T] Safety limits or interlock configuration at Drug library update can be modified — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-139)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Drug library update can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-139 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-171 · [D] "Drug library update" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-136)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-136 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-172 · [D] Availability of "Drug library update" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-137)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-137 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-175 · [D] The safety stop in Drug library update may not run when it is needed — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-140)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Drug library update. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-140 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-170 · [I] Data on "Drug library update" is exposed in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary; cleartext on a network assumed hostile. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E4 (DF-8, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Drug library & firmware distribution (Data flow)

_Fleet-wide updates pushed to the hospital._

#### T-176 · [T] No end-to-end integrity on "Drug library & firmware distribution" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-141)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Safety stop, Device control._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-141 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-179 · [T] Code delivered over "Drug library & firmware distribution" is not authenticated end to end — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-144)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Safety stop, Device control._

_Tampering — violates Integrity_

This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.

_Secure and timely updatability and patchability · Firmware and software updates · Lifecycle: Maintenance and update · Multi-patient_

> **Safety hand-off — SEC-HAZ-144 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Sign the code at the source and verify the signature on the device before it is installed or executed.
- Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.
- Define what the receiver does when a transfer is interrupted or a signature fails, and test it.

#### T-180 · [T] Safety limits or interlock configuration at Drug library & firmware distribution can be modified — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-145)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Drug library & firmware distribution can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-145 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-182 · [T] Therapy parameters handled by Drug library & firmware distribution can be altered without detection — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-147)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Drug library & firmware distribution can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-147 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-177 · [D] "Drug library & firmware distribution" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-142)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Safety stop, Device control._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-142 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-178 · [D] Availability of "Drug library & firmware distribution" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-143)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Safety stop, Device control._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-143 · Implements a safety stop, interlock or limit · Controls or actuates therapy / diagnosis**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-181 · [D] The safety stop in Drug library & firmware distribution may not run when it is needed — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-146)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Drug library & firmware distribution. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-146 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-183 · [D] Loss of Drug library & firmware distribution removes control of therapy — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-148)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Drug library & firmware distribution responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-148 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-011 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E5 (DF-9, external attack surface)

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

### Device telemetry (Data flow)

_Infusion and alarm events sent to the vendor._

#### T-184 · [T] No end-to-end integrity on "Device telemetry" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-149)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-149 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-188 · [T] Clinical data at Device telemetry can be altered or substituted — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-152)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Device telemetry, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-152 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

#### T-186 · [D] "Device telemetry" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-150)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-150 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-187 · [D] Availability of "Device telemetry" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-151)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-151 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-189 · [D] Clinical data from Device telemetry may be unavailable when a decision has to be made — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-153)

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Device telemetry unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-153 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-2, TB-3 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

#### T-185 · [I] Sensitive data leaves a trust boundary on "Device telemetry" — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Hospital network" / "Vendor cloud". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-2, TB-3 via E6 (DF-10, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

### Bedside annunciation (Data flow)

_Audible and visual alarm at the pump._

#### T-191 · [T] Traffic on "Bedside annunciation" can be altered in transit — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-154)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-154 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-192 · [T] No end-to-end integrity on "Bedside annunciation" across a trust boundary — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-155)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-155 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-198 · [T] Alarm conditions or thresholds at Bedside annunciation can be tampered with — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-158)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Bedside annunciation. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-158 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

#### T-196 · [D] "Bedside annunciation" can be flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-156)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-156 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-197 · [D] Availability of "Bedside annunciation" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-157)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-157 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-199 · [D] Alarm delivery through Bedside annunciation can be blocked, delayed or flooded — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-159)

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Bedside annunciation, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-159 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-021 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

#### T-193 · [I] Data on "Bedside annunciation" is exposed in transit — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### T-194 · [I] Sensitive data leaves a trust boundary on "Bedside annunciation" — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Pump enclosure (device)" / "Hospital network". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### T-195 · [I] Sensitive data moved by file share or physical transfer — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); needs unsupervised physical access; one step behind a trust boundary; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.

_Confidentiality · Confidentiality_

Path: Crosses TB-1, TB-2 via DF-12

**Recommended mitigations:**
- Replace manual transfer with an authenticated, logged interface.
- Encrypt media and files at rest, and track custody.
- Set an expiry on the copy and verify deletion.

### Name, address and time service (Data flow)

_What the gateway believes about where things are and what time it is._

#### T-207 · [D] Availability of "Name, address and time service" as a dependency — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-160)

_Exploitability: needs the account of Hospital network services; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-160 · Needed for timely care delivery**  
> **Harm:** Care is delayed or cannot be delivered.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-015 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-14

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-208 · [D] Loss of Name, address and time service delays or prevents care — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-161)

_Exploitability: needs the account of Hospital network services; no authentication. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

Name, address and time service is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-161 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-015 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-14

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

#### T-205 · [T] Traffic on "Name, address and time service" can be altered in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography · Multi-patient_

Path: Travels on DF-14

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-206 · [I] Data on "Name, address and time service" is exposed in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Hospital network services; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography · Multi-patient_

Path: Travels on DF-14

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Nurse call system (Process)

_Escalates device alarms to staff handsets._

#### T-225 · [E] Privilege crosses a trust boundary into Nurse call system — **CRITICAL**

Exploitability **H** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-076)

_Exploitability: on the internal network, which is assumed hostile; cleartext on a network assumed hostile. Impact: can affect patient safety: Alarms._

_Elevation of privilege — violates Authorisation_

"Remote alarm escalation" enters Nurse call system across the trust boundary "Pump enclosure (device)" / "Hospital network" without an authorisation decision of its own. Whatever the caller can request, Nurse call system will perform - so the trust of the far side becomes the trust of this side.

_Authorization · Authorization · Lifecycle: Interoperation · Multi-patient_

> **Safety hand-off — SEC-HAZ-076 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

Via data flow: Remote alarm escalation

Path: Crosses TB-1, TB-2 via DF-7

**Recommended mitigations:**
- Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.
- Grant the calling identity the narrowest set of operations that flow actually needs.
- Treat everything arriving from across the boundary as untrusted input as well.

#### T-80 · [S] Clients cannot verify they are talking to the real Nurse call system — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-068)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

A rogue endpoint, DNS hijack or malicious proxy can pose as Nurse call system. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-068 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.
- Use mutual TLS or a service mesh identity for internal callers.
- Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).

#### T-87 · [S] Alarms carried by Nurse call system cannot be shown to be genuine — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-074)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms._

_Spoofing — violates Authentication_

Anything that can reach Nurse call system can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-074 · Generates, carries or displays alarms**  
> **Harm:** False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.
- Include device identity, patient context and a timestamp inside the signed alarm payload.
- Reconcile remote alarm state against the device periodically instead of trusting the last message received.

#### T-81 · [T] Untrusted input reaches Nurse call system without strict validation — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-069)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Input crossing into Nurse call system is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-069 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Validate against an allow-list of type, length, format and range at the trust boundary.
- Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.
- Encode output for the context it lands in, and re-validate on the server even if the client already did.

#### T-82 · [T] Integrity of the code and configuration of Nurse call system — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-070)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

If an attacker can alter the binary, container image, dependency or configuration that Nurse call system runs, every other control inside it is void. Supply-chain and deployment paths are part of this element's attack surface.

_Authenticity, which includes integrity · Code, data and execution integrity · Lifecycle: Supply chain · Multi-patient_

> **Safety hand-off — SEC-HAZ-070 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Pin and verify dependencies; review lockfile changes.
- Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.
- Treat configuration as code with review and integrity checks; restrict who can deploy.

#### T-85 · [T] Alarm conditions or thresholds at Nurse call system can be tampered with — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-072)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Nurse call system. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-072 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

#### T-84 · [D] Nurse call system has no protection against resource exhaustion — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-071)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms, Care delivery._

_Denial of service — violates Availability_

A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads Nurse call system has, taking it down for everyone.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-071 · Generates, carries or displays alarms · Needed for timely care delivery**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.
- Bound request sizes, page sizes, recursion and query cost.
- Fail fast with circuit breakers and shed load rather than queueing indefinitely.

#### T-86 · [D] Alarm delivery through Nurse call system can be blocked, delayed or flooded — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-073)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Nurse call system, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-073 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

#### T-89 · [D] Loss of Nurse call system delays or prevents care — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-075)

_Exploitability: on the internal network, which is assumed hostile. Impact: can affect patient safety: Care delivery._

_Denial of service — violates Availability_

Nurse call system is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-075 · Needed for timely care delivery**  
> **Harm:** Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.  
> **Hazardous situation (as modelled):** The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: Class B — non-serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007, RC-021 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Agree the maximum tolerable downtime with the clinical service and design to it.
- Provide a documented, rehearsed manual fallback that does not depend on the compromised system.
- Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.

#### T-83 · [I] Leakage through errors, responses and telemetry from Nurse call system — **MEDIUM**

Exploitability **M** × security impact **M** · Safety hand-off: **No**

_Exploitability: on the internal network, which is assumed hostile. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about Nurse call system - versions, paths, schema, and whether a given account exists.

_Confidentiality · Confidentiality · Lifecycle: Deployment · Multi-patient_

**Recommended mitigations:**
- Return generic errors to callers and keep the detail in server-side logs.
- Disable debug endpoints and directory listings in production.
- Return only the fields the caller needs; do not filter sensitive fields in the client.

#### T-88 · [R] Alarm history at Nurse call system is not reliable evidence — **LOW**

Exploitability **M** × security impact **L** · Safety hand-off: **No**

_Exploitability: on the internal network, which is assumed hostile. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at Nurse call system.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

> **Not handed off** — Repudiation does not by itself reach the generates, carries or displays alarms function.

**Recommended mitigations:**
- Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.
- Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.
- Review silenced and repeatedly-acknowledged alarms as a safety signal.

### Rogue device on the clinical Wi-Fi (Data flow)

_Direct traffic to the gateway from a device the attacker controls._

#### T-209 · [T] Traffic on "Rogue device on the clinical Wi-Fi" can be altered in transit — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography · Multi-patient_

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-210 · [T] No end-to-end integrity on "Rogue device on the clinical Wi-Fi" across a trust boundary — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-214 · [T] Commands on "Rogue device on the clinical Wi-Fi" can be captured and replayed — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.

_Authenticity, which includes integrity · Authentication · Multi-patient_

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.
- Authenticate the counter along with the command, so it cannot be rewritten in transit.
- Limit how long a session, and therefore a captured message, stays valid.

#### T-212 · [D] "Rogue device on the clinical Wi-Fi" can be flooded — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-213 · [D] Availability of "Rogue device on the clinical Wi-Fi" as a dependency — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-211 · [I] Data on "Rogue device on the clinical Wi-Fi" is exposed in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography · Multi-patient_

Path: Crosses TB-2 via E8 (DF-15, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Attacks on the fleet API (Data flow)

_Credential stuffing and API abuse against the internet-facing service._

#### T-215 · [T] No end-to-end integrity on "Attacks on the fleet API" across a trust boundary — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor; no authentication. Impact: Restricted or Confidential data; alters what the device does, with no safety function reached._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-3 via E9 (DF-16, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-216 · [I] Sensitive data leaves a trust boundary on "Attacks on the fleet API" — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor; no authentication. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Vendor cloud". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-3 via E9 (DF-16, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

#### T-217 · [D] "Attacks on the fleet API" can be flooded — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-3 via E9 (DF-16, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-218 · [D] Availability of "Attacks on the fleet API" as a dependency — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: internet- or partner-facing, or crosses an external boundary; reachable directly from External threat actor; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-3 via E9 (DF-16, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

### Spoofed DNS, DHCP and NTP replies (Data flow)

_Forged answers that redirect devices or skew their clocks._

#### T-203 · [D] "Spoofed DNS, DHCP and NTP replies" can be flooded — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; needs the account of Hospital network services; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-204 · [D] Availability of "Spoofed DNS, DHCP and NTP replies" as a dependency — **HIGH**

Exploitability **H** × security impact **M** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; needs the account of Hospital network services; one step behind a trust boundary; no authentication. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

Path: Crosses TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-200 · [T] Traffic on "Spoofed DNS, DHCP and NTP replies" can be altered in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; needs the account of Hospital network services; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography · Multi-patient_

Path: Crosses TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-201 · [T] No end-to-end integrity on "Spoofed DNS, DHCP and NTP replies" across a trust boundary — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; needs the account of Hospital network services; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation · Multi-patient_

Path: Crosses TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-202 · [I] Data on "Spoofed DNS, DHCP and NTP replies" is exposed in transit — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; needs the account of Hospital network services; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography · Multi-patient_

Path: Crosses TB-2 via E7 (DF-13, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Nurse (bedside) (Entity)

_Programmes the infusion at the pump and responds to alarms._

#### T-51 · [S] Single-factor credentials for a high-value identity — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-043)

_Exploitability: needs unsupervised physical access; one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Spoofing — violates Authentication_

A stolen, phished, reused or brute-forced password is enough to fully impersonate Nurse (bedside). Because this identity is privileged or reaches sensitive data, one credential compromise is one full breach.

_Authenticity, which includes integrity · Authentication_

> **Safety hand-off — SEC-HAZ-043 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** Use error and spoofed identity both end in a wrong programme reaching the pump.  
> Severity of harm: Serious — injury needing professional intervention (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Require multi-factor authentication, phishing-resistant (WebAuthn/FIDO2) for administrators.
- Add credential-stuffing defences: breached-password checks, lockout or progressive delays.
- Alert on logins from new devices, locations or impossible travel.

#### T-52 · [R] Actions by Nurse (bedside) are not attributable — **LOW**

Exploitability **M** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs unsupervised physical access; one step behind a trust boundary. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Nurse (bedside) did. Nurse (bedside) can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging_

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

**Risk treatment:** Accepted — residual **LOW** — Rationale: Programming at the bedside is attributed through the ward's medication administration record rather than by the pump.

### Biomed / service tech (Entity)

_Services the pump and updates the drug library._

#### T-53 · [S] Shared secret identifies Biomed / service tech — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-044)

_Exploitability: via a service / maintenance interface; one step behind a trust boundary. Impact: can affect patient safety: Safety stop._

_Spoofing — violates Authentication_

Identity rests on a bearer secret. Anyone who obtains the key from source control, a log, a config file or a backup becomes Biomed / service tech, and the theft leaves no trace.

_Authenticity, which includes integrity · Authentication · Multi-patient_

> **Safety hand-off — SEC-HAZ-044 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** Holds the credentials that can change dose limits and disable interlocks.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-009 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Move to short-lived tokens or mutual TLS so a leaked value expires quickly.
- Store keys in a secret manager, scope them narrowly, and support rotation without downtime.
- Scan repositories and logs for leaked keys.

#### T-54 · [R] Actions by Biomed / service tech are not attributable — **LOW**

Exploitability **M** × security impact **L** · Safety hand-off: **No**

_Exploitability: via a service / maintenance interface; one step behind a trust boundary. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Biomed / service tech did. Biomed / service tech can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

### Drug library (on device) (Data store)

_Dose limits and concentrations per medication._

#### T-45 · [T] Modification of Drug library (on device) would go unnoticed — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-039)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

Nothing proves that the contents of Drug library (on device) are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-039 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4

**Recommended mitigations:**
- Record a signed hash or use append-only / WORM storage for records that must not change.
- Keep a separate change history rather than updating rows in place for critical records.
- Alert on direct writes that bypass the application path.

#### T-46 · [T] Unrestricted write access to Drug library (on device) — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-040)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

Write access to Drug library (on device) is not meaningfully constrained, so any component or person who reaches it can change or delete any record, regardless of what they were supposed to be able to do.

_Authorization · Authorization_

> **Safety hand-off — SEC-HAZ-040 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4

**Recommended mitigations:**
- Give each service its own database identity with only the tables and verbs it needs.
- Separate read-only and read-write credentials; keep schema-change rights out of the application account.
- Restrict network access to the store to the components that legitimately use it.

#### T-50 · [T] Safety limits or interlock configuration at Drug library (on device) can be modified — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-042)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Drug library (on device) can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-042 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> **Hazardous situation (as modelled):** The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-49 · [D] Resource exhaustion against Drug library (on device) — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-041)

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make Drug library (on device) unavailable without any need to break into it.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-041 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> **Hazardous situation (as modelled):** The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Reached through E4

**Recommended mitigations:**
- Set quotas, growth alerts and retention/archival policies.
- Bound query cost and result size; add timeouts and connection limits.

#### T-47 · [R] No access log for Drug library (on device) — **LOW**

Exploitability **M** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Reads and writes against Drug library (on device) are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.

_Authenticity, which includes integrity · Event detection and logging_

Path: Reached through E4

**Recommended mitigations:**
- Enable native database or object-store audit logging for reads as well as writes.
- Send audit records to a separate account or system so the same compromise cannot erase them.

#### T-48 · [I] Weak access control on Drug library (on device) — **LOW**

Exploitability **M** × security impact **L** · Safety hand-off: **No**

_Exploitability: needs the account of Biomed / service tech; via a service / maintenance interface; one step behind a trust boundary. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Access to Drug library (on device) depends on a shared or absent credential, so its whole contents are exposed to anyone who reaches it on the network or finds the credential in a config file, image layer or repository.

_Confidentiality · Authentication_

Path: Reached through E4

**Recommended mitigations:**
- Use per-service identities issued and rotated by the platform (IAM roles, workload identity).
- Deny public network access by default; require private networking or an explicit allow-list.
- Check object-storage buckets and shares for anonymous or over-broad grants.

### Programme infusion (Data flow)

_Rate, dose and duration entered at the bedside._

#### T-118 · [T] Traffic on "Programme infusion" can be altered in transit — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-094)

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-094 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-119 · [T] No end-to-end integrity on "Programme infusion" across a trust boundary — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-095)

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.

_Authenticity, which includes integrity · Authentication · Lifecycle: Interoperation_

> **Safety hand-off — SEC-HAZ-095 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Sign messages or use a MAC so the receiver can verify the original sender.
- Validate signed tokens at the destination rather than trusting a header added by a proxy.
- Re-authorise at the destination instead of assuming the gateway did it.

#### T-124 · [T] Therapy parameters handled by Programme infusion can be altered without detection — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-098)

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

Dose, rate, duration, energy or programme values passing through Programme infusion can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-098 · Controls or actuates therapy / diagnosis**  
> **Harm:** The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.
- Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.
- Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.

#### T-122 · [D] "Programme infusion" can be flooded — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-096)

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-096 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Rate limit per identity and per source at the boundary, before the expensive work happens.
- Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.
- Put a CDN or scrubbing service in front of internet-facing entry points.

#### T-123 · [D] Availability of "Programme infusion" as a dependency — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-097)

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-097 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-125 · [D] Loss of Programme infusion removes control of therapy — **HIGH**

Exploitability **M** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-099)

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: can affect patient safety: Device control._

_Denial of service — violates Availability_

Flooding, resource exhaustion or an unavailable dependency stops Programme infusion responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-099 · Controls or actuates therapy / diagnosis**  
> **Harm:** Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: Class C — death or serious injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-002 · Safety acceptability: decided in the safety risk management file

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Define and implement the safe state the device falls back to when its controller is unreachable, and test it.
- Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.
- Rate limit and prioritise control traffic ahead of telemetry, logging and updates.
- Alarm on loss of control communication rather than failing silently.

#### T-120 · [I] Data on "Programme infusion" is exposed in transit — **MEDIUM**

Exploitability **M** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

#### T-121 · [I] Sensitive data leaves a trust boundary on "Programme infusion" — **MEDIUM**

Exploitability **M** × security impact **M** · Safety hand-off: **No**

_Exploitability: needs the account of Nurse (bedside); one step behind a trust boundary. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

This flow moves sensitive data across the trust boundary "Pump enclosure (device)" / "Hospital network". Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else's.

_Confidentiality · Confidentiality · Lifecycle: Interoperation_

Path: Crosses TB-1, TB-2 via E1 (DF-1, external attack surface)

**Recommended mitigations:**
- Minimise the payload: send identifiers or aggregates instead of full records where possible.
- Mask, tokenise or redact fields the far side does not need.
- Record the transfer, and confirm the receiving side's controls contractually and technically.

### External threat actor (Entity)

_On the internet, or on the hospital network after an initial foothold._

#### T-114 · [S] No proof of identity for External threat actor — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; needs the account of Hospital network services; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Spoofing — violates Authentication_

Nothing establishes that a request really comes from External threat actor. An attacker on the network, or anyone who can reach the interface, can act as External threat actor and every downstream decision made about that identity is worthless.

_Authenticity, which includes integrity · Authentication · Multi-patient_

**Recommended mitigations:**
- Require authentication before any state-changing or data-returning operation.
- Prefer federated identity (OIDC/SAML) or client certificates over hand-rolled schemes.
- Bind the session to the authenticated identity and re-check it on every request, not just at login.

#### T-115 · [R] Actions by External threat actor are not attributable — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: is an untrusted or threat actor; internet- or partner-facing, or crosses an external boundary; needs the account of Hospital network services; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what External threat actor did. External threat actor can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

### Hospital network services (Entity)

_DNS, DHCP and NTP that the gateway and pumps rely on._

#### T-116 · [S] No proof of identity for Hospital network services — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Spoofing — violates Authentication_

Nothing establishes that a request really comes from Hospital network services. An attacker on the network, or anyone who can reach the interface, can act as Hospital network services and every downstream decision made about that identity is worthless.

_Authenticity, which includes integrity · Authentication · Multi-patient_

Path: Reached through E7

**Recommended mitigations:**
- Require authentication before any state-changing or data-returning operation.
- Prefer federated identity (OIDC/SAML) or client certificates over hand-rolled schemes.
- Bind the session to the authenticated identity and re-check it on every request, not just at login.

#### T-117 · [R] Actions by Hospital network services are not attributable — **MEDIUM**

Exploitability **H** × security impact **L** · Safety hand-off: **No**

_Exploitability: reachable directly from External threat actor; one step behind a trust boundary; no authentication. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

There is no reliable record of what Hospital network services did. Hospital network services can deny an action, and an investigation after an incident cannot establish what happened or how far it went.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

Path: Reached through E7

**Recommended mitigations:**
- Log authentication events and every security-relevant action with the actor identity, source and timestamp.
- Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.
- Synchronise clocks (NTP) so events can be correlated across systems.

### Telemetry & event store (Data store)

_Infusion events, alarms and device logs._

#### T-102 · [T] Modification of Telemetry & event store would go unnoticed — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-087)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Nothing proves that the contents of Telemetry & event store are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-087 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class A — no injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Record a signed hash or use append-only / WORM storage for records that must not change.
- Keep a separate change history rather than updating rows in place for critical records.
- Alert on direct writes that bypass the application path.

#### T-109 · [T] Clinical data at Telemetry & event store can be altered or substituted — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-090)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Tampering — violates Integrity_

Measurements, images, results or the patient identity attached to them can be modified through Telemetry & event store, or the data of one patient can be presented as another's, without the clinician being able to detect it.

_Authenticity, which includes integrity · Code, data and execution integrity · Multi-patient_

> **Safety hand-off — SEC-HAZ-090 · Produces clinical data used for decisions**  
> **Harm:** A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class A — no injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Bind clinical data to patient identity cryptographically and verify it at the point of display.
- Sign results at the source; verify signatures before a result is used clinically.
- Detect and flag stale data rather than displaying a last-known value as current.

#### T-106 · [D] Loss of Telemetry & event store may be unrecoverable — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-088)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

Deletion or corruption of Telemetry & event store - by ransomware, a bad migration, or an angry account with delete rights - has no proven recovery path. Untested backups routinely turn out to be unusable at exactly the wrong moment.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-088 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class A — no injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Keep offline or immutable copies that the production credentials cannot delete.
- Restore-test on a schedule and record the achieved recovery time.
- Enable soft delete / versioning and require approval for bulk deletes.

#### T-107 · [D] Resource exhaustion against Telemetry & event store — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-089)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make Telemetry & event store unavailable without any need to break into it.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-089 · Produces clinical data used for decisions**  
> **Harm:** A clinical decision is made on wrong, stale or missing data.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class A — no injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Set quotas, growth alerts and retention/archival policies.
- Bound query cost and result size; add timeouts and connection limits.

#### T-110 · [D] Clinical data from Telemetry & event store may be unavailable when a decision has to be made — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-091)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Clinical data._

_Denial of service — violates Availability_

An attack, an outage or a ransomware event makes Telemetry & event store unavailable at the moment a clinician needs the data it holds or carries.

_Availability · Resiliency and recovery · Multi-patient_

> **Safety hand-off — SEC-HAZ-091 · Produces clinical data used for decisions**  
> **Harm:** Treatment is delayed, or a decision is made without information that was available yesterday.  
> Severity of harm: Minor — temporary injury, no professional intervention (for the safety file, not the security score) · Software safety class: Class A — no injury possible · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-013 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Define the downtime procedure and make sure clinicians have practised it.
- Keep an independent, offline-capable copy of data needed for urgent care.
- Cache the most recent values locally with an explicit staleness indicator.

#### T-105 · [I] Backups of Telemetry & event store are a second copy of the sensitive data — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Backups and snapshots of Telemetry & event store carry the same sensitive contents but usually live somewhere with looser access control, longer retention and less monitoring than the primary store.

_Confidentiality · Confidentiality · Multi-patient_

**Recommended mitigations:**
- Encrypt backups with their own keys and restrict who can restore them.
- Apply the same classification and retention rules to backups as to production data.
- Audit restore operations - a restore is an easy way to exfiltrate a whole database.

#### T-108 · [I] Sensitive data in Telemetry & event store outlives the device's time in service — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

When the device is returned, repaired, resold or thrown away, Telemetry & event store still holds patient data and credentials. Whoever handles it next has the device in their hands and all the time they need.

_Confidentiality · Confidentiality · Lifecycle: Decommission · Multi-patient_

**Recommended mitigations:**
- Provide a sanitisation function that erases data and credentials, and say how to use it in the labeling.
- Encrypt with a key that can be destroyed, so erasure does not depend on overwriting every block.
- Revoke the device's identity and credentials on the server side when it leaves service.

#### T-103 · [R] No access log for Telemetry & event store — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Reads and writes against Telemetry & event store are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

**Recommended mitigations:**
- Enable native database or object-store audit logging for reads as well as writes.
- Send audit records to a separate account or system so the same compromise cannot erase them.

#### T-104 · [R] Regulated records in Telemetry & event store without a full audit trail — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Repudiation — violates Non-repudiation_

Telemetry & event store holds regulated personal data but cannot produce a tamper-evident record of who accessed which record. Beyond the security problem, this is usually a direct compliance failure and makes breach notification impossible to scope.

_Authenticity, which includes integrity · Event detection and logging · Multi-patient_

**Recommended mitigations:**
- Enable per-record access auditing with tamper-evident storage and defined retention.
- Review audit trails routinely rather than only after an incident.
- Map the retention period to the regulation that applies (e.g. HIPAA, GDPR).

### Patient (Asset)

#### T-113 · [T] Integrity of the asset Patient — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-093)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Device control._

_Tampering — violates Integrity_

If Patient can be altered without detection, decisions made from it are wrong in a way nobody notices. Corruption of a valuable record is often more damaging, and much harder to spot, than its disclosure.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-093 · Controls or actuates therapy / diagnosis**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient.  
> **Hazardous situation (as modelled):** The asset every other control exists to protect.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RMF-IP-2200 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Establish an authoritative source and reconcile copies against it.
- Keep a tamper-evident history of changes with attribution.

#### T-112 · [D] Availability of the asset Patient — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-092)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Device control, Care delivery._

_Denial of service — violates Availability_

This asset is business- or safety-critical. Loss of access to it - destruction, encryption by ransomware, or an outage of whatever provides it - is a top-level business consequence, not just a technical one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-092 · Controls or actuates therapy / diagnosis · Needed for timely care delivery**  
> **Harm:** Unintended, altered or withheld therapy delivered to the patient. Care is delayed or cannot be delivered.  
> **Hazardous situation (as modelled):** The asset every other control exists to protect.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RMF-IP-2200 · Safety acceptability: decided in the safety risk management file

**Recommended mitigations:**
- Define the acceptable downtime and data loss (RTO/RPO) and test against them.
- Keep an independent recovery path that a single compromise cannot reach.
- Document the manual fallback that runs while the asset is unavailable.

#### T-111 · [I] Confidentiality of the asset Patient — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Patient is a protected asset carrying sensitive value. Every element that stores, carries or can reach it inherits its classification - and it is usually the elements nobody thought of (exports, reports, caches, test data) that expose it.

_Confidentiality · Confidentiality_

**Recommended mitigations:**
- Trace every element that touches this asset and confirm each one carries the same classification.
- Look for the secondary copies: exports, analytics, test fixtures, screenshots, support tooling.
- Define who is allowed to see it and review that list.

### Requested rate check (Data flow)

_Every programmed rate is checked against the hard limits._

#### T-145 · [T] Traffic on "Requested rate check" can be altered in transit — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-116)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-116 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-4

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-148 · [T] Safety limits or interlock configuration at Requested rate check can be modified — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-118)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Requested rate check can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-118 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-4

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-147 · [D] Availability of "Requested rate check" as a dependency — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-117)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-117 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-4

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-149 · [D] The safety stop in Requested rate check may not run when it is needed — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-119)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Requested rate check. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-119 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-011 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-4

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-146 · [I] Data on "Requested rate check" is exposed in transit — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-4

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Dose limits (Data flow)

_Limits the interlock enforces._

#### T-150 · [T] Traffic on "Dose limits" can be altered in transit — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-120)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-120 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-5

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-153 · [T] Safety limits or interlock configuration at Dose limits can be modified — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-122)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Tampering — violates Integrity_

The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by Dose limits can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-122 · Implements a safety stop, interlock or limit**  
> **Harm:** The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-5

**Recommended mitigations:**
- Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.
- Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.
- Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.
- Alarm when the running limits differ from the approved set.

#### T-152 · [D] Availability of "Dose limits" as a dependency — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-121)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-121 · Implements a safety stop, interlock or limit**  
> **Harm:** The protective function does not engage, or engages when it should not, removing the last barrier before harm.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-5

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-154 · [D] The safety stop in Dose limits may not run when it is needed — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-123)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Safety stop._

_Denial of service — violates Availability_

Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in Dose limits. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-123 · Implements a safety stop, interlock or limit**  
> **Harm:** The device continues in an unsafe state because the mechanism that should have stopped it never ran.  
> Severity of harm: Catastrophic — patient death (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: RC-012 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-5

**Recommended mitigations:**
- Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.
- Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.
- Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.
- Test the interlock under load and under attack conditions, not only on an idle bench.

#### T-151 · [I] Data on "Dose limits" is exposed in transit — **LOW**

Exploitability **L** × security impact **L** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: no meaningful effect on the patient, the data or the function._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-5

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Alarm conditions (Data flow)

_Occlusion, air-in-line, battery and completion events._

#### T-155 · [T] Traffic on "Alarm conditions" can be altered in transit — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-124)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.

_Authenticity, which includes integrity · Cryptography_

> **Safety hand-off — SEC-HAZ-124 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-6

**Recommended mitigations:**
- Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.
- Use mutual TLS where both ends are services you control.
- Reject downgrade to plaintext rather than falling back to it.

#### T-158 · [T] Alarm conditions or thresholds at Alarm conditions can be tampered with — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-126)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Tampering — violates Integrity_

Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through Alarm conditions. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.

_Authenticity, which includes integrity · Code, data and execution integrity_

> **Safety hand-off — SEC-HAZ-126 · Generates, carries or displays alarms**  
> **Harm:** A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-6

**Recommended mitigations:**
- Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.
- Sign alarm messages so a receiver can prove the alarm came from the device that raised it.
- Restrict who can change alarm limits, and record every change with the identity that made it.
- Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.

#### T-157 · [D] Availability of "Alarm conditions" as a dependency — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-125)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-125 · Generates, carries or displays alarms**  
> **Harm:** A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-6

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

#### T-159 · [D] Alarm delivery through Alarm conditions can be blocked, delayed or flooded — **MEDIUM**

Exploitability **L** × security impact **H** · Safety hand-off: **Yes** (SEC-HAZ-127)

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: can affect patient safety: Alarms._

_Denial of service — violates Availability_

An attacker floods, exhausts or simply cuts Alarm conditions, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.

_Availability · Resiliency and recovery_

> **Safety hand-off — SEC-HAZ-127 · Generates, carries or displays alarms**  
> **Harm:** Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.  
> Severity of harm: Critical — permanent impairment or life-threatening injury (for the safety file, not the security score) · Software safety class: not set · Exploit assumed to occur (worst case, FDA V.A.2) · Safety file: HAZ-007 · Safety acceptability: decided in the safety risk management file

Path: Travels on DF-6

**Recommended mitigations:**
- Set and verify a maximum alarm annunciation delay end to end; monitor it in service.
- Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.
- Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.
- Keep an independent local annunciation that does not depend on the network at all.

#### T-156 · [I] Data on "Alarm conditions" is exposed in transit — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: Restricted or Confidential data._

_Information disclosure — violates Confidentiality_

Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.

_Confidentiality · Cryptography_

Path: Travels on DF-6

**Recommended mitigations:**
- Encrypt in transit end to end; treat internal networks as hostile too.
- Keep secrets out of URLs and query strings, which are logged by every intermediary.
- For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.

### Store events (Data flow)

_Telemetry written to the event store._

#### T-190 · [D] Availability of "Store events" as a dependency — **LOW**

Exploitability **L** × security impact **M** · Safety hand-off: **No**

_Exploitability: no path from outside on the diagram: needs insider access or a chain of steps. Impact: loss of a function with no safety effect._

_Denial of service — violates Availability_

If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.

_Availability · Resiliency and recovery · Multi-patient_

Path: Travels on DF-11

**Recommended mitigations:**
- Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.
- Monitor certificate expiry and dependency health as first-class alerts.
- Queue or cache where eventual processing is acceptable.

## 5. Safety hand-off

Security risk and patient safety risk are kept in two separate processes, each with its own scoring and its own acceptance decision, connected by a documented hand-off (FDA premarket cybersecurity guidance, February 2026, section V.A.2; AAMI TIR57:2016/(R)2023 and ANSI/AAMI SW96:2023). Security risk is rated here on exploitability and security impact, not on probability, and the severity of harm never changes it. Patient safety is the most severe kind of security impact, so a threat that can reach a safety function is rated High impact and handed off to the ISO 14971 safety risk management file as a cause of a hazardous situation. There, because no one can estimate how likely an attack is, the exploit is assumed to occur (worst case), the severity of harm is assessed, and the acceptability of the safety risk is decided.

Each row is a security threat whose impact is High because it can reach a safety function. It goes into the safety risk management file (Infusion Pump Risk Management File (ISO 14971), RMF-IP-2200 rev C) as a cause of the hazardous situation shown. No probability is given: the exploit is assumed to occur.

| Hand-off ref | Threat | Element | Hazardous situation | Harm | Severity of harm (ISO 14971) | Probability | Safety file ref | Safety acceptability | Security risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SEC-HAZ-001 | T-01 [S] Clients cannot verify they are talking to the real Pump controller | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-002 | T-02 [T] Untrusted input reaches Pump controller without strict validation | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-003 | T-03 [T] Integrity of the code and configuration of Pump controller | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-004 | T-07 [D] Pump controller has no protection against resource exhaustion | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-005 | T-08 [E] Pump controller holds a broadly privileged service account | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-006 | T-09 [E] Coarse authorisation in Pump controller | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-007 | T-10 [E] Injection into a privileged process | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-008 | T-11 [T] Updates to Pump controller are installed without cryptographic authentication | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-009 | T-13 [S] Therapy commands to Pump controller are not proven to come from a legitimate source | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended therapy is delivered to the patient — wrong dose, wrong rate, wrong energy, or delivery to the wrong patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file — RC-021 added for HAZ-002; residual safety risk acceptable per RMF-IP-2200 rev C | CRITICAL |
| SEC-HAZ-010 | T-14 [T] Therapy parameters handled by Pump controller can be altered without detection | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-011 | T-15 [E] Therapy control functions in Pump controller are reachable without a clinical authorisation decision | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-012 | T-16 [D] Loss of Pump controller removes control of therapy | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-013 | T-219 [S] Unauthenticated inbound flow "Auto-programming order" | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-014 | T-220 [E] Privilege crosses a trust boundary into Pump controller | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-015 | T-221 [E] Privilege crosses a trust boundary into Pump controller | Pump controller | Over-infusion of a high-alert medication. The controller drives the actuator directly, so any altered rate or programme becomes delivered therapy within one pump cycle. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-001, HAZ-004, RC-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-016 | T-18 [S] Dose limit interlock accepts unauthenticated callers | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-017 | T-19 [S] Clients cannot verify they are talking to the real Dose limit interlock | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-018 | T-20 [T] Untrusted input reaches Dose limit interlock without strict validation | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-019 | T-21 [T] Integrity of the code and configuration of Dose limit interlock | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-020 | T-24 [D] Dose limit interlock has no protection against resource exhaustion | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-021 | T-25 [E] No effective authorisation model in Dose limit interlock | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-022 | T-26 [T] Updates to Dose limit interlock are installed without cryptographic authentication | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-023 | T-27 [T] Safety limits or interlock configuration at Dose limit interlock can be modified | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file — Open in RMF-IP-2200: HAZ-009 awaiting the signed drug library (release 2.1) | CRITICAL |
| SEC-HAZ-024 | T-28 [E] The safety stop in Dose limit interlock can be overridden without proper authority | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective stop is bypassed and the patient is exposed to exactly the hazard it was implemented to control. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-025 | T-29 [D] The safety stop in Dose limit interlock may not run when it is needed | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-026 | T-222 [S] Unauthenticated inbound flow "Requested rate check" | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-027 | T-223 [S] Unauthenticated inbound flow "Dose limits" | Dose limit interlock | This is the last barrier between a wrong programmed dose and the patient. If its limits are widened, or it does not get to run, nothing else stops an unsafe infusion. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-028 | T-30 [S] Alarm manager accepts unauthenticated callers | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-029 | T-31 [S] Clients cannot verify they are talking to the real Alarm manager | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-030 | T-32 [T] Untrusted input reaches Alarm manager without strict validation | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-031 | T-33 [T] Integrity of the code and configuration of Alarm manager | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-032 | T-37 [D] Alarm manager has no protection against resource exhaustion | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-033 | T-38 [E] No effective authorisation model in Alarm manager | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-034 | T-39 [T] Updates to Alarm manager are installed without cryptographic authentication | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-035 | T-41 [T] Alarm conditions or thresholds at Alarm manager can be tampered with | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-036 | T-42 [D] Alarm delivery through Alarm manager can be blocked, delayed or flooded | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file — RC-014 (local annunciation) verified; residual safety risk acceptable per RMF-IP-2200 rev C | CRITICAL |
| SEC-HAZ-037 | T-43 [S] Alarms carried by Alarm manager cannot be shown to be genuine | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-038 | T-224 [S] Unauthenticated inbound flow "Alarm conditions" | Alarm manager | Occlusion, air-in-line and infusion-complete alarms. A suppressed alarm means deterioration goes unnoticed; injected false alarms cause alarm fatigue on the ward. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-039 | T-45 [T] Modification of Drug library (on device) would go unnoticed | Drug library (on device) | The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-040 | T-46 [T] Unrestricted write access to Drug library (on device) | Drug library (on device) | The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-041 | T-49 [D] Resource exhaustion against Drug library (on device) | Drug library (on device) | The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-042 | T-50 [T] Safety limits or interlock configuration at Drug library (on device) can be modified | Drug library (on device) | The limits the interlock enforces. Tampering here silently widens what the pump will accept as a legitimate dose. | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-043 | T-51 [S] Single-factor credentials for a high-value identity | Nurse (bedside) | Use error and spoofed identity both end in a wrong programme reaching the pump. | Unintended, altered or withheld therapy delivered to the patient. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-044 | T-53 [S] Shared secret identifies Biomed / service tech | Biomed / service tech | Holds the credentials that can change dose limits and disable interlocks. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-045 | T-55 [S] Hospital gateway accepts unauthenticated callers | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-046 | T-56 [S] Clients cannot verify they are talking to the real Hospital gateway | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-047 | T-57 [T] Untrusted input reaches Hospital gateway without strict validation | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-048 | T-58 [T] Integrity of the code and configuration of Hospital gateway | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-049 | T-62 [D] Hospital gateway has no protection against resource exhaustion | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-050 | T-63 [E] No effective authorisation model in Hospital gateway | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-051 | T-64 [E] Hospital gateway holds a broadly privileged service account | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-052 | T-65 [E] Injection into a privileged process | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-053 | T-66 [T] Hospital gateway can be rolled back to a vulnerable release | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-054 | T-67 [T] Third-party software in Hospital gateway is not traced to an SBOM | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-055 | T-68 [E] Hospital gateway runs software that no longer receives security fixes | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-056 | T-70 [S] Therapy commands to Hospital gateway are not proven to come from a legitimate source | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended therapy is delivered to the patient — wrong dose, wrong rate, wrong energy, or delivery to the wrong patient. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-057 | T-71 [T] Therapy parameters handled by Hospital gateway can be altered without detection | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-058 | T-72 [E] Therapy control functions in Hospital gateway are reachable without a clinical authorisation decision | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-059 | T-73 [D] Loss of Hospital gateway removes control of therapy | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-060 | T-75 [T] Alarm conditions or thresholds at Hospital gateway can be tampered with | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-061 | T-76 [D] Alarm delivery through Hospital gateway can be blocked, delayed or flooded | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-062 | T-77 [S] Alarms carried by Hospital gateway cannot be shown to be genuine | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-063 | T-79 [D] Loss of Hospital gateway delays or prevents care | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-064 | T-226 [E] Privilege crosses a trust boundary into Hospital gateway | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-065 | T-227 [S] Unauthenticated inbound flow "Name, address and time service" | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-066 | T-228 [S] Unauthenticated inbound flow "Rogue device on the clinical Wi-Fi" | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-067 | T-229 [E] Privilege crosses a trust boundary into Hospital gateway | Hospital gateway | Carries auto-programming orders towards the pump and alarms away from it. A compromise here reaches every pump on the ward at once. | Unintended, altered or withheld therapy delivered to the patient. A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004, HAZ-007 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-068 | T-80 [S] Clients cannot verify they are talking to the real Nurse call system | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-069 | T-81 [T] Untrusted input reaches Nurse call system without strict validation | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-070 | T-82 [T] Integrity of the code and configuration of Nurse call system | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-071 | T-84 [D] Nurse call system has no protection against resource exhaustion | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. Care is delayed or cannot be delivered. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-072 | T-85 [T] Alarm conditions or thresholds at Nurse call system can be tampered with | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-073 | T-86 [D] Alarm delivery through Nurse call system can be blocked, delayed or flooded | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-074 | T-87 [S] Alarms carried by Nurse call system cannot be shown to be genuine | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-075 | T-89 [D] Loss of Nurse call system delays or prevents care | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-076 | T-225 [E] Privilege crosses a trust boundary into Nurse call system | Nurse call system | The remote half of the alarm path. If alarms are delayed or lost here, the bedside alarm is the only remaining barrier. | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-077 | T-90 [S] Clients cannot verify they are talking to the real Vendor fleet service | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-078 | T-91 [T] Untrusted input reaches Vendor fleet service without strict validation | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-079 | T-92 [T] Integrity of the code and configuration of Vendor fleet service | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-080 | T-95 [E] Vendor fleet service holds a broadly privileged service account | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-081 | T-96 [E] Injection into a privileged process | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-082 | T-98 [T] Safety limits or interlock configuration at Vendor fleet service can be modified | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-083 | T-99 [D] The safety stop in Vendor fleet service may not run when it is needed | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-084 | T-100 [T] Therapy parameters handled by Vendor fleet service can be altered without detection | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-085 | T-230 [S] Unauthenticated inbound flow "Attacks on the fleet API" | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-086 | T-231 [E] Privilege crosses a trust boundary into Vendor fleet service | Vendor fleet service | Distributes the drug library and firmware to the whole fleet. A compromise is a fleet-wide safety event, not a single-device one. | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-087 | T-102 [T] Modification of Telemetry & event store would go unnoticed | Telemetry & event store | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-088 | T-106 [D] Loss of Telemetry & event store may be unrecoverable | Telemetry & event store | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-089 | T-107 [D] Resource exhaustion against Telemetry & event store | Telemetry & event store | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-090 | T-109 [T] Clinical data at Telemetry & event store can be altered or substituted | Telemetry & event store | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-091 | T-110 [D] Clinical data from Telemetry & event store may be unavailable when a decision has to be made | Telemetry & event store | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-092 | T-112 [D] Availability of the asset Patient | Patient | The asset every other control exists to protect. | Unintended, altered or withheld therapy delivered to the patient. Care is delayed or cannot be delivered. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RMF-IP-2200 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-093 | T-113 [T] Integrity of the asset Patient | Patient | The asset every other control exists to protect. | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RMF-IP-2200 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-094 | T-118 [T] Traffic on "Programme infusion" can be altered in transit | Programme infusion | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-095 | T-119 [T] No end-to-end integrity on "Programme infusion" across a trust boundary | Programme infusion | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-096 | T-122 [D] "Programme infusion" can be flooded | Programme infusion | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-097 | T-123 [D] Availability of "Programme infusion" as a dependency | Programme infusion | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-098 | T-124 [T] Therapy parameters handled by Programme infusion can be altered without detection | Programme infusion | not described | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-099 | T-125 [D] Loss of Programme infusion removes control of therapy | Programme infusion | not described | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-002 | Decided in the safety risk management file | HIGH |
| SEC-HAZ-100 | T-126 [T] Traffic on "Auto-programming order" can be altered in transit | Auto-programming order | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-101 | T-127 [T] No end-to-end integrity on "Auto-programming order" across a trust boundary | Auto-programming order | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-102 | T-130 [D] "Auto-programming order" can be flooded | Auto-programming order | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-103 | T-131 [D] Availability of "Auto-programming order" as a dependency | Auto-programming order | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-104 | T-132 [T] Commands on "Auto-programming order" can be captured and replayed | Auto-programming order | not described | Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-105 | T-133 [T] Therapy parameters handled by Auto-programming order can be altered without detection | Auto-programming order | not described | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-106 | T-134 [D] Loss of Auto-programming order removes control of therapy | Auto-programming order | not described | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-004 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-107 | T-135 [T] Traffic on "Firmware and library push" can be altered in transit | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-108 | T-136 [T] No end-to-end integrity on "Firmware and library push" across a trust boundary | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-109 | T-138 [D] "Firmware and library push" can be flooded | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-110 | T-139 [D] Availability of "Firmware and library push" as a dependency | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-111 | T-140 [T] Code delivered over "Firmware and library push" is not authenticated end to end | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | Unintended, altered or withheld therapy delivered to the patient. The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-112 | T-141 [T] Therapy parameters handled by Firmware and library push can be altered without detection | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-113 | T-142 [D] Loss of Firmware and library push removes control of therapy | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-114 | T-143 [T] Safety limits or interlock configuration at Firmware and library push can be modified | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-115 | T-144 [D] The safety stop in Firmware and library push may not run when it is needed | Firmware and library push | Whatever arrives here becomes the software that drives the pump and the limits that constrain it. | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-116 | T-145 [T] Traffic on "Requested rate check" can be altered in transit | Requested rate check | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-117 | T-147 [D] Availability of "Requested rate check" as a dependency | Requested rate check | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-118 | T-148 [T] Safety limits or interlock configuration at Requested rate check can be modified | Requested rate check | not described | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-119 | T-149 [D] The safety stop in Requested rate check may not run when it is needed | Requested rate check | not described | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-120 | T-150 [T] Traffic on "Dose limits" can be altered in transit | Dose limits | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-121 | T-152 [D] Availability of "Dose limits" as a dependency | Dose limits | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-122 | T-153 [T] Safety limits or interlock configuration at Dose limits can be modified | Dose limits | not described | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-123 | T-154 [D] The safety stop in Dose limits may not run when it is needed | Dose limits | not described | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | RC-012 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-124 | T-155 [T] Traffic on "Alarm conditions" can be altered in transit | Alarm conditions | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-125 | T-157 [D] Availability of "Alarm conditions" as a dependency | Alarm conditions | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-126 | T-158 [T] Alarm conditions or thresholds at Alarm conditions can be tampered with | Alarm conditions | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-127 | T-159 [D] Alarm delivery through Alarm conditions can be blocked, delayed or flooded | Alarm conditions | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007 | Decided in the safety risk management file | MEDIUM |
| SEC-HAZ-128 | T-160 [T] Traffic on "Remote alarm escalation" can be altered in transit | Remote alarm escalation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-129 | T-161 [T] No end-to-end integrity on "Remote alarm escalation" across a trust boundary | Remote alarm escalation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-130 | T-164 [D] "Remote alarm escalation" can be flooded | Remote alarm escalation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-131 | T-165 [D] Availability of "Remote alarm escalation" as a dependency | Remote alarm escalation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-132 | T-166 [T] Alarm conditions or thresholds at Remote alarm escalation can be tampered with | Remote alarm escalation | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-133 | T-167 [D] Alarm delivery through Remote alarm escalation can be blocked, delayed or flooded | Remote alarm escalation | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-007, RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-134 | T-168 [T] Traffic on "Drug library update" can be altered in transit | Drug library update | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-135 | T-169 [T] No end-to-end integrity on "Drug library update" across a trust boundary | Drug library update | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-136 | T-171 [D] "Drug library update" can be flooded | Drug library update | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-137 | T-172 [D] Availability of "Drug library update" as a dependency | Drug library update | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-138 | T-173 [T] Code delivered over "Drug library update" is not authenticated end to end | Drug library update | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-139 | T-174 [T] Safety limits or interlock configuration at Drug library update can be modified | Drug library update | not described | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-140 | T-175 [D] The safety stop in Drug library update may not run when it is needed | Drug library update | not described | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-009 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-141 | T-176 [T] No end-to-end integrity on "Drug library & firmware distribution" across a trust boundary | Drug library & firmware distribution | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-142 | T-177 [D] "Drug library & firmware distribution" can be flooded | Drug library & firmware distribution | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-143 | T-178 [D] Availability of "Drug library & firmware distribution" as a dependency | Drug library & firmware distribution | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-144 | T-179 [T] Code delivered over "Drug library & firmware distribution" is not authenticated end to end | Drug library & firmware distribution | not described | The protective function does not engage, or engages when it should not, removing the last barrier before harm. Unintended, altered or withheld therapy delivered to the patient. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-145 | T-180 [T] Safety limits or interlock configuration at Drug library & firmware distribution can be modified | Drug library & firmware distribution | not described | The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-146 | T-181 [D] The safety stop in Drug library & firmware distribution may not run when it is needed | Drug library & firmware distribution | not described | The device continues in an unsafe state because the mechanism that should have stopped it never ran. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-147 | T-182 [T] Therapy parameters handled by Drug library & firmware distribution can be altered without detection | Drug library & firmware distribution | not described | The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-148 | T-183 [D] Loss of Drug library & firmware distribution removes control of therapy | Drug library & firmware distribution | not described | Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates. | Catastrophic — patient death | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-011 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-149 | T-184 [T] No end-to-end integrity on "Device telemetry" across a trust boundary | Device telemetry | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-150 | T-186 [D] "Device telemetry" can be flooded | Device telemetry | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-151 | T-187 [D] Availability of "Device telemetry" as a dependency | Device telemetry | not described | A clinical decision is made on wrong, stale or missing data. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-152 | T-188 [T] Clinical data at Device telemetry can be altered or substituted | Device telemetry | not described | A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-153 | T-189 [D] Clinical data from Device telemetry may be unavailable when a decision has to be made | Device telemetry | not described | Treatment is delayed, or a decision is made without information that was available yesterday. | Minor — temporary injury, no professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-013 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-154 | T-191 [T] Traffic on "Bedside annunciation" can be altered in transit | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-155 | T-192 [T] No end-to-end integrity on "Bedside annunciation" across a trust boundary | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-156 | T-196 [D] "Bedside annunciation" can be flooded | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-157 | T-197 [D] Availability of "Bedside annunciation" as a dependency | Bedside annunciation | not described | A real alarm is missed or suppressed, or false alarms drive alarm fatigue and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-158 | T-198 [T] Alarm conditions or thresholds at Bedside annunciation can be tampered with | Bedside annunciation | not described | A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-159 | T-199 [D] Alarm delivery through Bedside annunciation can be blocked, delayed or flooded | Bedside annunciation | not described | Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones. | Critical — permanent impairment or life-threatening injury | Exploit assumed to occur (worst case, FDA V.A.2) | RC-021 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-160 | T-207 [D] Availability of "Name, address and time service" as a dependency | Name, address and time service | not described | Care is delayed or cannot be delivered. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-015 | Decided in the safety risk management file | CRITICAL |
| SEC-HAZ-161 | T-208 [D] Loss of Name, address and time service delays or prevents care | Name, address and time service | not described | Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm. | Serious — injury needing professional intervention | Exploit assumed to occur (worst case, FDA V.A.2) | HAZ-015 | Decided in the safety risk management file | CRITICAL |

### 5.1 Safety-relevant elements with nothing handed off

Record these in the safety file with the controls that make it so.

| Element | Safety functions | Severity of harm | Controls in place | Safety file ref |
| --- | --- | --- | --- | --- |
| Hospital network services | Care delivery | Serious — injury needing professional intervention | none recorded | HAZ-015 |

### 5.2 Breaks in the safety trace

| Element | Type | What is missing |
| --- | --- | --- |
| External threat actor | Entity | Patient safety impact has not been assessed for this element. |
| Store events | Data flow | Patient safety impact has not been assessed for this element. |
| Spoofed DNS, DHCP and NTP replies | Data flow | Patient safety impact has not been assessed for this element. |
| Rogue device on the clinical Wi-Fi | Data flow | Patient safety impact has not been assessed for this element. |
| Attacks on the fleet API | Data flow | Patient safety impact has not been assessed for this element. |

## 6. Coverage gaps

| Element | Type | Unanswered categories |
| --- | --- | --- |
| Nurse call system | Process | Update mechanism, Keys and credentials held |
| Telemetry & event store | Data store | Hazardous situation |
| External threat actor | Entity | Safety-relevant functions, Worst-case severity of harm, Hazardous situation |
| Programme infusion | Data flow | Hazardous situation |
| Auto-programming order | Data flow | Hazardous situation |
| Requested rate check | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Dose limits | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Alarm conditions | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Remote alarm escalation | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Drug library update | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Drug library & firmware distribution | Data flow | Hazardous situation |
| Device telemetry | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Store events | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Bedside annunciation | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Spoofed DNS, DHCP and NTP replies | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Name, address and time service | Data flow | Software safety class (IEC 62304), Hazardous situation |
| Rogue device on the clinical Wi-Fi | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |
| Attacks on the fleet API | Data flow | Safety-relevant functions, Worst-case severity of harm, Software safety class (IEC 62304), Hazardous situation |

## 7. Security architecture views

The four views FDA asks for (section V.B.2). The diagram is the picture for all of them; these tables are the text.

### 7.1 Global system view

| Path | From -> to | Carries | Protocol | Interface | Authentication | Encryption | Integrity | Replay protection |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Programme infusion | Nurse (bedside) -> Pump controller | Commands | Other (Front-panel keypad and touchscreen) | In use for the intended use | Username + password | None (cleartext) | None | Not applicable — not a replayable channel |
| Auto-programming order | Hospital gateway -> Pump controller | Commands | HTTP (cleartext) (HTTP/1.1, tcp/8080, JSON order) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| Firmware and library push | Hospital gateway -> Pump controller | Code | HTTP (cleartext) (HTTP/1.1, tcp/8080, image pulled on notification) | In use for the intended use | Shared secret or API key | None (cleartext) | None | None |
| Requested rate check | Pump controller <-> Dose limit interlock | Data | Other (In-process call) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Dose limits | Drug library (on device) -> Dose limit interlock | Data | Other (File read at start-up and on change) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Alarm conditions | Pump controller -> Alarm manager | Data | Other (In-process message queue) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Remote alarm escalation | Alarm manager -> Nurse call system | Data | HTTP (cleartext) (HTTP/1.1, tcp/8081) | In use for the intended use | Shared secret or API key | None (cleartext) | None | None |
| Drug library update | Biomed / service tech -> Drug library (on device) | Code | SMB / NFS file share (SMB 2, tcp/445) | Service / maintenance only | Shared secret or API key | None (cleartext) | None | None |
| Drug library & firmware distribution | Vendor fleet service -> Hospital gateway | Code | HTTPS / TLS (TLS 1.2, tcp/443) | In use for the intended use | Shared secret or API key | TLS (server authenticated) | Transport (TLS) only | Timestamp or sequence number |
| Device telemetry | Hospital gateway -> Vendor fleet service | Data | HTTPS / TLS (TLS 1.2, tcp/443) | In use for the intended use | Shared secret or API key | TLS (server authenticated) | Transport (TLS) only | Timestamp or sequence number |
| Store events | Vendor fleet service -> Telemetry & event store | Data | HTTPS / TLS (TLS 1.2, tcp/443) | In use for the intended use | Session token / JWT | TLS (server authenticated) | Transport (TLS) only | Timestamp or sequence number |
| Bedside annunciation | Alarm manager -> Nurse (bedside) | Data | Physical / manual transfer (Audible and visual alarm at the pump) | In use for the intended use | None / anonymous | None (cleartext) | None | Not applicable — not a replayable channel |
| Spoofed DNS, DHCP and NTP replies | External threat actor -> Hospital network services | Data | Other (DNS udp/53, DHCP udp/67, NTP udp/123) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| Name, address and time service | Hospital network services -> Hospital gateway | Data | Other (DNS udp/53, DHCP udp/67, NTP udp/123) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| Rogue device on the clinical Wi-Fi | External threat actor -> Hospital gateway | Data, Commands | Other (Any IP traffic on the clinical VLAN) | In use for the intended use | None / anonymous | None (cleartext) | None | None |
| Attacks on the fleet API | External threat actor -> Vendor fleet service | Data, Commands | HTTPS / TLS (TLS 1.2, tcp/443) | In use for the intended use | None / anonymous | TLS (server authenticated) | Transport (TLS) only | Timestamp or sequence number |

### 7.2 Multi-patient harm view

| Element | Type | Safety impact | Severity of harm | Threats | Controls in place |
| --- | --- | --- | --- | --- | --- |
| Pump controller | Process | Device control | Catastrophic — patient death | 20 | none recorded |
| Alarm manager | Process | Alarms | Critical — permanent impairment or life-threatening injury | 16 | none recorded |
| Biomed / service tech | Entity | Safety stop | Catastrophic — patient death | 2 | none recorded |
| Hospital gateway | Process | Device control; Alarms; Care delivery | Critical — permanent impairment or life-threatening injury | 29 | none recorded |
| Nurse call system | Process | Alarms; Care delivery | Critical — permanent impairment or life-threatening injury | 11 | none recorded |
| Vendor fleet service | Process | Safety stop; Device control | Catastrophic — patient death | 14 | none recorded |
| Telemetry & event store | Data store | Clinical data | Minor — temporary injury, no professional intervention | 9 | none recorded |
| External threat actor | Entity | — | not set | 2 | none recorded |
| Hospital network services | Entity | Care delivery | Serious — injury needing professional intervention | 2 | none recorded |
| Auto-programming order | Data flow | Device control | Catastrophic — patient death | 9 | none recorded |
| Firmware and library push | Data flow | Device control; Safety stop | Catastrophic — patient death | 10 | none recorded |
| Drug library & firmware distribution | Data flow | Safety stop; Device control | Catastrophic — patient death | 8 | none recorded |
| Device telemetry | Data flow | Clinical data | Minor — temporary injury, no professional intervention | 6 | none recorded |
| Store events | Data flow | — | not set | 1 | none recorded |
| Spoofed DNS, DHCP and NTP replies | Data flow | — | not set | 5 | none recorded |
| Name, address and time service | Data flow | Care delivery | Serious — injury needing professional intervention | 4 | none recorded |
| Rogue device on the clinical Wi-Fi | Data flow | — | not set | 6 | none recorded |
| Attacks on the fleet API | Data flow | — | not set | 4 | none recorded |

Scale is recorded, not scored. Multi-patient threats with a High security impact:

| Threat | Element | Security risk | Exploitability × impact | Safety hand-off |
| --- | --- | --- | --- | --- |
| T-14 [T] Therapy parameters handled by Pump controller can be altered without detection | Pump controller | CRITICAL | H × H | SEC-HAZ-010 |
| T-01 [S] Clients cannot verify they are talking to the real Pump controller | Pump controller | CRITICAL | H × H | SEC-HAZ-001 |
| T-13 [S] Therapy commands to Pump controller are not proven to come from a legitimate source | Pump controller | CRITICAL | H × H | SEC-HAZ-009 |
| T-30 [S] Alarm manager accepts unauthenticated callers | Alarm manager | CRITICAL | H × H | SEC-HAZ-028 |
| T-31 [S] Clients cannot verify they are talking to the real Alarm manager | Alarm manager | CRITICAL | H × H | SEC-HAZ-029 |
| T-43 [S] Alarms carried by Alarm manager cannot be shown to be genuine | Alarm manager | CRITICAL | H × H | SEC-HAZ-037 |
| T-55 [S] Hospital gateway accepts unauthenticated callers | Hospital gateway | CRITICAL | H × H | SEC-HAZ-045 |
| T-56 [S] Clients cannot verify they are talking to the real Hospital gateway | Hospital gateway | CRITICAL | H × H | SEC-HAZ-046 |
| T-70 [S] Therapy commands to Hospital gateway are not proven to come from a legitimate source | Hospital gateway | CRITICAL | H × H | SEC-HAZ-056 |
| T-77 [S] Alarms carried by Hospital gateway cannot be shown to be genuine | Hospital gateway | CRITICAL | H × H | SEC-HAZ-062 |
| T-90 [S] Clients cannot verify they are talking to the real Vendor fleet service | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-077 |
| T-219 [S] Unauthenticated inbound flow "Auto-programming order" | Pump controller | CRITICAL | H × H | SEC-HAZ-013 |
| T-224 [S] Unauthenticated inbound flow "Alarm conditions" | Alarm manager | CRITICAL | H × H | SEC-HAZ-038 |
| T-227 [S] Unauthenticated inbound flow "Name, address and time service" | Hospital gateway | CRITICAL | H × H | SEC-HAZ-065 |
| T-228 [S] Unauthenticated inbound flow "Rogue device on the clinical Wi-Fi" | Hospital gateway | CRITICAL | H × H | SEC-HAZ-066 |
| T-230 [S] Unauthenticated inbound flow "Attacks on the fleet API" | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-085 |
| T-02 [T] Untrusted input reaches Pump controller without strict validation | Pump controller | CRITICAL | H × H | SEC-HAZ-002 |
| T-03 [T] Integrity of the code and configuration of Pump controller | Pump controller | CRITICAL | H × H | SEC-HAZ-003 |
| T-11 [T] Updates to Pump controller are installed without cryptographic authentication | Pump controller | CRITICAL | H × H | SEC-HAZ-008 |
| T-32 [T] Untrusted input reaches Alarm manager without strict validation | Alarm manager | CRITICAL | H × H | SEC-HAZ-030 |
| T-33 [T] Integrity of the code and configuration of Alarm manager | Alarm manager | CRITICAL | H × H | SEC-HAZ-031 |
| T-39 [T] Updates to Alarm manager are installed without cryptographic authentication | Alarm manager | CRITICAL | H × H | SEC-HAZ-034 |
| T-41 [T] Alarm conditions or thresholds at Alarm manager can be tampered with | Alarm manager | CRITICAL | H × H | SEC-HAZ-035 |
| T-57 [T] Untrusted input reaches Hospital gateway without strict validation | Hospital gateway | CRITICAL | H × H | SEC-HAZ-047 |
| T-58 [T] Integrity of the code and configuration of Hospital gateway | Hospital gateway | CRITICAL | H × H | SEC-HAZ-048 |
| T-66 [T] Hospital gateway can be rolled back to a vulnerable release | Hospital gateway | CRITICAL | H × H | SEC-HAZ-053 |
| T-67 [T] Third-party software in Hospital gateway is not traced to an SBOM | Hospital gateway | CRITICAL | H × H | SEC-HAZ-054 |
| T-71 [T] Therapy parameters handled by Hospital gateway can be altered without detection | Hospital gateway | CRITICAL | H × H | SEC-HAZ-057 |
| T-75 [T] Alarm conditions or thresholds at Hospital gateway can be tampered with | Hospital gateway | CRITICAL | H × H | SEC-HAZ-060 |
| T-91 [T] Untrusted input reaches Vendor fleet service without strict validation | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-078 |
| T-92 [T] Integrity of the code and configuration of Vendor fleet service | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-079 |
| T-98 [T] Safety limits or interlock configuration at Vendor fleet service can be modified | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-082 |
| T-100 [T] Therapy parameters handled by Vendor fleet service can be altered without detection | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-084 |
| T-126 [T] Traffic on "Auto-programming order" can be altered in transit | Auto-programming order | CRITICAL | H × H | SEC-HAZ-100 |
| T-127 [T] No end-to-end integrity on "Auto-programming order" across a trust boundary | Auto-programming order | CRITICAL | H × H | SEC-HAZ-101 |
| T-132 [T] Commands on "Auto-programming order" can be captured and replayed | Auto-programming order | CRITICAL | H × H | SEC-HAZ-104 |
| T-133 [T] Therapy parameters handled by Auto-programming order can be altered without detection | Auto-programming order | CRITICAL | H × H | SEC-HAZ-105 |
| T-135 [T] Traffic on "Firmware and library push" can be altered in transit | Firmware and library push | CRITICAL | H × H | SEC-HAZ-107 |
| T-136 [T] No end-to-end integrity on "Firmware and library push" across a trust boundary | Firmware and library push | CRITICAL | H × H | SEC-HAZ-108 |
| T-140 [T] Code delivered over "Firmware and library push" is not authenticated end to end | Firmware and library push | CRITICAL | H × H | SEC-HAZ-111 |
| T-141 [T] Therapy parameters handled by Firmware and library push can be altered without detection | Firmware and library push | CRITICAL | H × H | SEC-HAZ-112 |
| T-143 [T] Safety limits or interlock configuration at Firmware and library push can be modified | Firmware and library push | CRITICAL | H × H | SEC-HAZ-114 |
| T-176 [T] No end-to-end integrity on "Drug library & firmware distribution" across a trust boundary | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-141 |
| T-179 [T] Code delivered over "Drug library & firmware distribution" is not authenticated end to end | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-144 |
| T-180 [T] Safety limits or interlock configuration at Drug library & firmware distribution can be modified | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-145 |
| T-182 [T] Therapy parameters handled by Drug library & firmware distribution can be altered without detection | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-147 |
| T-184 [T] No end-to-end integrity on "Device telemetry" across a trust boundary | Device telemetry | CRITICAL | H × H | SEC-HAZ-149 |
| T-188 [T] Clinical data at Device telemetry can be altered or substituted | Device telemetry | CRITICAL | H × H | SEC-HAZ-152 |
| T-07 [D] Pump controller has no protection against resource exhaustion | Pump controller | CRITICAL | H × H | SEC-HAZ-004 |
| T-16 [D] Loss of Pump controller removes control of therapy | Pump controller | CRITICAL | H × H | SEC-HAZ-012 |
| T-37 [D] Alarm manager has no protection against resource exhaustion | Alarm manager | CRITICAL | H × H | SEC-HAZ-032 |
| T-42 [D] Alarm delivery through Alarm manager can be blocked, delayed or flooded | Alarm manager | CRITICAL | H × H | SEC-HAZ-036 |
| T-62 [D] Hospital gateway has no protection against resource exhaustion | Hospital gateway | CRITICAL | H × H | SEC-HAZ-049 |
| T-73 [D] Loss of Hospital gateway removes control of therapy | Hospital gateway | CRITICAL | H × H | SEC-HAZ-059 |
| T-76 [D] Alarm delivery through Hospital gateway can be blocked, delayed or flooded | Hospital gateway | CRITICAL | H × H | SEC-HAZ-061 |
| T-79 [D] Loss of Hospital gateway delays or prevents care | Hospital gateway | CRITICAL | H × H | SEC-HAZ-063 |
| T-99 [D] The safety stop in Vendor fleet service may not run when it is needed | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-083 |
| T-130 [D] "Auto-programming order" can be flooded | Auto-programming order | CRITICAL | H × H | SEC-HAZ-102 |
| T-131 [D] Availability of "Auto-programming order" as a dependency | Auto-programming order | CRITICAL | H × H | SEC-HAZ-103 |
| T-134 [D] Loss of Auto-programming order removes control of therapy | Auto-programming order | CRITICAL | H × H | SEC-HAZ-106 |
| T-138 [D] "Firmware and library push" can be flooded | Firmware and library push | CRITICAL | H × H | SEC-HAZ-109 |
| T-139 [D] Availability of "Firmware and library push" as a dependency | Firmware and library push | CRITICAL | H × H | SEC-HAZ-110 |
| T-142 [D] Loss of Firmware and library push removes control of therapy | Firmware and library push | CRITICAL | H × H | SEC-HAZ-113 |
| T-144 [D] The safety stop in Firmware and library push may not run when it is needed | Firmware and library push | CRITICAL | H × H | SEC-HAZ-115 |
| T-177 [D] "Drug library & firmware distribution" can be flooded | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-142 |
| T-178 [D] Availability of "Drug library & firmware distribution" as a dependency | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-143 |
| T-181 [D] The safety stop in Drug library & firmware distribution may not run when it is needed | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-146 |
| T-183 [D] Loss of Drug library & firmware distribution removes control of therapy | Drug library & firmware distribution | CRITICAL | H × H | SEC-HAZ-148 |
| T-186 [D] "Device telemetry" can be flooded | Device telemetry | CRITICAL | H × H | SEC-HAZ-150 |
| T-187 [D] Availability of "Device telemetry" as a dependency | Device telemetry | CRITICAL | H × H | SEC-HAZ-151 |
| T-189 [D] Clinical data from Device telemetry may be unavailable when a decision has to be made | Device telemetry | CRITICAL | H × H | SEC-HAZ-153 |
| T-207 [D] Availability of "Name, address and time service" as a dependency | Name, address and time service | CRITICAL | H × H | SEC-HAZ-160 |
| T-208 [D] Loss of Name, address and time service delays or prevents care | Name, address and time service | CRITICAL | H × H | SEC-HAZ-161 |
| T-08 [E] Pump controller holds a broadly privileged service account | Pump controller | CRITICAL | H × H | SEC-HAZ-005 |
| T-09 [E] Coarse authorisation in Pump controller | Pump controller | CRITICAL | H × H | SEC-HAZ-006 |
| T-10 [E] Injection into a privileged process | Pump controller | CRITICAL | H × H | SEC-HAZ-007 |
| T-15 [E] Therapy control functions in Pump controller are reachable without a clinical authorisation decision | Pump controller | CRITICAL | H × H | SEC-HAZ-011 |
| T-38 [E] No effective authorisation model in Alarm manager | Alarm manager | CRITICAL | H × H | SEC-HAZ-033 |
| T-63 [E] No effective authorisation model in Hospital gateway | Hospital gateway | CRITICAL | H × H | SEC-HAZ-050 |
| T-64 [E] Hospital gateway holds a broadly privileged service account | Hospital gateway | CRITICAL | H × H | SEC-HAZ-051 |
| T-65 [E] Injection into a privileged process | Hospital gateway | CRITICAL | H × H | SEC-HAZ-052 |
| T-68 [E] Hospital gateway runs software that no longer receives security fixes | Hospital gateway | CRITICAL | H × H | SEC-HAZ-055 |
| T-72 [E] Therapy control functions in Hospital gateway are reachable without a clinical authorisation decision | Hospital gateway | CRITICAL | H × H | SEC-HAZ-058 |
| T-95 [E] Vendor fleet service holds a broadly privileged service account | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-080 |
| T-96 [E] Injection into a privileged process | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-081 |
| T-220 [E] Privilege crosses a trust boundary into Pump controller | Pump controller | CRITICAL | H × H | SEC-HAZ-014 |
| T-221 [E] Privilege crosses a trust boundary into Pump controller | Pump controller | CRITICAL | H × H | SEC-HAZ-015 |
| T-225 [E] Privilege crosses a trust boundary into Nurse call system | Nurse call system | CRITICAL | H × H | SEC-HAZ-076 |
| T-226 [E] Privilege crosses a trust boundary into Hospital gateway | Hospital gateway | CRITICAL | H × H | SEC-HAZ-064 |
| T-229 [E] Privilege crosses a trust boundary into Hospital gateway | Hospital gateway | CRITICAL | H × H | SEC-HAZ-067 |
| T-231 [E] Privilege crosses a trust boundary into Vendor fleet service | Vendor fleet service | CRITICAL | H × H | SEC-HAZ-086 |
| T-53 [S] Shared secret identifies Biomed / service tech | Biomed / service tech | HIGH | M × H | SEC-HAZ-044 |
| T-80 [S] Clients cannot verify they are talking to the real Nurse call system | Nurse call system | HIGH | M × H | SEC-HAZ-068 |
| T-87 [S] Alarms carried by Nurse call system cannot be shown to be genuine | Nurse call system | HIGH | M × H | SEC-HAZ-074 |
| T-81 [T] Untrusted input reaches Nurse call system without strict validation | Nurse call system | HIGH | M × H | SEC-HAZ-069 |
| T-82 [T] Integrity of the code and configuration of Nurse call system | Nurse call system | HIGH | M × H | SEC-HAZ-070 |
| T-85 [T] Alarm conditions or thresholds at Nurse call system can be tampered with | Nurse call system | HIGH | M × H | SEC-HAZ-072 |
| T-84 [D] Nurse call system has no protection against resource exhaustion | Nurse call system | HIGH | M × H | SEC-HAZ-071 |
| T-86 [D] Alarm delivery through Nurse call system can be blocked, delayed or flooded | Nurse call system | HIGH | M × H | SEC-HAZ-073 |
| T-89 [D] Loss of Nurse call system delays or prevents care | Nurse call system | HIGH | M × H | SEC-HAZ-075 |
| T-102 [T] Modification of Telemetry & event store would go unnoticed | Telemetry & event store | MEDIUM | L × H | SEC-HAZ-087 |
| T-109 [T] Clinical data at Telemetry & event store can be altered or substituted | Telemetry & event store | MEDIUM | L × H | SEC-HAZ-090 |
| T-106 [D] Loss of Telemetry & event store may be unrecoverable | Telemetry & event store | MEDIUM | L × H | SEC-HAZ-088 |
| T-107 [D] Resource exhaustion against Telemetry & event store | Telemetry & event store | MEDIUM | L × H | SEC-HAZ-089 |
| T-110 [D] Clinical data from Telemetry & event store may be unavailable when a decision has to be made | Telemetry & event store | MEDIUM | L × H | SEC-HAZ-091 |

### 7.3 Updatability and patchability view

| Code-carrying path | From -> to | Protocol | Authentication | Integrity of the code | Crosses |
| --- | --- | --- | --- | --- | --- |
| Firmware and library push | Hospital gateway -> Pump controller | HTTP (cleartext) | Shared secret or API key | None | Pump enclosure (device), Hospital network |
| Drug library update | Biomed / service tech -> Drug library (on device) | SMB / NFS file share | Shared secret or API key | None | Pump enclosure (device), Hospital network |
| Drug library & firmware distribution | Vendor fleet service -> Hospital gateway | HTTPS / TLS | Shared secret or API key | Transport (TLS) only | Hospital network, Vendor cloud |

| Software | Origin | Support status | Update mechanism | SBOM reference |
| --- | --- | --- | --- | --- |
| Pump controller | Mixed — includes third-party components | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | SBOM-IP-2200 §1 (pump firmware) |
| Dose limit interlock | Proprietary (manufacturer-developed) | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | SBOM-IP-2200 §1 (pump firmware) |
| Alarm manager | Proprietary (manufacturer-developed) | Actively maintained | Unauthenticated (unsigned image, file, USB or service tool) | SBOM-IP-2200 §1 (pump firmware) |
| Hospital gateway | Mixed — includes third-party components | No longer maintained (end of support) | Signed updates, no rollback protection | **missing** |
| Nurse call system | Commercial off-the-shelf | Actively maintained | not set | Not part of the device (hospital system) |
| Vendor fleet service | Mixed — includes third-party components | Actively maintained | Signed updates with rollback protection | SBOM-FLEET-12 |

### 7.4 Security use case views

| Use case | Elements and paths involved | Safety impact | Threats | Open |
| --- | --- | --- | --- | --- |
| Programming | Pump controller, Nurse (bedside), Hospital gateway, Hospital network services, Programme infusion, Auto-programming order, Name, address and time service | Device control; Care delivery; Alarms | 74 | 71 |
| Delivering therapy | Pump controller, Dose limit interlock, Drug library (on device), Patient, Requested rate check, Dose limits | Device control; Safety stop; Care delivery | 53 | 51 |
| Software update | Pump controller, Biomed / service tech, Hospital gateway, Vendor fleet service, Hospital network services, Firmware and library push, Drug library & firmware distribution, Name, address and time service | Device control; Safety stop; Alarms; Care delivery | 89 | 87 |
| Drug library update | Dose limit interlock, Drug library (on device), Biomed / service tech, Vendor fleet service, Firmware and library push, Drug library update, Drug library & firmware distribution | Safety stop; Device control | 62 | 61 |
| Alarming | Alarm manager, Nurse (bedside), Hospital gateway, Nurse call system, Hospital network services, Alarm conditions, Remote alarm escalation, Bedside annunciation, Name, address and time service | Alarms; Device control; Care delivery | 86 | 83 |
| Telemetry | Hospital gateway, Vendor fleet service, Telemetry & event store, Device telemetry, Store events | Device control; Alarms; Care delivery; Safety stop; Clinical data | 59 | 58 |

## 8. Cybersecurity risk assessment

Pre-mitigation risk is read from the exploitability × security impact matrix (or is the CVSS v4.0 band where one was entered). Security risk is rated on exploitability and impact, not on a probability of occurrence. The residual security risk is re-rated with the same matrix, usually by lowering exploitability; impact only drops when a control removes the path to the safety function.

Security risk and patient safety risk are kept in two separate processes, each with its own scoring and its own acceptance decision, connected by a documented hand-off (FDA premarket cybersecurity guidance, February 2026, section V.A.2; AAMI TIR57:2016/(R)2023 and ANSI/AAMI SW96:2023). Security risk is rated here on exploitability and security impact, not on probability, and the severity of harm never changes it. Patient safety is the most severe kind of security impact, so a threat that can reach a safety function is rated High impact and handed off to the ISO 14971 safety risk management file as a cause of a hazardous situation. There, because no one can estimate how likely an attack is, the exploit is assumed to occur (worst case), the severity of harm is assessed, and the acceptability of the safety risk is decided. The acceptance criteria below are for security risk only; safety acceptability for the 161 handed-off threats is decided in the safety risk management file and recorded here as the safety disposition.

**Acceptance criteria:** residual security risk up to Medium is acceptable. Security risk is scored before mitigation by the model and after mitigation by the security lead. Residual Medium or below is acceptable. High needs sign-off. Critical is not acceptable. Every threat handed off to the safety file is carried into RMF-IP-2200 by its SEC-HAZ reference, where the safety lead decides safety acceptability with the exploit assumed to occur.

| Decision | Threats |
| --- | --- |
| Open — no decision recorded | 226 |
| Mitigated by design | 2 |
| Mitigated by compensating control | 1 |
| Transferred to the user (disclosed in labeling) | 1 |
| Accepted | 1 |

**Residual risk above the acceptance threshold:** T-27, T-68.

**Mitigated, but no verification evidence referenced:** T-27.

| Threat | Element | Risk | E × I | Pre-mitigation | Safety hand-off | Decision | Control / rationale | Residual | Evidence | Safety disposition |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T-14 | Pump controller | [T] Therapy parameters handled by Pump controller can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-010) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-01 | Pump controller | [S] Clients cannot verify they are talking to the real Pump controller | H × H | CRITICAL | Yes (SEC-HAZ-001) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-13 | Pump controller | [S] Therapy commands to Pump controller are not proven to come from a legitimate source | H × H | CRITICAL | Yes (SEC-HAZ-009) | Mitigated by design | SR-021 therapy commands signed by the gateway and verified at the pump; SR-022 confirmation at the pump for any rate increase — A spoofed command is rejected at the pump, so exploitability falls from H to L; impact stays H because the pump still acts on gateway commands. What remains is a compromised gateway signing key. | MEDIUM | TC-SEC-041; PT-2026-02 §5.1 | RC-021 added for HAZ-002; residual safety risk acceptable per RMF-IP-2200 rev C |
| T-18 | Dose limit interlock | [S] Dose limit interlock accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-016) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-19 | Dose limit interlock | [S] Clients cannot verify they are talking to the real Dose limit interlock | H × H | CRITICAL | Yes (SEC-HAZ-017) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-30 | Alarm manager | [S] Alarm manager accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-028) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-31 | Alarm manager | [S] Clients cannot verify they are talking to the real Alarm manager | H × H | CRITICAL | Yes (SEC-HAZ-029) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-43 | Alarm manager | [S] Alarms carried by Alarm manager cannot be shown to be genuine | H × H | CRITICAL | Yes (SEC-HAZ-037) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-55 | Hospital gateway | [S] Hospital gateway accepts unauthenticated callers | H × H | CRITICAL | Yes (SEC-HAZ-045) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-56 | Hospital gateway | [S] Clients cannot verify they are talking to the real Hospital gateway | H × H | CRITICAL | Yes (SEC-HAZ-046) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-70 | Hospital gateway | [S] Therapy commands to Hospital gateway are not proven to come from a legitimate source | H × H | CRITICAL | Yes (SEC-HAZ-056) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-77 | Hospital gateway | [S] Alarms carried by Hospital gateway cannot be shown to be genuine | H × H | CRITICAL | Yes (SEC-HAZ-062) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-90 | Vendor fleet service | [S] Clients cannot verify they are talking to the real Vendor fleet service | H × H | CRITICAL | Yes (SEC-HAZ-077) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-219 | Pump controller | [S] Unauthenticated inbound flow "Auto-programming order" | H × H | CRITICAL | Yes (SEC-HAZ-013) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-222 | Dose limit interlock | [S] Unauthenticated inbound flow "Requested rate check" | H × H | CRITICAL | Yes (SEC-HAZ-026) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-223 | Dose limit interlock | [S] Unauthenticated inbound flow "Dose limits" | H × H | CRITICAL | Yes (SEC-HAZ-027) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-224 | Alarm manager | [S] Unauthenticated inbound flow "Alarm conditions" | H × H | CRITICAL | Yes (SEC-HAZ-038) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-227 | Hospital gateway | [S] Unauthenticated inbound flow "Name, address and time service" | H × H | CRITICAL | Yes (SEC-HAZ-065) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-228 | Hospital gateway | [S] Unauthenticated inbound flow "Rogue device on the clinical Wi-Fi" | H × H | CRITICAL | Yes (SEC-HAZ-066) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-230 | Vendor fleet service | [S] Unauthenticated inbound flow "Attacks on the fleet API" | H × H | CRITICAL | Yes (SEC-HAZ-085) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-02 | Pump controller | [T] Untrusted input reaches Pump controller without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-002) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-03 | Pump controller | [T] Integrity of the code and configuration of Pump controller | H × H | CRITICAL | Yes (SEC-HAZ-003) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-11 | Pump controller | [T] Updates to Pump controller are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-008) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-20 | Dose limit interlock | [T] Untrusted input reaches Dose limit interlock without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-018) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-21 | Dose limit interlock | [T] Integrity of the code and configuration of Dose limit interlock | H × H | CRITICAL | Yes (SEC-HAZ-019) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-26 | Dose limit interlock | [T] Updates to Dose limit interlock are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-022) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-27 | Dose limit interlock | [T] Safety limits or interlock configuration at Dose limit interlock can be modified | H × H | CRITICAL | Yes (SEC-HAZ-023) | Mitigated by design | SR-030 absolute hard limit in firmware that no drug library entry can widen — Library tampering is bounded by the firmware limit, so exploitability falls from H to M, but soft limits can still be widened until the signed drug library ships in release 2.1. | HIGH (above threshold) | **missing** | Open in RMF-IP-2200: HAZ-009 awaiting the signed drug library (release 2.1) |
| T-32 | Alarm manager | [T] Untrusted input reaches Alarm manager without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-030) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-33 | Alarm manager | [T] Integrity of the code and configuration of Alarm manager | H × H | CRITICAL | Yes (SEC-HAZ-031) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-39 | Alarm manager | [T] Updates to Alarm manager are installed without cryptographic authentication | H × H | CRITICAL | Yes (SEC-HAZ-034) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-41 | Alarm manager | [T] Alarm conditions or thresholds at Alarm manager can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-035) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-57 | Hospital gateway | [T] Untrusted input reaches Hospital gateway without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-047) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-58 | Hospital gateway | [T] Integrity of the code and configuration of Hospital gateway | H × H | CRITICAL | Yes (SEC-HAZ-048) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-66 | Hospital gateway | [T] Hospital gateway can be rolled back to a vulnerable release | H × H | CRITICAL | Yes (SEC-HAZ-053) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-67 | Hospital gateway | [T] Third-party software in Hospital gateway is not traced to an SBOM | H × H | CRITICAL | Yes (SEC-HAZ-054) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-71 | Hospital gateway | [T] Therapy parameters handled by Hospital gateway can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-057) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-75 | Hospital gateway | [T] Alarm conditions or thresholds at Hospital gateway can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-060) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-91 | Vendor fleet service | [T] Untrusted input reaches Vendor fleet service without strict validation | H × H | CRITICAL | Yes (SEC-HAZ-078) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-92 | Vendor fleet service | [T] Integrity of the code and configuration of Vendor fleet service | H × H | CRITICAL | Yes (SEC-HAZ-079) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-98 | Vendor fleet service | [T] Safety limits or interlock configuration at Vendor fleet service can be modified | H × H | CRITICAL | Yes (SEC-HAZ-082) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-100 | Vendor fleet service | [T] Therapy parameters handled by Vendor fleet service can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-084) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-126 | Auto-programming order | [T] Traffic on "Auto-programming order" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-100) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-127 | Auto-programming order | [T] No end-to-end integrity on "Auto-programming order" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-101) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-132 | Auto-programming order | [T] Commands on "Auto-programming order" can be captured and replayed | H × H | CRITICAL | Yes (SEC-HAZ-104) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-133 | Auto-programming order | [T] Therapy parameters handled by Auto-programming order can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-105) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-135 | Firmware and library push | [T] Traffic on "Firmware and library push" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-107) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-136 | Firmware and library push | [T] No end-to-end integrity on "Firmware and library push" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-108) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-140 | Firmware and library push | [T] Code delivered over "Firmware and library push" is not authenticated end to end | H × H | CRITICAL | Yes (SEC-HAZ-111) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-141 | Firmware and library push | [T] Therapy parameters handled by Firmware and library push can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-112) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-143 | Firmware and library push | [T] Safety limits or interlock configuration at Firmware and library push can be modified | H × H | CRITICAL | Yes (SEC-HAZ-114) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-160 | Remote alarm escalation | [T] Traffic on "Remote alarm escalation" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-128) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-161 | Remote alarm escalation | [T] No end-to-end integrity on "Remote alarm escalation" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-129) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-166 | Remote alarm escalation | [T] Alarm conditions or thresholds at Remote alarm escalation can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-132) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-168 | Drug library update | [T] Traffic on "Drug library update" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-134) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-169 | Drug library update | [T] No end-to-end integrity on "Drug library update" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-135) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-173 | Drug library update | [T] Code delivered over "Drug library update" is not authenticated end to end | H × H | CRITICAL | Yes (SEC-HAZ-138) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-174 | Drug library update | [T] Safety limits or interlock configuration at Drug library update can be modified | H × H | CRITICAL | Yes (SEC-HAZ-139) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-176 | Drug library & firmware distribution | [T] No end-to-end integrity on "Drug library & firmware distribution" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-141) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-179 | Drug library & firmware distribution | [T] Code delivered over "Drug library & firmware distribution" is not authenticated end to end | H × H | CRITICAL | Yes (SEC-HAZ-144) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-180 | Drug library & firmware distribution | [T] Safety limits or interlock configuration at Drug library & firmware distribution can be modified | H × H | CRITICAL | Yes (SEC-HAZ-145) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-182 | Drug library & firmware distribution | [T] Therapy parameters handled by Drug library & firmware distribution can be altered without detection | H × H | CRITICAL | Yes (SEC-HAZ-147) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-184 | Device telemetry | [T] No end-to-end integrity on "Device telemetry" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-149) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-188 | Device telemetry | [T] Clinical data at Device telemetry can be altered or substituted | H × H | CRITICAL | Yes (SEC-HAZ-152) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-191 | Bedside annunciation | [T] Traffic on "Bedside annunciation" can be altered in transit | H × H | CRITICAL | Yes (SEC-HAZ-154) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-192 | Bedside annunciation | [T] No end-to-end integrity on "Bedside annunciation" across a trust boundary | H × H | CRITICAL | Yes (SEC-HAZ-155) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-198 | Bedside annunciation | [T] Alarm conditions or thresholds at Bedside annunciation can be tampered with | H × H | CRITICAL | Yes (SEC-HAZ-158) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-07 | Pump controller | [D] Pump controller has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-004) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-16 | Pump controller | [D] Loss of Pump controller removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-012) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-24 | Dose limit interlock | [D] Dose limit interlock has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-020) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-29 | Dose limit interlock | [D] The safety stop in Dose limit interlock may not run when it is needed | H × H | CRITICAL | Yes (SEC-HAZ-025) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-37 | Alarm manager | [D] Alarm manager has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-032) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-42 | Alarm manager | [D] Alarm delivery through Alarm manager can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-036) | Mitigated by compensating control | Audible and visual annunciation at the pump does not depend on the network path — Remote escalation can still be blocked; the bedside alarm cannot. Exploitability of a missed alarm falls to L. | MEDIUM | TC-ALM-112 | RC-014 (local annunciation) verified; residual safety risk acceptable per RMF-IP-2200 rev C |
| T-62 | Hospital gateway | [D] Hospital gateway has no protection against resource exhaustion | H × H | CRITICAL | Yes (SEC-HAZ-049) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-73 | Hospital gateway | [D] Loss of Hospital gateway removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-059) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-76 | Hospital gateway | [D] Alarm delivery through Hospital gateway can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-061) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-79 | Hospital gateway | [D] Loss of Hospital gateway delays or prevents care | H × H | CRITICAL | Yes (SEC-HAZ-063) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-99 | Vendor fleet service | [D] The safety stop in Vendor fleet service may not run when it is needed | H × H | CRITICAL | Yes (SEC-HAZ-083) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-130 | Auto-programming order | [D] "Auto-programming order" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-102) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-131 | Auto-programming order | [D] Availability of "Auto-programming order" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-103) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-134 | Auto-programming order | [D] Loss of Auto-programming order removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-106) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-138 | Firmware and library push | [D] "Firmware and library push" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-109) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-139 | Firmware and library push | [D] Availability of "Firmware and library push" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-110) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-142 | Firmware and library push | [D] Loss of Firmware and library push removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-113) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-144 | Firmware and library push | [D] The safety stop in Firmware and library push may not run when it is needed | H × H | CRITICAL | Yes (SEC-HAZ-115) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-164 | Remote alarm escalation | [D] "Remote alarm escalation" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-130) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-165 | Remote alarm escalation | [D] Availability of "Remote alarm escalation" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-131) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-167 | Remote alarm escalation | [D] Alarm delivery through Remote alarm escalation can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-133) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-171 | Drug library update | [D] "Drug library update" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-136) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-172 | Drug library update | [D] Availability of "Drug library update" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-137) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-175 | Drug library update | [D] The safety stop in Drug library update may not run when it is needed | H × H | CRITICAL | Yes (SEC-HAZ-140) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-177 | Drug library & firmware distribution | [D] "Drug library & firmware distribution" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-142) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-178 | Drug library & firmware distribution | [D] Availability of "Drug library & firmware distribution" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-143) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-181 | Drug library & firmware distribution | [D] The safety stop in Drug library & firmware distribution may not run when it is needed | H × H | CRITICAL | Yes (SEC-HAZ-146) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-183 | Drug library & firmware distribution | [D] Loss of Drug library & firmware distribution removes control of therapy | H × H | CRITICAL | Yes (SEC-HAZ-148) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-186 | Device telemetry | [D] "Device telemetry" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-150) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-187 | Device telemetry | [D] Availability of "Device telemetry" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-151) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-189 | Device telemetry | [D] Clinical data from Device telemetry may be unavailable when a decision has to be made | H × H | CRITICAL | Yes (SEC-HAZ-153) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-196 | Bedside annunciation | [D] "Bedside annunciation" can be flooded | H × H | CRITICAL | Yes (SEC-HAZ-156) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-197 | Bedside annunciation | [D] Availability of "Bedside annunciation" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-157) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-199 | Bedside annunciation | [D] Alarm delivery through Bedside annunciation can be blocked, delayed or flooded | H × H | CRITICAL | Yes (SEC-HAZ-159) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-207 | Name, address and time service | [D] Availability of "Name, address and time service" as a dependency | H × H | CRITICAL | Yes (SEC-HAZ-160) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-208 | Name, address and time service | [D] Loss of Name, address and time service delays or prevents care | H × H | CRITICAL | Yes (SEC-HAZ-161) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-08 | Pump controller | [E] Pump controller holds a broadly privileged service account | H × H | CRITICAL | Yes (SEC-HAZ-005) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-09 | Pump controller | [E] Coarse authorisation in Pump controller | H × H | CRITICAL | Yes (SEC-HAZ-006) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-10 | Pump controller | [E] Injection into a privileged process | H × H | CRITICAL | Yes (SEC-HAZ-007) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-15 | Pump controller | [E] Therapy control functions in Pump controller are reachable without a clinical authorisation decision | H × H | CRITICAL | Yes (SEC-HAZ-011) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-25 | Dose limit interlock | [E] No effective authorisation model in Dose limit interlock | H × H | CRITICAL | Yes (SEC-HAZ-021) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-28 | Dose limit interlock | [E] The safety stop in Dose limit interlock can be overridden without proper authority | H × H | CRITICAL | Yes (SEC-HAZ-024) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-38 | Alarm manager | [E] No effective authorisation model in Alarm manager | H × H | CRITICAL | Yes (SEC-HAZ-033) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-63 | Hospital gateway | [E] No effective authorisation model in Hospital gateway | H × H | CRITICAL | Yes (SEC-HAZ-050) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-64 | Hospital gateway | [E] Hospital gateway holds a broadly privileged service account | H × H | CRITICAL | Yes (SEC-HAZ-051) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-65 | Hospital gateway | [E] Injection into a privileged process | H × H | CRITICAL | Yes (SEC-HAZ-052) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-68 | Hospital gateway | [E] Hospital gateway runs software that no longer receives security fixes | H × H | CRITICAL | Yes (SEC-HAZ-055) | Transferred to the user (disclosed in labeling) | The gateway OS image is past end of support. Hospitals are told to isolate it on its own VLAN (IFU §9.3) until the 3.0 image ships. | HIGH (above threshold) |  | Decided in the safety risk management file |
| T-72 | Hospital gateway | [E] Therapy control functions in Hospital gateway are reachable without a clinical authorisation decision | H × H | CRITICAL | Yes (SEC-HAZ-058) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-95 | Vendor fleet service | [E] Vendor fleet service holds a broadly privileged service account | H × H | CRITICAL | Yes (SEC-HAZ-080) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-96 | Vendor fleet service | [E] Injection into a privileged process | H × H | CRITICAL | Yes (SEC-HAZ-081) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-220 | Pump controller | [E] Privilege crosses a trust boundary into Pump controller | H × H | CRITICAL | Yes (SEC-HAZ-014) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-221 | Pump controller | [E] Privilege crosses a trust boundary into Pump controller | H × H | CRITICAL | Yes (SEC-HAZ-015) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-225 | Nurse call system | [E] Privilege crosses a trust boundary into Nurse call system | H × H | CRITICAL | Yes (SEC-HAZ-076) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-226 | Hospital gateway | [E] Privilege crosses a trust boundary into Hospital gateway | H × H | CRITICAL | Yes (SEC-HAZ-064) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-229 | Hospital gateway | [E] Privilege crosses a trust boundary into Hospital gateway | H × H | CRITICAL | Yes (SEC-HAZ-067) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-231 | Vendor fleet service | [E] Privilege crosses a trust boundary into Vendor fleet service | H × H | CRITICAL | Yes (SEC-HAZ-086) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-209 | Rogue device on the clinical Wi-Fi | [T] Traffic on "Rogue device on the clinical Wi-Fi" can be altered in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-210 | Rogue device on the clinical Wi-Fi | [T] No end-to-end integrity on "Rogue device on the clinical Wi-Fi" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-214 | Rogue device on the clinical Wi-Fi | [T] Commands on "Rogue device on the clinical Wi-Fi" can be captured and replayed | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-215 | Attacks on the fleet API | [T] No end-to-end integrity on "Attacks on the fleet API" across a trust boundary | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-05 | Pump controller | [I] Weak authorisation over sensitive data in Pump controller | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-06 | Pump controller | [I] Leakage through errors, responses and telemetry from Pump controller | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-12 | Pump controller | [I] A secret held by Pump controller is the same on every device | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-35 | Alarm manager | [I] Weak authorisation over sensitive data in Alarm manager | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-36 | Alarm manager | [I] Leakage through errors, responses and telemetry from Alarm manager | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-40 | Alarm manager | [I] A secret held by Alarm manager is the same on every device | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-60 | Hospital gateway | [I] Weak authorisation over sensitive data in Hospital gateway | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-61 | Hospital gateway | [I] Leakage through errors, responses and telemetry from Hospital gateway | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-69 | Hospital gateway | [I] Keys held by Hospital gateway can be read out of storage | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-93 | Vendor fleet service | [I] Leakage through errors, responses and telemetry from Vendor fleet service | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-94 | Vendor fleet service | [I] Regulated data may be copied into logs by Vendor fleet service | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-97 | Vendor fleet service | [I] Keys held by Vendor fleet service can be read out of storage | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-128 | Auto-programming order | [I] Data on "Auto-programming order" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-129 | Auto-programming order | [I] Sensitive data leaves a trust boundary on "Auto-programming order" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-162 | Remote alarm escalation | [I] Data on "Remote alarm escalation" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-163 | Remote alarm escalation | [I] Sensitive data leaves a trust boundary on "Remote alarm escalation" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-185 | Device telemetry | [I] Sensitive data leaves a trust boundary on "Device telemetry" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-193 | Bedside annunciation | [I] Data on "Bedside annunciation" is exposed in transit | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-194 | Bedside annunciation | [I] Sensitive data leaves a trust boundary on "Bedside annunciation" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-195 | Bedside annunciation | [I] Sensitive data moved by file share or physical transfer | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-216 | Attacks on the fleet API | [I] Sensitive data leaves a trust boundary on "Attacks on the fleet API" | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-203 | Spoofed DNS, DHCP and NTP replies | [D] "Spoofed DNS, DHCP and NTP replies" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-204 | Spoofed DNS, DHCP and NTP replies | [D] Availability of "Spoofed DNS, DHCP and NTP replies" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-212 | Rogue device on the clinical Wi-Fi | [D] "Rogue device on the clinical Wi-Fi" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-213 | Rogue device on the clinical Wi-Fi | [D] Availability of "Rogue device on the clinical Wi-Fi" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-217 | Attacks on the fleet API | [D] "Attacks on the fleet API" can be flooded | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-218 | Attacks on the fleet API | [D] Availability of "Attacks on the fleet API" as a dependency | H × M | HIGH | No | Open |  | as pre-mitigation |  | n/a |
| T-51 | Nurse (bedside) | [S] Single-factor credentials for a high-value identity | M × H | HIGH | Yes (SEC-HAZ-043) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-53 | Biomed / service tech | [S] Shared secret identifies Biomed / service tech | M × H | HIGH | Yes (SEC-HAZ-044) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-80 | Nurse call system | [S] Clients cannot verify they are talking to the real Nurse call system | M × H | HIGH | Yes (SEC-HAZ-068) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-87 | Nurse call system | [S] Alarms carried by Nurse call system cannot be shown to be genuine | M × H | HIGH | Yes (SEC-HAZ-074) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-45 | Drug library (on device) | [T] Modification of Drug library (on device) would go unnoticed | M × H | HIGH | Yes (SEC-HAZ-039) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-46 | Drug library (on device) | [T] Unrestricted write access to Drug library (on device) | M × H | HIGH | Yes (SEC-HAZ-040) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-50 | Drug library (on device) | [T] Safety limits or interlock configuration at Drug library (on device) can be modified | M × H | HIGH | Yes (SEC-HAZ-042) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-81 | Nurse call system | [T] Untrusted input reaches Nurse call system without strict validation | M × H | HIGH | Yes (SEC-HAZ-069) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-82 | Nurse call system | [T] Integrity of the code and configuration of Nurse call system | M × H | HIGH | Yes (SEC-HAZ-070) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-85 | Nurse call system | [T] Alarm conditions or thresholds at Nurse call system can be tampered with | M × H | HIGH | Yes (SEC-HAZ-072) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-118 | Programme infusion | [T] Traffic on "Programme infusion" can be altered in transit | M × H | HIGH | Yes (SEC-HAZ-094) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-119 | Programme infusion | [T] No end-to-end integrity on "Programme infusion" across a trust boundary | M × H | HIGH | Yes (SEC-HAZ-095) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-124 | Programme infusion | [T] Therapy parameters handled by Programme infusion can be altered without detection | M × H | HIGH | Yes (SEC-HAZ-098) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-49 | Drug library (on device) | [D] Resource exhaustion against Drug library (on device) | M × H | HIGH | Yes (SEC-HAZ-041) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-84 | Nurse call system | [D] Nurse call system has no protection against resource exhaustion | M × H | HIGH | Yes (SEC-HAZ-071) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-86 | Nurse call system | [D] Alarm delivery through Nurse call system can be blocked, delayed or flooded | M × H | HIGH | Yes (SEC-HAZ-073) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-89 | Nurse call system | [D] Loss of Nurse call system delays or prevents care | M × H | HIGH | Yes (SEC-HAZ-075) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-122 | Programme infusion | [D] "Programme infusion" can be flooded | M × H | HIGH | Yes (SEC-HAZ-096) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-123 | Programme infusion | [D] Availability of "Programme infusion" as a dependency | M × H | HIGH | Yes (SEC-HAZ-097) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-125 | Programme infusion | [D] Loss of Programme infusion removes control of therapy | M × H | HIGH | Yes (SEC-HAZ-099) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-114 | External threat actor | [S] No proof of identity for External threat actor | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-116 | Hospital network services | [S] No proof of identity for Hospital network services | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-200 | Spoofed DNS, DHCP and NTP replies | [T] Traffic on "Spoofed DNS, DHCP and NTP replies" can be altered in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-201 | Spoofed DNS, DHCP and NTP replies | [T] No end-to-end integrity on "Spoofed DNS, DHCP and NTP replies" across a trust boundary | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-205 | Name, address and time service | [T] Traffic on "Name, address and time service" can be altered in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-04 | Pump controller | [R] Pump controller keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-17 | Pump controller | [R] Therapy changes at Pump controller cannot be reconstructed afterwards | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-22 | Dose limit interlock | [R] Dose limit interlock keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-34 | Alarm manager | [R] Alarm manager keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-44 | Alarm manager | [R] Alarm history at Alarm manager is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-59 | Hospital gateway | [R] Hospital gateway keeps no security audit trail | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-74 | Hospital gateway | [R] Therapy changes at Hospital gateway cannot be reconstructed afterwards | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-78 | Hospital gateway | [R] Alarm history at Hospital gateway is not reliable evidence | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-101 | Vendor fleet service | [R] Therapy changes at Vendor fleet service cannot be reconstructed afterwards | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-115 | External threat actor | [R] Actions by External threat actor are not attributable | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-117 | Hospital network services | [R] Actions by Hospital network services are not attributable | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-23 | Dose limit interlock | [I] Leakage through errors, responses and telemetry from Dose limit interlock | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-137 | Firmware and library push | [I] Data on "Firmware and library push" is exposed in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-170 | Drug library update | [I] Data on "Drug library update" is exposed in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-202 | Spoofed DNS, DHCP and NTP replies | [I] Data on "Spoofed DNS, DHCP and NTP replies" is exposed in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-206 | Name, address and time service | [I] Data on "Name, address and time service" is exposed in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-211 | Rogue device on the clinical Wi-Fi | [I] Data on "Rogue device on the clinical Wi-Fi" is exposed in transit | H × L | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-83 | Nurse call system | [I] Leakage through errors, responses and telemetry from Nurse call system | M × M | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-120 | Programme infusion | [I] Data on "Programme infusion" is exposed in transit | M × M | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-121 | Programme infusion | [I] Sensitive data leaves a trust boundary on "Programme infusion" | M × M | MEDIUM | No | Open |  | as pre-mitigation |  | n/a |
| T-102 | Telemetry & event store | [T] Modification of Telemetry & event store would go unnoticed | L × H | MEDIUM | Yes (SEC-HAZ-087) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-109 | Telemetry & event store | [T] Clinical data at Telemetry & event store can be altered or substituted | L × H | MEDIUM | Yes (SEC-HAZ-090) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-113 | Patient | [T] Integrity of the asset Patient | L × H | MEDIUM | Yes (SEC-HAZ-093) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-145 | Requested rate check | [T] Traffic on "Requested rate check" can be altered in transit | L × H | MEDIUM | Yes (SEC-HAZ-116) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-148 | Requested rate check | [T] Safety limits or interlock configuration at Requested rate check can be modified | L × H | MEDIUM | Yes (SEC-HAZ-118) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-150 | Dose limits | [T] Traffic on "Dose limits" can be altered in transit | L × H | MEDIUM | Yes (SEC-HAZ-120) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-153 | Dose limits | [T] Safety limits or interlock configuration at Dose limits can be modified | L × H | MEDIUM | Yes (SEC-HAZ-122) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-155 | Alarm conditions | [T] Traffic on "Alarm conditions" can be altered in transit | L × H | MEDIUM | Yes (SEC-HAZ-124) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-158 | Alarm conditions | [T] Alarm conditions or thresholds at Alarm conditions can be tampered with | L × H | MEDIUM | Yes (SEC-HAZ-126) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-106 | Telemetry & event store | [D] Loss of Telemetry & event store may be unrecoverable | L × H | MEDIUM | Yes (SEC-HAZ-088) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-107 | Telemetry & event store | [D] Resource exhaustion against Telemetry & event store | L × H | MEDIUM | Yes (SEC-HAZ-089) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-110 | Telemetry & event store | [D] Clinical data from Telemetry & event store may be unavailable when a decision has to be made | L × H | MEDIUM | Yes (SEC-HAZ-091) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-112 | Patient | [D] Availability of the asset Patient | L × H | MEDIUM | Yes (SEC-HAZ-092) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-147 | Requested rate check | [D] Availability of "Requested rate check" as a dependency | L × H | MEDIUM | Yes (SEC-HAZ-117) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-149 | Requested rate check | [D] The safety stop in Requested rate check may not run when it is needed | L × H | MEDIUM | Yes (SEC-HAZ-119) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-152 | Dose limits | [D] Availability of "Dose limits" as a dependency | L × H | MEDIUM | Yes (SEC-HAZ-121) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-154 | Dose limits | [D] The safety stop in Dose limits may not run when it is needed | L × H | MEDIUM | Yes (SEC-HAZ-123) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-157 | Alarm conditions | [D] Availability of "Alarm conditions" as a dependency | L × H | MEDIUM | Yes (SEC-HAZ-125) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-159 | Alarm conditions | [D] Alarm delivery through Alarm conditions can be blocked, delayed or flooded | L × H | MEDIUM | Yes (SEC-HAZ-127) | Open |  | as pre-mitigation |  | Decided in the safety risk management file |
| T-47 | Drug library (on device) | [R] No access log for Drug library (on device) | M × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-52 | Nurse (bedside) | [R] Actions by Nurse (bedside) are not attributable | M × L | LOW | No | Accepted | Programming at the bedside is attributed through the ward's medication administration record rather than by the pump. | LOW |  | n/a |
| T-54 | Biomed / service tech | [R] Actions by Biomed / service tech are not attributable | M × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-88 | Nurse call system | [R] Alarm history at Nurse call system is not reliable evidence | M × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-48 | Drug library (on device) | [I] Weak access control on Drug library (on device) | M × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-105 | Telemetry & event store | [I] Backups of Telemetry & event store are a second copy of the sensitive data | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-108 | Telemetry & event store | [I] Sensitive data in Telemetry & event store outlives the device's time in service | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-111 | Patient | [I] Confidentiality of the asset Patient | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-156 | Alarm conditions | [I] Data on "Alarm conditions" is exposed in transit | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-190 | Store events | [D] Availability of "Store events" as a dependency | L × M | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-103 | Telemetry & event store | [R] No access log for Telemetry & event store | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-104 | Telemetry & event store | [R] Regulated records in Telemetry & event store without a full audit trail | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-146 | Requested rate check | [I] Data on "Requested rate check" is exposed in transit | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |
| T-151 | Dose limits | [I] Data on "Dose limits" is exposed in transit | L × L | LOW | No | Open |  | as pre-mitigation |  | n/a |

## 9. FDA premarket alignment

How this threat model lines up with FDA's "Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions" (February 2026). A reading aid for assembling a submission, not a finding of compliance.

### 9.1 Security objectives (section IV.B)

| Objective | Threats | Open |
| --- | --- | --- |
| Authenticity, which includes integrity | 105 | 102 |
| Authorization | 23 | 23 |
| Availability | 60 | 59 |
| Confidentiality | 34 | 34 |
| Secure and timely updatability and patchability | 9 | 8 |

### 9.2 Security control categories (section V.B.1, Appendix 1)

| Control category | Guidance | Threats | Open |
| --- | --- | --- | --- |
| Authentication | Appendix 1.A | 39 | 38 |
| Authorization | Appendix 1.B | 20 | 20 |
| Cryptography | Appendix 1.C | 28 | 28 |
| Code, data and execution integrity | Appendix 1.D | 41 | 40 |
| Confidentiality | Appendix 1.E | 17 | 17 |
| Event detection and logging | Appendix 1.F | 17 | 16 |
| Resiliency and recovery | Appendix 1.G | 60 | 59 |
| Firmware and software updates | Appendix 1.H | 9 | 8 |

### 9.3 Lifecycle coverage (section V.A.1)

| Stage | Threats | Considerations recorded |
| --- | --- | --- |
| Supply chain | 8 | Pump firmware builds on a commercial RTOS and an open-source TLS library. The hospital gateway ships on a commercial OS image. One SBOM per release (SBOM-IP-2200). |
| Manufacturing | 4 | Every pump leaves the factory with the same service password and the same gateway key. |
| Deployment | 8 | Commissioned by hospital biomed onto the clinical Wi-Fi. Nothing forces the service password to change. |
| Interoperation | 30 | EHR auto-programming through the hospital gateway, and nurse call integration. Both are other manufacturers' systems. |
| Maintenance and update | 8 | Firmware and drug libraries come from the vendor fleet service through the hospital gateway, or are installed locally by a service technician from a file share. |
| Decommission | 1 | none recorded |

### 9.4 What this model states

| Expected of the threat model | Guidance | Status | Detail |
| --- | --- | --- | --- |
| Intended use | IV.B | Stated | Stated. |
| Environment of use | IV.B | Stated | Stated. |
| Assumptions about the system and its environment | V.A.1 | Stated | Stated. |
| Network assumed hostile | V.A.1 | Stated | Analysed on the assumption that an adversary can alter, drop and replay traffic. |
| Rationale for the threat modeling methodology | V.A.1 | Stated | Stated. |
| Trust boundaries and security context | V.B | Stated | 3 drawn. |
| Lifecycle risks beyond the design | V.A.1 | Stated | 6 of 6 lifecycle stages have a recorded consideration or a threat raised. |
| Risk acceptance criteria | V.A.2 | Stated | Residual risk up to "Medium" is acceptable. |
| Pre- and post-mitigation risk for every threat | V.A.2 | Partial | 5 of 231 threats have a recorded decision and residual risk; 226 are open. |
| Controls traced to test evidence | V.C | Partial | 1 mitigated threat has no verification evidence referenced. |
| Security risks traced into the safety risk assessment | V.A.2 | Missing | 5 breaks in the safety trace (section 5.2). |
| Multi-patient harm view | V.B.2(b) | Stated | 18 elements can affect multiple devices or patients at once. |
| Updatability and patchability view | V.B.2(c) | Stated | 3 code-carrying paths modelled. |
| Security use case views | V.B.2(d) | Stated | 6 use cases defined. |
| Software traced to the SBOM | V.A.4, Appendix 2 | Partial | 5 of 6 processes reference an SBOM entry. |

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
