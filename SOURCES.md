# Sources

Where the tool's method, wording and section references come from. FDA section numbers were
checked against the February 3, 2026 text of the premarket guidance. Standards from ISO, IEC
and AAMI are sold, not free: the links go to the publisher's page, and the tool paraphrases
them rather than quoting.

## Regulation and guidance

### FDA — Cybersecurity in Medical Devices: Quality Management System Considerations and Content of Premarket Submissions (February 3, 2026)

[FDA guidance page](https://www.fda.gov/regulatory-information/search-fda-guidance-documents/cybersecurity-medical-devices-quality-management-system-considerations-and-content-premarket).
This edition replaces the one issued on June 27, 2025, and keeps its section numbering. The sections
the tool cites:

| Section | What it says (verbatim where quoted) | Where the tool uses it |
| --- | --- | --- |
| IV.B Designing for Security | Security objectives; risks "identified and controlled for the worst-case environments of use (e.g., least secure expected network configuration(s))" (footnote 20) | *Environment of use* field; report 9.1 |
| V.A Security Risk Management | The process should "expose how threats, through vulnerabilities, can manifest patient harm"; "AAMI TIR57 and ANSI/AAMI SW96 detail how the security and safety risk management processes should interface"; a safety risk assessment and "a separate, accompanying security risk assessment" | Security risk and safety risk kept apart and joined by the hand-off; attack chains that end at a safety function |
| V.A.1 Threat Modeling | Threat modeling should be "inclusive of all medical device system elements"; assume "an adversary controls the network with the ability to alter, drop, and replay packets"; capture supply chain, manufacturing, deployment, interoperation, maintenance/update and decommission risks; give the "Rationale for the methodology(ies) selected" | STRIDE per element over every element; hostile network assumption; lifecycle fields; methodology rationale field |
| V.A.2 Cybersecurity Risk Assessment | "security risk assessment processes focus on exploitability"; "safety and security risk management are distinct but connected processes"; a premarket assessment "could either assume a worst-case assessment"; provide "the method for transferring security risks into the safety risk assessment process" | Exploitability × impact rating; the safety hand-off, with the exploit assumed to occur |
| V.A.3 Interoperability Considerations | Assess risks from interfaces such as Bluetooth Low Energy, with controls beneath the protocol | Radio-link rules |
| V.A.4 Third-Party Software Components | Software components, support status, SBOM | *Software origin*, *SBOM reference*, *Component support status* |
| V.B.1 Implementation of Security Controls; Appendix 1 | The security control categories: A Authentication, B Authorization, C Cryptography, D Code, Data, and Execution Integrity, E Confidentiality, F Event Detection and Logging, G Resiliency and Recovery, H Firmware and Software Updates | Report 9.2; control category per threat |
| V.B.2 Security Architecture Views | Global System, Multi-Patient Harm, Updatability/Patchability and Security Use Case views | Report section 7 |
| V.C Cybersecurity Testing | Testing should cover, among others, "Attack surface analysis" and "Vulnerability chaining" | Entry points (attack surface) and attack chains (section 4 of the report) |
| VI.A Labeling Recommendations | Information on securely decommissioning devices, end of support | Decommissioning and end-of-support rules |
| Footnotes 29 and 32 | Describe AAMI TIR57 (links between the security and safety risk processes) and ANSI/AAMI SW96 (security risk requirements across the lifecycle, using the ISO 14971 framework), and point to them for the content of security risk management plans and reports | See below |
| Footnote 34 | Names the MDIC/MITRE Playbook as an educational resource on threat modeling | See below |

### FDA — Postmarket Management of Cybersecurity in Medical Devices (2016)

[PDF on fda.gov](https://www.fda.gov/media/95862/download). The premarket guidance (V.A.2) points
here for how to assess exploitability. It is the background to the exploitability axis.

### MDCG 2019-16 — Guidance on Cybersecurity for medical devices (EU)

[European Commission](https://ec.europa.eu/docsroom/documents/41863). The EU counterpart, which
also asks for security risk management that feeds the safety risk process.

## Standards

| Standard | What the tool takes from it | Link |
| --- | --- | --- |
| ISO 14971:2019, Application of risk management to medical devices | Hazard, hazardous situation, harm and severity of harm. Clause 5.4 asks for the reasonably foreseeable sequences or combinations of events that lead to a hazardous situation, which is the idea behind an attack chain. Safety acceptability is decided in the risk management file, not in the threat model | [iso.org](https://www.iso.org/standard/72704.html) |
| ISO/TR 24971:2020, Guidance on the application of ISO 14971 | How security-related hazards are brought into ISO 14971 risk management | [iso.org](https://www.iso.org/standard/74437.html) |
| AAMI TIR57:2016/(R)2023, Principles for medical device security — Risk management | A security risk process kept separate from, and connected to, the ISO 14971 process; security risks that can cause harm are passed to safety risk management | [ANSI webstore](https://webstore.ansi.org/standards/aami/AAMITIR572016R2023) |
| ANSI/AAMI SW96:2023, Medical device security — Security risk management for device manufacturers | The normative version of the TIR57 process, recognised by FDA | [ANSI webstore](https://webstore.ansi.org/standards/aami/ansiaamisw962023) · [DOI cited by FDA](https://doi.org/10.2345/9781570208621.ch1) · [ANSI overview](https://blog.ansi.org/ansi/ansi-aami-sw96-2023-medical-device-security/) |
| IEC 81001-5-1:2021, Health software — Security activities in the product life cycle | Secure development lifecycle for health software, the EU's harmonised counterpart to an SPDF | [iso.org](https://www.iso.org/standard/76097.html) |
| IEC 62304, Medical device software — Software life cycle processes | Software safety classes A, B and C on each element | [IEC preview](https://webstore.iec.ch/preview/info_iec62304%7bed1.0%7den_d.pdf) |

## Methods

| Source | What the tool takes from it | Link |
| --- | --- | --- |
| MDIC and MITRE, Playbook for Threat Modeling Medical Devices (2021) | Threat modeling process and worked medical device examples. Named by FDA (footnote 34) | [PDF](https://www.mitre.org/sites/default/files/2021-11/Playbook-for-Threat-Modeling-Medical-Devices.pdf) · [MDIC](https://mdic.org/resource/playbook-for-threat-modeling-medical-devices/) |
| STRIDE and STRIDE per element (Microsoft SDL; Adam Shostack, *Threat Modeling: Designing for Security*, Wiley 2014) | The six categories and the element types each one applies to | [STRIDE per element](https://learn.microsoft.com/en-us/archive/blogs/larryosterman/threat-modeling-again-stride-per-element) |
| DFD3 (Adam Shostack) | The diagram notation: five symbols, a dashed line only for a trust boundary, every element labelled | [GitHub](https://github.com/adamshostack/DFD3) |
| CVSS v4.0 (FIRST) | The optional per-threat score. CVSS rates one vulnerability at a time; Subsequent System impact (SC/SI/SA) records effects beyond the vulnerable system, such as on the patient | [Specification](https://www.first.org/cvss/v4.0/specification-document) · [NVD calculator](https://nvd.nist.gov/vuln-metrics/cvss/v4-calculator) |
| CISA Known Exploited Vulnerabilities Catalog | FDA (V.A.2) says vulnerabilities listed here should be designed out of the device | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |

## How the threat scenarios follow from these

The engine sweeps every element with STRIDE, as V.A.1 asks ("inclusive of all medical device
system elements"). Read threat by threat, that sweep gives over a hundred lines for a small
system. The report groups those threats into **threat scenarios**:

- **At the entry points.** One scenario per STRIDE category for each flow that crosses a trust
  boundary or starts at an untrusted actor. This is FDA's attack (threat) surface (V.C, and
  footnote 58 in section VII, which says "threat surface" means the same as "attack surface").
- **Along attack chains.** For each part that no entry point reaches directly, the attacker
  first gets a foothold at an entry point and then moves along the data flows. This is the
  "vulnerability chaining" FDA lists under testing (V.C), and the sequence of events that
  ISO 14971 (clause 5.4) asks the safety analysis to consider. A chain is rated one exploitability
  level below its foothold, because it needs that foothold first.

No threat is dropped. Every threat stays in the register (report section 4.4), and anything that
no entry point or chain reaches is listed in section 4.3, so the coverage argument still holds.
