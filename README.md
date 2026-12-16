# STRIDE Threat Modeling Tool

> **For learning purposes only. This tool has not been validated for industry or regulatory
> use.** It has not been through software validation of any kind (for example under
> 21 CFR Part 820 / ISO 13485 as a quality-system tool), its output has not been verified
> against any regulatory requirement, and its threat suggestions, risk and CVSS ratings and
> FDA-guidance mappings can be incomplete or wrong. Do not use it to prepare a regulatory
> submission, to make patient-safety or product-security decisions, or as evidence of
> compliance. The example devices, manufacturers and risk assessments in this repository are
> fictional.

A browser-based tool for **teaching medical device cybersecurity**. Students draw a data
flow diagram using the standard legend, annotate each element with security categories
**and what it can do to the patient**, export the diagram as an image, and generate a
STRIDE report that explains which threats apply, why, what harm they could cause, and how
each one traces back to the safety risk management file.

The report is laid out against FDA's premarket cybersecurity guidance (*Cybersecurity in
Medical Devices: Quality Management System Considerations and Content of Premarket
Submissions*, February 2026): stated assumptions, the four security architecture views,
pre- and post-mitigation risk, and every threat filed under FDA's security objectives and
control categories. See [Aligning with FDA premarket guidance](#aligning-with-fda-premarket-guidance).
Every guidance document, standard and method the tool draws on is listed, with links and
the sections it cites, in [SOURCES.md](SOURCES.md).

It works just as well for ordinary IT threat modeling — the patient safety layer only
appears once you mark something as safety-relevant.

![The tool with the connected infusion pump example open: palette, DFD3 diagram with trust zones and attack entry points, and the threat model details panel](docs/screenshot.png)

No build step, no server, no dependencies — open `index.html` in a browser.

```
git clone <this repo>
cd threat-modeling-tool
open index.html          # macOS;  on Linux: xdg-open index.html
```

Or serve it (handy for a classroom on one machine):

```
npx http-server -p 8080 .
```

The **Examples…** picker in the toolbar loads a finished threat model to read, pull apart
and compare your own work against. There are two:

| Example | What it is |
| --- | --- |
| **Connected infusion pump** | A large-volume infusion pump with hospital connectivity and a vendor cloud, built the way a current pump typically is: mutual TLS, signed firmware, secure boot and per-device keys. It keeps the gaps such products still commonly ship with (an unsigned drug library, unsigned auto-programming orders, a legacy HTTP nurse call link and a gateway OS past end of support), so its report has something to say in every STRIDE category and in all three patient-safety classes: device control, alarms and a dose-limit safety stop. Loaded when the tool first opens. |
| **CGM lab — GlucoSense CGM-3000** | The deliberately vulnerable [CGM-LAB-INT](https://github.com/aaron-securemed-services/CGM-LAB-INT) target, threat modelled the way students are asked to model it: BLE sensor, MQTT telemetry, HL7 interface, web and bedside-kiosk console, the host privilege model, and the Raspberry Pi's own USB ports, Bluetooth radio and touchscreen. |

Loading an example replaces what is on the canvas, so save first if you want to keep it.

---

## Make it your own

This is a free, public tool from [SecureMed Services](https://www.securemed.services),
released under the [MIT License](LICENSE). You are welcome to fork it and build your own
version, more specific to what you want to achieve: your own device examples, rules or
scoring, a report layout that fits your course or team, or your own branding.

1. Click **Fork** at the top of this page to copy the repository into your own GitHub
   account, or download it as a zip.
2. Make your changes in your copy. [Project layout](#project-layout) shows where everything lives, and
   [Adding or changing rules](#adding-or-changing-rules) and
   [Adding a worked example](#adding-a-worked-example) walk through the most common changes.
3. Keep the `LICENSE` file and its copyright notice in your version.

A version you change is your own: the learning-purposes-only warning above applies to it
as well, and SecureMed Services has not reviewed it.

## The legend

The notation is [DFD3](https://github.com/adamshostack/DFD3): five symbols, every line solid
except a trust boundary, every element labelled, and nothing that depends on colour alone.

| Element | Symbol | Represents |
| --- | --- | --- |
| **External entity** | Sharp-cornered rectangle | Anything outside your control: people, and systems run by someone else |
| **Process** | Rounded rectangle | Running code under your control: compiled programs, scripts, shell commands, SQL, stored procedures |
| **Data store** | Drum | Files, databases, shared memory, cloud storage, cookies |
| **Data flow** | Solid arrow, labelled `DF-n name` / `protocol · what it carries` | Every way processes talk to data stores, entities or each other |
| **Trust boundary** | Closed dashed box, labelled `TB-n · name · trust zone` | A boundary of trust between different elements of the diagram |

On top of DFD3, the tool adds the things a reviewer looks for:

| Marker | Looks like | Means |
| --- | --- | --- |
| **Asset** | Triangle | Something we are protecting, informational or physical |
| **Threat actor** | Red rectangle tagged `THREAT ACTOR` | Where an attack starts |
| **External attack surface** | Orange flow with a square `E-n EXT` badge | An entry point from outside the system |
| **Internal attack surface** | Purple flow with a round `E-n INT` badge | An entry point between parts of the system |
| **Security-relevant asset** | `UPDATE`, `INTEGRITY` or `SAFETY COMMS` chip | Why this element deserves a reviewer's eye |
| **Patient safety impact** | Red badge with a letter per function | This element can reach the patient |

An asset can be drawn as its own triangle element, or **any** element can be flagged as an
asset in the properties panel, which adds the ▲ marker next to it.

## Using it

### 1. Draw

Pick a shape from the left palette, then click the canvas. Drag to move, drag a corner
handle to resize, drag empty canvas to pan, scroll to zoom. Dragging a trust boundary
moves everything inside it.

To connect two elements: press the **Data flow** tool (or `F`), click the source, then
click the destination. A flow whose endpoints sit in different trust boundaries is analysed
more strictly — boundary crossings are computed from the geometry, so moving a box changes
the analysis.

Every flow gets **its own connection point** on the border of each element it touches.
Flows are assigned to the side of the shape facing the other end and then spread evenly
along it, ordered so lines don't cross needlessly — several flows into the same element
stay legible instead of piling up on one spot.

**Right-click** an element for its menu: edit properties, draw a data flow from here,
mark as an asset, duplicate, reverse or make a flow bidirectional, and delete. Right-click
empty canvas to add an element at that point or fit the view. Deleting is also available
from the **Delete selected** button under the palette, from the properties panel, and with
the `Del` key.

Keyboard: `V` select · `E` entity · `P` process · `D` data store · `F` flow ·
`B` boundary · `A` asset · `T` threat actor · `Del` delete · `Esc` cancel · `Ctrl+Z` / `Ctrl+Y` undo/redo ·
`Ctrl+S` save · arrows nudge, `Shift`+arrows nudge by grid.

### 1a. Make the attack surface obvious

A diagram a reviewer can use says where an attacker starts, where they get in, and what
they are after. Most of that is worked out for you from what you draw.

- **Label the trust boundaries.** Each is numbered `TB-n`. Set its **trust zone** and the
  label reads, for example, `TB-2 · Hospital network · UNTRUSTED ZONE`. The zones are
  *untrusted* (customer or public network), *external* (manufacturer-managed
  infrastructure) and *trusted* (device internal components).
- **Show where the attacker starts.** If the network is assumed hostile, draw the hostility.
  Place a **Threat actor** (`T`) outside the customer network and connect it to what it can
  reach: DNS, DHCP, NTP, a report server. The report notes when a hostile network is assumed
  but no threat actor is drawn.
- **Entry points are found for you** and numbered `E-n`. A flow is on the **external attack
  surface** when it starts at a threat actor, at an untrusted actor, or in an untrusted or
  external zone. It is on the **internal attack surface** when it crosses a boundary between
  parts of the system, or is a service, debug or dormant interface. A flow that only leaves
  the trusted zone is not an entry point. The two surfaces differ in colour, in badge shape
  and in the `EXT` / `INT` text, so the diagram still reads in black and white.
- **Threats are tied to data flows.** Each entry point carries the IDs of its two worst
  threats and a count of the rest, so the picture is not buried in IDs. Section 2.4 of the
  report lists every entry point with what it crosses, and each threat states its path:
  *Crosses TB-1 via E3 (DF-2, external attack surface)*. Turn the IDs off with **Threat IDs
  on entry points**.
- **No generic data flows.** Every flow is numbered `DF-n` and labelled with its protocol
  and what it carries. A flow with no name, no protocol, or nothing said about what it
  carries is outlined in red as a *generic flow* and listed in the report.
- **Security-relevant assets are highlighted** with a chip saying why: `UPDATE`
  (updateability), `INTEGRITY`, or `SAFETY COMMS` (safety-critical communication). Flows
  that carry code, and flows with a control, alarm or safety-stop function, get theirs
  automatically. Tick the rest under *Security-relevant asset*. Section 2.5 of the report
  lists them together with everything marked as an asset (▲): why each matters, its worst
  threats, and how many are still open. The chip changes no rating; marking an element as
  an asset does.

### 2. Annotate

Select an element and fill in the properties panel:

- **Title** and **description** — shown inside the shape and quoted in the report.
- **Security categories** — the classification and control questions that drive the report.
- **Controls already in place** — free text, printed next to each finding.

The categories differ per element type. Every one of them starts at *not set*, and an
unanswered category is reported as a **coverage gap** rather than assumed to be safe.
That distinction is the point worth making in class: a threat model is only as honest as
its inputs.

| Group | Category | Asked of |
| --- | --- | --- |
| Data | Data classification, Availability need | all elements |
| Patient safety | Safety-relevant functions, Severity of harm, Software safety class, Safety file reference, Hazardous situation | all elements |
| Classification | Entity kind, Trust level | entities |
| Classification | Exposure, Runtime privilege | processes |
| Classification | Store kind | data stores |
| Classification | Protocol, Protocol detail, Carries (data / code / commands), Interface state | data flows |
| Classification | Asset kind, Owner | assets and elements |
| Classification | Boundary kind, Trust zone | trust boundaries |
| Controls | Authentication, Authorisation, Logging / audit | most elements |
| Controls | Input validation, Availability controls | processes |
| Controls | Encryption at rest, Integrity controls, Backup / recovery | data stores |
| Controls | Encryption in transit, Message integrity, Replay protection, Throttling | data flows |
| Controls | Keys and credentials held | processes |
| Patient safety | Scale of compromise (one device, or many at once) | all elements |
| Software supply chain and updates | Software origin, Component support status, SBOM reference, Update mechanism | processes |
| Architecture views | Security use cases, Security-relevant asset | all elements |

### 2a. Patient safety — what a compromise does to the patient

![The dose limit interlock selected, with its properties panel showing the patient safety categories](docs/screenshot-safety-properties.png)

This is what separates a medical device threat model from an IT one. A security threat
matters here because of where it ends: **in the patient**. For each element, tick the
safety-relevant functions it performs:

| Function | Badge | What a compromise does to the patient |
| --- | --- | --- |
| Controls or actuates therapy / diagnosis | **C** | Unintended, altered or withheld therapy — wrong dose, rate, energy or motion |
| Generates, carries or displays alarms | **A** | A real alarm is suppressed or missed, or false alarms drive alarm fatigue and unnecessary intervention |
| Implements a safety stop, interlock or limit | **S** | The last barrier before harm does not engage — or engages when it should not |
| Produces clinical data used for decisions | **D** | A clinical decision is made on wrong, stale or missing data |
| Needed for timely care delivery | **T** | Care is delayed or cannot be delivered |

The first three are the classes this tool is built to highlight: **control of the device in
a way that could harm the patient**, **incorrect alarms**, and **degradation of implemented
safety stops**.

Then set the worst-case **severity of harm** (an ISO 14971-style scale from *Negligible* to
*Catastrophic — patient death*), the **IEC 62304 software safety class**, the
**hazardous situation** in your own words, and the **safety file reference** — the hazard or
risk control ID in your risk management file.

Elements that can reach the patient get a red badge on the diagram carrying a letter per
function, and the legend gains a row explaining them. Nothing changes for a diagram with no
safety-relevant elements.

Each safety function is then analysed for the hazards a security compromise creates, across
the STRIDE categories that can apply to it. For example, a **safety stop** is analysed for:

- **Tampering** — its limits or interlock configuration can be modified, so the protective
  function is still present but no longer constrains anything;
- **Elevation of privilege** — the override, service or maintenance path is reachable by
  someone who should not have it;
- **Denial of service** — the watchdog or monitor is starved and simply never runs in time.

Every threat that can reach a safety function is marked **Safety hand-off: Yes** and gets
a reference (`SEC-HAZ-nnn`), with the **hazardous situation**, the **harm** in clinical
terms and the severity of harm, alongside candidate risk controls.

### 2b. Two processes, one hand-off

FDA's premarket cybersecurity guidance (February 2026, section V.A.2), AAMI TIR57 and
ANSI/AAMI SW96 ask for a security risk process that is **separate from, but connected to**,
the ISO 14971 safety risk process. Each has its own scoring and its own acceptance decision;
they are linked by a documented hand-off. The tool keeps them apart:

- **Security risk** is rated on **exploitability × security impact** (see *Score the
  threats*). The severity of harm never enters it: changing an element's severity of harm
  from *Catastrophic* to *Minor* changes no security risk level.
- A threat whose impact is **High because it reaches a safety function** is **handed off** to
  the safety risk management file as a cause of a hazardous situation. There the exploit is
  **assumed to occur** (worst case, FDA V.A.2) — nobody can estimate how likely an attack
  is — the severity of harm is assessed, and safety acceptability is decided.

![Report section 5: the safety hand-off table](docs/screenshot-safety-trace.png)

Section 5 of the report is the **safety hand-off table**: one row per handed-off threat.

| Hand-off ref | Threat | Hazardous situation | Harm | Severity of harm (ISO 14971) | Probability | Safety file ref | Safety acceptability | Security risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| SEC-HAZ-006 | T-19 Safety limits at Dose limit interlock can be modified | The interlock no longer constrains the programmed dose | The last barrier before harm is removed | Catastrophic | Exploit assumed to occur (worst case, FDA V.A.2) | RC-011, RC-012 | Decided in the safety risk management file | CRITICAL |

Download it on its own as **Safety trace .csv** — a wider table with candidate risk
controls, controls already in place, exploitability and impact, CVSS vector, the safety
disposition and both document references, ready to paste into or reference from the risk
management file.

The section also lists:

- **Safety-relevant elements with nothing handed off** — a result, not an absence of one.
  These belong in the safety file with the controls that make it so.
- **Breaks in the trace** — elements that can reach the patient but have no severity of
  harm or no safety file reference, so the security finding cannot be reconciled with a
  hazard. Missing references are printed in red in the matrix itself.

Set the risk management file's name and document ID under *Threat model details* (deselect
everything on the canvas) and both are printed on the report and in the trace CSV, so the
two documents can always be reconciled.

### 2c. Aligning with FDA premarket guidance

FDA's guidance says what a threat model should contain (section V.A.1) and what the
documentation around it should show. The tool covers the parts that belong in a threat
model, and says plainly which parts live elsewhere.

**State it, don't just draw it.** Deselect everything to reach *Threat model details*:

| Field | Why FDA asks for it |
| --- | --- |
| Environment of use | Controls are judged against where the device is actually used, including the least secure network it will meet (IV.B) |
| Assumptions, and the network assumption | A threat model should state its assumptions. FDA recommends assuming the adversary controls the network and can alter, drop and replay packets (V.A.1) |
| Why this methodology | The rationale for the methodology chosen should accompany the threat model (V.A.1) |
| How the report groups threats | Entry points and attack chains, entry points only, or every threat by element. Part of the methodology the rationale explains (V.A.1); chains follow the vulnerability chaining FDA lists under testing (V.C) |
| Lifecycle considerations | Supply chain, manufacturing, deployment, interoperation, maintenance/update and decommission — risks a safety risk assessment tends to overlook (V.A.1) |
| Risk acceptance | The scoring method before and after mitigation, and the acceptance criteria (V.A.2) |

The network is **assumed hostile by default**. Under that assumption a process marked
*Internal network* is still analysed as reachable by an attacker; switch the assumption to
*trusted* and those findings drop out — with a note in the report that this departs from
FDA's recommendation and has to be justified.

**New rules.** Alongside the STRIDE rules, the engine now raises:

| Threat | Fires when | Guidance |
| --- | --- | --- |
| Updates installed without authentication; not patchable in the field; rollback to a vulnerable release | *Update mechanism* on a process | Appendix 1.H |
| Code not authenticated end to end | a flow *carries* code with no message signature | V.B.2(c), Appendix 1.D |
| Commands can be replayed | a flow *carries* commands with no replay protection | Appendix 1.A |
| Reliance on the wireless link alone | Bluetooth / NFC flow with no integrity beneath the link | V.A.3 |
| Debug, dormant or weakly authenticated service interface | *Interface state* on a flow | Appendix 1.D, Appendix 2 |
| Third-party software not traced to an SBOM; unsupported software | *Software origin*, *SBOM reference*, *Component support status* | V.A.4 |
| A secret that is the same on every device; keys readable from storage | *Keys and credentials held* | Appendix 1.C |
| Sensitive data that outlives the device | any sensitive data store | VI.A (decommissioning) |

**Security architecture views (report section 7).** FDA asks for four views (V.B.2):

- **Global system view** — the diagram, plus a table of every communication path: what it
  carries, protocol and detail, interface state, authentication, encryption, integrity and
  replay protection (the Appendix 2 detail).
- **Multi-patient harm view** — every element whose *scale of compromise* is "multiple
  devices or patients at once", or that holds a secret shared across devices. Scale is
  recorded, not scored: every multi-patient threat with a High security impact is listed.
- **Updatability and patchability view** — the code-carrying paths end to end, and each
  process's origin, support status, update mechanism and SBOM reference.
- **Security use case views** — one per name entered under *Security use cases*
  (Programming, Alarming, Software update…), with the elements and threats involved.
  Safety-relevant elements in no use case are listed as a gap.

**Cybersecurity risk assessment (report section 8).** The security risk the tool computes
is the risk *before* mitigation. Under each threat in the report, **Record a risk treatment**
captures the decision — mitigated by design, mitigated by a compensating control,
transferred to the user through labeling, accepted, or not applicable — with the control,
the **residual security risk** (re-rated on the same matrix, usually by lowering
exploitability), the rationale, the **verification evidence**, and for a handed-off threat an
optional **safety disposition**: what the safety file decided, for example "RC-012 added,
residual safety risk acceptable per RMF rev B". Section 8 then
shows pre- and post-mitigation side by side, counts what is still open, and calls out
residual risks above the acceptance threshold and mitigations with no test evidence.
Treatments are saved in the model file and appear in every export.

**Alignment tables (report section 9).** Every threat is filed under one of FDA's five
security objectives (IV.B) and eight security control categories (V.B.1, Appendix 1), and
tagged with the lifecycle stages it belongs to. Section 9.4 lists what the guidance expects
a threat model to state and whether this one does; 9.5 lists what a submission needs that
a threat model does not contain — the SBOM itself, the vulnerability assessment,
unresolved anomalies, test reports, metrics, labeling and the management plan.

This is a teaching aid. The alignment section is a reading aid for someone assembling a
submission, not a determination that a device meets FDA's expectations.

### 3. Generate the report

![The top of the generated report: threat model details and the embedded diagram](docs/screenshot-report.png)

Press **STRIDE report**. The report contains:

1. **Summary** — counts by severity and STRIDE category, and how many threats affect
   patient safety, broken down by safety impact.
2. **Diagram inventory** — trust boundaries (with IDs and trust zones), elements and flows
   with their annotations, and the attack surface: every entry point, what it crosses and
   its worst threats; and the assets, with why each matters and the threats against it.
3. **STRIDE coverage matrix** — element × STRIDE, showing which categories applied and
   how many threats were raised, so students can see the systematic sweep.
4. **Threat scenarios and mitigations** — the threats grouped the way an attacker meets
   them: one scenario per STRIDE category at each **entry point** (4.1), and **attack
   chains** from a foothold at an entry point to the safety-relevant parts behind it (4.2).
   Section 4.3 lists anything no entry point or chain reaches, and 4.4 is the full **threat
   register** by element: each threat with its STRIDE category, the security property it
   violates, its exploitability, security impact and security risk, its **Safety hand-off:
   Yes/No**, the threat in plain language, concrete mitigations, and for handed-off threats
   the harm, severity of harm and safety file reference.
5. **Safety hand-off** — the table described above.
6. **Coverage gaps** — the questions nobody answered.
7. **Security architecture views** — global system, multi-patient harm,
   updatability/patchability and security use cases.
8. **Cybersecurity risk assessment** — pre- and post-mitigation risk, decisions, controls
   and evidence for every threat.
9. **FDA premarket alignment** — threats by security objective, control category and
   lifecycle stage, and what the model states or still owes.
10. **Appendices** — a STRIDE reference table and an explanation of the security risk rating.

Download it as **Markdown**, **HTML**, or **CSV** (one row per threat, drops straight into
a risk register), or print to PDF.

### 4. Score the threats

![The scoring dialog: the active profile, its matrix and levels, and the editable profile JSON](docs/screenshot-scoring.png)

Every threat gets two ratings, each High, Medium or Low, and its **security risk** is read
from a matrix:

| Exploitability ↓ · Impact → | Low | Medium | High |
| --- | --- | --- | --- |
| **High** | Medium | High | Critical |
| **Medium** | Low | Medium | High |
| **Low** | Low | Low | Medium |

- **Exploitability** starts from the access the diagram implies. *High*: reachable by an
  untrusted or threat actor, the network, radio range or casual physical access, with free
  tools and public information — no or default credentials, or cleartext on a network
  assumed hostile, count here. *Medium*: needs a prior step, an authenticated low-privilege
  account, or unsupervised physical access. *Low*: insider access, specialist equipment or a
  long chain of steps. Strong authentication or mutual TLS on the path drops it one level.
  An assessor can **override** it per threat in the report, with a rationale.
- **Security impact** is *High* when the threat can affect patient safety: the element has
  a safety function and the STRIDE category reaches it (control, alarms and safety stops
  are reached by S, T, D and E; clinical data by S, T and D; care delivery by D). That is
  also the safety hand-off. *Medium*: Restricted or Confidential data or credentials, or a
  device function with no safety effect. *Low*: no meaningful effect.
- Scale (one patient or many) is recorded in the multi-patient harm view, not scored.
- Teaching prompts stay at the lowest level (*Info*).

**Your own scale.** Press **Scoring…** to see the matrix in force and to import a profile
of your own — your level names and colours, your matrix, and the wording of each axis.
Download the annotated template from the same dialog for a starting point. The profile is
stored inside the threat model file, so a class or a team all score the same way, and the
report's Appendix B prints it in full.

```jsonc
{
  "name": "ACME three-tier scale",
  "levels": [                                   // ordered by "min", lowest first
    { "label": "Note",     "color": "#7d8ba6", "min": 0 },
    { "label": "Issue",    "color": "#cbb01f", "min": 1 },
    { "label": "Escalate", "color": "#c62828", "min": 2 }
  ],
  "matrix": {                                   // rows: exploitability, columns: impact
    "H": { "L": "Issue", "M": "Escalate", "H": "Escalate" },
    "M": { "L": "Note",  "M": "Issue",    "H": "Escalate" },
    "L": { "L": "Note",  "M": "Note",     "H": "Issue" }
  },
  "exploitabilityLevels": [ { "key": "H", "label": "Easy", "help": "…" } ],   // optional wording
  "impactLevels":         [ { "key": "H", "label": "Patient safety", "help": "…" } ],
  "cvss": { "useWhenPresent": true }
}
```

Invalid profiles are rejected with a specific reason rather than silently half-applied, and
a bad profile inside a model file never stops the file from opening. A profile from an
earlier version still opens: its `harmSeverityPoints` are ignored with a visible warning
(severity of harm belongs to the safety file), its points and per-rule overrides no longer
change a rating, and if it has no `matrix` the built-in one is mapped onto its levels by
rank.

**CVSS v4.0.** Any individual threat in the report can carry a CVSS v4.0 assessment. Build
the vector in the [NVD CVSS v4.0 calculator](https://nvd.nist.gov/vuln-metrics/cvss/v4-calculator),
then paste the vector and the score it produced into the finding, with an optional note on
how it was rated. The vector is validated metric by metric against the v4.0 specification
(all eleven mandatory base metrics, plus threat, environmental and supplemental metrics);
the numeric score is taken as entered. Its band — None, Low, Medium, High, Critical —
replaces the matrix rating, which you can turn off under **Scoring…** if you would
rather keep both views. The safety hand-off is still decided from the diagram. Vectors, scores and notes are saved with the model and appear in
the Markdown, HTML and CSV exports.

This tool deliberately does not reimplement the CVSS 4.0 scoring tables: the score comes
from the official calculator, so there is no second, subtly-different implementation to
disagree with it.

### 5. Export the diagram on its own

The diagram exports as a standalone file, with its title and the legend, in three forms:

- **Export PNG** — a 2× resolution image.
- **Export SVG** — a vector image that scales without blurring.
- **Diagram PDF** — opens the print dialog with the diagram alone, scaled to fill one
  landscape page. Choose *Save as PDF*.

The grid and selection handles are never included. The report also carries its own copy of
the diagram, so a printed report does not need the separate file.

### 6. Save

The diagram is autosaved to browser storage. **Save .json** writes a portable file to hand
to students or commit to a repository; **Open…** loads it back. Both worked examples are also
saved files in `examples/` — `infusion-pump.json` and `cgm-lab.json` — next to the reports and
safety traceability CSVs generated straight from them (`*-stride-report.md`,
`*-safety-traceability.csv`).

---

## The methodology

STRIDE, applied **per element**. Each element type is only analysed for the categories
that can apply to it:

| Letter | Threat | Property violated | Applies to |
| --- | --- | --- | --- |
| **S** | Spoofing | Authentication | Entity, Process |
| **T** | Tampering | Integrity | Process, Data store, Data flow, Asset |
| **R** | Repudiation | Non-repudiation | Entity, Process, Data store |
| **I** | Information disclosure | Confidentiality | Process, Data store, Data flow, Asset |
| **D** | Denial of service | Availability | Process, Data store, Data flow, Asset |
| **E** | Elevation of privilege | Authorisation | Process |

Trust boundaries are context rather than a target: they are not analysed directly, they
raise the risk of every flow that crosses them.

On top of that, every safety-relevant function an element declares is analysed for the
patient-safety hazards a compromise creates, in the STRIDE categories where that makes
sense — device control under S/T/R/D/E, alarms under S/T/R/D, safety stops under T/E/D.
Security risk and safety risk stay in their own processes, connected by the hand-off: FDA
V.A.2, AAMI TIR57 and SW96 (and MDCG 2019-16 and IEC 81001-5-1 in Europe) ask for security
risk management that feeds ISO 14971 rather than replaces it. Patient safety is the most
severe kind of security impact, but how severe the harm is, and whether the safety risk is
acceptable, is decided in the safety file.

Some threats belong to an element but are only visible on a flow — an unauthenticated
inbound call, for example, is a *spoofing* problem for the process receiving it. Those
findings are attached to the receiving element and cite the flow they came in on.

### From threats to threat scenarios

The per-element sweep is what makes the model complete: FDA asks for threat modeling that
is "inclusive of all medical device system elements" (premarket guidance V.A.1). Read
threat by threat, though, even the small pump example gives 174 lines. The report
therefore groups the threats into **threat scenarios**, the way an attacker meets them:

- **At the entry points.** Every flow that crosses a trust boundary, or starts at an
  untrusted actor, is an entry point (E-n). Each gets one scenario per STRIDE category,
  covering the flow and the element it lands on. A scenario takes the security risk of its
  worst threat.
- **Along attack chains.** A safety-relevant part that no entry point reaches directly,
  such as the pump's dose limit interlock or its alarm path, is still reachable: the
  attacker gets a foothold at an entry point first and moves along the data flows. Each such
  part gets a chain (C-n) with one scenario per STRIDE category, rated one exploitability
  level below the foothold. This is the vulnerability chaining FDA lists under testing
  (V.C) and the sequence of events ISO 14971 asks the safety analysis to consider.

No threat is dropped: every scenario lists the threats it is built from by ID, the register
(section 4.4) keeps them all, and section 4.3 names anything on no path. For the pump that
is 71 scenarios built from 174 threats; for the CGM lab, 110 from 385. The CSV export has a
*Threat scenarios* column so the register can be filtered either way.

Each model chooses its own grouping under *Threat model details → How the report groups
threats*: **Entry points and attack chains** (the default), **Entry points only** (no
chains; the parts behind the entry points are listed in section 4.3 instead), or **Every
threat by element, no grouping** (the register alone, as section 4.1). The STRIDE sweep is
the same in all three; only the way the report reads it changes. The choice is saved with
the model. [SOURCES.md](SOURCES.md)
lists every guidance document and standard behind this, with the sections the tool cites.

### How risk is rated

Security risk = exploitability × security impact, read from the matrix in *Score the
threats*. Exploitability comes from the access the diagram implies — threat actors and
untrusted entities, exposure, trust boundaries, radio and physical protocols, service and
debug interfaces — raised for missing or default credentials and cleartext on a hostile
network, lowered for strong authentication or mutual TLS. Impact comes from the safety
functions the STRIDE category reaches, then data classification, credentials and
availability need. The severity of harm is deliberately not an input. The ratings are a
starting point for discussion, not a substitute for a risk acceptance process — which is
itself worth saying out loud in class.

---

## Teaching with it

A workable 90-minute session:

1. **Legend first (10 min).** Open an example from the toolbar picker, walk the six shapes,
   toggle the legend on the diagram.
2. **Draw together (20 min).** Build a diagram of a device the group knows. Insist on
   descriptions — "what does this actually do?" surfaces more than the shapes do.
3. **Boundaries (10 min).** Add trust boundaries and watch which flows go dashed. Ask
   what changes when a box moves across a boundary.
4. **Annotate in pairs (20 min).** Half the room fills in one subsystem, half another.
   The arguments about *which* option to pick are the learning.
5. **Report (20 min).** Generate it, sort by severity, and challenge the ratings — the tool
   is wrong about something, and finding out why is the exercise.
6. **Gaps (10 min).** Section 6 lists everything nobody answered. Discuss what it would
   take to answer them, and who would have to be in the room.

A second session on patient safety, which is where the medical device content lives:

1. **Three questions per element (20 min).** Could a compromise here control the device in
   a way that harms the patient? Could it cause incorrect alarms — real ones suppressed or
   false ones injected? Could it degrade a safety stop? Make them answer "no" out loud
   rather than leaving a blank; a recorded "no" is a finding too.
2. **Severity of harm (15 min).** Set it per element. The argument about whether a
   suppressed alarm is *Critical* or *Catastrophic* is the same argument the safety team
   has, and having it in the security session is the point.
3. **Trace it (25 min).** Generate the report, open section 5, and export the safety trace
   CSV. Have each pair take three hazard references and write what the corresponding entry
   in the risk management file would say.
4. **Break the trace deliberately (15 min).** Clear a safety file reference and regenerate.
   The row turns red under "breaks in the trace". Discuss why an auditor cares.
5. **Controls that create hazards (15 min).** Pick a mitigation from the report — a lockout,
   a forced update, a rate limit — and ask what new safety risk it introduces. Security
   controls on a medical device are themselves design changes with their own hazards.

A third session on what a regulator expects to see:

1. **Assumptions first (15 min).** Open *Threat model details*. Flip the network assumption
   to *trusted*, regenerate, and count what disappeared. Ask who in a hospital would have
   to guarantee that assumption.
2. **Follow the update (20 min).** Tick *Code* on every path software travels and set the
   update mechanism on each process. Read section 7.3 as one path from the vendor to the
   device: where does the manufacturer stop controlling it?
3. **One compromise, many patients (15 min).** Set the scale of compromise per element and
   read section 7.2. Which single element would you attack to reach every device?
4. **Decide (25 min).** Each pair takes five threats and records a treatment: control,
   residual risk, evidence. Argue about the residual — and about what counts as evidence.
5. **What is still owed (15 min).** Section 9.4 and 9.5. Which rows can this team close,
   and which need the SBOM, the test lab or the labeling team?

---

## Project layout

```
index.html            app shell and layout
css/styles.css        application chrome (the diagram styles itself inline, so exports are self-contained)
js/model.js           data model, the category catalogue, save/load, undo history
js/stride.js          STRIDE knowledge base, security + patient-safety rules, analysis engine, threat scenarios
js/diagram.js         SVG canvas: shapes, direct manipulation, SVG/PNG export
js/report.js          HTML / Markdown / CSV report generation
js/examples.js        the worked examples the toolbar picker offers
js/app.js             UI wiring, properties panel, file IO, the example picker
examples/             saved threat models, a scoring profile, and generated reports
SOURCES.md            the guidance, standards and methods behind the tool, with links
```

### Adding or changing rules

Security rules live in one array in `js/stride.js`:

```js
{
  id: 'ds-i-rest', types: ['datastore'], cat: 'I', risk: 'high',
  test: function (el) { return sensitive(el) && weakOrUnset(el, 'encryptionAtRest', 'None'); },
  title: 'Sensitive data stored unencrypted in {name}',
  threat: 'The contents of {name} are readable to anyone who obtains …',
  mitigations: ['Encrypt at rest with keys held in a managed KMS …']
}
```

`test` receives the element and a context object (`impact`, `exposureScore`, `crossings`,
`isAsset`). To change how a rule is filed under FDA's security objectives, control
categories and lifecycle stages, edit the `OBJECTIVE_OF`, `CONTROL_OF` and `LIFECYCLE_OF`
tables in the same file; the STRIDE letter supplies the default. `{name}` is replaced with the element's title and `{n}` with the boundaries it
crosses. Adding a new category to ask about is a matter of appending to `TM.FIELDS` in
`js/model.js` — the properties panel, the report and the coverage gap list all build
themselves from that catalogue.

Rule ids are included in the CSV export. A rule's base rating no longer sets the security
risk; only a `risk: 'info'` rating matters, keeping a teaching prompt at the lowest level.

Patient-safety rules live in a second array in the same file and carry the safety function
they apply to, plus the clinical harm they produce:

```js
{
  id: 'safe-stop-t', fn: 'safetyStop', cat: 'T', risk: 'high',
  types: ['process', 'datastore', 'flow'],
  test: function (el) { … },
  title: 'Safety limits or interlock configuration at {name} can be modified',
  hazard: 'The hard limits, dose caps, drug library … can be changed by an attacker …',
  harm: 'The last barrier before harm is removed: a dose or energy that the interlock …',
  mitigations: ['Hold safety limits in signed, integrity-checked configuration …']
}
```

Adding a safety function to `TM.SAFETY_FUNCTIONS` in `js/model.js` extends the properties
panel, the diagram badge, the report summary and the safety hand-off table at once. Say
which STRIDE categories reach it in `TM.SAFETY_REACH` in `js/stride.js`.

### Adding a worked example

Examples live in `js/examples.js` and register themselves:

```js
register('cgm-lab', 'CGM lab — GlucoSense CGM-3000', 'One line for the picker and the help…',
  cgmLabModel);
```

The builder returns a fresh model each time it is called — either built element by element
with `TM.makeNode` / `TM.makeFlow`, as the infusion pump is, or parsed from a saved model
held as data in the file, as the CGM lab is. The picker in the toolbar and the list in the
help are generated from the registry, so registering is the only wiring needed.

The CGM lab is kept in two places on purpose: as data in `js/examples.js` so the picker
works from `file://` with no server, and as `examples/cgm-lab.json` so it can be opened,
saved and diffed as a file. Change one and change the other.


## Browser support

Any current Chrome, Edge, Firefox or Safari. Uses pointer events, SVG and the File API;
no network access at any point, so nothing about the modelled system leaves the machine.

## License

[MIT](LICENSE). Copyright (c) 2026 SecureMed Services Corp.
