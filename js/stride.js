/* ---------------------------------------------------------------------------
 * stride.js - the STRIDE knowledge base and the rule engine that turns an
 * annotated diagram into findings.
 *
 * Methodology: STRIDE-per-element. Each element type is only analysed for the
 * STRIDE categories that can actually apply to it, and each category is checked
 * against the security categories the modeller answered in the properties
 * panel. Anything left unanswered is reported as a coverage gap rather than
 * silently assumed to be safe - that distinction is the main teaching point.
 * --------------------------------------------------------------------------- */
window.TM = window.TM || {};

(function (TM) {
  'use strict';

  /* ---------------------------------------------------------------------
   * The six categories
   * ------------------------------------------------------------------- */
  TM.STRIDE = {
    S: {
      key: 'S',
      name: 'Spoofing',
      property: 'Authentication',
      definition: 'Pretending to be something or someone else - a user, a process, a machine or a service.',
      question: 'Can an attacker claim to be this element, or claim to be someone talking to it?'
    },
    T: {
      key: 'T',
      name: 'Tampering',
      property: 'Integrity',
      definition: 'Modifying data or code without authorisation, in memory, on disk or on the wire.',
      question: 'Can an attacker change the data or the code, and would anyone notice?'
    },
    R: {
      key: 'R',
      name: 'Repudiation',
      property: 'Non-repudiation',
      definition: 'Claiming not to have performed an action, when the system cannot prove otherwise.',
      question: 'If someone did something harmful here, could we prove who did it?'
    },
    I: {
      key: 'I',
      name: 'Information disclosure',
      property: 'Confidentiality',
      definition: 'Exposing information to people who are not authorised to see it.',
      question: 'Who can see this data, and where else does a copy of it end up?'
    },
    D: {
      key: 'D',
      name: 'Denial of service',
      property: 'Availability',
      definition: 'Absorbing or destroying the resources needed to provide the service.',
      question: 'What happens if this is flooded, exhausted, deleted or slowed to a crawl?'
    },
    E: {
      key: 'E',
      name: 'Elevation of privilege',
      property: 'Authorisation',
      definition: 'Doing something you are not permitted to do, or gaining capabilities you were never granted.',
      question: 'Can a user or a caller do more here than they are entitled to?'
    }
  };

  TM.STRIDE_ORDER = ['S', 'T', 'R', 'I', 'D', 'E'];

  /**
   * STRIDE-per-element applicability. Trust boundaries are context rather than
   * an attack surface, so they are not analysed directly - they raise the risk
   * of the flows that cross them.
   */
  TM.APPLICABILITY = {
    entity: ['S', 'R'],
    process: ['S', 'T', 'R', 'I', 'D', 'E'],
    datastore: ['T', 'R', 'I', 'D'],
    flow: ['T', 'I', 'D'],
    asset: ['T', 'I', 'D'],
    boundary: []
  };

  /* ---------------------------------------------------------------------
   * Base ratings a rule may carry. They document how serious the rule's
   * author thought it was; the security risk itself comes from exploitability
   * x impact (see severityFor below and TM.DEFAULT_SCORING in model.js). Only
   * 'info' changes the outcome: it keeps a teaching prompt at the lowest level.
   * ------------------------------------------------------------------- */
  TM.RISK_ORDER = ['info', 'low', 'medium', 'high', 'critical'];

  /* ---------------------------------------------------------------------
   * Small predicates over the annotated categories
   * ------------------------------------------------------------------- */
  function val(el, key) {
    return (el.props && el.props[key]) || '';
  }
  function unset(el, key) { return TM.isUnset(val(el, key)); }
  function is(el, key) {
    var wanted = Array.prototype.slice.call(arguments, 2);
    return wanted.indexOf(val(el, key)) !== -1;
  }
  /** Answered, and one of the listed weak values. */
  function weak(el, key) {
    var wanted = Array.prototype.slice.call(arguments, 2);
    return !unset(el, key) && wanted.indexOf(val(el, key)) !== -1;
  }
  /** Weak, or not answered at all - the common "no evidence of a control" test. */
  function weakOrUnset(el, key) {
    if (unset(el, key)) return true;
    var wanted = Array.prototype.slice.call(arguments, 2);
    return wanted.indexOf(val(el, key)) !== -1;
  }
  function sensitive(el) {
    return is(el, 'dataClassification', 'Confidential', 'Restricted (PII / PHI / PCI)');
  }
  function restricted(el) {
    return is(el, 'dataClassification', 'Restricted (PII / PHI / PCI)');
  }
  /** A multi-select category contains this value. */
  function has(el, key, value) {
    var v = el.props && el.props[key];
    return Array.isArray(v) && v.indexOf(value) !== -1;
  }
  function filled(el, key) {
    return String((el.props && el.props[key]) || '').trim() !== '';
  }

  /* ---------------------------------------------------------------------
   * Rule catalogue
   *
   * { id, types, cat, test(el, ctx), title, threat, mitigations, risk }
   * `threat` may use {name} for the element label and {n} for a context noun.
   * ------------------------------------------------------------------- */
  var RULES = [

    /* ============================ ENTITY ============================== */
    {
      id: 'ent-s-noauth', types: ['entity'], cat: 'S', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'authentication', 'None / anonymous'); },
      title: 'No proof of identity for {name}',
      threat: 'Nothing establishes that a request really comes from {name}. An attacker on the network, or anyone who can reach the interface, can act as {name} and every downstream decision made about that identity is worthless.',
      mitigations: [
        'Require authentication before any state-changing or data-returning operation.',
        'Prefer federated identity (OIDC/SAML) or client certificates over hand-rolled schemes.',
        'Bind the session to the authenticated identity and re-check it on every request, not just at login.'
      ]
    },
    {
      id: 'ent-s-password-only', types: ['entity'], cat: 'S', risk: 'high',
      test: function (el) {
        return weak(el, 'authentication', 'Username + password') &&
          (is(el, 'entityKind', 'Privileged user / administrator') || sensitive(el));
      },
      title: 'Single-factor credentials for a high-value identity',
      threat: 'A stolen, phished, reused or brute-forced password is enough to fully impersonate {name}. Because this identity is privileged or reaches sensitive data, one credential compromise is one full breach.',
      mitigations: [
        'Require multi-factor authentication, phishing-resistant (WebAuthn/FIDO2) for administrators.',
        'Add credential-stuffing defences: breached-password checks, lockout or progressive delays.',
        'Alert on logins from new devices, locations or impossible travel.'
      ]
    },
    {
      id: 'ent-s-sharedsecret', types: ['entity'], cat: 'S', risk: 'medium',
      test: function (el) { return weak(el, 'authentication', 'Shared secret or API key'); },
      title: 'Shared secret identifies {name}',
      threat: 'Identity rests on a bearer secret. Anyone who obtains the key from source control, a log, a config file or a backup becomes {name}, and the theft leaves no trace.',
      mitigations: [
        'Move to short-lived tokens or mutual TLS so a leaked value expires quickly.',
        'Store keys in a secret manager, scope them narrowly, and support rotation without downtime.',
        'Scan repositories and logs for leaked keys.'
      ]
    },
    {
      id: 'ent-r-nolog', types: ['entity'], cat: 'R', risk: 'medium',
      test: function (el) { return weakOrUnset(el, 'logging', 'None', 'Errors only'); },
      title: 'Actions by {name} are not attributable',
      threat: 'There is no reliable record of what {name} did. {name} can deny an action, and an investigation after an incident cannot establish what happened or how far it went.',
      mitigations: [
        'Log authentication events and every security-relevant action with the actor identity, source and timestamp.',
        'Ship logs to append-only storage the actor cannot edit, and set a retention period that matches your obligations.',
        'Synchronise clocks (NTP) so events can be correlated across systems.'
      ]
    },
    {
      id: 'ent-r-untrusted-highvalue', types: ['entity'], cat: 'R', risk: 'medium',
      test: function (el) {
        return is(el, 'trustLevel', 'Untrusted (anonymous)') && sensitive(el);
      },
      title: 'Anonymous actor touches sensitive data',
      threat: '{name} is untrusted and unidentified, yet the interaction involves sensitive data. Nothing can be attributed to a specific person, so abuse is invisible and disputes are unresolvable.',
      mitigations: [
        'Require identification before sensitive data is reached, even if the rest of the flow stays anonymous.',
        'If anonymity is a requirement, minimise what sensitive data is exposed on the anonymous path.'
      ]
    },

    /* ============================ PROCESS ============================= */
    {
      id: 'proc-s-noauth', types: ['process'], cat: 'S', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'authentication', 'None / anonymous'); },
      title: '{name} accepts unauthenticated callers',
      threat: 'Any party that can reach {name} is treated as a legitimate caller. Attackers can invoke its functions directly, bypassing whatever front end normally sits in front of it.',
      mitigations: [
        'Authenticate every caller, including internal service-to-service calls.',
        'Use mutual TLS or signed service tokens between internal components.',
        'Do not rely on network position alone as proof of identity.'
      ]
    },
    {
      id: 'proc-s-impersonation', types: ['process'], cat: 'S', risk: 'medium',
      test: function (el, ctx) { return ctx.exposureScore >= 1 && !is(el, 'authentication', 'Client certificate (mTLS)'); },
      title: 'Clients cannot verify they are talking to the real {name}',
      threat: 'A rogue endpoint, DNS hijack or malicious proxy can pose as {name}. Callers would hand credentials and data to the impostor and receive attacker-controlled responses.',
      mitigations: [
        'Serve TLS with a certificate clients actually validate; pin or constrain the issuer where practical.',
        'Use mutual TLS or a service mesh identity for internal callers.',
        'Protect the name resolution path (DNSSEC, static service discovery, no user-controlled hostnames).'
      ]
    },
    {
      id: 'proc-t-input', types: ['process'], cat: 'T', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'inputValidation', 'None', 'Partial / deny-list'); },
      title: 'Untrusted input reaches {name} without strict validation',
      threat: 'Input crossing into {name} is not constrained to a known-good shape, so an attacker can bend the process into doing something else: injection into queries, commands or templates, deserialisation abuse, or corruption of the data it writes.',
      mitigations: [
        'Validate against an allow-list of type, length, format and range at the trust boundary.',
        'Use parameterised queries and safe APIs instead of building strings for SQL, shell or templates.',
        'Encode output for the context it lands in, and re-validate on the server even if the client already did.'
      ]
    },
    {
      id: 'proc-t-code', types: ['process'], cat: 'T', risk: 'medium',
      test: function (el, ctx) { return ctx.exposureScore >= 1 || is(el, 'privilege', 'Root / administrator', 'Elevated service account'); },
      title: 'Integrity of the code and configuration of {name}',
      threat: 'If an attacker can alter the binary, container image, dependency or configuration that {name} runs, every other control inside it is void. Supply-chain and deployment paths are part of this element\'s attack surface.',
      mitigations: [
        'Pin and verify dependencies; review lockfile changes.',
        'Sign build artefacts and verify signatures at deploy time; keep an immutable, reproducible image.',
        'Treat configuration as code with review and integrity checks; restrict who can deploy.'
      ]
    },
    {
      id: 'proc-r-nolog', types: ['process'], cat: 'R', risk: 'medium',
      test: function (el) { return weakOrUnset(el, 'logging', 'None', 'Errors only'); },
      title: '{name} keeps no security audit trail',
      threat: 'Actions taken by or through {name} cannot be reconstructed. Neither abuse by a legitimate user nor the blast radius of a compromise can be established after the fact.',
      mitigations: [
        'Log authentication, authorisation decisions, and every change to data or configuration.',
        'Record who, what, when, from where, and the outcome - and never the secret or the sensitive payload itself.',
        'Forward logs off the host to storage the process cannot rewrite.'
      ]
    },
    {
      id: 'proc-i-authz', types: ['process'], cat: 'I', risk: 'high',
      test: function (el) {
        return sensitive(el) && weakOrUnset(el, 'authorization', 'None', 'Shared credential for everyone', 'Simple ownership check');
      },
      title: 'Weak authorisation over sensitive data in {name}',
      threat: '{name} handles sensitive data without a robust access decision on each object and function. A caller can request another user\'s record by changing an identifier, or reach a function that was only ever meant for staff.',
      mitigations: [
        'Enforce deny-by-default authorisation on every request, checked server-side against the authenticated subject.',
        'Check object-level ownership, not just that the caller is logged in.',
        'Cover the negative cases in tests: another tenant\'s id, a guessed id, a removed role.'
      ]
    },
    {
      id: 'proc-i-verbose', types: ['process'], cat: 'I', risk: 'low',
      test: function (el, ctx) { return ctx.exposureScore >= 1; },
      title: 'Leakage through errors, responses and telemetry from {name}',
      threat: 'Stack traces, verbose errors, debug endpoints, over-broad API responses and detailed timing all hand an attacker internal detail about {name} - versions, paths, schema, and whether a given account exists.',
      mitigations: [
        'Return generic errors to callers and keep the detail in server-side logs.',
        'Disable debug endpoints and directory listings in production.',
        'Return only the fields the caller needs; do not filter sensitive fields in the client.'
      ]
    },
    {
      id: 'proc-i-logs-sensitive', types: ['process'], cat: 'I', risk: 'medium',
      test: function (el) {
        return restricted(el) && is(el, 'logging', 'Security events logged', 'Full audit trail, tamper-evident');
      },
      title: 'Regulated data may be copied into logs by {name}',
      threat: '{name} handles regulated data and logs heavily. Logs are usually held longer, replicated further and read by more people than the primary store, so they quietly become a second, less protected copy of the sensitive data.',
      mitigations: [
        'Redact or tokenise identifiers and payloads before they are written to logs.',
        'Apply the same classification, access control and retention to logs as to the primary store.',
        'Review log sinks (aggregators, crash reporters, APM vendors) as part of the data flow.'
      ]
    },
    {
      id: 'proc-d-noresil', types: ['process'], cat: 'D', risk: 'medium',
      test: function (el) { return weakOrUnset(el, 'resilience', 'None', 'Timeouts only'); },
      title: '{name} has no protection against resource exhaustion',
      threat: 'A flood of requests, an expensive query, a large upload or a slow dependency can consume all of the CPU, memory, connections or threads {name} has, taking it down for everyone.',
      mitigations: [
        'Apply rate limits and quotas per identity and per source, with timeouts on every outbound call.',
        'Bound request sizes, page sizes, recursion and query cost.',
        'Fail fast with circuit breakers and shed load rather than queueing indefinitely.'
      ]
    },
    {
      id: 'proc-e-privilege', types: ['process'], cat: 'E', risk: 'high',
      test: function (el) { return weak(el, 'privilege', 'Root / administrator'); },
      title: '{name} runs with administrative privilege',
      threat: 'Any code-execution or file-write bug in {name} immediately becomes full control of the host, because the process already holds every privilege the operating system can grant.',
      mitigations: [
        'Run as a dedicated unprivileged account with only the permissions the workload needs.',
        'Drop capabilities, use a read-only filesystem, and isolate with containers or sandboxing.',
        'Separate administrative functions into their own component with its own identity.'
      ]
    },
    {
      id: 'proc-e-authz', types: ['process'], cat: 'E', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'authorization', 'None', 'Shared credential for everyone'); },
      title: 'No effective authorisation model in {name}',
      threat: 'Once a caller is inside, nothing distinguishes what they may do from what an administrator may do. A normal user can reach privileged functions simply by calling them.',
      mitigations: [
        'Introduce roles or policies with deny-by-default, evaluated server-side.',
        'Separate administrative endpoints and require step-up authentication for them.',
        'Log every authorisation denial - a burst of denials is an attack in progress.'
      ]
    },
    {
      id: 'proc-e-elevated', types: ['process'], cat: 'E', risk: 'medium',
      test: function (el) { return weak(el, 'privilege', 'Elevated service account'); },
      title: '{name} holds a broadly privileged service account',
      threat: 'Compromising {name} yields whatever that shared service account can reach - typically far more than this component needs, and often across other systems that trust the same identity.',
      mitigations: [
        'Give the component its own identity scoped to exactly the resources and verbs it uses.',
        'Split high-privilege operations (schema changes, bulk export, key access) into a separate component or job.',
        'Review the account\'s permissions on a schedule and alert on privilege changes.'
      ]
    },
    {
      id: 'proc-e-objectlevel', types: ['process'], cat: 'E', risk: 'high',
      test: function (el) { return sensitive(el) && weak(el, 'authorization', 'Simple ownership check'); },
      title: 'Coarse authorisation in {name}',
      threat: 'A single ownership check does not cover the whole surface: administrative endpoints, bulk or search operations, indirect references, and newly added routes tend to be missed, letting an ordinary user reach data or functions meant for someone else.',
      mitigations: [
        'Centralise authorisation in one enforced layer rather than repeating ad-hoc checks per handler.',
        'Deny by default so a new route is unreachable until it is explicitly authorised.',
        'Test horizontal (another user\'s object) and vertical (an admin function) escalation explicitly.'
      ]
    },
    {
      id: 'proc-e-chain', types: ['process'], cat: 'E', risk: 'critical',
      test: function (el) {
        return weakOrUnset(el, 'inputValidation', 'None', 'Partial / deny-list') &&
          weak(el, 'privilege', 'Root / administrator', 'Elevated service account');
      },
      title: 'Injection into a privileged process',
      threat: 'Weak input handling combined with elevated privilege is the classic path to remote code execution: the attacker supplies the input, {name} executes it, and it executes as a privileged account.',
      mitigations: [
        'Fix both halves: strict allow-list validation and safe APIs, plus least privilege at runtime.',
        'Isolate the parsing or execution of untrusted content in a sandboxed, unprivileged worker.',
        'Add detection for anomalous child processes and outbound connections from this component.'
      ]
    },

    /* ---- supply chain, keys and updates (FDA V.A.4, Appendix 1.C / 1.H) ---- */
    {
      id: 'proc-t-update-unauth', types: ['process'], cat: 'T', risk: 'critical',
      test: function (el) { return weak(el, 'updateMechanism', 'Unauthenticated (unsigned image, file, USB or service tool)'); },
      title: 'Updates to {name} are installed without cryptographic authentication',
      threat: 'Whatever is presented to {name} as an update is installed. Anyone who can reach the update path - a USB port, a service tool, a file share, a spoofed server - can replace the software, and every control implemented in that software goes with it.',
      mitigations: [
        'Accept only updates whose signature verifies against a key anchored in the device; refuse to install when the signature is absent or fails.',
        'Sign the version number and metadata along with the image, so an old vulnerable release cannot be presented as new.',
        'Require an authenticated, authorised user or server before an update is offered at all.'
      ]
    },
    {
      id: 'proc-t-update-none', types: ['process'], cat: 'T', risk: 'high',
      test: function (el) { return weak(el, 'updateMechanism', 'Not updatable in the field'); },
      title: '{name} cannot be patched once it is in the field',
      threat: 'A vulnerability found in {name} after release stays there for the life of the device. Exploitability only grows over that time, and the only remedies left are compensating controls somebody else has to operate, or a recall.',
      mitigations: [
        'Design in a secure update path now, with the storage and processing headroom future patches will need.',
        'Plan security patches that can ship independently of feature releases.',
        'If the element really cannot be updated, isolate it so that what is reachable from outside can be.'
      ]
    },
    {
      id: 'proc-t-update-rollback', types: ['process'], cat: 'T', risk: 'medium',
      test: function (el) { return weak(el, 'updateMechanism', 'Signed updates, no rollback protection'); },
      title: '{name} can be rolled back to a vulnerable release',
      threat: 'An older image of {name} is still validly signed. An attacker who can present it reinstates every vulnerability that later releases fixed, without breaking any signature check.',
      mitigations: [
        'Enforce a monotonic version counter held where the update itself cannot rewrite it.',
        'Allow a downgrade only through separately signed downgrade metadata, and log it.',
        'Make the installed version visible to the operator and in the audit trail.'
      ]
    },
    {
      id: 'proc-t-sbom', types: ['process'], cat: 'T', risk: 'medium',
      test: function (el) {
        return is(el, 'softwareOrigin', 'Commercial off-the-shelf', 'Open source', 'Mixed — includes third-party components') &&
          !filled(el, 'sbomRef');
      },
      title: 'Third-party software in {name} is not traced to an SBOM',
      threat: '{name} is built from components the manufacturer did not write, but nothing here ties it to a software bill of materials. When a vulnerability is published in one of those components, nobody can say whether this device is affected.',
      mitigations: [
        'Maintain a machine-readable SBOM covering proprietary, purchased and open-source components and their upstream dependencies.',
        'Record each component\'s level of support and end-of-support date alongside it.',
        'Monitor the SBOM against vulnerability sources, including the CISA Known Exploited Vulnerabilities catalogue.'
      ]
    },
    {
      id: 'proc-e-unsupported', types: ['process'], cat: 'E', risk: 'high',
      test: function (el) { return weak(el, 'componentSupport', 'No longer maintained (end of support)', 'Abandoned / unknown'); },
      title: '{name} runs software that no longer receives security fixes',
      threat: 'Vulnerabilities in the software behind {name} will keep being published and will never be patched upstream. Each one is a ready-made way into the device for anyone who reads the advisory.',
      mitigations: [
        'Plan the replacement or in-house maintenance of the component before its support ends, not after.',
        'Keep the design modular enough that a third-party component can be swapped.',
        'Until then, reduce what can reach it, and tell users what they need to know to manage the risk.'
      ]
    },
    {
      id: 'proc-i-sharedkeys', types: ['process'], cat: 'I', risk: 'high',
      test: function (el) { return weak(el, 'keyManagement', 'Hardcoded, default or shared across devices'); },
      title: 'A secret held by {name} is the same on every device',
      threat: 'The credential or key {name} relies on is hardcoded, left at its default, or shared across the product line. Extracting it once - from one device, a firmware image or a manual - yields access to every device that carries it.',
      mitigations: [
        'Provision a unique credential or key pair per device at manufacture; never derive keys from serial numbers or other discoverable identifiers.',
        'Remove hardcoded and default passwords; force a change at commissioning where a password has to exist.',
        'Use public-key schemes so that nothing extracted from one device authenticates as another.'
      ]
    },
    {
      id: 'proc-i-softkeys', types: ['process'], cat: 'I', risk: 'low',
      test: function (el) { return weak(el, 'keyManagement', 'Unique per device, stored in software'); },
      title: 'Keys held by {name} can be read out of storage',
      threat: 'The keys are unique to the device but live in ordinary storage. Anyone with the device in their hands, a filesystem image or code execution in {name} can copy them and impersonate this device from elsewhere.',
      mitigations: [
        'Hold keys in a secure element, TPM or hardware-backed keystore so they can be used but not exported.',
        'Limit what a single device key can do, and be able to revoke it.'
      ]
    },

    /* =========================== DATA STORE =========================== */
    {
      id: 'ds-t-integrity', types: ['datastore'], cat: 'T', risk: 'medium',
      test: function (el) { return weakOrUnset(el, 'integrity', 'None', 'Constraints / checksums'); },
      title: 'Modification of {name} would go unnoticed',
      threat: 'Nothing proves that the contents of {name} are what was written. An attacker with any write path - the application, the database account, a backup restore or the storage layer - can alter records silently.',
      mitigations: [
        'Record a signed hash or use append-only / WORM storage for records that must not change.',
        'Keep a separate change history rather than updating rows in place for critical records.',
        'Alert on direct writes that bypass the application path.'
      ]
    },
    {
      id: 'ds-t-write', types: ['datastore'], cat: 'T', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'authorization', 'None', 'Shared credential for everyone'); },
      title: 'Unrestricted write access to {name}',
      threat: 'Write access to {name} is not meaningfully constrained, so any component or person who reaches it can change or delete any record, regardless of what they were supposed to be able to do.',
      mitigations: [
        'Give each service its own database identity with only the tables and verbs it needs.',
        'Separate read-only and read-write credentials; keep schema-change rights out of the application account.',
        'Restrict network access to the store to the components that legitimately use it.'
      ]
    },
    {
      id: 'ds-r-nolog', types: ['datastore'], cat: 'R', risk: 'medium',
      test: function (el) { return weakOrUnset(el, 'logging', 'None', 'Errors only'); },
      title: 'No access log for {name}',
      threat: 'Reads and writes against {name} are not recorded, so a breach cannot be scoped: nobody can say which records were seen or altered, by whom, or when.',
      mitigations: [
        'Enable native database or object-store audit logging for reads as well as writes.',
        'Send audit records to a separate account or system so the same compromise cannot erase them.'
      ]
    },
    {
      id: 'ds-r-regulated', types: ['datastore'], cat: 'R', risk: 'high',
      test: function (el) { return restricted(el) && weakOrUnset(el, 'logging', 'None', 'Errors only', 'Security events logged'); },
      title: 'Regulated records in {name} without a full audit trail',
      threat: '{name} holds regulated personal data but cannot produce a tamper-evident record of who accessed which record. Beyond the security problem, this is usually a direct compliance failure and makes breach notification impossible to scope.',
      mitigations: [
        'Enable per-record access auditing with tamper-evident storage and defined retention.',
        'Review audit trails routinely rather than only after an incident.',
        'Map the retention period to the regulation that applies (e.g. HIPAA, GDPR).'
      ]
    },
    {
      id: 'ds-i-rest', types: ['datastore'], cat: 'I', risk: 'high',
      test: function (el) { return sensitive(el) && weakOrUnset(el, 'encryptionAtRest', 'None'); },
      title: 'Sensitive data stored unencrypted in {name}',
      threat: 'The contents of {name} are readable to anyone who obtains the underlying media, a snapshot, a backup file, or an over-privileged account - none of which requires breaking the application at all.',
      mitigations: [
        'Encrypt at rest with keys held in a managed KMS, separated from the data.',
        'Encrypt sensitive fields individually so a database dump alone is not enough.',
        'Cover snapshots, replicas and backups with the same protection.'
      ]
    },
    {
      id: 'ds-i-access', types: ['datastore'], cat: 'I', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'authentication', 'None / anonymous', 'Shared secret or API key'); },
      title: 'Weak access control on {name}',
      threat: 'Access to {name} depends on a shared or absent credential, so its whole contents are exposed to anyone who reaches it on the network or finds the credential in a config file, image layer or repository.',
      mitigations: [
        'Use per-service identities issued and rotated by the platform (IAM roles, workload identity).',
        'Deny public network access by default; require private networking or an explicit allow-list.',
        'Check object-storage buckets and shares for anonymous or over-broad grants.'
      ]
    },
    {
      id: 'ds-i-client', types: ['datastore'], cat: 'I', risk: 'high',
      test: function (el) { return sensitive(el) && is(el, 'storeKind', 'Browser cookie / local storage'); },
      title: 'Sensitive data held on the client in {name}',
      threat: 'Data stored in the browser is readable by any script on the page, by browser extensions, and by anyone with access to the device. It also survives logout unless it is explicitly cleared.',
      mitigations: [
        'Keep sensitive data server-side and hand the client only an opaque session reference.',
        'Use HttpOnly, Secure, SameSite cookies for session material; never localStorage for tokens.',
        'Set a short lifetime and clear client-side state on logout.'
      ]
    },
    {
      id: 'ds-i-backup', types: ['datastore'], cat: 'I', risk: 'medium',
      test: function (el) {
        return sensitive(el) && !is(el, 'backup', 'None') && !unset(el, 'backup') &&
          weakOrUnset(el, 'encryptionAtRest', 'None', 'Full-disk / volume');
      },
      title: 'Backups of {name} are a second copy of the sensitive data',
      threat: 'Backups and snapshots of {name} carry the same sensitive contents but usually live somewhere with looser access control, longer retention and less monitoring than the primary store.',
      mitigations: [
        'Encrypt backups with their own keys and restrict who can restore them.',
        'Apply the same classification and retention rules to backups as to production data.',
        'Audit restore operations - a restore is an easy way to exfiltrate a whole database.'
      ]
    },
    {
      id: 'ds-d-backup', types: ['datastore'], cat: 'D', risk: 'high',
      test: function (el) { return weakOrUnset(el, 'backup', 'None', 'Backups, never tested'); },
      title: 'Loss of {name} may be unrecoverable',
      threat: 'Deletion or corruption of {name} - by ransomware, a bad migration, or an angry account with delete rights - has no proven recovery path. Untested backups routinely turn out to be unusable at exactly the wrong moment.',
      mitigations: [
        'Keep offline or immutable copies that the production credentials cannot delete.',
        'Restore-test on a schedule and record the achieved recovery time.',
        'Enable soft delete / versioning and require approval for bulk deletes.'
      ]
    },
    {
      id: 'ds-d-exhaust', types: ['datastore'], cat: 'D', risk: 'low',
      test: function () { return true; },
      title: 'Resource exhaustion against {name}',
      threat: 'Unbounded growth, expensive queries, connection-pool exhaustion or lock contention can make {name} unavailable without any need to break into it.',
      mitigations: [
        'Set quotas, growth alerts and retention/archival policies.',
        'Bound query cost and result size; add timeouts and connection limits.'
      ]
    },

    {
      id: 'ds-i-decommission', types: ['datastore'], cat: 'I', risk: 'low',
      test: function (el) { return sensitive(el); },
      title: 'Sensitive data in {name} outlives the device\'s time in service',
      threat: 'When the device is returned, repaired, resold or thrown away, {name} still holds patient data and credentials. Whoever handles it next has the device in their hands and all the time they need.',
      mitigations: [
        'Provide a sanitisation function that erases data and credentials, and say how to use it in the labeling.',
        'Encrypt with a key that can be destroyed, so erasure does not depend on overwriting every block.',
        'Revoke the device\'s identity and credentials on the server side when it leaves service.'
      ]
    },

    /* ============================= FLOW =============================== */
    {
      id: 'flow-t-cleartext', types: ['flow'], cat: 'T', risk: 'high',
      test: function (el) {
        return weakOrUnset(el, 'encryptionInTransit', 'None (cleartext)') ||
          is(el, 'protocol', 'HTTP (cleartext)', 'FTP / Telnet (cleartext)');
      },
      title: 'Traffic on "{name}" can be altered in transit',
      threat: 'The flow is not cryptographically protected, so anyone positioned on the path - a compromised hop, a rogue wifi access point, a malicious proxy - can modify requests and responses as they pass.',
      mitigations: [
        'Require TLS 1.2+ with certificate validation; redirect and HSTS any cleartext port.',
        'Use mutual TLS where both ends are services you control.',
        'Reject downgrade to plaintext rather than falling back to it.'
      ]
    },
    {
      id: 'flow-t-nointegrity', types: ['flow'], cat: 'T', risk: 'medium',
      test: function (el, ctx) { return ctx.crossings.length > 0 && weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only'); },
      title: 'No end-to-end integrity on "{name}" across a trust boundary',
      threat: 'The flow crosses a trust boundary with only hop-by-hop protection. Any intermediary that terminates TLS - a load balancer, gateway, proxy or SaaS relay - can alter the message and the receiver cannot tell.',
      mitigations: [
        'Sign messages or use a MAC so the receiver can verify the original sender.',
        'Validate signed tokens at the destination rather than trusting a header added by a proxy.',
        'Re-authorise at the destination instead of assuming the gateway did it.'
      ]
    },
    {
      id: 'flow-i-cleartext', types: ['flow'], cat: 'I', risk: 'high',
      test: function (el) {
        return weakOrUnset(el, 'encryptionInTransit', 'None (cleartext)') ||
          is(el, 'protocol', 'HTTP (cleartext)', 'FTP / Telnet (cleartext)', 'Email / SMTP');
      },
      title: 'Data on "{name}" is exposed in transit',
      threat: 'Everything carried by this flow - credentials, tokens, records - is readable to anyone who can observe the path, and a passive capture leaves no trace at either end.',
      mitigations: [
        'Encrypt in transit end to end; treat internal networks as hostile too.',
        'Keep secrets out of URLs and query strings, which are logged by every intermediary.',
        'For email or other store-and-forward transports, encrypt the payload itself rather than trusting the channel.'
      ]
    },
    {
      id: 'flow-i-crossing', types: ['flow'], cat: 'I', risk: 'medium',
      test: function (el, ctx) { return ctx.crossings.length > 0 && sensitive(el); },
      title: 'Sensitive data leaves a trust boundary on "{name}"',
      threat: 'This flow moves sensitive data across {n}. Once it is on the other side, the controls, retention rules and monitoring on this side no longer apply, and you are relying on someone else\'s.',
      mitigations: [
        'Minimise the payload: send identifiers or aggregates instead of full records where possible.',
        'Mask, tokenise or redact fields the far side does not need.',
        'Record the transfer, and confirm the receiving side\'s controls contractually and technically.'
      ]
    },
    {
      id: 'flow-i-physical', types: ['flow'], cat: 'I', risk: 'medium',
      test: function (el) { return sensitive(el) && is(el, 'protocol', 'Physical / manual transfer', 'SMB / NFS file share'); },
      title: 'Sensitive data moved by file share or physical transfer',
      threat: 'Bulk copies of sensitive data made by hand or over a file share tend to escape access control entirely: media is lost, shares are over-shared, and nobody can say where the copies ended up.',
      mitigations: [
        'Replace manual transfer with an authenticated, logged interface.',
        'Encrypt media and files at rest, and track custody.',
        'Set an expiry on the copy and verify deletion.'
      ]
    },
    {
      id: 'flow-d-flood', types: ['flow'], cat: 'D', risk: 'medium',
      test: function (el, ctx) { return ctx.exposureScore >= 1 && weakOrUnset(el, 'throttling', 'None', 'Timeouts only'); },
      title: '"{name}" can be flooded',
      threat: 'The flow crosses into untrusted territory with no throttling, so an attacker can generate traffic on it faster than the receiving side can absorb, denying service to legitimate callers.',
      mitigations: [
        'Rate limit per identity and per source at the boundary, before the expensive work happens.',
        'Set timeouts and retry budgets with backoff and jitter so retries do not amplify the flood.',
        'Put a CDN or scrubbing service in front of internet-facing entry points.'
      ]
    },
    {
      id: 'flow-d-dependency', types: ['flow'], cat: 'D', risk: 'low',
      test: function () { return true; },
      title: 'Availability of "{name}" as a dependency',
      threat: 'If this flow stops working - the far side is down, slow, rate limiting you, or the certificate expires - what happens to the caller? Silent hangs propagate outages far beyond the failed component.',
      mitigations: [
        'Set aggressive timeouts and a circuit breaker; define the degraded behaviour explicitly.',
        'Monitor certificate expiry and dependency health as first-class alerts.',
        'Queue or cache where eventual processing is acceptable.'
      ]
    },

    {
      id: 'flow-t-code-unsigned', types: ['flow'], cat: 'T', risk: 'critical',
      test: function (el) { return has(el, 'carries', 'code') && weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only'); },
      title: 'Code delivered over "{name}" is not authenticated end to end',
      threat: 'This path carries software, firmware or configuration that the receiver will run, protected by the transport at most. Anything on the path that the manufacturer does not control - a hospital proxy, a laptop, removable media - can substitute its own code.',
      mitigations: [
        'Sign the code at the source and verify the signature on the device before it is installed or executed.',
        'Treat the delivery path as untrusted from the update server to the device: transport security is an addition, not the control.',
        'Define what the receiver does when a transfer is interrupted or a signature fails, and test it.'
      ]
    },
    {
      id: 'flow-t-replay', types: ['flow'], cat: 'T', risk: 'high',
      test: function (el) { return has(el, 'carries', 'commands') && weakOrUnset(el, 'replayProtection', 'None'); },
      title: 'Commands on "{name}" can be captured and replayed',
      threat: 'A command recorded from this flow is still valid when it is sent again. An attacker does not need to forge or even understand it - only to hold it and repeat it at a moment of their choosing.',
      mitigations: [
        'Bind each command to a session and a nonce or monotonic counter, and reject anything already seen.',
        'Authenticate the counter along with the command, so it cannot be rewritten in transit.',
        'Limit how long a session, and therefore a captured message, stays valid.'
      ]
    },
    {
      id: 'flow-t-linklayer', types: ['flow'], cat: 'T', risk: 'medium',
      test: function (el) {
        return is(el, 'protocol', 'Bluetooth / BLE', 'NFC / RFID / proprietary RF') &&
          weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only');
      },
      title: '"{name}" relies on the security of the wireless link alone',
      threat: 'Pairing and link encryption are the only protection on this flow. A weakness in the radio protocol or its stack - and they are found regularly - leaves nothing underneath to protect what the device receives.',
      mitigations: [
        'Add application-layer authentication and integrity beneath the link, so the payload is protected whatever happens to the radio protocol.',
        'Use the strongest pairing mode the protocol offers and refuse to fall back to a weaker one.',
        'Reject connections the device has not been explicitly paired or provisioned for.'
      ]
    },

    /* ============================= ASSET ============================== */
    {
      id: 'asset-i-protect', types: ['asset'], cat: 'I', risk: 'medium',
      test: function (el) { return sensitive(el); },
      title: 'Confidentiality of the asset {name}',
      threat: '{name} is a protected asset carrying sensitive value. Every element that stores, carries or can reach it inherits its classification - and it is usually the elements nobody thought of (exports, reports, caches, test data) that expose it.',
      mitigations: [
        'Trace every element that touches this asset and confirm each one carries the same classification.',
        'Look for the secondary copies: exports, analytics, test fixtures, screenshots, support tooling.',
        'Define who is allowed to see it and review that list.'
      ]
    },
    {
      id: 'asset-i-credential', types: ['asset'], cat: 'I', risk: 'high',
      test: function (el) { return is(el, 'assetKind', 'Credential / secret'); },
      title: 'Exposure of the secret {name}',
      threat: 'Secrets leak through source control, build logs, container images, environment dumps, error pages and backups. A leaked secret hands over every privilege it grants, and its use by an attacker is indistinguishable from legitimate use.',
      mitigations: [
        'Hold secrets in a managed secret store; inject at runtime, never bake into images or repos.',
        'Rotate on a schedule and immediately on suspicion; make rotation cheap enough to actually do.',
        'Scan repositories, logs and images for secret material continuously.'
      ]
    },
    {
      id: 'asset-d-avail', types: ['asset'], cat: 'D', risk: 'medium',
      test: function (el) { return is(el, 'criticality', 'High', 'Critical (safety / life)'); },
      title: 'Availability of the asset {name}',
      threat: 'This asset is business- or safety-critical. Loss of access to it - destruction, encryption by ransomware, or an outage of whatever provides it - is a top-level business consequence, not just a technical one.',
      mitigations: [
        'Define the acceptable downtime and data loss (RTO/RPO) and test against them.',
        'Keep an independent recovery path that a single compromise cannot reach.',
        'Document the manual fallback that runs while the asset is unavailable.'
      ]
    },
    {
      id: 'asset-t-integrity', types: ['asset'], cat: 'T', risk: 'medium',
      test: function (el) { return is(el, 'assetKind', 'Information', 'Physical'); },
      title: 'Integrity of the asset {name}',
      threat: 'If {name} can be altered without detection, decisions made from it are wrong in a way nobody notices. Corruption of a valuable record is often more damaging, and much harder to spot, than its disclosure.',
      mitigations: [
        'Establish an authoritative source and reconcile copies against it.',
        'Keep a tamper-evident history of changes with attribution.'
      ]
    }
  ];

  /* =====================================================================
   * PATIENT SAFETY RULES
   *
   * In a medical device, a security threat matters because of what it does
   * to the patient. These rules fire on the safety-relevant functions an
   * element declares, and each one states the hazardous situation and the
   * harm so it can be reconciled with the safety risk management file
   * (ISO 14971) rather than living only in the security world.
   *
   * The three classes the tool highlights:
   *   control    - control or function of the device in a way that could
   *                cause harm to the patient
   *   alarm      - control or function that could cause incorrect alarms
   *   safetyStop - degradation of implemented safety stops
   * plus clinicalData and careDelivery as supporting cases.
   * =================================================================== */
  var SAFETY_RULES = [

    /* ------------------- device control / actuation ------------------- */
    {
      id: 'safe-control-s', fn: 'control', cat: 'S', risk: 'high',
      types: ['process', 'entity', 'flow'],
      test: function (el) { return weakOrUnset(el, 'authentication', 'None / anonymous', 'Shared secret or API key'); },
      title: 'Therapy commands to {name} are not proven to come from a legitimate source',
      hazard: 'An attacker who can reach {name} issues therapy or actuation commands that the device accepts as clinical instructions, because nothing distinguishes them from the real controller or clinician.',
      harm: 'Unintended therapy is delivered to the patient — wrong dose, wrong rate, wrong energy, or delivery to the wrong patient.',
      mitigations: [
        'Authenticate every command source cryptographically (mutual TLS, signed commands); network position is not identity.',
        'Bind commands to a session, a patient context and a monotonic sequence number so replayed or injected commands are rejected.',
        'Require confirmation at the device for changes that increase delivered therapy.'
      ]
    },
    {
      id: 'safe-control-t', fn: 'control', cat: 'T', risk: 'high',
      types: ['process', 'datastore', 'flow'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only');
        if (el.type === 'datastore') return weakOrUnset(el, 'integrity', 'None', 'Constraints / checksums');
        return weakOrUnset(el, 'inputValidation', 'None', 'Partial / deny-list');
      },
      title: 'Therapy parameters handled by {name} can be altered without detection',
      hazard: 'Dose, rate, duration, energy or programme values passing through {name} can be modified — in transit, at rest, or by malformed input the code accepts — and neither the device nor the clinician can tell the value is not the one that was prescribed.',
      harm: 'The patient receives an over-dose, under-dose or wrong therapy while the display and records show the intended value.',
      mitigations: [
        'Sign or MAC therapy parameters end to end, and verify at the point of actuation rather than at the gateway.',
        'Range-check every parameter against clinically safe limits at the device, independently of whatever sent it.',
        'Cross-check the value actually being delivered against the value that was prescribed, and alarm on divergence.'
      ]
    },
    {
      id: 'safe-control-e', fn: 'control', cat: 'E', risk: 'high',
      types: ['process'],
      test: function (el) { return weakOrUnset(el, 'authorization', 'None', 'Shared credential for everyone', 'Simple ownership check'); },
      title: 'Therapy control functions in {name} are reachable without a clinical authorisation decision',
      hazard: 'A caller who is authenticated for some other purpose — a service account, a read-only integration, a patient-facing feature — can invoke the functions that change therapy, because authorisation does not separate clinical control from everything else.',
      harm: 'Someone with no clinical authority, or malware acting as them, changes the therapy a patient is receiving.',
      mitigations: [
        'Separate therapy-control operations behind their own authorisation, deny by default, and require a clinical role.',
        'Require step-up authentication or a second person for high-consequence changes.',
        'Log every therapy-control call with the authenticated identity and the resulting parameter change.'
      ]
    },
    {
      id: 'safe-control-d', fn: 'control', cat: 'D', risk: 'high',
      types: ['process', 'flow', 'datastore'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'throttling', 'None', 'Timeouts only');
        if (el.type === 'datastore') return weakOrUnset(el, 'backup', 'None', 'Backups, never tested');
        return weakOrUnset(el, 'resilience', 'None', 'Timeouts only');
      },
      title: 'Loss of {name} removes control of therapy',
      hazard: 'Flooding, resource exhaustion or an unavailable dependency stops {name} responding. Therapy cannot be started, adjusted or — the case people forget — stopped, and the clinician may not be told that control has been lost.',
      harm: 'Therapy is interrupted, continues when it should have been stopped, or cannot be titrated while the patient deteriorates.',
      mitigations: [
        'Define and implement the safe state the device falls back to when its controller is unreachable, and test it.',
        'Keep therapy control functional and locally overridable when the network, server or cloud is unavailable.',
        'Rate limit and prioritise control traffic ahead of telemetry, logging and updates.',
        'Alarm on loss of control communication rather than failing silently.'
      ]
    },
    {
      id: 'safe-control-r', fn: 'control', cat: 'R', risk: 'medium',
      types: ['process', 'datastore'],
      test: function (el) { return weakOrUnset(el, 'logging', 'None', 'Errors only', 'Security events logged'); },
      title: 'Therapy changes at {name} cannot be reconstructed afterwards',
      hazard: 'There is no tamper-evident record tying each therapy change to an identity, a time and a patient. After an adverse event nobody can establish what the device was told to do, by whom, or whether the instruction was legitimate.',
      harm: 'A harmful setting cannot be traced, so the same hazard recurs; incident investigation, vigilance reporting and clinical defence all fail.',
      mitigations: [
        'Keep an append-only therapy audit trail: identity, timestamp, previous and new value, patient context and outcome.',
        'Retain it for the period your vigilance and post-market surveillance obligations require.',
        'Make sure the device keeps this record locally even when disconnected.'
      ]
    },

    /* ----------------------------- alarms ----------------------------- */
    {
      id: 'safe-alarm-t', fn: 'alarm', cat: 'T', risk: 'high',
      types: ['process', 'datastore', 'flow'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only');
        if (el.type === 'datastore') return weakOrUnset(el, 'integrity', 'None', 'Constraints / checksums');
        return weakOrUnset(el, 'inputValidation', 'None', 'Partial / deny-list');
      },
      title: 'Alarm conditions or thresholds at {name} can be tampered with',
      hazard: 'Alarm limits, priorities, escalation rules or the alarm messages themselves can be modified through {name}. An alarm can be silenced, downgraded, re-routed or fabricated, and the clinical team sees the altered state as the truth.',
      harm: 'A genuine deteriorating-patient alarm never reaches anyone, or false alarms are injected — driving alarm fatigue, desensitisation and unnecessary intervention.',
      mitigations: [
        'Protect alarm limits and escalation configuration with integrity checks; treat a change to them as a clinical event, not a setting.',
        'Sign alarm messages so a receiver can prove the alarm came from the device that raised it.',
        'Restrict who can change alarm limits, and record every change with the identity that made it.',
        'Annunciate locally at the device as well as remotely, so tampering with one path does not silence both.'
      ]
    },
    {
      id: 'safe-alarm-d', fn: 'alarm', cat: 'D', risk: 'high',
      types: ['process', 'flow', 'datastore'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'throttling', 'None', 'Timeouts only');
        if (el.type === 'datastore') return true;
        return weakOrUnset(el, 'resilience', 'None', 'Timeouts only');
      },
      title: 'Alarm delivery through {name} can be blocked, delayed or flooded',
      hazard: 'An attacker floods, exhausts or simply cuts {name}, so alarms are queued, dropped or delayed past the point where they are clinically useful. The inverse is equally dangerous: a flood of injected alarms buries the real one.',
      harm: 'Deterioration goes unnoticed because nobody was alerted in time, or the alert that mattered was lost among false ones.',
      mitigations: [
        'Set and verify a maximum alarm annunciation delay end to end; monitor it in service.',
        'Give alarm traffic its own prioritised, rate-limited path that ordinary traffic cannot starve.',
        'Fail loud: if the alarm path cannot be confirmed available, raise a local technical alarm.',
        'Keep an independent local annunciation that does not depend on the network at all.'
      ]
    },
    {
      id: 'safe-alarm-s', fn: 'alarm', cat: 'S', risk: 'high',
      types: ['process', 'flow', 'entity'],
      test: function (el) { return weakOrUnset(el, 'authentication', 'None / anonymous', 'Shared secret or API key'); },
      title: 'Alarms carried by {name} cannot be shown to be genuine',
      hazard: 'Anything that can reach {name} can announce an alarm, or announce that an alarm has cleared, while claiming to be a device. Receivers have no way to tell a real alarm from a forged one.',
      harm: 'False alarms cause unnecessary and potentially harmful intervention and erode trust in the alarm system; a forged "alarm cleared" hides a real one.',
      mitigations: [
        'Authenticate the alarm source; prefer per-device identity (certificates) over a shared credential.',
        'Include device identity, patient context and a timestamp inside the signed alarm payload.',
        'Reconcile remote alarm state against the device periodically instead of trusting the last message received.'
      ]
    },
    {
      id: 'safe-alarm-r', fn: 'alarm', cat: 'R', risk: 'medium',
      types: ['process', 'datastore'],
      test: function (el) { return weakOrUnset(el, 'logging', 'None', 'Errors only', 'Security events logged'); },
      title: 'Alarm history at {name} is not reliable evidence',
      hazard: 'Whether an alarm fired, when it was annunciated, who acknowledged it and when it cleared is not recorded tamper-evidently at {name}.',
      harm: 'After an adverse event it cannot be established whether the alarm system worked, so a systemic alarm failure stays invisible and uncorrected.',
      mitigations: [
        'Log every alarm raise, annunciate, acknowledge, silence and clear event with identity and timestamp.',
        'Store alarm history where the clinical or service user cannot edit it, and synchronise clocks.',
        'Review silenced and repeatedly-acknowledged alarms as a safety signal.'
      ]
    },

    /* ------------------------- safety stops --------------------------- */
    {
      id: 'safe-stop-t', fn: 'safetyStop', cat: 'T', risk: 'high',
      types: ['process', 'datastore', 'flow'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only');
        if (el.type === 'datastore') return weakOrUnset(el, 'integrity', 'None', 'Constraints / checksums');
        return weakOrUnset(el, 'inputValidation', 'None', 'Partial / deny-list');
      },
      title: 'Safety limits or interlock configuration at {name} can be modified',
      hazard: 'The hard limits, dose caps, drug library, interlock rules or fail-safe configuration held or carried by {name} can be changed by an attacker. The protective function still appears present but no longer constrains anything meaningful.',
      harm: 'The last barrier before harm is removed: a dose or energy that the interlock existed to prevent is delivered, and nothing intervenes.',
      mitigations: [
        'Hold safety limits in signed, integrity-checked configuration verified at load and periodically at run time.',
        'Enforce an absolute hard limit in firmware or hardware that no configuration or network message can widen.',
        'Treat a change to a safety limit as a controlled change: authenticated, authorised, logged, and visible to the clinician.',
        'Alarm when the running limits differ from the approved set.'
      ]
    },
    {
      id: 'safe-stop-e', fn: 'safetyStop', cat: 'E', risk: 'high',
      types: ['process'],
      test: function (el) { return weakOrUnset(el, 'authorization', 'None', 'Shared credential for everyone', 'Simple ownership check'); },
      title: 'The safety stop in {name} can be overridden without proper authority',
      hazard: 'Override, service, maintenance or "clinical justification" paths that disable the interlock are reachable by a caller who should not have them — a normal user, a service tool, or anything that has learned the shared override credential.',
      harm: 'The protective stop is bypassed and the patient is exposed to exactly the hazard it was implemented to control.',
      mitigations: [
        'Require a distinct, strongly authenticated role for any override, with per-use authorisation rather than a mode that stays on.',
        'Make overrides time-boxed and self-expiring, and annunciate continuously while one is active.',
        'Log every override with identity, reason and duration, and review them as a safety signal.',
        'Remove service backdoors and default maintenance credentials from production devices.'
      ]
    },
    {
      id: 'safe-stop-d', fn: 'safetyStop', cat: 'D', risk: 'high',
      types: ['process', 'flow'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'throttling', 'None', 'Timeouts only');
        return weakOrUnset(el, 'resilience', 'None', 'Timeouts only', 'Rate limiting / quotas');
      },
      title: 'The safety stop in {name} may not run when it is needed',
      hazard: 'Resource exhaustion, flooding or a hung dependency starves the watchdog, monitor or interlock logic in {name}. The protective function is not removed — it simply does not get to execute in time, or cannot reach the actuator to stop it.',
      harm: 'The device continues in an unsafe state because the mechanism that should have stopped it never ran.',
      mitigations: [
        'Run the safety monitor independently of the application: separate task, separate watchdog, ideally separate processor.',
        'Give it a guaranteed execution budget that untrusted work cannot consume, and a hardware watchdog behind it.',
        'Design the failure direction deliberately: on loss of the monitor, the device goes to the safe state rather than continuing.',
        'Test the interlock under load and under attack conditions, not only on an idle bench.'
      ]
    },

    /* ------------------- clinical data and care delivery -------------- */
    {
      id: 'safe-data-t', fn: 'clinicalData', cat: 'T', risk: 'high',
      types: ['process', 'datastore', 'flow'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'flowIntegrity', 'None', 'Transport (TLS) only');
        if (el.type === 'datastore') return weakOrUnset(el, 'integrity', 'None', 'Constraints / checksums');
        return weakOrUnset(el, 'inputValidation', 'None', 'Partial / deny-list');
      },
      title: 'Clinical data at {name} can be altered or substituted',
      hazard: 'Measurements, images, results or the patient identity attached to them can be modified through {name}, or the data of one patient can be presented as another\'s, without the clinician being able to detect it.',
      harm: 'A clinician diagnoses or treats on wrong data: missed condition, unnecessary treatment, or the right treatment given to the wrong patient.',
      mitigations: [
        'Bind clinical data to patient identity cryptographically and verify it at the point of display.',
        'Sign results at the source; verify signatures before a result is used clinically.',
        'Detect and flag stale data rather than displaying a last-known value as current.'
      ]
    },
    {
      id: 'safe-data-d', fn: 'clinicalData', cat: 'D', risk: 'high',
      types: ['process', 'datastore', 'flow'],
      test: function (el) {
        if (el.type === 'flow') return weakOrUnset(el, 'throttling', 'None', 'Timeouts only');
        if (el.type === 'datastore') return weakOrUnset(el, 'backup', 'None', 'Backups, never tested');
        return weakOrUnset(el, 'resilience', 'None', 'Timeouts only');
      },
      title: 'Clinical data from {name} may be unavailable when a decision has to be made',
      hazard: 'An attack, an outage or a ransomware event makes {name} unavailable at the moment a clinician needs the data it holds or carries.',
      harm: 'Treatment is delayed, or a decision is made without information that was available yesterday.',
      mitigations: [
        'Define the downtime procedure and make sure clinicians have practised it.',
        'Keep an independent, offline-capable copy of data needed for urgent care.',
        'Cache the most recent values locally with an explicit staleness indicator.'
      ]
    },
    {
      id: 'safe-care-d', fn: 'careDelivery', cat: 'D', risk: 'medium',
      types: ['process', 'datastore', 'flow', 'entity'],
      test: function () { return true; },
      title: 'Loss of {name} delays or prevents care',
      hazard: '{name} is on the path for delivering care. A denial-of-service, ransomware event or dependency outage removes it, and the clinical workflow it supports stops.',
      harm: 'Treatment is delayed or diverted; in a time-critical pathway that delay is itself the harm.',
      mitigations: [
        'Agree the maximum tolerable downtime with the clinical service and design to it.',
        'Provide a documented, rehearsed manual fallback that does not depend on the compromised system.',
        'Segment the device network so an outage elsewhere in the hospital cannot take clinical care down with it.'
      ]
    }
  ];

  /* ---------------------------------------------------------------------
   * Cross-element rules: a missing control on a flow is usually a threat
   * against the element on the receiving end, so those findings are attached
   * there instead of to the line.
   * ------------------------------------------------------------------- */
  var FLOW_RULES = [
    {
      id: 'x-flow-s-noauth', cat: 'S', risk: 'high',
      targets: ['process', 'datastore'],
      test: function (flow) { return weakOrUnset(flow, 'authentication', 'None / anonymous'); },
      title: 'Unauthenticated inbound flow "{flow}"',
      threat: 'Requests arriving over "{flow}" from {source} carry no proof of who sent them. {name} therefore cannot distinguish a legitimate caller from anyone else who can reach that interface.',
      mitigations: [
        'Authenticate the flow itself: mutual TLS, a signed service token or a request signature.',
        'Reject requests whose identity cannot be verified rather than defaulting to a shared identity.',
        'Do not treat "it came from inside the network" as authentication.'
      ]
    },
    {
      id: 'x-flow-e-crossing', cat: 'E', risk: 'high',
      targets: ['process', 'datastore'],
      test: function (flow, ctx) {
        return ctx.crossings.length > 0 && weakOrUnset(flow, 'authorization', 'None', 'Shared credential for everyone');
      },
      title: 'Privilege crosses a trust boundary into {name}',
      threat: '"{flow}" enters {name} across {n} without an authorisation decision of its own. Whatever the caller can request, {name} will perform - so the trust of the far side becomes the trust of this side.',
      mitigations: [
        'Re-authorise at the boundary: the receiving element makes its own decision from the caller identity.',
        'Grant the calling identity the narrowest set of operations that flow actually needs.',
        'Treat everything arriving from across the boundary as untrusted input as well.'
      ]
    },
    {
      id: 'x-flow-e-debug', cat: 'E', risk: 'high',
      targets: ['process', 'datastore'],
      test: function (flow) { return weak(flow, 'interfaceState', 'Debug / test interface', 'Built in but unused / dormant'); },
      title: 'Debug or dormant interface "{flow}" reaches {name}',
      threat: '"{flow}" is not part of the intended use, but it is still there. Development and unused interfaces are rarely held to the access control of the clinical ones, and through this one {source} reaches {name} directly.',
      mitigations: [
        'Remove or disable debug, test and unused interfaces before the product ships, and verify on a production unit that they are gone.',
        'Where an interface has to remain, require the same authentication and authorisation as any other entry point.',
        'Show that dormant functionality cannot be activated, and seal ports that should never be opened.'
      ]
    },
    {
      id: 'x-flow-e-service', cat: 'E', risk: 'high',
      targets: ['process', 'datastore'],
      test: function (flow) {
        return weak(flow, 'interfaceState', 'Service / maintenance only') &&
          !is(flow, 'authentication', 'Multi-factor', 'Client certificate (mTLS)');
      },
      title: 'Service access over "{flow}" into {name} lacks strong authentication',
      threat: '"{flow}" exists for maintenance and carries the privilege that goes with it, yet nothing stronger than a shared or single-factor credential stands in front of it. Service credentials are passed between people, written down and rarely changed.',
      mitigations: [
        'Require multi-factor or certificate-based authentication for service and maintenance access.',
        'Issue service credentials per person and per device, time-limited, and revoke them when no longer needed.',
        'Log every service session and make an open one visible at the device.'
      ]
    }
  ];

  /* ---------------------------------------------------------------------
   * How each rule lines up with the FDA premarket guidance.
   *
   * Every finding is filed under one of the five security objectives
   * (section IV.B), one of the eight security control categories (section
   * V.B.1, Appendix 1) and, where it applies, the lifecycle stages a threat
   * model is expected to capture (section V.A.1). The STRIDE letter decides
   * the default; the tables below hold the rules that differ.
   * ------------------------------------------------------------------- */
  var OBJECTIVE_BY_CAT = {
    S: 'authenticity', T: 'authenticity', R: 'authenticity',
    I: 'confidentiality', D: 'availability', E: 'authorization'
  };
  var CONTROL_BY_CAT = {
    S: 'authn', T: 'integrity', R: 'logging', I: 'confidentiality', D: 'resilience', E: 'authz'
  };
  var OBJECTIVE_OF = {
    'proc-t-update-unauth': 'updatability', 'proc-t-update-none': 'updatability',
    'proc-t-update-rollback': 'updatability', 'proc-e-unsupported': 'updatability',
    'flow-t-code-unsigned': 'updatability', 'proc-t-sbom': 'updatability',
    'ds-t-write': 'authorization', 'proc-i-authz': 'authorization'
  };
  var CONTROL_OF = {
    'proc-t-update-unauth': 'update', 'proc-t-update-none': 'update',
    'proc-t-update-rollback': 'update', 'proc-e-unsupported': 'update',
    'flow-t-code-unsigned': 'update', 'proc-t-sbom': 'update',
    'proc-i-sharedkeys': 'crypto', 'proc-i-softkeys': 'crypto',
    'flow-t-cleartext': 'crypto', 'flow-i-cleartext': 'crypto', 'flow-t-linklayer': 'crypto',
    'ds-i-rest': 'crypto', 'asset-i-credential': 'crypto',
    'flow-t-replay': 'authn', 'flow-t-nointegrity': 'authn', 'safe-control-t': 'integrity',
    'ds-t-write': 'authz', 'proc-i-authz': 'authz', 'ds-i-access': 'authn',
    'x-flow-e-service': 'authn', 'proc-e-chain': 'integrity'
  };
  var LIFECYCLE_OF = {
    'proc-t-code': ['supplyChain'],
    'proc-t-sbom': ['supplyChain'],
    'proc-e-unsupported': ['supplyChain', 'maintenance'],
    'proc-i-sharedkeys': ['manufacturing', 'deployment'],
    'proc-i-softkeys': ['manufacturing'],
    'asset-i-credential': ['manufacturing'],
    'x-flow-e-debug': ['manufacturing', 'deployment'],
    'proc-i-verbose': ['deployment'],
    'flow-t-linklayer': ['interoperation'],
    'flow-t-nointegrity': ['interoperation'],
    'flow-i-crossing': ['interoperation'],
    'x-flow-s-noauth': ['interoperation'],
    'x-flow-e-crossing': ['interoperation'],
    'proc-t-update-unauth': ['maintenance'],
    'proc-t-update-none': ['maintenance'],
    'proc-t-update-rollback': ['maintenance'],
    'flow-t-code-unsigned': ['maintenance'],
    'x-flow-e-service': ['maintenance'],
    'ds-i-decommission': ['decommission']
  };

  /** The FDA classification of one rule, by its id and STRIDE letter. */
  function fdaTags(ruleId, cat) {
    return {
      objective: OBJECTIVE_OF[ruleId] || OBJECTIVE_BY_CAT[cat],
      control: CONTROL_OF[ruleId] || CONTROL_BY_CAT[cat],
      lifecycle: (LIFECYCLE_OF[ruleId] || []).slice()
    };
  }

  /* ---------------------------------------------------------------------
   * Context: exposure and impact multipliers derived from the diagram
   * ------------------------------------------------------------------- */
  function impactScore(el) {
    switch (val(el, 'dataClassification')) {
      case 'Restricted (PII / PHI / PCI)': return 2;
      case 'Confidential': return 2;
      case 'Internal': return 1;
      case 'Public': return 0;
      default: return 1; /* unknown - assume moderate, and flag the gap */
    }
  }

  function exposureScoreFor(model, el) {
    if (el.type === 'process') {
      switch (val(el, 'exposure')) {
        case 'Internet-facing': return 2;
        case 'Partner / DMZ': return 2;
        /* FDA V.A.1: a hospital network is assumed hostile unless the model
           says otherwise, so "internal" is still reachable by an adversary. */
        case 'Internal network': return TM.assumesHostileNetwork(model) ? 1 : 0;
        case 'Isolated / offline': return 0;
        default: break;
      }
    }
    if (el.type === 'entity') {
      if (is(el, 'trustLevel', 'Untrusted (anonymous)')) return 2;
      if (is(el, 'trustLevel', 'Semi-trusted (authenticated)')) return 1;
      if (is(el, 'entityKind', 'External system', 'Third-party service')) return 2;
    }
    if (el.type === 'flow') {
      var crossings = TM.boundariesCrossed(model, el);
      if (!crossings.length) return 0;
      var perimeter = crossings.some(function (b) {
        return is(b, 'boundaryKind', 'Internet / DMZ perimeter', 'Third-party or vendor', 'Tenant / customer');
      });
      return perimeter ? 2 : 1;
    }
    /* Nodes inherit exposure from the flows that reach them. */
    var touching = TM.flowsFor(model, el.id);
    var score = 0;
    touching.forEach(function (f) {
      if (TM.boundariesCrossed(model, f).length) score = Math.max(score, 1);
      var other = TM.nodeById(model, f.from === el.id ? f.to : f.from);
      if (other && other.type === 'entity' && is(other, 'trustLevel', 'Untrusted (anonymous)')) score = 2;
    });
    return score;
  }

  function buildContext(model, el) {
    var crossings = el.type === 'flow' ? TM.boundariesCrossed(model, el) : [];
    return {
      model: model,
      crossings: crossings,
      crossingNames: crossings.map(function (b) { return TM.label(b); }),
      impact: impactScore(el),
      exposureScore: exposureScoreFor(model, el),
      isAsset: !!el.isAsset
    };
  }

  /* ---------------------------------------------------------------------
   * Exploitability x security impact
   *
   * Two axes, each High / Medium / Low, read off the profile's matrix.
   * Severity of harm is deliberately not an input: it belongs to the ISO 14971
   * safety process, which receives the threat through the safety hand-off.
   * ------------------------------------------------------------------- */

  /* Which STRIDE categories can reach each safety function. Spoofing,
     tampering and elevation change what a control path does; denial of
     service removes it. Clinical data is reached by anything that makes it
     wrong or missing; care delivery is an availability function. Information
     disclosure and repudiation do not by themselves reach the patient. */
  TM.SAFETY_REACH = {
    control: ['S', 'T', 'D', 'E'],
    alarm: ['S', 'T', 'D', 'E'],
    safetyStop: ['S', 'T', 'D', 'E'],
    clinicalData: ['S', 'T', 'D'],
    careDelivery: ['D']
  };

  var RADIO = ['Bluetooth / BLE', 'NFC / RFID / proprietary RF'];
  var PHYSICAL = ['Physical / manual transfer', 'USB / serial'];
  var STRONG_AUTH = ['Multi-factor', 'Client certificate (mTLS)'];
  var HARDCODED = 'Hardcoded, default or shared across devices';

  function hostile(n) {
    return !!n && (TM.isThreatActor(n) || (n.type === 'entity' && is(n, 'trustLevel', 'Untrusted (anonymous)')));
  }
  function semiTrusted(n) {
    return !!n && n.type === 'entity' && is(n, 'trustLevel', 'Semi-trusted (authenticated)');
  }

  /** The data flows an attacker could use to reach this element. */
  function pathFlows(model, el) {
    if (el.type === 'flow') return [el];
    return TM.flowsFor(model, el.id);
  }

  /**
   * Exploitability: start from the access level the diagram implies, raise it
   * to High for no or default credentials on a reachable element, then drop
   * one level for strong authentication or mutual TLS on the path.
   */
  function exploitabilityFor(model, el, ctx, viaFlow) {
    /* A threat raised through one inbound flow is still reached through
       anything that can talk to the receiving element. */
    var flows = pathFlows(model, el);
    var why = [];
    var level = 'L';
    function raise(to, reason) {
      if (TM.AXIS_KEYS.indexOf(to) < TM.AXIS_KEYS.indexOf(level)) level = to;
      if (why.indexOf(reason) === -1) why.push(reason);
    }

    if (hostile(el)) raise('H', 'is an untrusted or threat actor');
    if (ctx.exposureScore >= 2) raise('H', 'internet- or partner-facing, or crosses an external boundary');
    flows.forEach(function (f) {
      var ends = [TM.nodeById(model, f.from), TM.nodeById(model, f.to)].filter(function (n) { return n && n.id !== el.id; });
      ends.forEach(function (n) {
        if (hostile(n)) raise('H', 'reachable directly from ' + TM.label(n));
        else if (semiTrusted(n)) raise('M', 'needs the account of ' + TM.label(n));
      });
      if (is(f, 'protocol', RADIO[0], RADIO[1])) raise('H', 'within radio range (' + val(f, 'protocol') + ')');
      if (is(f, 'protocol', PHYSICAL[0], PHYSICAL[1])) raise('M', 'needs unsupervised physical access');
      if (is(f, 'interfaceState', 'Service / maintenance only', 'Debug / test interface')) raise('M', 'via a ' + String(val(f, 'interfaceState')).toLowerCase().replace(' only', '') + ' interface');
    });
    if (ctx.exposureScore === 1) {
      raise('M', TM.assumesHostileNetwork(model) && el.type === 'process' && is(el, 'exposure', 'Internal network')
        ? 'on the internal network, which is assumed hostile'
        : 'one step behind a trust boundary');
    }
    if (el.type === 'process' && unset(el, 'exposure') && level === 'L') {
      raise('M', 'exposure not stated, so assumed reachable');
    }
    if (level === 'L') why.push('no path from outside on the diagram: needs insider access or a chain of steps');

    /* Cleartext on a network assumed hostile (FDA V.A.1): an on-path attacker
       reads or rewrites it with free tools. */
    var wire = el.type === 'flow' ? el : viaFlow;
    if (wire && level !== 'L' && TM.assumesHostileNetwork(model) && is(wire, 'encryptionInTransit', 'None (cleartext)') &&
        !unset(wire, 'protocol') && !is(wire, 'protocol', PHYSICAL[0], PHYSICAL[1], 'Other')) {
      raise('H', 'cleartext on a network assumed hostile');
    }

    /* No or default credentials make a reachable element trivially usable. */
    var noCreds = level !== 'L' && (
      is(el, 'authentication', 'None / anonymous') || is(el, 'keyManagement', HARDCODED) ||
      (viaFlow && is(viaFlow, 'authentication', 'None / anonymous')));
    if (noCreds) {
      raise('H', is(el, 'keyManagement', HARDCODED) ? 'default or shared credentials' : 'no authentication');
    }

    /* Strong authentication on the path costs the attacker a step. */
    var strong = is(el, 'authentication', STRONG_AUTH[0], STRONG_AUTH[1]) ||
      ((viaFlow ? [viaFlow] : flows).length > 0 && (viaFlow ? [viaFlow] : flows).every(function (f) {
        return is(f, 'authentication', STRONG_AUTH[0], STRONG_AUTH[1]) || is(f, 'encryptionInTransit', 'Mutual TLS');
      }));
    var dropped = false;
    if (strong && !noCreds && level !== 'L') {
      level = level === 'H' ? 'M' : 'L';
      dropped = true;
      why.push('one level lower: strong authentication or mutual TLS on the path');
    }
    return { level: level, derived: level, reasons: why, dropped: dropped };
  }

  /**
   * Security impact. High only when a safety function of the element is
   * reachable by this STRIDE category; that is also what hands the threat off
   * to the safety file. Scale (one patient or many) is recorded, not scored.
   */
  function impactFor(el, cat, rule) {
    var fns = TM.safetyFunctionsOf(el).filter(function (k) {
      return (!rule.fn || rule.fn === k) && (TM.SAFETY_REACH[k] || []).indexOf(cat) !== -1;
    });
    if (fns.length) {
      return {
        level: 'H', safetyFunctions: fns,
        reasons: ['can affect patient safety: ' + fns.map(function (k) { return TM.safetyFunction(k).short; }).join(', ')]
      };
    }
    var unclassified = unset(el, 'dataClassification');
    var dataM = sensitive(el) || unclassified;
    var credential = is(el, 'assetKind', 'Credential / secret') ||
      is(el, 'keyManagement', HARDCODED, 'Unique per device, stored in software');
    var functional = el.type === 'process' || has(el, 'carries', 'commands') || has(el, 'carries', 'code');
    var why = [];
    if (cat === 'I' || cat === 'S' || cat === 'T' || cat === 'E') {
      if (dataM) why.push(unclassified ? 'data not classified, so assumed sensitive' : 'Restricted or Confidential data');
      if (credential) why.push('credentials or keys');
      if (cat !== 'I' && functional) why.push('alters what the device does, with no safety function reached');
    }
    if (cat === 'D' && !is(el, 'criticality', 'Low')) {
      why.push('loss of a function with no safety effect');
    }
    if (why.length) return { level: 'M', safetyFunctions: [], reasons: why };
    return { level: 'L', safetyFunctions: [], reasons: ['no meaningful effect on the patient, the data or the function'] };
  }

  /**
   * The security risk of one finding.
   *
   * A user-entered CVSS v4.0 assessment wins when the profile says so;
   * otherwise exploitability x impact is read off the profile's matrix. Both
   * axes are computed either way, because the safety hand-off follows the
   * diagram, not the score.
   */
  function severityFor(profile, rule, el, ctx, cat, assessment, override, exploit, impact) {
    if (override) {
      exploit = {
        level: override.level, derived: exploit.level, reasons: exploit.reasons, dropped: exploit.dropped,
        override: { rationale: override.rationale, updated: override.updated || '' }
      };
    }
    var base = { exploitability: exploit.level, impact: impact.level, exploit: exploit, impactInfo: impact };
    if (assessment && profile.cvss && profile.cvss.useWhenPresent) {
      return Object.assign(base, {
        label: assessment.severity,
        color: TM.CVSS4.color(assessment.severity),
        score: assessment.score,
        sort: 100 + assessment.score,   /* scored threats sort above modelled ones */
        source: 'CVSS 4.0',
        vector: assessment.vector,
        rationale: assessment.rationale || ''
      });
    }
    if (rule.risk === 'info') {
      /* Teaching prompts stay informational however bad the surroundings are. */
      var info = profile.levels[0];
      return Object.assign(base, { label: info.label, color: info.color, score: 0, sort: 0, source: 'info' });
    }
    var level = TM.riskFromMatrix(profile, exploit.level, impact.level);
    var rank = profile.levels.indexOf(level);
    return Object.assign(base, {
      label: level.label,
      color: level.color,
      score: exploit.level + '×' + impact.level,
      /* rank first, then exploitability, then impact */
      sort: rank * 10 + (2 - TM.AXIS_KEYS.indexOf(exploit.level)) * 3 + (2 - TM.AXIS_KEYS.indexOf(impact.level)),
      source: 'model'
    });
  }

  function fill(text, el, ctx, extra) {
    var out = text.replace(/\{name\}/g, TM.label(el));
    out = out.replace(/\{n\}/g, ctx.crossingNames.length
      ? 'the trust boundary "' + ctx.crossingNames.join('" / "') + '"'
      : 'a trust boundary');
    if (extra) {
      Object.keys(extra).forEach(function (k) {
        out = out.replace(new RegExp('\\{' + k + '\\}', 'g'), extra[k]);
      });
    }
    return out;
  }

  /* ---------------------------------------------------------------------
   * Analysis
   * ------------------------------------------------------------------- */

  /**
   * Run the rule engine over a model.
   * @returns {{findings: Array, coverage: Array, gaps: Array, stats: Object}}
   */
  TM.analyze = function (model) {
    var findings = [];
    var gaps = [];
    var seq = 0;
    var profile = TM.scoringOf(model);
    var assessments = model.assessments || {};

    var overrides = model.exploitability || {};

    function assessmentFor(elementId, ruleId) {
      return assessments[TM.assessmentKey(elementId, ruleId)] || null;
    }
    /** Exploitability, impact and the security risk of one finding. */
    function rate(rule, el, ctx, ruleId, assessment, viaFlow) {
      /* a flow-derived threat is judged by the element it lands on */
      var exploit = exploitabilityFor(model, el, viaFlow ? buildContext(model, el) : ctx, viaFlow || null);
      var impact = impactFor(el, rule.cat, rule);
      var override = overrides[TM.assessmentKey(el.id, ruleId)] || null;
      return severityFor(profile, rule, el, ctx, rule.cat, assessment, override, exploit, impact);
    }

    var elements = model.nodes.filter(function (n) { return n.type !== 'boundary'; })
      .concat(model.flows);

    elements.forEach(function (el) {
      var ctx = buildContext(model, el);
      var applicable = TM.APPLICABILITY[el.type] || [];

      RULES.forEach(function (rule) {
        if (rule.types.indexOf(el.type) === -1) return;
        if (applicable.indexOf(rule.cat) === -1) return;
        var hit;
        try { hit = rule.test(el, ctx); } catch (e) { hit = false; }
        if (!hit) return;
        seq += 1;
        var assessment = assessmentFor(el.id, rule.id);
        findings.push({
          ref: 'T-' + pad(seq),
          ruleId: rule.id,
          elementId: el.id,
          elementType: el.type,
          elementLabel: TM.label(el),
          category: rule.cat,
          title: fill(rule.title, el, ctx),
          threat: fill(rule.threat, el, ctx),
          mitigations: rule.mitigations.slice(),
          baseRisk: rule.risk,
          severity: rate(rule, el, ctx, rule.id, assessment),
          cvss: assessment,
          existingControls: (el.existingControls || '').trim(),
          crossings: ctx.crossingNames.slice()
        });
      });

      /* Patient safety rules, one pass per safety function declared. */
      var safetyFns = TM.safetyFunctionsOf(el);
      safetyFns.forEach(function (fnKey) {
        var fnDef = TM.safetyFunction(fnKey);
        SAFETY_RULES.forEach(function (rule) {
          if (rule.fn !== fnKey) return;
          if (rule.types.indexOf(el.type) === -1) return;
          if (applicable.indexOf(rule.cat) === -1) return;
          var hit;
          try { hit = rule.test(el, ctx); } catch (e) { hit = false; }
          if (!hit) return;
          seq += 1;
          var assessment = assessmentFor(el.id, rule.id);
          findings.push({
            ref: 'T-' + pad(seq),
            ruleId: rule.id,
            elementId: el.id,
            elementType: el.type,
            elementLabel: TM.label(el),
            category: rule.cat,
            title: fill(rule.title, el, ctx),
            threat: fill(rule.hazard, el, ctx),
            mitigations: rule.mitigations.slice(),
            baseRisk: rule.risk,
            severity: rate(rule, el, ctx, rule.id, assessment),
            cvss: assessment,
            existingControls: (el.existingControls || '').trim(),
            crossings: ctx.crossingNames.slice(),
            /* --- patient safety --- */
            safety: {
              fn: fnKey,
              fnLabel: fnDef.label,
              fnShort: fnDef.short,
              hazard: fill(rule.hazard, el, ctx),
              harm: rule.harm,
              severityOfHarm: val(el, 'harmSeverity'),
              softwareSafetyClass: val(el, 'softwareSafetyClass'),
              fileRef: (el.props && el.props.safetyFileRef) || '',
              notes: (el.props && el.props.safetyNotes) || ''
            }
          });
        });
      });

      /* Coverage gaps: categories the modeller has not answered. */
      var unanswered = TM.fieldsFor(el.type).filter(function (f) {
        return f.type !== 'text' && !f.optional && TM.isUnset(val(el, f.key));
      }).map(function (f) { return f.label; });
      if (unanswered.length) {
        gaps.push({
          elementId: el.id,
          elementLabel: TM.label(el),
          elementType: el.type,
          fields: unanswered,
          noDescription: !(el.description || '').trim()
        });
      }
    });

    /* Flow-derived findings attached to the receiving element. */
    model.flows.forEach(function (flow) {
      var ctx = buildContext(model, flow);
      var target = TM.nodeById(model, flow.to);
      var source = TM.nodeById(model, flow.from);
      if (!target || !source) return;
      FLOW_RULES.forEach(function (rule) {
        if (rule.targets.indexOf(target.type) === -1) return;
        if ((TM.APPLICABILITY[target.type] || []).indexOf(rule.cat) === -1) return;
        var hit;
        try { hit = rule.test(flow, ctx); } catch (e) { hit = false; }
        if (!hit) return;
        seq += 1;
        var extra = { flow: TM.label(flow), source: TM.label(source) };
        /* Keyed on the flow as well, so one rule can fire once per inbound flow. */
        var xRuleId = rule.id + ':' + flow.id;
        var xAssessment = assessmentFor(target.id, xRuleId);
        findings.push({
          ref: 'T-' + pad(seq),
          ruleId: xRuleId,
          elementId: target.id,
          elementType: target.type,
          elementLabel: TM.label(target),
          category: rule.cat,
          title: fill(rule.title, target, ctx, extra),
          threat: fill(rule.threat, target, ctx, extra),
          mitigations: rule.mitigations.slice(),
          baseRisk: rule.risk,
          severity: rate(rule, target, ctx, xRuleId, xAssessment, flow),
          cvss: xAssessment,
          existingControls: (target.existingControls || '').trim(),
          via: TM.label(flow),
          crossings: ctx.crossingNames.slice()
        });
      });
    });

    /* -------------------------------------------------------------------
     * FDA classification and risk treatment.
     *
     * The severity above is the risk as the diagram stands: pre-mitigation.
     * A recorded treatment supplies the decision, the control, the residual
     * (post-mitigation) risk and the evidence.
     * ----------------------------------------------------------------- */
    var treatments = model.treatments || {};
    var levelRank = {};
    profile.levels.forEach(function (lv, i) { levelRank[lv.label] = i; });
    var acceptable = (model.meta && model.meta.acceptableResidual) || '';
    var acceptableRank = levelRank[acceptable];

    findings.forEach(function (f) {
      var owner = TM.elementById(model, f.elementId);
      f.fda = fdaTags(f.ruleId.split(':')[0], f.category);
      /* Scale is recorded, not scored: a fleet-wide secret makes one compromise many. */
      f.multiPatient = !!owner && (is(owner, 'harmScope', TM.SCOPE_MULTI) || is(owner, 'keyManagement', HARDCODED));
      f.exploitability = f.severity.exploitability;
      f.impact = f.severity.impact;
      /* The documented link to ISO 14971: a threat that can reach a safety
         function is passed to the safety file as a cause of a hazardous
         situation. Computed from the diagram, so a CVSS score does not change it. */
      f.safetyHandoff = f.severity.impact === 'H' && f.baseRisk !== 'info';
      f.handoffFunctions = f.severity.impactInfo.safetyFunctions.slice();
      f.useCases = owner ? TM.useCasesOf(owner) : [];

      var t = treatments[TM.assessmentKey(f.elementId, f.ruleId)] || null;
      f.treatment = t;
      if (!t) {
        /* Undecided: what remains is the whole of the risk. */
        f.residual = { status: TM.TREATMENT_OPEN, open: true, label: f.severity.label, color: f.severity.color };
      } else {
        var known = levelRank[t.residual] !== undefined;
        f.residual = {
          status: t.status,
          open: false,
          label: t.residual || '',
          color: known ? profile.levels[levelRank[t.residual]].color : '#7d8ba6',
          exceeds: known && acceptableRank !== undefined && levelRank[t.residual] > acceptableRank,
          needsEvidence: TM.treatmentStatus(t.status).needs === 'control' && !t.evidence
        };
      }
    });

    /* -------------------------------------------------------------------
     * Where each threat sits on the diagram: the data flow it travels, the
     * trust boundaries that flow crosses, and the entry point it comes in by.
     * ----------------------------------------------------------------- */
    var surface = TM.attackSurface(model);
    findings.forEach(function (f) {
      var flowId = f.elementType === 'flow' ? f.elementId
        : (f.ruleId.indexOf(':') !== -1 ? f.ruleId.split(':').slice(1).join(':') : null);
      var info = flowId && surface.flows[flowId];
      if (info) {
        f.path = { flow: info.id, entry: info.entry, surface: info.surface, boundaries: info.boundaries.slice() };
      } else {
        /* A threat on an element is reached through the entry points that lead into it. */
        var via = surface.entries.filter(function (e) {
          return e.flow.to === f.elementId || (e.flow.bidirectional && e.flow.from === f.elementId);
        });
        f.path = { flow: '', entry: '', surface: '', boundaries: [], reachedVia: via.map(function (e) { return e.id; }) };
      }
    });

    /* Model-level observations. */
    var notes = [];
    if (TM.assumesHostileNetwork(model) && model.nodes.length && !surface.actors.length) {
      notes.push('The network is assumed hostile, but the diagram does not show where an attacker starts. Add a threat ' +
        'actor outside the customer network and connect it to what it can reach - DNS, DHCP, NTP, a report server - ' +
        'so the attack paths are drawn rather than implied.');
    }
    var generic = model.flows.filter(function (f) { return TM.genericFlowReasons(f).length; });
    if (generic.length) {
      notes.push(generic.length + (generic.length === 1 ? ' data flow is' : ' data flows are') +
        ' generic: ' + generic.map(function (f) {
          return surface.flowId[f.id] + ' ' + TM.label(f) + ' (' + TM.genericFlowReasons(f).join(', ') + ')';
        }).join('; ') + '. A flow needs a name, a protocol and what it carries before it can be reviewed.');
    }
    var unzoned = model.nodes.filter(function (n) { return n.type === 'boundary' && !TM.zone(n.props && n.props.trustZone); });
    if (unzoned.length) {
      notes.push('No trust zone is set for ' + unzoned.map(function (b) {
        return surface.boundaryId[b.id] + ' ' + TM.label(b);
      }).join(', ') + '. Say whether each boundary encloses an untrusted network, manufacturer-managed infrastructure ' +
        'or trusted device internals.');
    }
    if (!TM.assumesHostileNetwork(model)) {
      notes.push('This model assumes internal networks are trusted, so elements on them are analysed as unexposed. ' +
        'FDA recommends the opposite assumption - that an adversary controls the network and can alter, drop and ' +
        'replay packets - so the justification for this one belongs in the stated assumptions.');
    }
    if (!model.nodes.some(function (n) { return n.type === 'boundary'; })) {
      notes.push('No trust boundary is drawn. STRIDE gets most of its value from what crosses a boundary - add at least one (internet edge, machine boundary, tenant, third party) and the flows crossing it will be analysed more strictly.');
    }
    var orphans = model.nodes.filter(function (n) {
      return n.type !== 'boundary' && n.type !== 'asset' && !TM.flowsFor(model, n.id).length;
    });
    if (orphans.length) {
      notes.push('Not connected by any data flow: ' + orphans.map(TM.label).join(', ') +
        '. An element with no flows has no attack surface in the diagram - either connect it or remove it.');
    }
    if (!model.flows.length && model.nodes.length) {
      notes.push('The diagram has no data flows yet. Threats live on the interactions, so the report will stay thin until the flows are drawn.');
    }

    /* Coverage matrix: element x STRIDE with finding counts. */
    var coverage = elements.map(function (el) {
      var row = { elementId: el.id, label: TM.label(el), type: el.type, cells: {} };
      TM.STRIDE_ORDER.forEach(function (c) {
        var applicable = (TM.APPLICABILITY[el.type] || []).indexOf(c) !== -1;
        var count = findings.filter(function (f) {
          return f.elementId === el.id && f.category === c;
        }).length;
        row.cells[c] = { applicable: applicable, count: count };
      });
      return row;
    });

    /* -------------------------------------------------------------------
     * Patient safety traceability.
     *
     * Hazard references are assigned in diagram order (not risk order) so an
     * id stays stable while the model is unchanged and can be quoted in the
     * safety risk management file.
     * ----------------------------------------------------------------- */
    var hazardSeq = 0;
    var safetyByElement = {};
    var handoffs = [];
    elements.forEach(function (el) {
      findings.filter(function (f) { return f.elementId === el.id && f.safetyHandoff; })
        .forEach(function (f) {
          hazardSeq += 1;
          var ref = 'SEC-HAZ-' + pad3(hazardSeq);
          var fns = f.handoffFunctions;
          /* What reaches the safety file: the threat as a cause of a hazardous
             situation, with the harm and its ISO 14971 severity. No probability:
             the exploit is assumed to occur (worst case, FDA V.A.2). */
          f.handoff = {
            ref: ref,
            functions: fns,
            hazardousSituation: (el.props && el.props.safetyNotes) || '',
            hazard: f.safety ? f.safety.hazard : f.threat,
            harm: f.safety ? f.safety.harm : fns.map(function (k) { return TM.safetyFunction(k).harm; }).join(' '),
            severityOfHarm: val(el, 'harmSeverity'),
            softwareSafetyClass: val(el, 'softwareSafetyClass'),
            fileRef: (el.props && el.props.safetyFileRef) || ''
          };
          if (f.safety) f.safety.hazardRef = ref;
          handoffs.push(f);
          if (!safetyByElement[el.id]) safetyByElement[el.id] = [];
          safetyByElement[el.id].push(f);
        });
    });

    /* Every safety-relevant element appears in the trace, including those
       where no threat was handed off - a clean element still needs a recorded
       justification in the safety file. */
    var safetyTrace = elements.filter(function (el) { return TM.hasSafetyRole(el); })
      .map(function (el) {
        return {
          elementId: el.id,
          label: TM.label(el),
          type: el.type,
          functions: TM.safetyFunctionsOf(el),
          severityOfHarm: val(el, 'harmSeverity'),
          softwareSafetyClass: val(el, 'softwareSafetyClass'),
          fileRef: (el.props && el.props.safetyFileRef) || '',
          notes: (el.props && el.props.safetyNotes) || '',
          existingControls: (el.existingControls || '').trim(),
          findings: safetyByElement[el.id] || []
        };
      });

    /* Elements that can act on the patient but have no severity of harm, or
       no reference into the safety file, break the trace. */
    var safetyGaps = [];
    elements.forEach(function (el) {
      var fns = TM.safetyFunctionsOf(el);
      if (TM.isUnset(val(el, 'safetyFunctions'))) {
        safetyGaps.push({
          elementId: el.id, label: TM.label(el), type: el.type,
          issue: 'Patient safety impact has not been assessed for this element.'
        });
        return;
      }
      if (!fns.length) return;
      if (TM.isUnset(val(el, 'harmSeverity'))) {
        safetyGaps.push({
          elementId: el.id, label: TM.label(el), type: el.type,
          issue: 'Has safety-relevant functions but no severity of harm, so its hand-off to the safety file is incomplete.'
        });
      }
      if (!(el.props && (el.props.safetyFileRef || '').trim())) {
        safetyGaps.push({
          elementId: el.id, label: TM.label(el), type: el.type,
          issue: 'Has safety-relevant functions but no safety file reference — the security finding cannot be traced to a hazard.'
        });
      }
    });

    /* Severity levels present, highest first - the profile's own levels plus
       any CVSS band that only appears on a scored threat. */
    var levelIndex = {};
    profile.levels.forEach(function (lv) {
      levelIndex[lv.label] = { label: lv.label, color: lv.color, sort: lv.min, count: 0 };
    });
    var stats = {
      total: findings.length, byCategory: {}, byLevel: {}, scored: 0,
      safety: 0, handoff: handoffs.length, bySafetyFunction: {}, safetyElements: safetyTrace.length,
      byAxis: {}
    };
    TM.AXIS_KEYS.forEach(function (e) {
      stats.byAxis[e] = {};
      TM.AXIS_KEYS.forEach(function (i) { stats.byAxis[e][i] = 0; });
    });
    TM.SAFETY_FUNCTIONS.forEach(function (f) { stats.bySafetyFunction[f.key] = 0; });
    TM.STRIDE_ORDER.forEach(function (c) { stats.byCategory[c] = 0; });
    findings.forEach(function (f) {
      if (f.safetyHandoff) {
        stats.safety += 1;
        f.handoffFunctions.forEach(function (k) { stats.bySafetyFunction[k] += 1; });
      }
      if (f.severity.source === 'model') stats.byAxis[f.exploitability][f.impact] += 1;
      var label = f.severity.label;
      if (!levelIndex[label]) {
        levelIndex[label] = { label: label, color: f.severity.color, sort: f.severity.sort, count: 0 };
      }
      levelIndex[label].count += 1;
      stats.byCategory[f.category] += 1;
      if (f.cvss) stats.scored += 1;
    });
    stats.levels = Object.keys(levelIndex).map(function (k) { return levelIndex[k]; })
      .sort(function (a, b) { return b.sort - a.sort; });
    stats.levels.forEach(function (lv) { stats.byLevel[lv.label] = lv.count; });
    stats.elements = elements.length;
    stats.boundaries = model.nodes.filter(function (n) { return n.type === 'boundary'; }).length;
    stats.flows = model.flows.length;
    stats.assets = model.nodes.filter(function (n) { return n.type === 'asset' || n.isAsset; }).length;

    findings.sort(function (a, b) {
      var d = b.severity.sort - a.severity.sort;
      if (d) return d;
      return TM.STRIDE_ORDER.indexOf(a.category) - TM.STRIDE_ORDER.indexOf(b.category);
    });

    stats.open = findings.filter(function (f) { return f.residual.open; }).length;
    stats.treated = findings.length - stats.open;

    var scenarios = TM.buildScenarios(model, findings, surface, profile);

    return {
      findings: findings, gaps: gaps, notes: notes, coverage: coverage,
      stats: stats, profile: profile, scenarios: scenarios,
      safetyTrace: safetyTrace, safetyGaps: safetyGaps, handoffs: handoffs,
      attack: attackSummary(model, surface, findings),
      assets: assetSummary(model, elements, surface, findings),
      fda: fdaSummary(model, elements, findings, profile, safetyGaps)
    };
  };


  /* ---------------------------------------------------------------------
   * Threat scenarios: entry points and attack chains
   *
   * The engine above sweeps every element with STRIDE, which is what FDA
   * asks the threat model to cover ("inclusive of all medical device system
   * elements", premarket guidance V.A.1). Read one by one, that sweep is a
   * long list of weaknesses. A threat scenario groups it the way an attacker
   * meets it:
   *
   *   - At an entry point: one scenario per STRIDE category for each flow
   *     that crosses into the system, covering the flow and the element it
   *     lands on.
   *   - Along an attack chain: one scenario per STRIDE category that can
   *     reach a safety function, for each safety-relevant element that no
   *     entry point reaches directly. The attacker gets a foothold at an entry
   *     point first, then moves along the data flows to the target. This is
   *     the "sequence of events" of ISO 14971 and the vulnerability chaining
   *     FDA asks testing to exercise (V.C).
   *
   * Every weakness stays in the register; a scenario only points at them.
   * Anything on no path is listed, so the coverage argument still holds.
   * ------------------------------------------------------------------- */
  function stepDown(level) { return level === 'H' ? 'M' : 'L'; }

  function scenarioSeverity(profile, e, i) {
    var level = TM.riskFromMatrix(profile, e, i);
    var rank = profile.levels.indexOf(level);
    return {
      label: level.label, color: level.color, exploitability: e, impact: i,
      sort: rank * 10 + (2 - TM.AXIS_KEYS.indexOf(e)) * 3 + (2 - TM.AXIS_KEYS.indexOf(i)), source: 'model'
    };
  }

  function worstOf(list) {
    return list.reduce(function (w, f) { return !w || f.severity.sort > w.severity.sort ? f : w; }, null);
  }

  TM.buildScenarios = function (model, findings, surface, profile) {
    var mode = TM.scenarioMode(model);
    if (mode === TM.SCENARIO_NONE) {
      return {
        mode: mode, entries: [], chains: [], all: [], offPath: [],
        stats: { total: 0, entries: 0, chains: 0, chainTargets: 0, byLevel: {}, covered: 0, safety: 0 }
      };
    }
    var withChains = mode === TM.SCENARIO_CHAINS;
    var byElement = {};
    findings.forEach(function (f) { (byElement[f.elementId] = byElement[f.elementId] || []).push(f); });
    var node = function (id) { return TM.nodeById(model, id); };
    var hop = function (n) { return !!n && (n.type === 'process' || n.type === 'datastore'); };
    var used = {};

    /* ---- entry points ---- */
    var entryScenarios = [];
    var entryFlowIds = {};
    surface.entries.forEach(function (e) { entryFlowIds[e.flow.id] = true; });
    var landing = {};          /* node id -> entry ids landing on it */
    var entryFlows = {};
    surface.entries.forEach(function (e) {
      entryFlows[e.flow.id] = true;
      var lands = [e.flow.to];
      if (e.flow.bidirectional) lands.push(e.flow.from);
      lands = lands.filter(function (id) { var n = node(id); return n && !TM.isThreatActor(n); });
      lands.forEach(function (id) { (landing[id] = landing[id] || []).push(e.id); });
      var pool = (byElement[e.flow.id] || []).slice();
      /* A threat raised on the landing element through another entry point's
         flow belongs to that entry point, not this one. */
      lands.forEach(function (id) {
        pool = pool.concat((byElement[id] || []).filter(function (f) {
          var via = f.ruleId.indexOf(':') !== -1 ? f.ruleId.split(':').slice(1).join(':') : null;
          return !via || via === e.flow.id || !entryFlowIds[via];
        }));
      });
      TM.STRIDE_ORDER.forEach(function (c) {
        var members = pool.filter(function (f) { return f.category === c; });
        if (!members.length) return;
        members.forEach(function (f) { used[f.ref] = true; });
        var worst = worstOf(members);
        entryScenarios.push({
          id: e.id + '-' + c, kind: 'entry', category: c, entry: e.id, surface: e.surface,
          title: TM.STRIDE[c].name + ' through ' + e.id + ' "' + TM.label(e.flow) + '" into ' +
            lands.map(function (id) { return TM.label(node(id)); }).join(' and '),
          path: [e.id + ' ' + TM.label(e.flow)].concat(lands.map(function (id) { return TM.label(node(id)); })),
          members: members,
          severity: { label: worst.severity.label, color: worst.severity.color, sort: worst.severity.sort,
            exploitability: worst.exploitability, impact: worst.impact, source: worst.severity.source },
          safety: members.some(function (f) { return f.safetyHandoff; })
        });
      });
    });

    /* ---- attack chains ----
       Breadth-first from every node an entry point lands on, along the
       direction data travels (both ways on a bidirectional flow), through
       processes and data stores only. The shortest path wins; on a tie, the
       easier foothold. */
    var footholdLevel = {};
    Object.keys(landing).forEach(function (id) {
      var worst = (byElement[id] || []).reduce(function (lv, f) {
        return TM.AXIS_KEYS.indexOf(f.exploitability) < TM.AXIS_KEYS.indexOf(lv) ? f.exploitability : lv;
      }, 'L');
      footholdLevel[id] = (byElement[id] || []).length ? worst : 'M';
    });
    var best = {};   /* node id -> { foothold, entry, nodes: [], flows: [] } */
    Object.keys(landing).forEach(function (start) {
      if (!hop(node(start))) return;
      var seen = {}; seen[start] = true;
      var queue = [{ id: start, nodes: [start], flows: [] }];
      while (queue.length) {
        var cur = queue.shift();
        model.flows.forEach(function (f) {
          var next = f.from === cur.id ? f.to : (f.to === cur.id ? f.from : null);
          if (!next || seen[next] || !hop(node(next))) return;
          seen[next] = true;
          var step = { id: next, nodes: cur.nodes.concat(next), flows: cur.flows.concat(f.id) };
          queue.push(step);
          var prev = best[next];
          var better = !prev || step.nodes.length < prev.nodes.length ||
            (step.nodes.length === prev.nodes.length &&
              TM.AXIS_KEYS.indexOf(footholdLevel[start]) < TM.AXIS_KEYS.indexOf(footholdLevel[prev.foothold]));
          if (better) best[next] = { foothold: start, entry: landing[start][0], nodes: step.nodes, flows: step.flows };
        });
      }
    });

    var targets = !withChains ? [] : model.nodes.filter(function (n) {
      return hop(n) && !landing[n.id] && best[n.id] && TM.safetyFunctionsOf(n).length;
    });
    var targetIds = {};
    targets.forEach(function (n) { targetIds[n.id] = true; });
    /* A safety flow behind the entry points joins the chain of the element it
       feeds; one that feeds nothing on a chain becomes a target of its own. */
    var flowTargets = !withChains ? [] : model.flows.filter(function (f) {
      return !entryFlows[f.id] && TM.safetyFunctionsOf(f).length && !targetIds[f.to] &&
        (landing[f.from] || best[f.from]);
    });

    var chainScenarios = [];
    var seq = 0;
    function addChain(target, route, extraFlows) {
      seq += 1;
      var reach = {};
      TM.safetyFunctionsOf(target).forEach(function (k) {
        (TM.SAFETY_REACH[k] || []).forEach(function (c) { reach[c] = true; });
      });
      var entry = surface.entries.filter(function (e) { return e.id === route.entry; })[0];
      var pathLabels = [route.entry + ' ' + (entry ? TM.label(entry.flow) : '')]
        .concat(route.nodes.map(function (id) { return TM.label(node(id)); }));
      if (target.type === 'flow') pathLabels.push(TM.label(target));
      var e = stepDown(footholdLevel[route.foothold] || 'M');
      var steps = route.nodes.length - 1 + (target.type === 'flow' ? 1 : 0);
      var pool = [];
      var onPath = route.flows.concat(extraFlows || []);
      if (target.type !== 'flow') pool = pool.concat(byElement[target.id] || []);
      else onPath = onPath.concat(target.id);
      onPath.forEach(function (fid) { if (!entryFlows[fid]) pool = pool.concat(byElement[fid] || []); });
      pool = pool.filter(function (f, i) { return pool.indexOf(f) === i; });
      TM.STRIDE_ORDER.forEach(function (c) {
        var members = pool.filter(function (f) { return f.category === c; });
        if (!members.length) return;
        members.forEach(function (f) { used[f.ref] = true; });
        /* Impact is High where the category reaches the target's safety
           function; otherwise it is the worst impact among its threats. */
        var impact = reach[c] ? 'H' : members.reduce(function (lv, f) {
          return TM.AXIS_KEYS.indexOf(f.impact) < TM.AXIS_KEYS.indexOf(lv) ? f.impact : lv;
        }, 'L');
        chainScenarios.push({
          id: 'C' + seq + '-' + c, kind: 'chain', category: c, entry: route.entry, chain: 'C' + seq,
          title: TM.STRIDE[c].name + ' of ' + TM.label(target) + ' after a foothold at ' + TM.label(node(route.foothold)),
          path: pathLabels, members: members,
          severity: scenarioSeverity(profile, e, impact),
          exploitReason: 'needs a foothold at ' + TM.label(node(route.foothold)) + ' first (' +
            steps + (steps === 1 ? ' step' : ' steps') + ' further), so one level below that foothold',
          safety: !!reach[c],
          functions: TM.safetyFunctionsOf(target)
        });
      });
    }
    targets.forEach(function (n) {
      var feeding = model.flows.filter(function (f) {
        return f.to === n.id && !entryFlows[f.id] && TM.safetyFunctionsOf(f).length;
      }).map(function (f) { return f.id; });
      addChain(n, best[n.id], feeding);
    });
    flowTargets.forEach(function (f) {
      var route = best[f.from] || { foothold: f.from, entry: landing[f.from][0], nodes: [f.from], flows: [] };
      addChain(f, route, []);
    });

    /* ---- what is on no path ---- */
    var offPath = [];
    var seenEl = {};
    findings.forEach(function (f) {
      if (used[f.ref]) return;
      if (!seenEl[f.elementId]) {
        seenEl[f.elementId] = { elementId: f.elementId, label: f.elementLabel, type: f.elementType, findings: [] };
        offPath.push(seenEl[f.elementId]);
      }
      seenEl[f.elementId].findings.push(f);
    });

    var all = entryScenarios.concat(chainScenarios);
    all.forEach(function (sc) {
      sc.members.sort(function (x, y) { return y.severity.sort - x.severity.sort; });
      sc.members.forEach(function (f) {
        f.scenarios = f.scenarios || [];
        if (f.scenarios.indexOf(sc.id) === -1) f.scenarios.push(sc.id);
      });
    });
    var levels = {};
    all.forEach(function (sc) { levels[sc.severity.label] = (levels[sc.severity.label] || 0) + 1; });
    return {
      mode: mode, entries: entryScenarios, chains: chainScenarios, all: all, offPath: offPath,
      stats: {
        total: all.length, entries: entryScenarios.length, chains: chainScenarios.length,
        chainTargets: seq, byLevel: levels,
        covered: findings.length - offPath.reduce(function (n, o) { return n + o.findings.length; }, 0),
        safety: all.filter(function (sc) { return sc.safety; }).length
      }
    };
  };

  /* ---------------------------------------------------------------------
   * Assets: everything marked as an asset, and everything flagged or derived
   * as security-relevant, in one list with the threats raised against each.
   * It is what the modeller flagged plus what the model implies - not a
   * ranking of what matters, which is what the threats themselves are for.
   * ------------------------------------------------------------------- */
  function assetSummary(model, elements, surface, findings) {
    return elements.map(function (el) {
      var focus = TM.assetFocusOf(el);
      var marked = el.type === 'asset' || !!el.isAsset;
      if (!marked && !focus.length) return null;
      var ticked = Array.isArray(el.props && el.props.assetFocus) ? el.props.assetFocus : [];
      var hits = findings.filter(function (f) { return f.elementId === el.id; });   /* worst first */
      return {
        id: el.id, label: TM.label(el), type: el.type,
        ref: el.type === 'flow' ? surface.flowId[el.id] : '',
        marked: marked,
        focus: focus.map(function (k) { return { key: k, derived: ticked.indexOf(k) === -1 }; }),
        total: hits.length,
        open: hits.filter(function (f) { return f.residual.open; }).length,
        top: hits.slice(0, 2).map(function (f) { return { ref: f.ref, title: f.title }; })
      };
    }).filter(Boolean);
  }

  /* ---------------------------------------------------------------------
   * Attack surface: the entry points, which surface each belongs to, what
   * it crosses, and the threats that matter most on it.
   * ------------------------------------------------------------------- */
  function attackSummary(model, surface, findings) {
    function onFlow(flowId) {
      return findings.filter(function (f) {
        return (f.elementType === 'flow' && f.elementId === flowId) ||
          f.ruleId.split(':').slice(1).join(':') === flowId;
      });
    }
    var byFlow = {};
    model.flows.forEach(function (f) {
      var list = onFlow(f.id);   /* findings are already sorted worst first */
      byFlow[f.id] = {
        id: surface.flowId[f.id],
        total: list.length,
        top: list.slice(0, 2).map(function (x) {
          return { ref: x.ref, title: x.title, label: x.severity.label, color: x.severity.color };
        })
      };
    });
    return {
      boundaryId: surface.boundaryId,
      flowId: surface.flowId,
      byFlow: byFlow,
      actors: surface.actors.map(function (n) { return TM.label(n); }),
      entries: surface.entries.map(function (e) {
        var from = TM.nodeById(model, e.flow.from), to = TM.nodeById(model, e.flow.to);
        return {
          id: e.id, df: e.df, flowId: e.flow.id, label: TM.label(e.flow),
          from: TM.label(from), to: TM.label(to), bidirectional: !!e.flow.bidirectional,
          surface: e.surface, reason: e.reason, boundaries: e.boundaries,
          total: byFlow[e.flow.id].total, top: byFlow[e.flow.id].top
        };
      })
    };
  }

  /* ---------------------------------------------------------------------
   * FDA premarket alignment
   *
   * Everything the report needs to show how the model lines up with the
   * guidance: findings by security objective, control category and
   * lifecycle stage, the security architecture views, the pre- and
   * post-mitigation risk position, and what is stated or still missing.
   * ------------------------------------------------------------------- */
  function fdaSummary(model, elements, findings, profile, safetyGaps) {
    var meta = model.meta || {};

    function tally(list, pick) {
      return list.map(function (item) {
        var hits = findings.filter(function (f) { return pick(f, item.key); });
        return {
          key: item.key, label: item.label, ref: item.ref || '', prompt: item.prompt || '',
          total: hits.length,
          open: hits.filter(function (f) { return f.residual.open; }).length
        };
      });
    }
    var objectives = tally(TM.FDA.OBJECTIVES, function (f, k) { return f.fda.objective === k; });
    var controls = tally(TM.FDA.CONTROLS, function (f, k) { return f.fda.control === k; });
    var lifecycle = tally(TM.FDA.LIFECYCLE, function (f, k) { return f.fda.lifecycle.indexOf(k) !== -1; });
    lifecycle.forEach(function (row) {
      row.notes = String((meta.lifecycle && meta.lifecycle[row.key]) || '').trim();
    });

    function brief(el) { return { id: el.id, label: TM.label(el), type: el.type }; }
    function of(el) { return findings.filter(function (f) { return f.elementId === el.id; }); }

    /* ---- multi-patient harm view ---- */
    var multiEls = elements.filter(function (el) {
      return is(el, 'harmScope', TM.SCOPE_MULTI) || is(el, 'keyManagement', HARDCODED);
    });
    var multiPatient = {
      elements: multiEls.map(function (el) {
        var b = brief(el);
        b.findings = of(el).length;
        b.safety = TM.safetyFunctionsOf(el);
        b.harmSeverity = val(el, 'harmSeverity');
        b.controls = (el.existingControls || '').trim();
        b.sharedSecret = is(el, 'keyManagement', HARDCODED);
        return b;
      }),
      findings: findings.filter(function (f) { return f.multiPatient; }),
      /* scale is recorded, not scored: these are listed, not weighted */
      harm: findings.filter(function (f) { return f.multiPatient && f.impact === 'H'; }),
      unanswered: elements.filter(function (el) { return unset(el, 'harmScope'); }).map(brief)
    };

    /* ---- updatability and patchability view ---- */
    var processes = elements.filter(function (el) { return el.type === 'process'; });
    var update = {
      processes: processes.map(function (el) {
        var b = brief(el);
        b.mechanism = val(el, 'updateMechanism');
        b.origin = val(el, 'softwareOrigin');
        b.support = val(el, 'componentSupport');
        b.sbomRef = String((el.props && el.props.sbomRef) || '').trim();
        return b;
      }),
      flows: model.flows.filter(function (f) { return has(f, 'carries', 'code'); }).map(function (f) {
        var b = brief(f);
        b.from = TM.label(TM.nodeById(model, f.from));
        b.to = TM.label(TM.nodeById(model, f.to));
        b.protocol = val(f, 'protocol');
        b.integrity = val(f, 'flowIntegrity');
        b.authentication = val(f, 'authentication');
        b.crossings = TM.boundariesCrossed(model, f).map(function (x) { return TM.label(x); });
        return b;
      }),
      findings: findings.filter(function (f) { return f.fda.objective === 'updatability'; })
    };
    update.modelled = update.flows.length > 0 ||
      update.processes.some(function (p) { return !TM.isUnset(p.mechanism); });

    /* ---- security use case views ---- */
    var caseIndex = {}, caseOrder = [];
    elements.forEach(function (el) {
      TM.useCasesOf(el).forEach(function (name) {
        var k = name.toLowerCase();
        if (!caseIndex[k]) { caseIndex[k] = { name: name, elements: [], findings: [], safety: {} }; caseOrder.push(k); }
        caseIndex[k].elements.push(brief(el));
        caseIndex[k].findings = caseIndex[k].findings.concat(of(el));
        TM.safetyFunctionsOf(el).forEach(function (fn) { caseIndex[k].safety[fn] = true; });
      });
    });
    var useCases = caseOrder.map(function (k) {
      var c = caseIndex[k];
      c.safety = Object.keys(c.safety);
      return c;
    });
    /* FDA asks for a use case view for all functionality through which a
       compromise could affect safety or effectiveness. */
    var uncovered = elements.filter(function (el) {
      return TM.hasSafetyRole(el) && !TM.useCasesOf(el).length;
    }).map(brief);

    /* ---- pre- and post-mitigation risk ---- */
    var byStatus = {};
    byStatus[TM.TREATMENT_OPEN] = 0;
    TM.TREATMENT_STATUSES.forEach(function (st) { byStatus[st.label] = 0; });
    var residualByLevel = {};
    profile.levels.forEach(function (lv) { residualByLevel[lv.label] = 0; });
    findings.forEach(function (f) {
      byStatus[f.residual.status] = (byStatus[f.residual.status] || 0) + 1;
      if (!f.residual.open && f.residual.label && residualByLevel[f.residual.label] !== undefined) {
        residualByLevel[f.residual.label] += 1;
      }
    });
    var risk = {
      total: findings.length,
      open: findings.filter(function (f) { return f.residual.open; }).length,
      byStatus: byStatus,
      residualByLevel: residualByLevel,
      acceptable: meta.acceptableResidual || '',
      acceptableKnown: profile.levels.some(function (lv) { return lv.label === meta.acceptableResidual; }),
      exceeding: findings.filter(function (f) { return f.residual.exceeds; }),
      needsEvidence: findings.filter(function (f) { return f.residual.needsEvidence; })
    };
    risk.treated = risk.total - risk.open;

    /* ---- what the model states, and what is still missing ---- */
    function said(text) { return String(text || '').trim() !== ''; }
    var doc = [];
    function check(item, ref, ok, detail) {
      doc.push({ item: item, ref: ref, status: ok === true ? 'ok' : (ok === false ? 'missing' : ok), detail: detail });
    }
    var stagesCovered = lifecycle.filter(function (l) { return l.notes || l.total; }).length;
    var withSbom = update.processes.filter(function (p) { return p.sbomRef; }).length;
    var boundaries = model.nodes.filter(function (n) { return n.type === 'boundary'; }).length;

    check('Intended use', 'IV.B', said(meta.intendedUse),
      said(meta.intendedUse) ? 'Stated.' : 'Not stated. Every judgement about patient harm is made against it.');
    check('Environment of use', 'IV.B', said(meta.environment),
      said(meta.environment) ? 'Stated.' : 'Not stated. Describe where the device is used, and the least secure environment it is expected to meet.');
    check('Assumptions about the system and its environment', 'V.A.1', said(meta.assumptions),
      said(meta.assumptions) ? 'Stated.' : 'Not stated. A threat model without its assumptions cannot be reviewed.');
    check('Network assumed hostile', 'V.A.1', TM.assumesHostileNetwork(model) ? true : 'partial',
      TM.assumesHostileNetwork(model)
        ? 'Analysed on the assumption that an adversary can alter, drop and replay traffic.'
        : 'Internal networks are assumed trusted. FDA recommends assuming the opposite; justify this in the assumptions.');
    check('Rationale for the threat modeling methodology', 'V.A.1', said(meta.methodologyRationale),
      said(meta.methodologyRationale) ? 'Stated.' : 'Not stated. Say why STRIDE per element suits this device, and what it was combined with.');
    check('Trust boundaries and security context', 'V.B', boundaries > 0,
      boundaries ? boundaries + ' drawn.' : 'No trust boundary is drawn.');
    check('Lifecycle risks beyond the design', 'V.A.1', stagesCovered === lifecycle.length ? true : (stagesCovered ? 'partial' : false),
      stagesCovered + ' of ' + lifecycle.length + ' lifecycle stages have a recorded consideration or a threat raised.');
    check('Risk acceptance criteria', 'V.A.2', said(meta.acceptanceCriteria) && risk.acceptableKnown ? true : (said(meta.acceptanceCriteria) || risk.acceptableKnown ? 'partial' : false),
      risk.acceptableKnown
        ? 'Residual risk up to "' + meta.acceptableResidual + '" is acceptable' + (said(meta.acceptanceCriteria) ? '.' : ', but the criteria are not described.')
        : 'No acceptable level of residual risk is set, so residual risks cannot be judged.');
    check('Pre- and post-mitigation risk for every threat', 'V.A.2', !risk.total ? 'partial' : (risk.open === 0 ? true : (risk.treated ? 'partial' : false)),
      risk.treated + ' of ' + risk.total + ' threats have a recorded decision and residual risk; ' + risk.open + ' are open.');
    check('Controls traced to test evidence', 'V.C', !risk.treated ? 'partial' : (risk.needsEvidence.length ? 'partial' : true),
      risk.needsEvidence.length
        ? risk.needsEvidence.length + ' mitigated ' + (risk.needsEvidence.length === 1 ? 'threat has' : 'threats have') + ' no verification evidence referenced.'
        : (risk.treated ? 'Every mitigated threat references its verification evidence.' : 'No mitigations recorded yet.'));
    check('Security risks traced into the safety risk assessment', 'V.A.2', !safetyGaps.length,
      safetyGaps.length
        ? safetyGaps.length + (safetyGaps.length === 1 ? ' break' : ' breaks') + ' in the safety trace (section 5.2).'
        : 'No breaks in the safety trace.');
    check('Multi-patient harm view', 'V.B.2(b)', multiPatient.unanswered.length ? 'partial' : true,
      multiPatient.unanswered.length
        ? 'Scale of compromise is not answered for ' + multiPatient.unanswered.length + ' elements.'
        : multiPatient.elements.length + ' elements can affect multiple devices or patients at once.');
    check('Updatability and patchability view', 'V.B.2(c)', update.modelled,
      update.modelled
        ? update.flows.length + ' code-carrying ' + (update.flows.length === 1 ? 'path' : 'paths') + ' modelled.'
        : 'No update path is modelled: no flow carries code and no process states how it is updated. Draw it, or explain why the device has none.');
    check('Security use case views', 'V.B.2(d)', !useCases.length ? false : (uncovered.length ? 'partial' : true),
      !useCases.length
        ? 'No element is tagged with a security use case.'
        : useCases.length + ' use ' + (useCases.length === 1 ? 'case' : 'cases') + ' defined' +
          (uncovered.length ? '; ' + uncovered.length + ' safety-relevant elements belong to none.' : '.'));
    check('Software traced to the SBOM', 'V.A.4, Appendix 2', !processes.length ? 'partial' : (withSbom === processes.length ? true : (withSbom ? 'partial' : false)),
      withSbom + ' of ' + processes.length + ' processes reference an SBOM entry.');

    return {
      objectives: objectives, controls: controls, lifecycle: lifecycle,
      views: { multiPatient: multiPatient, update: update, useCases: useCases, uncovered: uncovered },
      risk: risk, documentation: doc
    };
  }

  function pad(n) { return (n < 10 ? '0' : '') + n; }
  function pad3(n) { return (n < 10 ? '00' : n < 100 ? '0' : '') + n; }

  /** Every rule id, so a scoring profile's overrides can be checked for typos. */
  TM.RULE_IDS = RULES.map(function (r) { return r.id; })
    .concat(SAFETY_RULES.map(function (r) { return r.id; }))
    .concat(FLOW_RULES.map(function (r) { return r.id; }));

  /** Rule metadata for the scoring editor: id, element types, category, base. */
  TM.ruleCatalogue = function () {
    return RULES.map(function (r) {
      return { id: r.id, types: r.types.slice(), category: r.cat, base: r.risk, title: r.title };
    }).concat(FLOW_RULES.map(function (r) {
      return { id: r.id, types: r.targets.slice(), category: r.cat, base: r.risk, title: r.title };
    }));
  };

  /** Exposed for the properties panel: which letters apply to a type. */
  TM.applicableCategories = function (type) {
    return (TM.APPLICABILITY[type] || []).map(function (k) { return TM.STRIDE[k]; });
  };

})(window.TM);
