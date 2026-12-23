<div align="center">

# Enterprise penetration testing and vulnerability assessment report

## Executive committee edition

**Assessment date:** 23 December 2026  
**Target:** Authorized sandbox host `127.0.0.1`  
**Classification:** Internal security assessment  
**Prepared for:** Executive committee and mentor review

</div>

<div style="page-break-after: always;"></div>

# Document control and decision summary

| Field | Value |
|---|---|
| Assessment type | Network reconnaissance, service exposure, and packet-capture review |
| Assessment window | 23 December 2026 UTC |
| Target boundary | `127.0.0.1` only; no external hosts scanned |
| Primary tools | Nmap 7.94SVN, TShark/Wireshark 4.2.2, tcpdump, curl |
| Evidence retention | Raw outputs and the controlled PCAP are stored in `evidence/` |
| Overall risk | High if the observed management endpoints become adjacent-network reachable |
| Highest confirmed issue | Plaintext HTTP Basic Authentication exposes credentials to a passive observer |
| Executive decision | Fund immediate transport protection and listener reduction before remote exposure |

This report is suitable for mentor review because it records the scope, test methods, evidence, risk ratings, ownership, and retest conditions. It does not claim a compromise of any external system. The highest-risk conclusions are conditional on network reachability because the observed target was loopback-only.

## Decisions requested

1. **Approve a 30-day remediation window** for plaintext management traffic and unnecessary listeners.
2. **Require service ownership** for every open TCP port before a sandbox or preview environment is forwarded or shared.
3. **Require a retest gate** before any endpoint accepts credentials, access tokens, or signing requests over a non-TLS channel.

<div style="page-break-after: always;"></div>

# Executive summary

The assessment found eight open TCP ports on the authorized sandbox host. Nmap identified HTTP-like behavior on six listeners and authentication-related responses on two additional endpoints. A controlled local server and client exchange showed that an HTTP Basic-Auth header was visible in a packet capture and decoded to a synthetic username and password.

The primary business risk is credential theft if any observed service is reachable from a shared network, port forward, reverse proxy, or browser-accessible development environment. A passive observer would not need to defeat the application authentication layer. The observer could recover the Base64 value from the request and attempt replay against the same service.

The assessment also found an open debugging-style port at 9222, a preview/setup page response at 8328, and eight total TCP listeners. These services increase the attack surface. Service identification was incomplete for several ports, so ownership and intended reachability are remediation prerequisites.

The UDP top-100 scan reported no open ports. OS detection suggested Linux but was marked unreliable by Nmap because local conditions did not provide the expected open-and-closed port mix.

## Risk posture

| Risk band | Count | Meaning |
|---|---:|---|
| Critical | 0 | No confirmed critical issue in the local scope |
| High | 2 | Credential disclosure and management exposure require priority action |
| Medium | 2 | Listener reduction and endpoint ownership reduce likely attack paths |
| Low / informational | 2 | UDP and OS observations guide future validation |

<div style="page-break-after: always;"></div>

# Scope, rules of engagement, and assumptions

## Authorized scope

The target was the local sandbox host at `127.0.0.1`. The work was limited to network reconnaissance and a controlled packet capture. No external IP addresses, cloud accounts, customer systems, or third-party hosts were scanned.

The packet analysis used a temporary HTTP server bound to `127.0.0.1:18080`. The client sent a synthetic credential solely to demonstrate the visibility of HTTP Basic Authentication. The value was not taken from a real user or system account.

## Out of scope

The assessment did not include exploitation of the discovered services, password guessing, denial-of-service testing, persistence, privilege escalation, lateral movement, source-code dependency scanning, or testing of external forwarding controls. A full enterprise engagement would add those activities after asset-owner authorization.

## Assumptions for risk scoring

CVSS 3.1 scores use the observed behavior and model the impact if a listener is reachable from an adjacent network. The report marks conditional exposure as a risk assumption. The scores are not a claim that the loopback-only host was remotely accessible during the assessment.

<div style="page-break-after: always;"></div>

# Methodology and evidence chain

The assessment used four structured Nmap passes:

1. **TCP SYN:** all 65,535 TCP ports with `-sS -T3 -Pn -p- --reason`.
2. **UDP:** top 100 UDP ports with `-sU --top-ports 100 -T3 -Pn --reason`.
3. **Service versioning:** all TCP ports with `-sV --version-light`.
4. **OS detection:** identified listeners with `-O --osscan-guess`.

The packet review used tcpdump on the loopback interface and TShark display filters. The filter `http.authorization` identified the Basic-Auth header. TShark decoded the Base64 value in the verbose packet view.

## Evidence integrity and reproducibility

Raw output files are retained without editing. Evidence figures are rendered copies for report readability. The PCAP is the original controlled capture generated during the assessment. A reviewer can reproduce the service inventory with the commands shown in the appendix and compare the results with the raw files.

## Assessment limitations

The UDP test covered the top 100 ports, not the full UDP range. Service identification is based on network probes and should be confirmed against process ownership. The OS result was explicitly marked unreliable by Nmap. The report does not infer remote exposure from loopback evidence alone.

<div style="page-break-after: always;"></div>

# Risk matrix and scoring model

The report uses CVSS 3.1 base scores. The vector is shown next to every finding. Scores describe technical severity and do not replace business-context analysis.

| Finding | CVSS 3.1 | Vector | Severity | OWASP mapping |
|---|---:|---|---|---|
| F-01 Plaintext HTTP credential disclosure | 8.1 | `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | High | A02 Cryptographic Failures; A07 Identification and Authentication Failures |
| F-02 Management and debug surface exposure | 8.1 | `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N` | High | A05 Security Misconfiguration; A01 Broken Access Control |
| F-03 Unowned or unnecessary TCP listeners | 5.7 | `AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | Medium | A05 Security Misconfiguration |
| F-04 Authentication endpoints lack proven transport protection | 6.5 | `AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N` | Medium | A02 Cryptographic Failures; A07 Identification and Authentication Failures |
| F-05 UDP exposure not observed in sampled ports | N/A | Observation | Informational | A05 Security Misconfiguration |
| F-06 OS fingerprint not reliable under test conditions | N/A | Observation | Informational | A05 Security Misconfiguration |

## Risk acceptance rule

High findings require a named owner, a dated mitigation plan, and a retest before the affected service is externally reachable. Medium findings require a tracked remediation or a documented risk acceptance from the service owner.

<div style="page-break-after: always;"></div>

# Finding F-01 — Plaintext HTTP credential disclosure

**Severity:** High  
**CVSS 3.1:** 8.1 (`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)  
**OWASP:** A02 Cryptographic Failures; A07 Identification and Authentication Failures  
**Owner:** Application and platform engineering  
**Target date:** 7 calendar days for containment; 30 days for permanent remediation

## Evidence

A controlled HTTP request contained `Authorization: Basic`. The packet was decoded by TShark and exposed the synthetic test identity. The transport was plain HTTP, so the Base64 representation did not provide confidentiality.

![TShark credential evidence](evidence/fig_tshark_credentials.png)

The capture contained 12 IPv4/TCP frames. The HTTP request and reassembled response were visible in the protocol hierarchy.

![TShark protocol hierarchy](evidence/fig_tshark_protocols.png)

## Impact

An observer on an adjacent network could recover the credential and attempt replay. The impact includes unauthorized access to the protected endpoint and possible access to data or administrative functions available to that identity. The capture used a synthetic credential, so no real secret was exposed during testing.

## Immediate containment

Disable credential-bearing plaintext listeners or restrict them to loopback. Remove port forwarding until TLS termination is in place. Rotate any real credentials ever sent over the affected channel.

<div style="page-break-after: always;"></div>

# Finding F-02 — Management and debug surface exposure

**Severity:** High  
**CVSS 3.1:** 8.1 (`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)  
**OWASP:** A05 Security Misconfiguration; A01 Broken Access Control  
**Owner:** Platform engineering  
**Target date:** 14 calendar days

## Evidence

The full TCP SYN scan found eight open listeners. Port 9222 was labeled by Nmap as `teamcoherence?`, which may represent a debugging or control interface. Port 8328 returned a preview/setup page fingerprint. Ports 8330 and 49983 returned `401 Unauthorized` responses, showing management-style behavior.

![TCP SYN evidence](evidence/fig_nmap_tcp.png)

![Service and version evidence](evidence/fig_nmap_service.png)

## Impact

Debugging and management interfaces often expose browser automation, runtime state, APIs, or privileged actions. A listener that is safe on loopback can become unsafe when a developer forwards it to a shared network. Authentication responses also reveal that the endpoint is alive and expects a control workflow.

## Recommended control

Maintain an explicit allowlist of approved forwarded ports. Disable port 9222 when unused. Bind preview and management services to loopback by default. Require authenticated TLS for any approved remote access.

<div style="page-break-after: always;"></div>

# Finding F-03 — Unowned or unnecessary TCP listeners

**Severity:** Medium  
**CVSS 3.1:** 5.7 (`AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`)  
**OWASP:** A05 Security Misconfiguration  
**Owner:** Platform engineering with service owners  
**Target date:** 30 calendar days

## Inventory

| Port | Observed behavior | Required action |
|---:|---|---|
| 5901 | HTTP-like response on a VNC-associated port | Confirm owner and purpose |
| 8328 | Preview/setup page | Restrict to local setup workflow |
| 8330 | HTTP `401 Unauthorized` | Confirm API owner and TLS plan |
| 8340 | Golang-style HTTP response | Identify process and route |
| 8350 | Golang-style HTTP response | Identify process and route |
| 9222 | Nmap `teamcoherence?` label | Treat as debug surface until proven otherwise |
| 9330 | Golang-style HTTP response | Confirm need and access policy |
| 19780 | Golang-style HTTP response | Confirm need and access policy |
| 49983 | JSON `401 Unauthorized` | Confirm token service and TLS plan |

The first eight rows correspond to the open-listener inventory. Port 49983 was also identified during service probing and should be tracked in the same ownership review.

## Remediation

For every listener, record the process, owning team, bind address, authentication mode, data sensitivity, and approved exposure. Shut down anything without a business need. Add a startup test that fails when a non-approved listener is introduced.

<div style="page-break-after: always;"></div>

# Finding F-04 — Authentication endpoints lack proven transport protection

**Severity:** Medium  
**CVSS 3.1:** 6.5 (`AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`)  
**OWASP:** A02 Cryptographic Failures; A07 Identification and Authentication Failures  
**Owner:** Application engineering  
**Target date:** 30 calendar days

## Evidence

Nmap elicited `401 Unauthorized` from port 8330 and a JSON `401 Unauthorized` response from port 49983. The same service-version pass identified HTTP fingerprints on ports 5901, 8340, 8350, 9330, and 19780. The probes did not establish HTTPS on those ports.

## Risk

A `401` response indicates access control, not transport protection. Credentials, tokens, cookies, or signed requests can still be observed when authentication takes place over cleartext HTTP. The application should reject plaintext requests instead of relying on the client to choose HTTPS.

## Developer patch sequence

1. Add TLS termination at the service boundary.
2. Set a strict transport policy for browser-facing services.
3. Reject requests with a plaintext scheme when the service expects credentials.
4. Mark session cookies `Secure`, `HttpOnly`, and `SameSite` as appropriate.
5. Add automated tests that fail when credentials are accepted over HTTP.
6. Re-run the TShark filter and confirm no credential-bearing plaintext request exists.

# Positive control review — cryptography utility lab

The companion security lab implements AES-256-GCM, RSA-2048 key-pair generation and RSA-PSS signatures, HMAC-SHA-256, and bcrypt password hashing in Python and Node.js. Test suites cover successful round trips and failure paths.

## Controls verified

| Control | Verification |
|---|---|
| Random AES-GCM IV | Tests assert two encryptions use different IVs |
| Authenticated decryption | Tests expect tampering to raise an error |
| RSA signature verification | Tests reject a modified message |
| HMAC integrity | Tests reject a changed message with constant-time comparison |
| Password hashing | Tests verify the right password and reject the wrong one |
| Secret-management guidance | `SECURITY.md` covers KMS, least privilege, rotation, overlap, and recovery |

These controls reduce the chance that application teams replace transport encryption with ad hoc cryptography. They do not make an endpoint secure when it is still served over plaintext HTTP.

## Key-management requirements

Keep keys in a KMS or managed secret store. Use separate keys for encryption, HMAC, signatures, and password operations. Record key IDs and algorithm versions with protected data. Rotate after suspected disclosure and support decrypt-with-old/encrypt-with-current during a bounded migration.

# OWASP mapping and control coverage

| OWASP category | Observed condition | Corrective control |
|---|---|---|
| A01 Broken Access Control | Management-style listeners and debug surface require exposure review | Enforce allowlists, authentication, authorization, and network boundaries |
| A02 Cryptographic Failures | Plaintext HTTP exposed a Basic-Auth value in the controlled capture | Enforce TLS and reject credential-bearing HTTP |
| A05 Security Misconfiguration | Eight listeners and several unrecognized services | Maintain service inventory and approved-port policy |
| A07 Identification and Authentication Failures | `401` endpoints were not shown to use encrypted transport | Protect authentication with TLS, secure cookies, token scopes, and rotation |
| A09 Security Logging and Monitoring Failures | No log review was performed in this local assessment | Alert on unexpected listener creation and unusual sign/decrypt activity |

The mapping is a remediation aid. It does not claim that every OWASP category was tested. The engagement focused on network exposure, transport security, and controlled packet analysis.

## Governance actions

Security engineering should own the baseline. Platform engineering should enforce the listener allowlist. Application teams should own transport and authentication behavior. The change-management process should require a retest artifact for any newly exposed endpoint.

# Prioritized remediation timeline

## 0–7 days: contain credential exposure

- Disable or loopback-bind plaintext authentication endpoints.
- Remove forwarding for ports that are not required.
- Rotate real credentials used on plaintext HTTP.
- Add a temporary network rule that blocks adjacent-network access to management listeners.
- Assign owners for ports 8328, 8330, 8340, 8350, 9222, 9330, 19780, and 49983.

## 8–30 days: implement durable controls

- Deploy TLS at each approved service boundary.
- Enforce HTTPS-only behavior and secure cookies.
- Disable the 9222 debugging interface when not actively used.
- Reduce the listener set to documented business requirements.
- Add CI tests for AES-GCM tag failures, RSA verification failures, HMAC mismatch, and bcrypt password rejection.

## 31–90 days: verify and institutionalize

- Add service inventory checks to host startup and deployment pipelines.
- Add monitoring for new listening sockets and unexpected port exposure.
- Move production keys to KMS-backed storage.
- Exercise key rotation and incident response with a tabletop test.
- Repeat the VAPT against any remote forwarding layer and production-equivalent environment.

<div style="page-break-after: always;"></div>

# Developer patch guidelines

## Transport and authentication

Use TLS for every endpoint that accepts credentials, tokens, cookies, signing requests, or sensitive data. Terminate TLS at a controlled boundary and pass the authenticated identity to the application through a trusted channel. Reject plaintext requests instead of silently processing them.

Do not treat Base64 as encryption. Do not use Basic Authentication without TLS. Avoid detailed error messages that distinguish whether a username, token, or signature component was valid.

## Cryptography APIs

Use AES-GCM or another reviewed AEAD mode. Generate a new IV for every encryption and never reuse an IV with the same key. Authenticate protocol context as additional data. Use RSA-PSS for signatures and verify the complete message before accepting it. Use constant-time comparisons for MACs and secrets.

Use bcrypt for passwords. Store only the bcrypt hash. Set a work factor that meets the service latency budget and rehash successfully authenticated passwords when the configured cost increases.

## Code review checklist

- [ ] No secret or private key is committed.
- [ ] No password or token is logged.
- [ ] Key purpose and version are explicit.
- [ ] Failed authentication tags, MACs, and signatures fail closed.
- [ ] Plaintext HTTP credential tests are present.
- [ ] Dependency versions are pinned or reviewed.

<div style="page-break-after: always;"></div>

# Sysadmin and platform patch guidelines

## Listener reduction

Create an approved-port manifest. Compare it with `ss -lntup` during image build and service startup. Fail the deployment when an unapproved listener appears. Bind development and management services to loopback by default.

## Network boundaries

Do not expose preview, setup, debug, or control ports through broad firewall rules. Use a bastion or identity-aware proxy for approved administrative access. Segment management traffic from user traffic. Record every exception with an owner and expiration date.

## Secrets and keys

Store encryption keys and service credentials in a KMS-backed secret manager. Grant access through workload identity. Audit reads, unwraps, signing operations, and decrypt operations. Rotate immediately after suspected disclosure. Test recovery from an encrypted backup before relying on it.

## Monitoring

Alert on unexpected listening sockets, new port-forward rules, repeated authentication failures, TLS downgrade attempts, and abnormal signing or decrypt volume. Preserve enough telemetry to link a service, identity, and network path without recording plaintext secrets.

<div style="page-break-after: always;"></div>

# Validation and retest plan

A remediation is complete only when the technical control and its evidence are both present.

| Control | Retest procedure | Pass condition |
|---|---|---|
| Plaintext auth removed | Capture approved endpoint traffic and filter `http.authorization` | No matching plaintext request |
| TLS enforced | Probe HTTP and HTTPS endpoints from an authorized client | HTTP is rejected or redirects without accepting credentials; HTTPS succeeds |
| Listener reduction | Run full TCP SYN scan and process inventory | Only approved ports remain |
| Debug port restricted | Check 9222 from local and adjacent test positions | Unapproved sources cannot connect |
| Key storage | Review deployment configuration and KMS audit events | No private keys or secrets in repository or logs |
| Rotation | Execute a versioned-key migration in a test environment | Old data decrypts during overlap; new data uses current key |
| Password hashing | Run authentication tests with correct and incorrect passwords | Correct password succeeds; wrong password fails; hashes are bcrypt |

## Closure criteria

The committee can close a finding when the owner supplies the change record, test output, and evidence file. Security engineering should review the result and update the risk register. A failed retest reopens the finding with the new evidence attached.

<div style="page-break-after: always;"></div>

# Appendix A — Nmap command record

```text
TCP SYN:
nmap -sS -T3 -Pn -p- --reason 127.0.0.1

UDP top 100:
nmap -sU --top-ports 100 -T3 -Pn --reason 127.0.0.1

Service detection:
nmap -sV -T3 -Pn --version-light --reason -p- 127.0.0.1

OS detection:
nmap -O -T3 -Pn --osscan-guess --reason -p 8328,8330,8340,8350,8350,9222,9330,19780,49983,5901 127.0.0.1
```

The full raw outputs are in `evidence/nmap_tcp_syn.txt`, `evidence/nmap_udp_top100.txt`, `evidence/nmap_service_versions.txt`, and `evidence/nmap_os_detection.txt`.

![UDP and OS evidence](evidence/fig_nmap_udp_os.png)

<div style="page-break-after: always;"></div>

# Appendix B — Packet capture record

The controlled capture was generated by a temporary server on `127.0.0.1:18080` and a curl client using a synthetic Basic-Auth credential. TShark extracted the following fields:

```text
frame.number|ip.src|tcp.srcport|ip.dst|tcp.dstport|http.request.method|http.request.uri|http.authorization
4|127.0.0.1|37186|127.0.0.1|18080|GET|/credential-test|Basic YXVkaXQtdXNlcjpBdWRpdFBhc3MtMjAyNg==
```

The value decodes to the synthetic test identity used only for this capture. The raw packet evidence is stored in `evidence/wireshark_evidence.pcap`; the full decoded output is in `evidence/tshark_http_verbose.txt`.

## Evidence handling note

The PCAP should be treated as sensitive test evidence even though its credential is synthetic. Do not substitute a real password into the reproduction steps. Delete or restrict the PCAP after mentor review according to the lab’s retention policy.

<div style="page-break-after: always;"></div>

# Appendix C — Executive sign-off page

## Risk acceptance record

| Role | Name | Decision | Date |
|---|---|---|---|
| Executive sponsor | __________________ | Accept / remediate | __________ |
| Security lead | __________________ | Accept / remediate | __________ |
| Platform owner | __________________ | Accept / remediate | __________ |
| Application owner | __________________ | Accept / remediate | __________ |
| Mentor reviewer | __________________ | Pass / revise | __________ |

## Final disposition

The recommended disposition is **remediate before remote exposure**. The most important action is to prevent credentials and tokens from traversing plaintext HTTP. The second action is to establish ownership and network boundaries for every management and debugging listener.

## Report conclusion

The evidence supports a focused, actionable remediation plan. The local sandbox was not treated as evidence of an external compromise. The observed controls and gaps are sufficient to guide a remote-exposure retest and an enterprise change-control decision.
