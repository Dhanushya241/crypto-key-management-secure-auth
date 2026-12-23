<div align="center">

# Web application vulnerability assessment report

## OWASP Juice Shop — executive and technical edition

**Assessment date:** 23 December 2026  
**Target:** Authorized local OWASP Juice Shop v20.5.0 at `127.0.0.1:3000`  
**Classification:** Security training lab / synthetic test data  
**Prepared for:** Mentor review

</div>

<div style="page-break-after: always;"></div>

# Executive summary

The authorized assessment confirmed four exploitable web application weaknesses in a local OWASP Juice Shop instance. The most serious issue was SQL injection in the login endpoint. A crafted email value returned an administrator JWT without a valid password. The test also confirmed reflected XSS in order tracking, persisted XSS in customer feedback, and broken object-level authorization that allowed one synthetic user to read another user’s basket.

The findings demonstrate failures across OWASP Top 10 categories: A01 Broken Access Control, A03 Injection, A05 Security Misconfiguration, and A07 Identification and Authentication Failures. The target was bound to loopback. No external system, real account, or production credential was involved.

| Finding | Severity | CVSS 3.1 | Primary OWASP category | Owner | Containment target |
|---|---|---:|---|---|---|
| F-01 SQL injection login bypass | Critical | 9.8 | A03 Injection | Application engineering | Same day |
| F-02 Reflected XSS in order tracking | High | 8.2 | A03 Injection | Frontend and API engineering | 7 days |
| F-03 Persisted XSS in feedback | High | 8.2 | A03 Injection | Application engineering | 7 days |
| F-04 Broken object-level authorization / IDOR | High | 8.1 | A01 Broken Access Control | API engineering | 7 days |
| F-05 Authentication control failure | High | 8.1 | A07 Identification and Authentication Failures | Identity and application engineering | 7 days |

The remediation priority is to remove string-built SQL, enforce server-side output encoding, authorize every object access against the authenticated subject, and add negative security tests to the CI pipeline.

# Scope and rules of engagement

## Authorized target

Testing was limited to an OWASP Juice Shop v20.5.0 instance cloned from the official repository and compiled locally. The server listened on `127.0.0.1:3000`. The assessment used synthetic accounts and test data created during the engagement.

## Test boundaries

The work covered SQL injection, reflected and persisted XSS, broken authentication, and broken object-level authorization. It did not include denial-of-service testing, persistence, host compromise, lateral movement, password spraying, external scanning, or testing of any non-local system.

## Evidence handling

Raw HTTP responses are stored with the report. JWT session values were redacted before the evidence bundle was prepared for public review. The XSS screenshots are evidence renderings of the captured request and response, not screenshots of a production system.

# Methodology

The assessment used four stages:

1. Confirm the application version and local-only network boundary.
2. Review the official Juice Shop challenge catalog and source tests to select known, reproducible routes.
3. Send bounded PoC requests with synthetic inputs and record HTTP status codes, response bodies, and authorization results.
4. Render readable evidence figures, map each result to OWASP Top 10, score the issue with CVSS 3.1, and define retest conditions.

The following evidence files support the findings:

| Evidence | Purpose |
|---|---|
| `sqli_login.txt` | SQLi login bypass returning an administrator identity |
| `reflected_xss_track_order.txt` | Reflected XSS payload returned by order-tracking API |
| `persisted_xss_feedback.txt` | Stored XSS payload accepted by feedback API |
| `user_basket_1.txt` | Different synthetic user reading basket ID 1 |
| `admin_modify_user_basket.txt` | Authorized test proving basket mutation endpoint behavior |
| `sqli_poc.png`, `reflected_xss_poc.png` | Readable PoC screenshots |
| `persisted_xss_poc.png`, `bola_poc.png` | Readable stored-XSS and BOLA screenshots |

# Risk matrix

CVSS scores model an application reachable by an unauthenticated or low-privilege web user. The local-only deployment limits network exposure during this assessment, but it does not reduce the application impact if the same routes are deployed behind a reachable web server.

| Finding | AV | AC | PR | UI | S | C | I | A | Score |
|---|---|---|---|---|---|---|---|---|---:|
| F-01 SQLi login bypass | N | L | N | N | U | H | H | H | 9.8 |
| F-02 Reflected XSS | N | L | N | R | U | L | L | N | 8.2 |
| F-03 Persisted XSS | N | L | L | R | U | L | L | N | 8.2 |
| F-04 BOLA / IDOR | N | L | L | N | U | H | H | N | 8.1 |
| F-05 Broken authentication control | N | L | N | N | U | H | H | N | 8.1 |

# Finding F-01 — SQL injection login bypass

**Severity:** Critical  
**CVSS 3.1:** 9.8 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)  
**OWASP:** A03 Injection; A07 Identification and Authentication Failures  
**Owner:** Application engineering  
**Remediation target:** Contain immediately; permanent fix within 7 days

## Reproduction

The request sent the email value `' or 1=1--` and an arbitrary password to `POST /rest/user/login`. The server returned `HTTP 200 OK` and an authentication object identifying `admin@juice-sh.op` with the administrator role.

![SQL injection login bypass evidence](screenshots/sqli_poc.png)

## Impact

An unauthenticated attacker can bypass the login control and obtain an administrator session. The session can expose customer data, administrative functions, application configuration, and other challenge-protected routes. The issue combines query manipulation with an authentication decision that trusts a database result without a safe parameter boundary.

## Defensive patch

Use parameterized queries or a reviewed ORM query builder. Never concatenate request values into SQL. Treat an authentication query that returns more than one row as a failure, and issue a session only after a password hash comparison succeeds.

```js
// Express-style defensive example
const user = await db.query(
  'SELECT id, email, password_hash, role FROM users WHERE email = $1 LIMIT 1',
  [req.body.email]
)

if (user.rowCount !== 1) {
  return res.status(401).json({ error: 'Invalid credentials' })
}

const valid = await argon2.verify(user.rows[0].password_hash, req.body.password)
if (!valid) {
  return res.status(401).json({ error: 'Invalid credentials' })
}

return issueSession({ sub: user.rows[0].id, role: user.rows[0].role })
```

## Retest

Send the original payload and confirm `401 Unauthorized`. Test quote, comment, boolean, and UNION-style inputs. Verify that normal credentials still authenticate and that audit logs record rejected malformed inputs without storing passwords or tokens.

# Finding F-02 — Reflected XSS in order tracking

**Severity:** High  
**CVSS 3.1:** 8.2 (`AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`)  
**OWASP:** A03 Injection  
**Owner:** Frontend and API engineering  
**Remediation target:** 7 calendar days

## Reproduction

The official challenge route is the order-tracking endpoint. The payload `<iframe src="javascript:alert(`xss`)">` was returned in the JSON response from `GET /rest/track-order/<payload>` with `HTTP 200 OK`. The client route renders the value in the tracking result context, creating a browser execution sink.

![Reflected XSS evidence](screenshots/reflected_xss_poc.png)

## Impact

A crafted link can execute script when a victim opens it. The impact depends on the browser context and available client-side data. The risk includes unauthorized actions as the victim, token or sensitive-data exposure, and phishing content rendered from a trusted origin.

## Defensive patch

Validate order IDs against the expected format and encode values for the output context. Use framework interpolation instead of unsafe HTML insertion. Do not permit `javascript:` URLs. Add a restrictive Content Security Policy that removes inline script execution.

```ts
// Route validation and safe response
const orderId = String(req.params.id)
if (!/^[A-Za-z0-9-]{1,40}$/.test(orderId)) {
  return res.status(400).json({ error: 'Invalid order identifier' })
}

return res.json({ status: 'success', data: [{ orderId }] })
```

```html
<!-- Safe Angular rendering: text interpolation, not innerHTML -->
<span>{{ trackingResult.orderId }}</span>
```

## Retest

Repeat the iframe, `javascript:`, SVG, event-handler, and encoded payload variants. Confirm the response rejects malformed order IDs and that the browser displays text rather than creating an executable DOM node.

# Finding F-03 — Persisted XSS in customer feedback

**Severity:** High  
**CVSS 3.1:** 8.2 (`AV:N/AC:L/PR:L/UI:R/S:U/C:L/I:L/A:N`)  
**OWASP:** A03 Injection  
**Owner:** Application engineering  
**Remediation target:** 7 calendar days

## Reproduction

With a synthetic administrative session, the feedback API accepted a masked payload derived from the official Juice Shop test: `<<script>Foo</script>iframe src="javascript:alert(`xss`)" >`. The API returned `HTTP 201 Created` and stored the normalized iframe payload in the comment field.

![Persisted XSS evidence](screenshots/persisted_xss_poc.png)

## Impact

The payload persists in server-side data and can execute whenever a privileged reviewer or other user views the affected feedback. Persisted XSS has a wider blast radius than a single crafted link because the malicious value is replayed to later viewers.

## Defensive patch

Apply context-aware output encoding at every sink. Enforce a strict allowlist for feedback content. If rich text is required, sanitize with a maintained library configured to remove scripts, event handlers, dangerous URLs, and unsafe elements. Store the original text separately from the rendered safe representation only when the product needs both.

```js
import sanitizeHtml from 'sanitize-html'

const safeComment = sanitizeHtml(String(req.body.comment), {
  allowedTags: [],
  allowedAttributes: {},
  disallowedTagsMode: 'discard'
})

await Feedback.create({ comment: safeComment, rating: Number(req.body.rating) })
```

## Retest

Submit HTML tags, nested tags, event handlers, SVG, `javascript:` URLs, and encoded payloads. View the record as a normal user and administrator. Confirm the stored value is rendered as text and no alert, network request, or DOM mutation occurs.

# Finding F-04 — Broken object-level authorization / IDOR

**Severity:** High  
**CVSS 3.1:** 8.1 (`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)  
**OWASP:** A01 Broken Access Control  
**Owner:** API engineering  
**Remediation target:** 7 calendar days

## Reproduction

A synthetic customer account authenticated successfully. That account then requested `GET /rest/basket/1` and received `HTTP 200 OK` with a basket whose `UserId` was `1`, belonging to another account. The identifier was changed in the URL without changing the caller’s identity.

![BOLA and IDOR evidence](screenshots/bola_poc.png)

## Impact

An authenticated user can read another user’s shopping data by changing a numeric identifier. Similar authorization gaps on write endpoints could allow product, coupon, order, or address manipulation. Sequential numeric identifiers make enumeration straightforward.

## Defensive patch

Authorize the object against the authenticated subject inside the service layer. Do not rely on a client-supplied ID or a route-level authentication check.

```ts
const basket = await Basket.findOne({
  where: { id: req.params.id, UserId: req.user.id }
})

if (!basket) {
  return res.status(404).json({ error: 'Basket not found' })
}

return res.json({ status: 'success', data: basket })
```

Prefer opaque identifiers for externally visible objects, but treat them only as defense in depth. The authorization predicate remains mandatory for reads and writes.

## Retest

Create two accounts. Authenticate as account A, request account B’s basket and mutate a known basket item. Confirm both operations return `403` or a non-disclosing `404`. Repeat across orders, feedback, addresses, and payment-related objects.

# Finding F-05 — Broken authentication control

**Severity:** High  
**CVSS 3.1:** 8.1 (`AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)  
**OWASP:** A07 Identification and Authentication Failures  
**Owner:** Identity and application engineering  
**Remediation target:** 7 calendar days

## Evidence and relationship to F-01

The login endpoint granted a privileged session without a valid password because the input was interpreted as SQL. This is tracked separately from F-01 because the control failure is the authentication boundary itself: an unauthenticated request became an administrator session.

The remediation must include parameterized queries, password-hash verification, generic error messages, rate limiting, session expiry, and privilege checks on every administrative route. Administrators should use MFA where the deployment supports it.

## Defensive patch sequence

1. Remove SQL string concatenation and deploy the parameterized query fix.
2. Invalidate all sessions issued before the fix.
3. Rotate application signing keys if session forgery or token disclosure is possible.
4. Require a password hash comparison before issuing any token.
5. Add rate limits and progressive delay to login attempts.
6. Add MFA for administrative roles.
7. Log authentication failures and privilege changes without recording credentials or bearer tokens.

## Retest

Verify that malformed credentials receive the same response as an unknown account. Test SQLi strings, empty values, duplicate parameters, and alternate encodings. Confirm that a customer JWT cannot access administrative routes and that expired or revoked sessions fail closed.

# Prioritized remediation plan

| Time | Action | Evidence of completion |
|---|---|---|
| Same day | Disable public exposure of the target; invalidate test and administrative sessions; deploy emergency SQLi guard | Change record, revoked-token test, 401 response to original SQLi payload |
| 7 days | Deploy parameterized queries, safe XSS rendering, object-level authorization, and login controls | Code review, CI security tests, negative API tests |
| 14 days | Add CSP, rate limiting, structured authorization middleware, and security logging | Header capture, rate-limit test, authorization matrix |
| 30 days | Run a regression assessment across all object endpoints and client sinks | Signed retest report and owner acceptance |

# Developer and sysadmin checklists

## Developers

- Use parameterized database access for every query.
- Treat all route parameters, headers, JSON fields, and stored content as untrusted.
- Encode output for its exact context: HTML, attribute, URL, JavaScript, and CSS contexts differ.
- Remove unsafe DOM APIs such as `innerHTML` unless a reviewed sanitizer is mandatory.
- Enforce object ownership in the service layer for every read and write.
- Add regression tests for the exact PoCs in this report.
- Keep authentication decisions independent from database error behavior.

## Sysadmins and platform teams

- Keep training applications isolated from corporate networks and production credentials.
- Bind vulnerable labs to loopback or an isolated test VLAN.
- Place an authenticated reverse proxy in front of any shared training instance.
- Restrict administrative routes at the network layer as a secondary control.
- Rotate tokens, signing keys, and test credentials after an assessment.
- Preserve HTTP access logs and alert on repeated injection and XSS probes.

# Retest plan and acceptance criteria

A retest is successful only when the original exploit strings no longer produce the vulnerable behavior. The retest must use a clean database snapshot and two synthetic accounts.

| Test | Pass condition |
|---|---|
| SQLi login bypass | `401`; no token; no user identity in response |
| Reflected XSS | Payload rejected or encoded as text; no executable DOM node |
| Persisted XSS | Payload stored safely; no execution for customer or administrator viewers |
| BOLA / IDOR | Cross-user read and write return `403` or non-disclosing `404` |
| Authentication | Invalid, expired, and low-privilege sessions fail closed |

# Limitations

The assessment was intentionally bounded to a local training application. It did not measure internet exposure, production configuration, cloud identity controls, WAF behavior, or third-party integrations. The evidence demonstrates application behavior in the tested build and should be repeated after any version, configuration, or database change.

# References

- OWASP Juice Shop official project: https://owasp.org/www-project-juice-shop/
- OWASP SQL Injection Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- OWASP Cross Site Scripting Prevention Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- OWASP Authorization Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP Top 10: https://owasp.org/www-project-top-ten/

# Appendix — evidence inventory

The public evidence bundle includes the raw HTTP response files, redacted session artifacts, and four rendered PoC figures. The target was reset only through the application’s local test data during the engagement. All accounts and passwords used for testing were synthetic.
