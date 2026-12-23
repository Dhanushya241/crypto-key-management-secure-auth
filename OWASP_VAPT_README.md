# OWASP Web Application Vulnerability Assessment

This bundle documents an authorized assessment of an isolated OWASP Juice Shop v20.5.0 instance running on `127.0.0.1:3000`.

The report confirms SQL injection login bypass, reflected XSS, persisted XSS, broken object-level authorization / IDOR, and the related authentication control failure. It includes CVSS 3.1 scoring, OWASP Top 10 mapping, PoC screenshots, defensive code snippets, remediation timelines, and retest criteria.

All accounts and payloads were synthetic. JWT session values were redacted before publication. No external systems were scanned.
