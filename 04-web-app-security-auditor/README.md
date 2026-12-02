# Web Application Security Auditor
**Level:** Beginner–Intermediate | **Domain:** Web security, authorized penetration testing

Checks basic web security configuration for an explicitly supplied local or authorized target. It performs a small number of GET requests to the base URL and a short list of common paths; it does not exploit vulnerabilities, brute force, crawl, or submit forms.

## Checks
- HTTPS usage
- Content-Security-Policy, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Strict-Transport-Security
- Cookie Secure, HttpOnly and SameSite attributes
- A few common paths that may expose diagnostic or backup content

## Install and run
```bash
python -m pip install -r requirements.txt
python src/web_auditor.py http://127.0.0.1:8000 --allow-http --out reports/local_audit.json
```
For an HTTPS target omit `--allow-http`. HTTP is accepted only when explicitly enabled. Only scan systems you own or have written permission to assess.

## Test
`python -m unittest discover -s tests -v`

## Sample findings
See `findings/sample-assessment.md`. Findings are configuration observations, not proof of exploitability.
