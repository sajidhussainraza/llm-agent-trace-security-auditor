# Student lab case study: auditing our own domain

**Target:** cyberlegends.org, our own Cyber Legends domain, checked with
permission because we operate it.
**Date:** 23 December 2026.
**Tools:** DNS-over-HTTPS lookups (Cloudflare resolver), `curl` header
inspection, and the scoring rules from my own
[DNS Security Checker](https://github.com/sajidhussainraza/dns-security-checker)
and [HTTP Security Headers Checker](https://github.com/sajidhussainraza/http-security-headers-checker).
No forms were submitted, no login was attempted, and no other site was
tested. This is a teaching case study, not a client report.

## DNS and email authentication: what the records say

| Check | Observed on 23 Dec 2026 | Reading |
|---|---|---|
| A / AAAA | Cloudflare addresses (172.67.136.93, 104.21.72.227, plus IPv6) | Site sits behind Cloudflare |
| NS | jermaine.ns.cloudflare.com, veda.ns.cloudflare.com | Cloudflare DNS |
| MX | One host: `0 mail.cyberlegends.org` | Works, but a single MX is a single point of failure |
| SPF | `v=spf1 +a +mx +ip4:155.254.16.28 +include:relay.mailchannels.net ~all` | Published, but ends in `~all` (softfail), not `-all` |
| DKIM | A key is published under the `default` selector | Signing is in place (key value not reproduced here) |
| DMARC | `v=DMARC1; p=none; rua=mailto:info@cyberlegends.org` | Monitor only: spoofed mail is reported, not blocked |
| CAA | No record | Any CA may issue certificates for the domain |
| DNSSEC | No DNSKEY or DS record; resolver AD flag false | DNSSEC is not enabled |

Findings, in fix order:

1. **DMARC `p=none` (medium).** Reporting is on, enforcement is not. Move to
   `p=quarantine`, then `p=reject`, once the `rua` reports show all
   legitimate senders passing.
2. **SPF `~all` (medium).** Softfail tells receivers to be suspicious, not to
   reject. Tighten to `-all` after confirming every sending service is in
   the record.
3. **No CAA record (low).** Add one naming the CA actually used, so other
   CAs must refuse issuance.
4. **DNSSEC not enabled (low).** Enable it at the registrar and DNS host so
   resolvers can validate answers.
5. **Single MX host (low).** Acceptable for a small operation; note it as a
   resilience item, not a security flaw.

The lesson for students: SPF, DKIM and DMARC being *present* is not the same
as being *enforced*. Read the policy values, not just the record names.

## HTTP headers: measure the real page, not the challenge

An automated `curl` request from the checking network did not receive the
homepage. Cloudflare returned a bot-challenge page ("One moment, please...")
instead. Scoring that response with the HTTP Security Headers Checker rules
gives **70/100**:

| Header | On the challenge response | Points |
|---|---|---|
| Content-Security-Policy | Present | 20/20 |
| X-Frame-Options | `SAMEORIGIN` | 20/20 |
| X-Content-Type-Options | `nosniff` | 15/15 |
| Referrer-Policy | `strict-origin-when-cross-origin` | 15/15 |
| Strict-Transport-Security | Missing | 0/20 |
| Permissions-Policy | Missing | 0/10 |

That 70/100 describes the challenge response, **not** proof of the real
homepage headers. Publishing it as "our homepage scores 70" would be exactly
the kind of unverified claim this lab teaches students to avoid. The correct
next steps are:

1. Re-check from a browser session or an allowlisted network that receives
   the real homepage, and record which response was measured.
2. If HSTS and Permissions-Policy are also missing there, add
   `Strict-Transport-Security: max-age=31536000; includeSubDomains` and a
   `Permissions-Policy` that disables unused features such as camera,
   microphone and geolocation.
3. Re-run the same checker after the change and keep both results.

HTTP did redirect to HTTPS (`301` to `https://cyberlegends.org/`), which is
the expected baseline.

## Reproduce it yourself

Only on a domain you own or are authorised to test:

```bash
python3 dns_security_checker.py your-domain.example
python3 http_headers_checker.py https://your-domain.example
```

Then answer, in writing: which response did I actually measure, which
policies are present but not enforced, and what will I re-check after the
fix? That habit, evidence before claims, is the point of the lab.

## Related

- [Red-team methodology](red-team-methodology.md)
- [Profile: Sajid Hussain Raza](https://github.com/sajidhussainraza)
- [Cyber Legends](https://cyberlegends.org)
