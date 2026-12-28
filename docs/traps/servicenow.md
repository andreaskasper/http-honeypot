---
title: ServiceNow
parent: Attack Traps
nav_order: 27
---

# ServiceNow
{: .no_toc }

The ServiceNow AI Platform had two unauthenticated sandbox escapes exploited in 2026. Hosted instances were patched by the vendor; self-hosted ones are what scanners look for.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## AI Platform sandbox escapes

**Tags:** `servicenow-assessment-rce`, `servicenow-login`, `servicenow-api-scan`, `servicenow-scan`

- **CVE-2026-6875** (CVSS 9.5) — the unauthenticated page `/assessment_thanks.do` puts `sysparm_assessable_type` into a database query that evaluates values starting with `javascript:`. Disclosed **2026-07-13**, exploited a few days later. A nuclei template is public.
- **CVE-2026-138442** (CVSS 9.3) — a second unauthenticated sandbox escape, CISA KEV **2026-12-22**. ServiceNow has published neither the path nor the request form, so **no tag here claims to recognise it**. The trap records the scanning for the platform and for the entry point that is known.

Sources: [Security Affairs](https://securityaffairs.com/195723/ai/attackers-exploit-critical-servicenow-rce-flaw-cve-2026-6875.html), [Cloud Security Alliance](https://labs.cloudsecurityalliance.org/research/csa-research-note-servicenow-cve-2026-138442-sandbox-escape/), [CISA](https://www.cisa.gov/news-events/alerts/2026/12/22/cisa-adds-two-known-exploited-vulnerabilities-catalog).

### `/assessment_thanks.do` with a script value

**Tag:** `servicenow-assessment-rce`

Matched when `sysparm_assessable_type` and `javascript:` both appear in the query or in the captured body. The public check has the server print `999*999`; if that expression is in the request, the page carries the constant `998001`, so the scanner reports a hit and the operator comes back. No expression is evaluated and nothing from the request is reflected.

### `POST /login.do`

**Tag:** `servicenow-login`

Password guessing. Answered with "User name or password invalid".

### `/api/now/*`

**Tag:** `servicenow-api-scan`

The Table API and the Service Portal widget endpoint that anonymous-access checks probe. Answered `401`, "User Not Authenticated".

### Fingerprinting

**Tag:** `servicenow-scan`

`GET /login.do`, `/navpage.do`, `/stats.do`, `/threads.do`, and `/assessment_thanks.do` without a script value. `/stats.do` and `/threads.do` return the diagnostic pages that misconfiguration checks look for.

{: .note }
> **Deliberately not claimed:** `/index.do`, `/welcome.do` and other generic `.do` names, which many Java applications share. No response carries a credential, so there is no honeytoken.

---

## Related

- [Management Planes & API Gateways](management-planes) — Cisco SD-WAN Manager and WSO2
- [AbuseIPDB](../abuseipdb) — why `*-scan` tags report as category 14 + 21
