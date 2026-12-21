---
title: Office Suites
parent: Attack Traps
nav_order: 26
---

# Office Suites
{: .no_toc }

Self-hosted office suites keep an organisation's mail, documents and contacts in one portal, and their sign-in page faces the internet by design. The honeypot covers ONLYOFFICE Workspace.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## ONLYOFFICE Workspace (CVE-2026-142119)

**Paths:** `/Auth.aspx`, `/Wizard.aspx`  
**Tags:** `onlyoffice-viewstate-rce`, `onlyoffice-login`, `onlyoffice-scan`

ONLYOFFICE Workspace (Community Server) is the self-hosted mail, documents and CRM suite. It is a different product from ONLYOFFICE Docs, the editor many Nextcloud installs use. [CVE-2026-142119](https://nvd.nist.gov/vuln/detail/CVE-2026-142119) (**CVSS 9.8**) is an unauthenticated ViewState deserialization: on Linux/Mono, Workspace up to 12.8.0 ships with `enableViewStateMac="false"` and no `machineKey`, so ASP.NET deserializes whatever `__VIEWSTATE` a POST to the sign-in page carries. A public proof of concept and a nuclei template appeared on 2026-12-14, CISA added the CVE to KEV on **2026-12-15**, and 12.9.0 fixes it. The exploit is one POST to `/Auth.aspx` (`/Wizard.aspx` on an install whose setup was never finished).

### `POST /Auth.aspx`, `POST /Wizard.aspx` with `__VIEWSTATE`

**Tag:** `onlyoffice-viewstate-rce`

Matched on the first 8 KB of the body that the handler already captures. Answered with the sign-in page, as the portal renders it after the postback; nothing is deserialized and nothing from the request is reflected.

### Other `POST`s to those pages

**Tag:** `onlyoffice-login`

Password guessing against the portal.

### `GET /Auth.aspx`, `GET /Wizard.aspx`

**Tag:** `onlyoffice-scan`

The fingerprint step, answered with the ONLYOFFICE sign-in or setup page (version 12.8.0.1971). Reported as category 14 + 21.

{: .note }
> **Deliberately not claimed:** the rest of the portal (`/Products/`, `/api/2.0/`, `/Default.aspx`) and every other `.aspx`, which NemesIIS, SharePoint and OWA keep. No honeytokens: none of the three answers carries a credential.

---

## Related

- [IIS & ASP.NET](iis-aspnet) — NemesIIS, the other ASP.NET trap
- [Collaboration Platforms](collaboration-platforms) — Atlassian Data Center
- [AbuseIPDB](../abuseipdb) — why `*-scan` tags report as category 14 + 21
