---
title: IIS & ASP.NET
parent: Attack Traps
nav_order: 23
---

# IIS & ASP.NET
{: .no_toc }

Classic ASP.NET on IIS got its first unauthenticated remote code execution in years in December 2026, and it was sprayed across the internet within hours of the patch. The honeypot answers the exploit request like an IIS server whose WinSxS build guess was wrong.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## NemesIIS

**Tag:** `iis-nemesiis-rce`

**CVE-2026-142748** ("NemesIIS", CVSS 9.8) — a pre-authentication RCE in classic ASP.NET on .NET Framework, reached through IIS. Microsoft patched it on **2026-12-08**; GreyNoise recorded exploitation the same night, a ProjectDiscovery nuclei template and several one-request exploits were published on the morning of **2026-12-09**, and CISA added it to KEV the same day. Huntress counted more than 2,000 affected hosts by 2026-12-10; follow-up activity includes ASP.NET machine-key theft, webshells, cryptominers and ransomware. Sources: [watchTowr](https://watchtowr.com/intelligence/active-exploitation-insights-from-nemesiis-cve-2026-142748/), [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/), [Sophos](https://www.sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys), [Coralogix](https://coralogix.com/blog/nemesiis-cve-2026-142748-iis-aspnet-pre-auth-rce/), [Kudelski](https://kudelskisecurity.com/research/nemesiis), [CISA](https://www.cisa.gov/news-events/alerts/2026/12/09/cisa-adds-six-known-exploited-vulnerabilities-catalog).

The whole attack is in the request URI:

- an ASP.NET **cookieless session token** opens the path: `/(X(A))/`, `/(S(X))/` (letter and value vary);
- **multi-dot segments** (`/.../`) pad the path past 259 characters, so ASP.NET's legacy traversal check falls back to a routine that lets it climb out of the web root;
- the target is a built-in `.aspx` under `C:\Windows\WinSxS\` (usually an `x86_netfx4-aspnet_webadmin_*` directory whose build number the attacker has to guess — public tools try up to 26 builds at several depths);
- a `?\..\..\` tail that the cookieless filter folds back into the path, after which the VB.NET code generator compiles the unescaped path — the payload is VB code inside the URL.

The nuclei template only sets a random `X-Marker` response header; follow-ups carry commands in an `X-Cmd` request header or a POST parameter.

**Matching:** a path that opens with a cookieless token **and** carries a NemesIIS marker — a `/...` segment, `winsxs`, a backslash traversal (`\..`, raw or `%5C`-encoded) in the path or query, or a path longer than 259 characters.

**Response:** the ASP.NET "The resource cannot be found." 404 page with `Server: Microsoft-IIS/10.0`, `X-AspNet-Version: 4.0.30319` and `X-Powered-By: ASP.NET` — what a real target answers for a wrong build guess, which makes the public tools move on to the next build number (and through the tar pit again). No marker header is ever echoed, and nothing from the URI is reflected or executed.

{: .note }
> **Deliberately not claimed:** a cookieless token without any of the markers (ordinary ASP.NET URL rewriting) and bare `.aspx` probes.
>
> **Ordering:** `nemesiisTrap` is dispatched first in the 2026 group, ahead of every prefix and substring trap below it; nothing above it claims a path that opens with `/(`. A routing test pushes the published request shape through Go's `ServeMux` to make sure it is not redirected away before the trap sees it.
>
> No response carries a credential, so there is no honeytoken.
