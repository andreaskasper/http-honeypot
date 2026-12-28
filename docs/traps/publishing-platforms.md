---
title: Publishing Platforms
parent: Attack Traps
nav_order: 20
---

# Publishing Platforms
{: .no_toc }

Three late-2026 additions from the blog world: a race in WordPress core that only exists while a site updates itself, a pre-auth deserialization bug in the XML-RPC servlet of Apache Roller, and the installation wizard and Data API of Movable Type.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## WordPress core upgrade window

**Tags:** `wp-upgrade-setup-config`, `wp-upgrade-install`, `wp-upgrade-scan`

[CVE-2026-119977](https://nvd.nist.gov/vuln/detail/CVE-2026-119977), **CVSS 8.1**, CISA KEV **2026-11-03**. During a full-package core update, WordPress 4.7 through 7.1.3 unpacks the new release into a predictable, web-reachable folder under `/wp-content/upgrade/`, named after the package and version. For the few seconds that folder exists, its `wp-admin/setup-config.php` runs without WordPress being loaded: an attacker who hits it in time points the installer at a database of their own and gets code execution.

Fixed in **7.1.4** on 2026-10-28 (random suffix on the folder name plus a config guard) and backported to every branch down to 4.7; 7.1.5 followed on 2026-11-18. Wordfence deployed a firewall rule at 20:30 UTC on release day and saw the first match nine minutes later: more than 18,500 requests in the first 21 hours, more than 240,000 blocked by 2026-11-05, with a peak above 74,000 on 2026-10-30. A public PoC appeared on 2026-11-04. Sources: [Rescana](https://www.rescana.com/post/wordpress-core-7-1-4-upgrade-staging-race-rce), [Inception Security](https://www.inceptionsecurity.com/post/wordpress-cve-2026-119977-exploited-hunt-upgrade-race), [ThreatDefence](https://threatdefence.com/article/wordpress-7-1-4-upgrade-window-rce-hunting).

Scanners cannot know when a site updates, so they poll: they cycle version-named folders such as `/wp-content/upgrade/wordpress-6.9.11/` and ask for the installer again and again. Because the request goes straight to a PHP file, a WordPress-level security plugin never sees it; only the web server log does. Write-ups disagree on whether the unpacked tree has an extra `wordpress/` level, so the trap matches the installer file name at any depth below `/wp-content/upgrade/`.

### `setup-config.php` below `/wp-content/upgrade/`

**Tag:** `wp-upgrade-setup-config`

A `GET` gets the installer's first screen ("Before getting started"). The PoC's `POST` with `?step=2` gets the "Successful database connection" screen with its "Run the installation" link, so the race looks won. The body is never read.

### `install.php` below `/wp-content/upgrade/`

**Tag:** `wp-upgrade-install`

The follow-up step after a hijacked installer. Answered with the "Welcome" form of the five-minute install.

### Anything else under `/wp-content/upgrade/`

**Tag:** `wp-upgrade-scan`

Including the bare directory, which scanners request in the hope of a listing that names the staging folder. Answered `404`, like a site that is not in the middle of an update.

{: .note }
> **Deliberately not claimed:** `/wp-admin/setup-config.php` at its normal place (that is an unconfigured-install probe, not this race) and look-alike prefixes such as `/wp-content/upgrader/`. The rest of `/wp-content/` keeps `wordpress-scan`.
>
> **Ordering:** `wpUpgradeTrap` closes the edge-appliance dispatch line and therefore runs before the prefix block that tags all of `/wp-content` as `wordpress-scan`.

---

## Apache Roller XML-RPC

**Tags:** `roller-xmlrpc-rce`, `roller-scan`

[CVE-2026-129448](https://nvd.nist.gov/vuln/detail/CVE-2026-129448) (and its narrower predecessor CVE-2026-82384), **CVSS 9.8**, CISA KEV **2026-11-20**. Apache Roller's XML-RPC servlet runs Apache ws-xmlrpc with extensions enabled, so an `<ex:serializable>` parameter (base64 Java serialization) is deserialized while the request is parsed, before any method or credential check. The `methodName` does not matter.

The fix was merged on 2026-09-05 and shipped in 6.1.6; a PoC followed on 2026-09-28 and 6.1.7 on 2026-11-11. CVE-2026-129448 was published on 2026-11-17 with Apache stating it is actively exploited and widening the affected range to 4.0.0 through 6.1.4. Sources: [The Hacker News](https://thehackernews.com/2026/11/critical-apache-roller-rce-flaw-under.html), [Corgea](https://corgea.com/research/cve-2026-129448-82384-apache-roller-xml-rpc-deserialization-exploited-november-2026), [Phoenix Security](https://phoenix.security/apache-roller-xml-rpc-deserialization-cve-2026-129448-rce/).

### `POST /roller-services/xmlrpc`

**Tag:** `roller-xmlrpc-rce`

Also with the `/roller` context prefix (`/roller/roller-services/xmlrpc`). The reply is the ws-xmlrpc fault an unpatched server returns once it has deserialized the payload, `Failed to load class for result object`, which is what public scanners read as "vulnerable". Nothing is parsed or deserialized.

### Other Roller paths

**Tag:** `roller-scan`

Any other method on the servlet path (answered `405`, like the real servlet), the rest of `/roller-services/` (`404`), and Roller's UI prefix `/roller-ui/`, where `login.rol` is the usual fingerprint (answered with a Roller login page).

{: .note }
> **Deliberately not claimed:** a bare `/roller` or `/roller/` (an ordinary blog path) and `/xmlrpc.php`, which belongs to WordPress and keeps its `xmlrpc` tag.

Neither the WordPress nor the Roller responses carry a credential, so those two traps embed no honeytoken.

---

## Movable Type

**Tags:** `movabletype-wizard-rce`, `movabletype-xmlrpc-rce`, `movabletype-dataapi-auth`, `movabletype-dataapi-list`, `movabletype-scan`

Six Apart's Movable Type, and PowerCMS, which is built on it. The scripts are matched by file name in any directory, because scanners try `/cgi-bin/mt/`, `/mt/`, `/cgi-bin/` and the web root.

- **CVE-2026-125615** (CVSS 9.8) — the installation wizard `mt-wizard.cgi` stays reachable after setup and runs the program named in its `sendmail_path` parameter. Fixed in **9.3.2, 9.0.12 and 8.8.8** on 2026-12-01, CISA KEV **2026-12-23**, public PoC and nuclei template.
- **CVE-2026-144980** (CVSS 7.5) — the list endpoints of the Data API, `mt-data-api.cgi`, give away hidden records. Fixed in **9.3.3, 9.0.13 and 8.8.9** on 2026-12-22, CISA KEV **2026-12-23**. **CVE-2026-139968** (CVSS 9.8), Perl code injection in the same listing code, was fixed in the same release and reported as attacked by 2026-12-25. Neither request form is public, so the Data API is tagged by endpoint and not by payload.
- **CVE-2021-20837** — command injection through `mt-xmlrpc.cgi`, still part of the scanner template sets.

Sources: [SecurityWeek](https://www.securityweek.com/three-movable-type-vulnerabilities-exploited-in-attacks/), [Ostorlab](https://blog.ostorlab.co/movable-type-unauthenticated-rce-cve-2026-125615.html), [HOL](https://hol.org/blog/movable-type-144980-data-api-leak).

### `mt-wizard.cgi` with `sendmail_path`

**Tag:** `movabletype-wizard-rce`

Answered with the wizard's "Your mail configuration is complete." page. Nothing is executed and no mail is sent.

### `POST mt-xmlrpc.cgi` naming `mt.handler_to_coderef`

**Tag:** `movabletype-xmlrpc-rce`

Answered with the fault "failed loading package", which the public check reads.

### `POST mt-data-api.cgi/v*/authentication` 🍯

**Tag:** `movabletype-dataapi-auth`

Any login succeeds. The `accessToken` in the answer is an IP-specific honeytoken; clients send it back in the `X-MT-Authorization` header.

### Other `mt-data-api.cgi/v*` requests

**Tag:** `movabletype-dataapi-list`

Answered with an empty list, `{"totalResults":0,"items":[]}`.

### Fingerprinting

**Tag:** `movabletype-scan`

The wizard's start page, the Data API version document, the `mt.cgi` sign-in page, and `mt-xmlrpc.cgi` without the injection method. All report version 9.3.1.

{: .note }
> **Ordering:** `movableTypeTrap` runs before the prefix block that tags the rest of `/cgi-bin/` as `cgi-scan`.

---

## Related

- [CMS](cms) — the rest of the WordPress, Joomla and phpMyAdmin traps
- [PHP Platforms](php-platforms) — Magento PolyShell and PHP2Shell
- [AbuseIPDB](../abuseipdb) — why `*-scan` tags report as category 14 + 21
