---
title: Drupal
parent: Attack Traps
nav_order: 22
---

# Drupal
{: .no_toc }

Drupal core went on the CISA KEV list three times within four weeks of late 2026: twice for its web installer, once for the JSON:API module. The installer trap answers the installer the way a site in a broken install state would, so a scanner reads it as takeover-ready.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Core installer takeover ("Fail2Install")

**Tags:** `drupal-installer-takeover`, `drupal-installer-scan`, `drupal-authorize-flood`, `drupal-files-php`

- **CVE-2026-132165** ([SA-CORE-2026-017](https://www.drupal.org/SA-CORE-2026-017), Highly critical) — the installer treats a database error during its early checks as "Drupal is not installed yet". An attacker exhausts the site's database connections (a flood of `POST /core/authorize.php` or any slow uncached page) and, while the check fails, walks `/core/install.php` through its configuration steps: SQLite with a file path under the web root and a site name that ends up as PHP in a `.php` file. Patched **2026-11-18**, exploitation reported from **2026-11-19**, CISA KEV **2026-11-24**.
- **CVE-2026-136716** (SA-CORE-2026-019) — the follow-on fix: sites whose stored installer progress stopped short of the final step stayed open to a full reinstall after the first patch. Released **2026-11-25**, CISA KEV **2026-11-27**. Fixed in **10.6.23, 11.3.23 and 11.4.14**; Drupal 8, 9, 10.5 and 11.2 and below are end of life.

About 55,800 internet-facing Drupal services, more than half reported vulnerable; attackers scan for a reachable `install.php`. Sources: [Rescana](https://www.rescana.com/post/drupal-core-cve-2026-136716-exploited-site-takeover-in-unusual-install-states-update-now), [StepSecurity](https://www.stepsecurity.io/blog/fail2install-cve-2026-132165), [Corgea](https://corgea.com/research/cve-2026-132165-132166-drupal-core-installer-reinstall-takeover-gadget-chain-november-2026), [Sherlock Forensics](https://www.sherlockforensics.com/blog/cve-2026-136716-drupal-installer-takeover-forensics.html), [Field Effect](https://fieldeffect.com/blog/active-exploitation-drupal-installer-vulnerabilities).

The public checks request `GET /core/install.php?langcode=en&profile=standard` and read the page title: "Database configuration" means a reinstall is possible, "Drupal already installed" means it is not. Drupal's own checklist names POSTs to the installer answered with `302`/`303` and query strings carrying `op=` or `id=` as signs of an attack.

### Installer reinstall

**Tag:** `drupal-installer-takeover`

A `POST` to `/core/install.php`, or a `GET` carrying `id=` or `op=` (the install batch). A POST is answered `303` into the batch (`?langcode=en&profile=standard&id=1&op=start`), the batch with the "Installing Drupal" progress page, so the reinstall looks like it is running.

### Installer probes

**Tag:** `drupal-installer-scan`

Every other request for `/core/install.php` (including `/core/install.php/<extra>`, one of Drupal's own block checks) and the root `/install.php`. With a `profile` parameter the answer is the "Database configuration" form, without one the "Choose language" page; the root `/install.php` redirects to `core/install.php` like the real file.

### Connection exhaustion

**Tag:** `drupal-authorize-flood`

`POST /core/authorize.php`. Answered `403` with "You are not allowed to access this page.", what Drupal prints without an authorize session.

### Planted PHP files

**Tag:** `drupal-files-php`

A `.php` file requested under `/sites/<site>/files/`, where attackers look for the file the reinstall planted. Answered `403`, like the `.htaccess` Drupal writes into every files directory. Well-known webshell names (`shell.php`, `cmd.php`, …) are matched earlier and keep the generic `webshell` tag.

{: .note }
> **Deliberately not claimed:** `GET /core/authorize.php`, `/core/CHANGELOG.txt`, `/user/login`, `/update.php` and other paths under `/core/` and `/modules/` (generic Drupal fingerprinting; the `/modules/<file>.php/core/...` shape from one lab write-up is too vague to pin), and `/wp-admin/install.php` (WordPress).
>
> **Ordering:** `drupalInstallerTrap` closes the edge-appliance dispatch line; nothing above it claims `/install.php`, `/core/` or `/sites/`.
>
> No response carries a credential, so there is no honeytoken. Nothing reads the body, writes a file or touches a database; every response is fabricated.

---

## JSON:API information disclosure

**Tags:** `drupal-jsonapi-oracle`, `drupal-jsonapi-scan`

**CVE-2026-154269** ([SA-CORE-2026-020](https://www.drupal.org/SA-CORE-2026-020)) — core's JSON:API module does not check client filters against the access rules of the entities they pass through. An anonymous client can guess restricted values one character at a time, and the list of omitted resources gives away their UUIDs. Released **2026-12-16** as already exploited, CISA KEV **2026-12-17**. Fixed in **10.6.24, 11.4.15, 11.5.1 and 12.0.1**.

Sources: [Horizon3.ai](https://horizon3.ai/attack-research/vulnerabilities/cve-2026-154269/), [Ostorlab](https://blog.ostorlab.co/drupal-jsonapi-data-exposure-cve-2026-154269.html), [BreachNews](https://breachnews.com/cyber-attacks/drupal-jsonapi-cve-2026-154269-exploited/).

### `/jsonapi` with `filter[...]` or `sort`

**Tag:** `drupal-jsonapi-oracle`

The value-guessing runs: near-identical requests that differ only in the filter value. Answered with an empty collection, a count and one omitted resource. The answer never depends on the filter value, so guessing yields nothing.

### Other `/jsonapi` requests

**Tag:** `drupal-jsonapi-scan`

The entry point, collections and single resources, also behind a one-segment language prefix (`/en/jsonapi`). `entity_view_display` and `entity_form_display` list one omitted resource whose UUID then answers `403`, the sequence the public check follows. `/jsonapi/user/user` lists two invented accounts.

{: .note }
> The public check reads the core version from the installer page first, so the pages under `/core/install.php` now name Drupal **11.4.13**, a release open to both this flaw and CVE-2026-136716.
