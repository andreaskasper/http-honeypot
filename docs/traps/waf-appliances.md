---
title: Web Application Firewalls
parent: Attack Traps
nav_order: 25
---

# Web Application Firewalls
{: .no_toc }

A web application firewall sits in front of the applications it protects, so it holds their TLS keys and knows every back-end address. Owning its management interface means reading that configuration and pointing the firewall wherever the attacker likes. The honeypot covers Fortinet FortiWeb.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## Fortinet FortiWeb (CVE-2026-142383) 🍯

**Paths:** any path containing `cgi-bin/fwbcgi`, and the `/api/v2.0/` GUI API  
**Tags:** `fortiweb-auth-bypass`, `fortiweb-config-theft`, `fortiweb-pserver-redirect`, `fortiweb-api-scan`

[CVE-2026-142383](https://nvd.nist.gov/vuln/detail/CVE-2026-142383) (FG-IR-26-280, **CVSS 9.8**) is a path confusion in the FortiWeb management GUI: a REST path that ends in an encoded `?` followed by a traversal to `/cgi-bin/fwbcgi` reaches the CGI back end directly, and the base64 identity in the `CGIINFO` header is trusted, so the request runs as the built-in admin. Fortinet patched it on **2026-12-09**, a proof of concept appeared on 2026-12-13, Lava Security's FortiWeb honeypot recorded exploitation from **2026-12-15**, and CISA added it to KEV on **2026-12-16**. It has the same request shape as CVE-2025-64446, exploited a year earlier.

The chain Lava Security observed:

```
GET /api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi
Cgiinfo: <base64 identity of the built-in admin>
```

then a POST that creates a backdoor administrator, then `GET /api/v2.0/system/maintenance.backupconfiguration?type=entire` and `PUT /api/v2.0/cmdb/server-policy/server-pool/pserver-list?...` to point the firewall at internal hosts.

### `…/cgi-bin/fwbcgi`, or `/api/v2.0/*` with a `Cgiinfo` header 🍯

**Tag:** `fortiweb-auth-bypass`

The bypass. The answer depends on the target in front of the `?`: an admin-creation POST gets FortiWeb's success document, a backup target the honeytoken configuration below, anything else the system-status document (serial number, `v8.0.5` build) that the public check reads.

### `/api/v2.0/system/maintenance.backupconfiguration` 🍯

**Tag:** `fortiweb-config-theft`

A configuration backup whose LDAP bind password is an IP-specific [honeytoken](../honeytokens).

### `PUT` / `POST /api/v2.0/cmdb/server-policy/server-pool/*`

**Tag:** `fortiweb-pserver-redirect`

The pivot step. Answered with an empty success result; nothing is stored or proxied.

### Any other `/api/v2.0/*`

**Tag:** `fortiweb-api-scan`

Answered `401` with a session-expired envelope. Reported as category 14 + 21 because the tag contains `scan`.

{: .note }
> **Known gap ([issue #6](https://github.com/andreaskasper/http-honeypot/issues/6)):** `main.go` still serves through Go's `DefaultServeMux`, which answers any path with a literal `/../` with a `301` to the cleaned path before the handler runs. Until that changes, the raw exploit request is redirected without being logged, and the trap sees the follow-up request for `/cgi-bin/fwbcgi` that redirect-following scanners send. The tests cover both shapes.
>
> **Ordering:** `fortiwebTrap` sits near the end of the edge-appliance dispatch line and must stay ahead of the generic `cgi-scan` prefix arm, which would otherwise take `/cgi-bin/fwbcgi`. Every other `/cgi-bin/` path keeps `cgi-scan`. Nothing above claims `/api/v2.0/`; `/api/v2/users/5` and friends keep their `rest-api-idor-*` tags.

---

## Related

- [Edge Appliances & VPN](vpn) — FortiGate, NetScaler, GlobalProtect, Cisco FMC and ISE
- [Honeytokens](../honeytokens) — how the `hp_live_*` tokens work and what happens on reuse
- [AbuseIPDB](../abuseipdb) — why `*-scan` tags report as category 14 + 21
