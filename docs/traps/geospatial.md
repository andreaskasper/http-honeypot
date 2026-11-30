---
title: Geospatial Servers
parent: Attack Traps
nav_order: 21
---

# Geospatial Servers
{: .no_toc }

GeoServer, the Java OGC server behind a large share of public map portals, went on the CISA KEV list in November 2026 for a two-flaw chain. The trap also answers the 2024 OGC-filter RCE that scanners have kept sending to every `/geoserver/` they find.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## GeoServer

**Tags:** `geoserver-ogc-rce`, `geoserver-wfs-xinclude`, `geoserver-service-bypass`, `geoserver-wfs-post`, `geoserver-rest-masterpw` 🍯, `geoserver-scan`

[CVE-2026-129243](https://github.com/geoserver/geoserver/security/advisories/GHSA-rv5g-g2r9-58rj) (CVSS 8.8) and [CVE-2026-120705](https://github.com/geoserver/geoserver/security/advisories/GHSA-39mw-5chv-jh47) (CVSS 8.6), CISA KEV **2026-11-27**. Fixed in **2.27.7, 2.28.6 and 3.0.2** (releases between 2026-10-17 and 2026-11-02); the advisories followed on 2026-11-23/24 and watchTowr saw the first exploitation on 2026-11-25. Eye Security counted more than 3,000 internet-facing instances. 2.26.x and older are end of life and get no fix. Sources: [CSA research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-geoserver-kev-rce-chains-20261129-csa-styl), [Shattered](https://shattered.io/cisa-kev-geoserver-cve-2026-120705-cve-2026-129243-patched-versions-nov-28/).

- **CVE-2026-129243** — service security rules are checked against the raw service name, so a prefixed value such as `service=x/WFS` reaches operations that are admin-only by default (`CreateStoredQuery`, `DropStoredQuery`, `Transaction` on some installs). The prefix can sit in the query string or in the `service` attribute of an XML body. watchTowr saw probes that created a stored query, checked it existed and deleted it again.
- **CVE-2026-120705** — the built-in stored query `urn:ogc:def:query:OGC-WFS::GetFeatureById` splices the caller's `ID` into `<fes:ResourceId rid='${ID}'/>` unescaped. An `xi:include` in `ID` reads local files (`security/config.xml`, `users.xml`) or fetches URLs, and the text comes back in an `Illegal property name` error.
- **CVE-2024-36401** — property names in `GetPropertyValue` and `GetFeature` are evaluated as XPath, so `valueReference=exec(...)` runs code. The honeypot had no GeoServer coverage before, so this mass-scanned 2024 probe is covered too.

All arms match below `/geoserver/`, with or without a workspace segment in front of the OWS endpoint (`/geoserver/wfs`, `/geoserver/topp/ows`). OGC parameter names are matched case-insensitively.

### OGC filter RCE

**Tag:** `geoserver-ogc-rce`

An OWS request whose `valueReference`, `propertyName` or `filter` contains `exec(` or `java.lang`. Answered `400` with the `ows:ExceptionReport` an unpatched server returns, a `ClassCastException` saying `java.lang.ProcessImpl` cannot be cast to `AttributeDescriptor`: what public checks read as "vulnerable".

### GetFeatureById XInclude

**Tag:** `geoserver-wfs-xinclude`

`STOREDQUERY_ID` naming `GetFeatureById` and an `ID` that carries markup or the word `include`. Answered `400` with an `Illegal property name` exception that echoes nothing. A plain `ID=states.1` is not tagged as an attack beyond `geoserver-scan`.

### Prefixed service name

**Tag:** `geoserver-service-bypass`

Any `service` parameter containing `/`. `DropStoredQuery` and `CreateStoredQuery` answer `status="OK"`, anything else a one-entry `ListStoredQueriesResponse`, so the create/check/delete loop looks like it worked.

### XML requests to WFS

**Tag:** `geoserver-wfs-post`

Any other `POST` to an OWS endpoint. The XML body is where `CreateStoredQuery`, `Transaction` and the XML forms of the two flaws above live, but the honeypot never reads bodies, so this tag only says "XML request to a GeoServer OWS endpoint". Answered with an `InvalidParameterValue` exception.

### REST master password 🍯

**Tag:** `geoserver-rest-masterpw`

`/geoserver/rest/security/masterpw[.json|.xml]` with any `Authorization` header (scanners try the shipped `admin`/`geoserver`). The answer has the shape of GeoServer's own `MasterPasswordController`, `{"oldMasterPassword": "…"}` or `<masterPassword><oldMasterPassword>…</oldMasterPassword></masterPassword>`, with an IP-specific honeytoken as the value. Without credentials it is a `401` with `WWW-Authenticate: Basic realm="GeoServer Realm"` and the tag `geoserver-scan`.

### Everything else under `/geoserver/`

**Tag:** `geoserver-scan`

The Wicket web UI (a login page that names version 2.28.5), the rest of the REST API (`401`), and plain OWS requests such as `GetCapabilities` (a short WFS 2.0 capabilities document that lists the stored-query operations).

{: .note }
> **Deliberately not claimed:** `/wfs`, `/ows` and `/wms` without the `/geoserver` context (MapServer, QGIS Server and deegree use the same names) and look-alike prefixes such as `/geoservers/`.
>
> **Ordering:** `geoserverTrap` closes the edge-appliance dispatch line; nothing above it claims `/geoserver`.
>
> Nothing reads the body, parses XML, resolves an include or runs anything; every response is fabricated.
