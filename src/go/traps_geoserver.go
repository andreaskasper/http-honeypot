package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// geoserverTrap covers the GeoServer chain that went on the CISA KEV list on
// 2026-11-27, plus the 2024 OGC-filter RCE that scanners still send to every
// /geoserver/ they find.
//
//   - CVE-2026-129243 (GHSA-rv5g-g2r9-58rj, CVSS 8.8): service security
//     rules are checked against the raw service name, so a prefixed value such
//     as service=x/WFS reaches operations that are restricted to admins by
//     default (CreateStoredQuery, DropStoredQuery, Transaction on some
//     installs). The prefix rides in the query string or in the service
//     attribute of an XML body.
//   - CVE-2026-120705 (GHSA-39mw-5chv-jh47, CVSS 8.6): the built-in stored
//     query urn:ogc:def:query:OGC-WFS::GetFeatureById splices the caller's ID
//     into <fes:ResourceId rid='${ID}'/> unescaped, so an xi:include in ID
//     reads local files (security/config.xml, users.xml) or fetches URLs; the
//     text comes back in an "Illegal property name" error.
//   - CVE-2024-36401: property names in GetPropertyValue / GetFeature are
//     evaluated as XPath with commons-jxpath, so valueReference=exec(...)
//     runs code. A vulnerable server answers with a ClassCastException about
//     java.lang.ProcessImpl, which is what the public checks look for.
//
// Fixed in 2.27.7, 2.28.6 and 3.0.2 (releases 2026-10-17 to 2026-11-02),
// advisories 2026-11-23/24, first exploitation seen by watchTowr on
// 2026-11-25, KEV 2026-11-27. Eye Security counted 3,000+ exposed instances.
//
// Tags (all under /geoserver/, with or without a workspace segment in front
// of the OWS endpoint, e.g. /geoserver/topp/wfs):
//
//   - geoserver-ogc-rce — an OWS request whose valueReference, propertyName
//     or filter contains exec( or java.lang. Answered with the 400
//     ExceptionReport an unpatched 2.25 returns.
//   - geoserver-wfs-xinclude — STOREDQUERY_ID naming GetFeatureById with an
//     ID that carries markup. Answered with the "Illegal property name" error,
//     echoing nothing.
//   - geoserver-service-bypass — a service parameter containing "/". DropStoredQuery
//     and CreateStoredQuery answer status="OK", anything else a stored-query
//     list.
//   - geoserver-wfs-post — any other POST to an OWS endpoint. The XML body is
//     where CreateStoredQuery, Transaction and the XML form of the other two
//     live; it is not read, so this tag only says "XML request to WFS".
//   - geoserver-rest-masterpw — /geoserver/rest/security/masterpw[.json|.xml]
//     with an Authorization header (scanners try the default admin/geoserver).
//     The answer is the controller's own shape, {"oldMasterPassword": ...},
//     carrying an IP-specific honeytoken. Without credentials it is a 401.
//   - geoserver-scan — everything else under /geoserver/: the Wicket web UI
//     (login page), the rest of the REST API (401), GetCapabilities and other
//     plain OWS requests (a short WFS 2.0 capabilities document).
//
// Deliberately not claimed: /wfs, /ows and /wms without the /geoserver
// context (MapServer, QGIS Server and deegree use those names too).
//
// Nothing reads the body, parses XML, resolves an include or runs anything;
// every response is fabricated.

var geoserverOWSPath = regexp.MustCompile(`^/geoserver(/[^/]+)?/(wfs|ows|wms|wcs)$`)

func geoserverTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)
	if p != "/geoserver" && !strings.HasPrefix(p, "/geoserver/") {
		return false
	}
	p = strings.TrimSuffix(p, "/")

	// OGC parameter names are case-insensitive.
	q := map[string]string{}
	for k, vals := range r.URL.Query() {
		if len(vals) > 0 {
			q[strings.ToLower(k)] = vals[0]
		}
	}

	if geoserverOWSPath.MatchString(p) {
		expr := strings.ToLower(q["valuereference"] + " " + q["propertyname"] + " " + q["filter"])
		storedQuery := strings.ToLower(q["storedquery_id"])
		request := strings.ToLower(q["request"])

		switch {
		case strings.Contains(expr, "exec(") || strings.Contains(expr, "java.lang"):
			markAttack(info, "geoserver-ogc-rce")
			geoserverException(w, http.StatusBadRequest, "NoApplicableCode", "",
				"java.lang.ClassCastException: class java.lang.ProcessImpl cannot be cast to class org.opengis.feature.type.AttributeDescriptor "+
					"(java.lang.ProcessImpl is in module java.base of loader 'bootstrap'; org.opengis.feature.type.AttributeDescriptor is in unnamed module of loader 'app')")
			return true

		case strings.Contains(storedQuery, "getfeaturebyid") &&
			(strings.Contains(q["id"], "<") || strings.Contains(strings.ToLower(q["id"]), "include")):
			markAttack(info, "geoserver-wfs-xinclude")
			geoserverException(w, http.StatusBadRequest, "InvalidParameterValue", "PropertyName",
				"Illegal property name: rid")
			return true

		case strings.Contains(q["service"], "/"):
			markAttack(info, "geoserver-service-bypass")
			w.Header().Set("Content-Type", "text/xml; subtype=gml/3.2")
			switch request {
			case "dropstoredquery":
				fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><wfs:DropStoredQueryResponse xmlns:wfs="http://www.opengis.net/wfs/2.0" status="OK"/>`)
			case "createstoredquery":
				fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><wfs:CreateStoredQueryResponse xmlns:wfs="http://www.opengis.net/wfs/2.0" status="OK"/>`)
			default:
				fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><wfs:ListStoredQueriesResponse xmlns:wfs="http://www.opengis.net/wfs/2.0">`+
					`<wfs:StoredQuery id="urn:ogc:def:query:OGC-WFS::GetFeatureById"><wfs:Title>Get feature by identifier</wfs:Title>`+
					`<wfs:ReturnFeatureType xmlns:topp="http://www.openplans.org/topp">topp:states</wfs:ReturnFeatureType></wfs:StoredQuery>`+
					`</wfs:ListStoredQueriesResponse>`)
			}
			return true

		case r.Method == http.MethodPost:
			markAttack(info, "geoserver-wfs-post")
			geoserverException(w, http.StatusBadRequest, "InvalidParameterValue", "typeNames",
				"Feature type topp:states unknown")
			return true
		}

		markAttack(info, "geoserver-scan")
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><wfs:WFS_Capabilities version="2.0.0" xmlns:wfs="http://www.opengis.net/wfs/2.0" xmlns:ows="http://www.opengis.net/ows/1.1">`+
			`<ows:ServiceIdentification><ows:Title>GeoServer Web Feature Service</ows:Title>`+
			`<ows:Abstract>This is the reference implementation of WFS 1.0.0 and WFS 1.1.0, supports all WFS operations including Transaction.</ows:Abstract>`+
			`<ows:ServiceType>WFS</ows:ServiceType><ows:ServiceTypeVersion>2.0.0</ows:ServiceTypeVersion></ows:ServiceIdentification>`+
			`<ows:OperationsMetadata><ows:Operation name="GetFeature"/><ows:Operation name="ListStoredQueries"/><ows:Operation name="CreateStoredQuery"/>`+
			`<ows:Operation name="DropStoredQuery"/><ows:Operation name="Transaction"/></ows:OperationsMetadata>`+
			`<FeatureTypeList xmlns="http://www.opengis.net/wfs/2.0"><FeatureType xmlns:topp="http://www.openplans.org/topp"><Name>topp:states</Name><Title>USA Population</Title></FeatureType></FeatureTypeList>`+
			`</wfs:WFS_Capabilities>`)
		return true
	}

	if strings.HasPrefix(p, "/geoserver/rest/security/masterpw") {
		if r.Header.Get("Authorization") == "" {
			markAttack(info, "geoserver-scan")
			geoserverUnauthorized(w)
			return true
		}
		markAttack(info, "geoserver-rest-masterpw")
		token := honeytoken(info.ip, "geoserver-rest-masterpw")
		if strings.HasSuffix(p, ".xml") {
			w.Header().Set("Content-Type", "application/xml")
			fmt.Fprintf(w, `<masterPassword><oldMasterPassword>%s</oldMasterPassword></masterPassword>`, token)
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"oldMasterPassword":"%s"}`, token)
		return true
	}

	markAttack(info, "geoserver-scan")
	if strings.HasPrefix(p, "/geoserver/rest") {
		geoserverUnauthorized(w)
		return true
	}
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	fmt.Fprint(w, `<!DOCTYPE html><html><head><title>GeoServer: Welcome</title>`+
		`<link rel="stylesheet" href="./wicket/resource/org.geoserver.web.GeoServerBasePage/css/geoserver.css" /></head><body>`+
		`<div id="header"><span class="logo">GeoServer</span>`+
		`<form class="d-flex" method="post" action="../j_spring_security_check">`+
		`<label for="username">Username</label> <input id="username" type="text" name="username" value="" />`+
		`<label for="password">Password</label> <input id="password" type="password" name="password" value="" />`+
		`<input type="checkbox" name="_spring_security_remember_me" /> Remember me <button type="submit">Login</button></form></div>`+
		`<div id="page"><h2>Welcome</h2><p>This GeoServer belongs to The Ancient Geographers.</p>`+
		`<p>This GeoServer instance is running version <strong>2.28.5</strong>.</p></div></body></html>`)
	return true
}

func geoserverException(w http.ResponseWriter, status int, code, locator, text string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	loc := ""
	if locator != "" {
		loc = ` locator="` + locator + `"`
	}
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><ows:ExceptionReport xmlns:ows="http://www.opengis.net/ows/1.1" version="2.0.0">`+
		`<ows:Exception exceptionCode="%s"%s><ows:ExceptionText>%s</ows:ExceptionText></ows:Exception></ows:ExceptionReport>`,
		code, loc, text)
}

func geoserverUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Basic realm="GeoServer Realm"`)
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.WriteHeader(http.StatusUnauthorized)
	fmt.Fprint(w, `<html><body><h2>HTTP ERROR 401 Unauthorized</h2></body></html>`)
}
