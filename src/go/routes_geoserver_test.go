package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// GeoServer: CVE-2026-129243 (service prefix bypass), CVE-2026-120705
// (GetFeatureById XInclude) and CVE-2024-36401 (OGC filter RCE).

func TestGeoServerRouteTags(t *testing.T) {
	cases := []struct {
		method, path, auth string
		want, why          string
	}{
		{"GET", "/geoserver/wfs?service=WFS&version=2.0.0&request=GetPropertyValue&typeNames=sf:archsites&valueReference=exec(java.lang.Runtime.getRuntime(),'id')", "", "geoserver-ogc-rce", "CVE-2024-36401 probe"},
		{"GET", "/geoserver/topp/ows?SERVICE=WFS&REQUEST=GetFeature&PROPERTYNAME=exec(x)", "", "geoserver-ogc-rce", "upper-case KVP with workspace"},
		{"GET", "/geoserver/wfs?service=WFS&version=2.0.0&request=GetFeature&STOREDQUERY_ID=urn:ogc:def:query:OGC-WFS::GetFeatureById&ID=%27%2F%3E%3Cxi%3Ainclude%20href%3D%22x%22%2F%3E", "", "geoserver-wfs-xinclude", "CVE-2026-120705 shape"},
		{"GET", "/geoserver/wfs?service=WFS&request=GetFeature&STOREDQUERY_ID=urn:ogc:def:query:OGC-WFS::GetFeatureById&ID=states.1", "", "geoserver-scan", "plain GetFeatureById"},
		{"GET", "/geoserver/wfs?service=x/WFS&version=2.0.0&request=DropStoredQuery&id=q1", "", "geoserver-service-bypass", "CVE-2026-129243 drop"},
		{"GET", "/geoserver/ows?service=x/WFS&request=ListStoredQueries", "", "geoserver-service-bypass", "CVE-2026-129243 list"},
		{"POST", "/geoserver/wfs", "", "geoserver-wfs-post", "XML request"},
		{"GET", "/geoserver/wfs?service=WFS&request=GetCapabilities", "", "geoserver-scan", "capabilities"},
		{"GET", "/geoserver/rest/security/masterpw.json", "Basic YWRtaW46Z2Vvc2VydmVy", "geoserver-rest-masterpw", "default credentials"},
		{"GET", "/geoserver/rest/security/masterpw.json", "", "geoserver-scan", "no credentials"},
		{"GET", "/geoserver/rest/about/version.json", "", "geoserver-scan", "REST version probe"},
		{"GET", "/geoserver/web/", "", "geoserver-scan", "web UI"},
		{"GET", "/geoserver", "", "geoserver-scan", "bare context"},
		{"GET", "/wfs?service=WFS&request=GetCapabilities", "", "", "bare /wfs not claimed"},
		{"GET", "/ows", "", "", "bare /ows not claimed"},
		{"GET", "/geoservers/wfs", "", "", "lookalike prefix not claimed"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.path, nil)
			if c.auth != "" {
				r.Header.Set("Authorization", c.auth)
			}
			got, _ := routeReq(t, r)
			if got != c.want {
				t.Errorf("attack_tag = %q, want %q (%s)", got, c.want, c.why)
			}
		})
	}
}

func TestGeoServerResponses(t *testing.T) {
	_, w := routeReq(t, httptest.NewRequest("GET", "/geoserver/wfs?request=GetPropertyValue&valueReference=exec(x)", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "java.lang.ProcessImpl cannot be cast") {
		t.Errorf("ogc rce = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/geoserver/wfs?STOREDQUERY_ID=urn:ogc:def:query:OGC-WFS::GetFeatureById&ID=%3Cx", nil))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Illegal property name") {
		t.Errorf("xinclude = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/geoserver/wfs?service=x/WFS&request=DropStoredQuery&id=q1", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `DropStoredQueryResponse`) {
		t.Errorf("bypass drop = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/geoserver/rest/security/masterpw.json", nil))
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), "GeoServer Realm") {
		t.Errorf("masterpw without auth = %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}

func TestGeoServerMasterPasswordHoneytoken(t *testing.T) {
	for _, ext := range []string{".json", ".xml"} {
		r := httptest.NewRequest("GET", "/geoserver/rest/security/masterpw"+ext, nil)
		r.Header.Set("Authorization", "Basic YWRtaW46Z2Vvc2VydmVy")
		_, w := routeReq(t, r)
		want := honeytoken("198.51.100.7", "geoserver-rest-masterpw")
		if w.Code != 200 || !strings.Contains(w.Body.String(), want) || !strings.Contains(w.Body.String(), "oldMasterPassword") {
			t.Errorf("masterpw%s = %d %q, want token %s", ext, w.Code, w.Body.String(), want)
		}
	}
}

// The tag name decides the AbuseIPDB category (see TestScanTagsPickCategory14).
func TestGeoServerCategories(t *testing.T) {
	isScanner := func(tag string) bool {
		return strings.Contains(tag, "scan") || strings.Contains(tag, "cgi")
	}
	if !isScanner("geoserver-scan") {
		t.Error("geoserver-scan should report as category 14+21")
	}
	for _, tag := range []string{"geoserver-ogc-rce", "geoserver-wfs-xinclude", "geoserver-service-bypass", "geoserver-wfs-post", "geoserver-rest-masterpw"} {
		if isScanner(tag) {
			t.Errorf("%s should report as category 21 only", tag)
		}
	}
}

// Issue #5: the /xmlrpc.php fault must be valid XML-RPC (<name>, not <n>).
func TestXMLRPCFaultIsValid(t *testing.T) {
	_, w := routeReq(t, httptest.NewRequest("GET", "/xmlrpc.php", nil))
	body := w.Body.String()
	if !strings.Contains(body, "<member><name>faultCode</name>") || strings.Contains(body, "<n>") {
		t.Errorf("xmlrpc fault = %q", body)
	}
}
