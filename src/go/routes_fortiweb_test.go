package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// December 2026 (second week): Fortinet FortiWeb GUI path confusion
// (CVE-2026-142383) and ONLYOFFICE Workspace ViewState RCE (CVE-2026-142119).

// routeReqBody is routeReq with the captured POST body that handler() would
// have stored in info.postBody.
func routeReqBody(t *testing.T, r *http.Request, body string) (string, *httptest.ResponseRecorder) {
	t.Helper()
	w := httptest.NewRecorder()
	info := HoneypotRequest{http: r, timestamp: time.Now(), ip: "198.51.100.7", postBody: body}
	handleRoutes(w, r, &info)
	return info.attackTag, w
}

func TestFortiwebOnlyofficeRouteTags(t *testing.T) {
	cases := []struct {
		method, target, cgiinfo, body string
		want, why                     string
	}{
		{"GET", "/api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi", "eyJ1c2VybmFtZSI6ImFkbWluIn0=", "", "fortiweb-auth-bypass", "raw status probe"},
		{"POST", "/api/v2.0/cmdb/system/admin%3F/../../../../../cgi-bin/fwbcgi", "eyJ1c2VybmFtZSI6ImFkbWluIn0=", "", "fortiweb-auth-bypass", "raw admin creation"},
		{"GET", "/cgi-bin/fwbcgi", "eyJ1c2VybmFtZSI6ImFkbWluIn0=", "", "fortiweb-auth-bypass", "cleaned path after redirect"},
		{"GET", "/cgi-bin/fwbcgi", "", "", "fortiweb-auth-bypass", "cleaned path without header"},
		{"GET", "/api/v2.0/system/status.systemstatus", "eyJ1c2VybmFtZSI6ImFkbWluIn0=", "", "fortiweb-auth-bypass", "Cgiinfo on the API"},
		{"GET", "/api/v2.0/system/maintenance.backupconfiguration?type=entire", "", "", "fortiweb-config-theft", "config backup"},
		{"PUT", "/api/v2.0/cmdb/server-policy/server-pool/pserver-list?mkey=pool&id=1", "", "", "fortiweb-pserver-redirect", "pivot step"},
		{"GET", "/api/v2.0/cmdb/server-policy/server-pool/pserver-list?mkey=pool", "", "", "fortiweb-api-scan", "GET on the pool is a scan"},
		{"GET", "/api/v2.0/system/status.systemstatus", "", "", "fortiweb-api-scan", "plain API probe"},
		{"GET", "/cgi-bin/test.cgi", "", "", "cgi-scan", "other CGI keeps cgi-scan"},
		{"GET", "/api/v2/users/5", "", "", "rest-api-idor-users", "IDOR shape keeps its tag"},
		{"POST", "/Auth.aspx", "", "__VIEWSTATE=%2FwEyAAAA&__VIEWSTATEGENERATOR=CA0B0334", "onlyoffice-viewstate-rce", "ViewState gadget"},
		{"POST", "/Wizard.aspx", "", "__VIEWSTATE=AAEAAAD", "onlyoffice-viewstate-rce", "wizard variant"},
		{"POST", "/Auth.aspx", "", "login=a%40b.c&pwd=x", "onlyoffice-login", "password guess"},
		{"GET", "/Auth.aspx", "", "", "onlyoffice-scan", "fingerprint"},
		{"GET", "/wizard.aspx", "", "", "onlyoffice-scan", "lower-case wizard"},
		{"GET", "/Default.aspx", "", "", "", "other .aspx not claimed"},
		{"GET", "/owa/auth/logon.aspx", "", "", "owa-login", "OWA keeps its page"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.target, strings.NewReader(c.body))
			if c.cgiinfo != "" {
				r.Header.Set("Cgiinfo", c.cgiinfo)
			}
			got, _ := routeReqBody(t, r, c.body)
			if got != c.want {
				t.Errorf("attack_tag = %q, want %q (%s)", got, c.want, c.why)
			}
		})
	}
}

func TestFortiwebResponses(t *testing.T) {
	ip := "198.51.100.7"

	r := httptest.NewRequest("GET", "/api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi", nil)
	r.Header.Set("Cgiinfo", "eyJ1c2VybmFtZSI6ImFkbWluIn0=")
	_, w := routeReqBody(t, r, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"serialNumber"`) {
		t.Errorf("status probe: code %d body %q", w.Code, w.Body.String())
	}

	r = httptest.NewRequest("POST", "/api/v2.0/cmdb/system/admin%3F/../../../../../cgi-bin/fwbcgi", nil)
	_, w = routeReqBody(t, r, `{"data":{"name":"x"}}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"q_type":1`) {
		t.Errorf("admin creation: code %d body %q", w.Code, w.Body.String())
	}

	r = httptest.NewRequest("GET", "/api/v2.0/system/maintenance.backupconfiguration?type=entire", nil)
	_, w = routeReqBody(t, r, "")
	tok := honeytoken(ip, "fortiweb-config-theft")
	if !strings.Contains(w.Body.String(), "set password "+tok+"\n") {
		t.Errorf("config backup does not carry the honeytoken %s", tok)
	}
	if findHoneytoken("Bearer "+tok) != tok {
		t.Errorf("honeytoken %s is not recognised on reuse", tok)
	}

	r = httptest.NewRequest("GET", "/api/v2.0/system/status.systemstatus", nil)
	_, w = routeReqBody(t, r, "")
	if w.Code != http.StatusUnauthorized {
		t.Errorf("api scan: code %d, want 401", w.Code)
	}
}

func TestOnlyofficeResponses(t *testing.T) {
	r := httptest.NewRequest("POST", "/Auth.aspx", nil)
	_, w := routeReqBody(t, r, "__VIEWSTATE=PAYLOAD_MARKER_123")
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "ONLYOFFICE") {
		t.Errorf("viewstate post: code %d", w.Code)
	}
	if strings.Contains(body, "PAYLOAD_MARKER_123") {
		t.Error("request body reflected in response")
	}
}

func TestFortiwebOnlyofficeAbuseCategories(t *testing.T) {
	for tag, scan := range map[string]bool{
		"fortiweb-auth-bypass": false, "fortiweb-config-theft": false,
		"fortiweb-pserver-redirect": false, "fortiweb-api-scan": true,
		"onlyoffice-viewstate-rce": false, "onlyoffice-login": false, "onlyoffice-scan": true,
	} {
		got := strings.Contains(tag, "scan") || strings.Contains(tag, "cgi")
		if got != scan {
			t.Errorf("%s: scanner category = %v, want %v", tag, got, scan)
		}
	}
}
