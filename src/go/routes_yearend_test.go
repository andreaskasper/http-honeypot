package main

import (
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

// December 2026 (last week): Movable Type (CVE-2026-125615, CVE-2026-144980),
// ServiceNow (CVE-2026-6875) and Drupal JSON:API (CVE-2026-154269).

func TestYearEndRouteTags(t *testing.T) {
	cases := []struct{ method, target, body, want string }{
		{"GET", "/cgi-bin/mt/mt-wizard.cgi", "", "movabletype-scan"},
		{"GET", "/mt-wizard.cgi", "", "movabletype-scan"},
		{"POST", "/mt/mt-wizard.cgi", "__mode=next_step&step=optional&sendmail_path=/bin/x", "movabletype-wizard-rce"},
		{"POST", "/mt/mt-wizard.cgi", "__mode=next_step&step=pre_start", "movabletype-scan"},
		{"POST", "/cgi-bin/mt/mt-xmlrpc.cgi", "<methodName>mt.handler_to_coderef</methodName>", "movabletype-xmlrpc-rce"},
		{"GET", "/cgi-bin/mt/mt-xmlrpc.cgi", "", "movabletype-scan"},
		{"GET", "/cgi-bin/mt/mt.cgi", "", "movabletype-scan"},
		{"GET", "/mt/mt-data-api.cgi/version", "", "movabletype-scan"},
		{"GET", "/mt/mt-data-api.cgi", "", "movabletype-scan"},
		{"GET", "/cgi-bin/mt/mt-data-api.cgi/v4/sites/1/entries?search=a", "", "movabletype-dataapi-list"},
		{"POST", "/mt/mt-data-api.cgi/v7/authentication", "username=a&password=b", "movabletype-dataapi-auth"},
		{"GET", "/assessment_thanks.do?sysparm_assessable_type=javascript%3Ax(999*999)", "", "servicenow-assessment-rce"},
		{"GET", "/assessment_thanks.do?sysparm_assessable_type=javascript:a;b", "", "servicenow-assessment-rce"},
		{"POST", "/assessment_thanks.do", "sysparm_assessable_type=javascript%3Ax", "servicenow-assessment-rce"},
		{"GET", "/assessment_thanks.do", "", "servicenow-scan"},
		{"GET", "/login.do", "", "servicenow-scan"},
		{"POST", "/login.do", "user_name=a&user_password=b", "servicenow-login"},
		{"GET", "/stats.do", "", "servicenow-scan"},
		{"POST", "/api/now/sp/widget/widget-simple-list?t=incident", "{}", "servicenow-api-scan"},
		{"GET", "/jsonapi", "", "drupal-jsonapi-scan"},
		{"GET", "/jsonapi/user/user", "", "drupal-jsonapi-scan"},
		{"GET", "/fr/jsonapi/file/file?filter[uri.value][operator]=STARTS_WITH&page[limit]=0", "", "drupal-jsonapi-oracle"},
		{"GET", "/jsonapi/node/article?sort=uid.name", "", "drupal-jsonapi-oracle"},

		// Neighbours that must keep their tag, or stay untagged.
		{"GET", "/cgi-bin/test.cgi", "", "cgi-scan"},
		{"GET", "/cgi-bin/fwbcgi", "", "fortiweb-auth-bypass"},
		{"POST", "/p/u/doAuthentication.do", "", "citrix-netscaler-bleed"},
		{"GET", "/api/jsonws/invoke", "", "liferay-rce"},
		{"GET", "/core/install.php", "", "drupal-installer-scan"},
		{"GET", "/index.do", "", ""},
		{"GET", "/jsonapifoo", "", ""},
		{"GET", "/a/b/jsonapi", "", ""},
		{"GET", "/mt/", "", ""},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			got, _ := routeReqBody(t, httptest.NewRequest(c.method, c.target, nil), c.body)
			if got != c.want {
				t.Errorf("attack_tag = %q, want %q", got, c.want)
			}
		})
	}
}

func TestYearEndResponses(t *testing.T) {
	get := func(method, target, body string) string {
		_, w := routeReqBody(t, httptest.NewRequest(method, target, nil), body)
		return w.Body.String()
	}

	tok := honeytoken("198.51.100.7", "movabletype-dataapi-auth")
	if b := get("POST", "/mt/mt-data-api.cgi/v7/authentication", "username=a"); !strings.Contains(b, `"accessToken":"`+tok+`"`) {
		t.Errorf("Data API token missing: %s", b)
	}
	// Movable Type clients send "X-MT-Authorization: MTAuth accessToken=...".
	if findHoneytoken("MTAuth accessToken="+tok) != tok {
		t.Error("Data API token is not recognised on reuse")
	}

	marker := get("GET", "/assessment_thanks.do?sysparm_assessable_type=javascript%3Ax(999*999)", "")
	plain := get("GET", "/assessment_thanks.do?sysparm_assessable_type=javascript%3AEVIL_MARKER", "")
	if !strings.Contains(marker, "998001") || strings.Contains(plain, "998001") || strings.Contains(plain, "EVIL_MARKER") {
		t.Error("assessment page: constant must appear only for the public check, and nothing may be reflected")
	}

	// Every JSON:API answer is valid JSON, and the omitted UUID leads to a 403.
	for _, target := range []string{
		"/jsonapi", "/jsonapi/user/user", "/jsonapi/node/article", "/jsonapi/node/article?filter[title]=EVIL_MARKER",
		"/jsonapi/entity_view_display/entity_view_display", "/jsonapi/entity_form_display/entity_form_display", "/jsonapi/user/user/1",
	} {
		b := get("GET", target, "")
		if !json.Valid([]byte(b)) || strings.Contains(b, "EVIL_MARKER") {
			t.Errorf("%s: invalid or reflecting answer: %s", target, b)
		}
	}
	re := regexp.MustCompile(`"help":\{"href":"[^"]*"\},\s*"item--[A-Za-z0-9]+":\{"href":"[^"]*\\/([0-9a-f-]{36})"`)
	for _, typ := range []string{"entity_view_display", "entity_form_display"} {
		m := re.FindStringSubmatch(get("GET", "/jsonapi/"+typ+"/"+typ, ""))
		if m == nil {
			t.Errorf("%s: no omitted resource", typ)
			continue
		}
		_, w := routeReqBody(t, httptest.NewRequest("GET", "/jsonapi/"+typ+"/"+typ+"/"+m[1], nil), "")
		if w.Code != 403 || !strings.Contains(w.Body.String(), "permission is required.") {
			t.Errorf("%s: omitted resource answered %d", typ, w.Code)
		}
	}
	if !strings.Contains(get("GET", "/core/install.php", ""), "drupalSettingsLoader.js?v=11.4.13") {
		t.Error("installer page carries no core version")
	}
}

func TestYearEndAbuseCategories(t *testing.T) {
	for tag, scan := range map[string]bool{
		"movabletype-wizard-rce": false, "movabletype-xmlrpc-rce": false, "movabletype-dataapi-auth": false,
		"movabletype-dataapi-list": false, "movabletype-scan": true,
		"servicenow-assessment-rce": false, "servicenow-login": false, "servicenow-api-scan": true, "servicenow-scan": true,
		"drupal-jsonapi-oracle": false, "drupal-jsonapi-scan": true,
	} {
		if got := strings.Contains(tag, "scan") || strings.Contains(tag, "cgi"); got != scan {
			t.Errorf("%s: scanner category = %v, want %v", tag, got, scan)
		}
	}
}
