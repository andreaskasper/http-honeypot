package main

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Drupal core installer: CVE-2026-132165 (SA-CORE-2026-017) and
// CVE-2026-136716 (SA-CORE-2026-019).

func TestDrupalRouteTags(t *testing.T) {
	cases := []struct {
		method, path string
		want, why    string
	}{
		{"GET", "/core/install.php", "drupal-installer-scan", "language screen"},
		{"GET", "/core/install.php?langcode=en&profile=standard", "drupal-installer-scan", "title probe from the write-ups"},
		{"GET", "/core/install.php/foo", "drupal-installer-scan", "extra path text"},
		{"HEAD", "/core/install.php", "drupal-installer-scan", "curl -I check"},
		{"GET", "/install.php", "drupal-installer-scan", "root redirect"},
		{"POST", "/core/install.php?langcode=en&profile=standard", "drupal-installer-takeover", "settings form submit"},
		{"POST", "/core/install.php", "drupal-installer-takeover", "language form submit"},
		{"GET", "/core/install.php?langcode=en&profile=standard&id=1&op=do_nojs", "drupal-installer-takeover", "install batch"},
		{"GET", "/core/install.php?op=start&id=7", "drupal-installer-takeover", "batch start"},
		{"POST", "/core/authorize.php", "drupal-authorize-flood", "connection exhaustion"},
		{"GET", "/sites/default/files/x7k2.php", "drupal-files-php", "planted file"},
		{"GET", "/sites/default/files/shell.php", "webshell", "known webshell names keep the generic tag"},
		{"GET", "/sites/example.com/files/css/x.PHP", "drupal-files-php", "multisite, upper case"},
		{"GET", "/core/authorize.php", "", "GET authorize.php not claimed"},
		{"GET", "/core/CHANGELOG.txt", "", "fingerprinting not claimed"},
		{"GET", "/user/login", "", "login not claimed"},
		{"GET", "/update.php", "", "update.php not claimed"},
		{"GET", "/core/install.phpx", "", "lookalike not claimed"},
		{"GET", "/sites/default/files/logo.png", "", "non-php file not claimed"},
		{"GET", "/wp-admin/install.php", "", "WordPress installer not claimed"},
		{"GET", "/wp-content/upgrade/wordpress-7.1.3/wp-admin/install.php", "wp-upgrade-install", "WordPress upgrade trap keeps its tag"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			got, _ := routeReq(t, httptest.NewRequest(c.method, c.path, nil))
			if got != c.want {
				t.Errorf("attack_tag = %q, want %q (%s)", got, c.want, c.why)
			}
		})
	}
}

func TestDrupalResponses(t *testing.T) {
	_, w := routeReq(t, httptest.NewRequest("GET", "/install.php", nil))
	if w.Code != 302 || w.Header().Get("Location") != "core/install.php" {
		t.Errorf("root install.php = %d %q", w.Code, w.Header().Get("Location"))
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/core/install.php", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>Choose language | Drupal</title>") {
		t.Errorf("language screen = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/core/install.php?langcode=en&profile=standard", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>Database configuration | Drupal</title>") {
		t.Errorf("database screen = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("POST", "/core/install.php?langcode=en&profile=standard", nil))
	if w.Code != 303 || !strings.Contains(w.Header().Get("Location"), "op=start") {
		t.Errorf("settings submit = %d %q", w.Code, w.Header().Get("Location"))
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/core/install.php?id=1&op=do_nojs", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Installing Drupal") {
		t.Errorf("batch = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("POST", "/core/authorize.php", nil))
	if w.Code != 403 || !strings.Contains(w.Body.String(), "You are not allowed to access this page.") {
		t.Errorf("authorize = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/sites/default/files/a.php", nil))
	if w.Code != 403 {
		t.Errorf("files php = %d", w.Code)
	}
}

// The tag name decides the AbuseIPDB category (see TestScanTagsPickCategory14).
func TestDrupalCategories(t *testing.T) {
	isScanner := func(tag string) bool {
		return strings.Contains(tag, "scan") || strings.Contains(tag, "cgi")
	}
	if !isScanner("drupal-installer-scan") {
		t.Error("drupal-installer-scan should report as 14+21")
	}
	for _, tag := range []string{"drupal-installer-takeover", "drupal-authorize-flood", "drupal-files-php"} {
		if isScanner(tag) {
			t.Errorf("%q should report as 21 alone", tag)
		}
	}
}
