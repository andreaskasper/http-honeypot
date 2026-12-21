package main

import (
	"fmt"
	"net/http"
	"strings"
)

// onlyofficeTrap covers ONLYOFFICE Workspace (Community Server), which had no
// trap.
//
// CVE-2026-142119 (CVSS 9.8, fixed in Workspace 12.9.0, CISA KEV 2026-12-15,
// public proof of concept and a nuclei template merged 2026-12-14): on
// Linux/Mono the portal ships with enableViewStateMac="false" and no
// machineKey, so ASP.NET deserializes whatever __VIEWSTATE an unauthenticated
// POST carries. The exploit is a single POST to /Auth.aspx with a gadget in
// __VIEWSTATE (/Wizard.aspx on an install that has not finished setup).
//
// Three tags:
//
//   - onlyoffice-viewstate-rce — POST to /Auth.aspx or /Wizard.aspx whose
//     captured body contains __VIEWSTATE. Answered with the sign-in page, as
//     the portal renders it after the postback; nothing is deserialized.
//   - onlyoffice-login — any other POST to those two pages (password
//     guessing against the portal).
//   - onlyoffice-scan — GET and other methods on those two pages, the
//     fingerprint step. Answered with the sign-in or setup page.
//
// Nothing from the request is reflected; the body is only inspected through
// the copy handler() already captured in info.postBody.
//
// Not claimed: the rest of the portal (/Products/, /api/2.0/, /Default.aspx)
// and every other .aspx, which NemesIIS, SharePoint and OWA keep. Ordering:
// nothing above claims /auth.aspx or /wizard.aspx.
func onlyofficeTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)
	if p != "/auth.aspx" && p != "/wizard.aspx" {
		return false
	}

	switch {
	case r.Method == http.MethodPost && strings.Contains(info.postBody, "__VIEWSTATE"):
		markAttack(info, "onlyoffice-viewstate-rce")
	case r.Method == http.MethodPost:
		markAttack(info, "onlyoffice-login")
	default:
		markAttack(info, "onlyoffice-scan")
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Server", "nginx")
	w.Header().Set("X-AspNet-Version", "4.0.30319")
	w.Header().Set("Cache-Control", "private")
	if p == "/wizard.aspx" {
		fmt.Fprint(w, onlyofficePage("Wizard", `<div class="wizard-title">Portal Setup</div>`+
			`<p>Your portal setup is not complete. Please set the administrator e-mail and password to continue.</p>`))
		return true
	}
	fmt.Fprint(w, onlyofficePage("Sign In", `<form id="authForm" method="post" action="Auth.aspx">`+
		`<input type="text" id="login" name="login" placeholder="Your email"/>`+
		`<input type="password" id="pwd" name="pwd" placeholder="Password"/>`+
		`<a class="button blue big signIn" href="javascript:void(0);">Sign In</a>`+
		`</form>`))
	return true
}

func onlyofficePage(title, body string) string {
	return `<!DOCTYPE html><html><head><meta charset="utf-8"/>` +
		`<title>ONLYOFFICE&trade; - ` + title + `</title>` +
		`<link rel="icon" href="/skins/default/images/onlyoffice.ico?ver=12.8.0.1971" type="image/x-icon"/>` +
		`<link type="text/css" rel="stylesheet" href="/skins/default/common_style.css?ver=12.8.0.1971"/>` +
		`</head><body class="auth-page"><div id="studioPageContent"><div class="auth-form-container">` +
		body + `</div></div><div id="footer">ONLYOFFICE Community Server 12.8.0.1971</div></body></html>`
}
