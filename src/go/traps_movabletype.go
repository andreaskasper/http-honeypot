package main

import (
	"fmt"
	"net/http"
	"strings"
)

// movableTypeTrap covers Six Apart Movable Type, which had no trap.
//
// CVE-2026-125615 (CVSS 9.8, fixed 2026-12-01 in 9.3.2 / 9.0.12 / 8.8.8, CISA
// KEV 2026-12-23, public proof of concept and a nuclei template): the
// installation wizard mt-wizard.cgi stays reachable after setup and runs the
// program named in its sendmail_path parameter. The public check reads the
// wizard page first and then sends one POST with step=optional and
// sendmail_path. PowerCMS, built on Movable Type, is affected too.
//
// CVE-2026-144980 (fixed 2026-12-22 in 9.3.3 / 9.0.13 / 8.8.9, CISA KEV
// 2026-12-23): the list endpoints of the Data API, mt-data-api.cgi, give away
// hidden records. CVE-2026-139968, Perl code injection through the same
// listing code, was reported as attacked by 2026-12-25. Neither request
// form is public, so the Data API is tagged by endpoint, not by payload.
//
// CVE-2021-20837: command injection through the mt.handler_to_coderef method
// of mt-xmlrpc.cgi, still in the scanner template sets.
//
// Five tags:
//
//   - movabletype-wizard-rce — a request to mt-wizard.cgi that carries
//     sendmail_path. Answered with the wizard's "Mail Configuration" success
//     page; nothing is executed and no mail is sent.
//   - movabletype-xmlrpc-rce — POST to mt-xmlrpc.cgi naming
//     mt.handler_to_coderef. Answered with the fault the method produces.
//   - movabletype-dataapi-auth — POST to the Data API's /authentication.
//     Answered with an access token that is an IP-specific honeytoken.
//   - movabletype-dataapi-list — any other versioned Data API request,
//     answered with an empty result list.
//   - movabletype-scan — everything else on the four scripts: the wizard's
//     start page, the Data API version document, the mt.cgi sign-in page.
//
// Scripts are matched by file name in any directory (/cgi-bin/mt/, /mt/,
// /cgi-bin/ and the web root are all probed). Nothing from the request is
// reflected.
//
// Ordering: nothing above claims these names; the cgi-scan prefix arm further
// down would otherwise take the ones under /cgi-bin/, so this trap must stay
// ahead of it.
func movableTypeTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)

	switch {
	case strings.HasSuffix(p, "/mt-wizard.cgi"):
		if strings.Contains(info.postBody, "sendmail_path") || strings.Contains(r.URL.RawQuery, "sendmail_path") {
			markAttack(info, "movabletype-wizard-rce")
			movableTypePage(w, "Mail Configuration",
				`<form id="optional_form" method="post"><input type="hidden" name="step" value="optional" />`+
					`<p class="intro"><span class="ready">Your mail configuration is complete.</span></p>`+
					`<button name="continue" type="submit" class="continue action primary button btn btn-primary">Continue</button></form>`)
			return true
		}
		markAttack(info, "movabletype-scan")
		movableTypePage(w, "Welcome to Movable Type",
			`<form method="post" action="mt-wizard.cgi"><input type="hidden" name="__mode" value="next_step" />`+
				`<input type="hidden" name="step" value="pre_start" />`+
				`<button type="submit" class="action primary button btn btn-primary">Begin</button></form>`)
		return true

	case strings.HasSuffix(p, "/mt-xmlrpc.cgi"):
		fault := "Use HTTP POST"
		if r.Method == http.MethodPost && strings.Contains(info.postBody, "mt.handler_to_coderef") {
			markAttack(info, "movabletype-xmlrpc-rce")
			fault = "failed loading package"
		} else {
			markAttack(info, "movabletype-scan")
		}
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><methodResponse><fault><value><struct>`+
			`<member><name>faultCode</name><value><int>1</int></value></member>`+
			`<member><name>faultString</name><value><string>`+fault+`</string></value></member>`+
			`</struct></value></fault></methodResponse>`)
		return true

	case strings.HasSuffix(p, "/mt.cgi"):
		markAttack(info, "movabletype-scan")
		movableTypePage(w, "Sign in",
			`<form method="post" action="mt.cgi"><label for="username">Username</label><input type="text" name="username" id="username" />`+
				`<label for="password">Password</label><input type="password" name="password" id="password" />`+
				`<button type="submit" class="btn btn-primary">Sign in</button></form>`)
		return true
	}

	// The Data API carries its route behind the script name:
	// /mt/mt-data-api.cgi/v7/sites/1/entries
	const script = "/mt-data-api.cgi"
	i := strings.Index(p, script)
	if i < 0 {
		return false
	}
	route := p[i+len(script):]
	if route != "" && route[0] != '/' {
		return false
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch {
	case strings.HasSuffix(route, "/version"):
		markAttack(info, "movabletype-scan")
		fmt.Fprint(w, `{"endpointVersion":"v7","apiVersion":7}`)
	case !strings.HasPrefix(route, "/v"):
		markAttack(info, "movabletype-scan")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":{"code":400,"message":"API Version is required"}}`)
	case r.Method == http.MethodPost && strings.HasSuffix(route, "/authentication"):
		markAttack(info, "movabletype-dataapi-auth")
		fmt.Fprintf(w, `{"accessToken":%q,"sessionId":"kT4vQ0cW7mZr1XhN9sLbE2uYp6GdJf8aRo3iMtVe","expiresIn":3600,"remember":false}`,
			honeytoken(info.ip, "movabletype-dataapi-auth"))
	default:
		markAttack(info, "movabletype-dataapi-list")
		fmt.Fprint(w, `{"totalResults":0,"items":[]}`)
	}
	return true
}

func movableTypePage(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, `<!DOCTYPE html><html lang="en-us"><head><meta charset="utf-8" /><meta name="robots" content="noindex,nofollow" />`+
		`<title>`+title+` | Movable Type Pro</title>`+
		`<link rel="stylesheet" href="/mt-static/css/bootstrap5/bootstrap.min.css?v=9.3.1" /></head>`+
		`<body><div class="container"><h1 id="page-title">`+title+`</h1>`+body+
		`<div id="footer">Movable Type Pro version 9.3.1</div></div></body></html>`)
}
