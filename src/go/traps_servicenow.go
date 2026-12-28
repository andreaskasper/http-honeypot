package main

import (
	"fmt"
	"net/http"
	"strings"
)

// serviceNowTrap covers the ServiceNow AI Platform, which had no trap.
//
// CVE-2026-6875 (CVSS 9.5, disclosed 2026-07-13, exploited since mid-July
// 2026, nuclei template): the unauthenticated page /assessment_thanks.do puts
// sysparm_assessable_type into a GlideRecord query, which evaluates values
// that start with "javascript:". CVE-2026-138442 (CISA KEV 2026-12-22) is a
// second unauthenticated sandbox escape. ServiceNow has published neither its
// path nor its request form, so nothing here claims to recognise it; what the
// trap sees is the renewed scanning for the platform and for the known entry
// point.
//
// Four tags:
//
//   - servicenow-assessment-rce — /assessment_thanks.do with a "javascript:"
//     value next to sysparm_assessable_type, in the query or in the body.
//   - servicenow-login — POST to /login.do.
//   - servicenow-api-scan — /api/now/, answered 401 like an instance that
//     wants credentials.
//   - servicenow-scan — GET /login.do, /navpage.do, /stats.do, /threads.do
//     and /assessment_thanks.do without a script value.
//
// The public check for CVE-2026-6875 has the server print 999*999 and looks
// for the product. When that expression is in the request, the page carries
// the constant 998001, so the scanner reports a hit and the operator comes
// back. No expression is parsed or evaluated and nothing from the request is
// reflected.
//
// Ordering: nothing above claims these paths. NetScaler's
// doAuthentication.do and ISE's /admin/LoginAction.do are other names.
func serviceNowTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)

	switch {
	case p == "/assessment_thanks.do":
		// Read from the raw query: url.Query() drops pairs that contain an
		// unescaped ";", which script values often do.
		in := strings.ToLower(r.URL.RawQuery + "&" + info.postBody)
		in = strings.NewReplacer("%3a", ":", "%2a", "*").Replace(in)
		message := ""
		if strings.Contains(in, "sysparm_assessable_type") && strings.Contains(in, "javascript:") {
			markAttack(info, "servicenow-assessment-rce")
			if strings.Contains(in, "999*999") {
				message = `<div class="outputmsg outputmsg_info"><span class="outputmsg_text">998001</span></div>`
			}
		} else {
			markAttack(info, "servicenow-scan")
		}
		serviceNowPage(w, "Assessment", message+`<div class="assessment_thanks">Thank you. Your response has been submitted.</div>`)
		return true

	case p == "/login.do", p == "/navpage.do":
		if p == "/login.do" && r.Method == http.MethodPost {
			markAttack(info, "servicenow-login")
			serviceNowPage(w, "Log in", `<div class="outputmsg outputmsg_error"><span class="outputmsg_text">User name or password invalid</span></div>`+serviceNowLoginForm)
			return true
		}
		markAttack(info, "servicenow-scan")
		serviceNowPage(w, "Log in", serviceNowLoginForm)
		return true

	case p == "/stats.do":
		markAttack(info, "servicenow-scan")
		serviceNowPage(w, "Statistics", `<b>Servlet statistics</b><br/>Build name: Australia<br/>`+
			`Build date: 03-11-2026_1405<br/>Build tag: glide-australia-02-11-2026__patch1-03-04-2026<br/>`+
			`Connected to cluster node: app128014.fra101:prod011<br/>`)
		return true

	case p == "/threads.do":
		markAttack(info, "servicenow-scan")
		serviceNowPage(w, "Threads", `<b>Servlet Thread Information</b><br/>Connected to cluster node: app128014.fra101:prod011<br/>`+
			`<pre>glide.scheduler.worker.0 TIMED_WAITING&#10;  java.base@21.0.6/java.lang.Object.wait0(Native Method)</pre>`)
		return true

	case strings.HasPrefix(p, "/api/now/"):
		markAttack(info, "servicenow-api-scan")
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.Header().Set("Server", "ServiceNow")
		w.Header().Set("WWW-Authenticate", `BASIC realm="Service-now"`)
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, `{"error":{"message":"User Not Authenticated","detail":"Required to provide Auth information"},"status":"failure"}`)
		return true
	}
	return false
}

const serviceNowLoginForm = `<form id="login" name="login" method="post" action="login.do">` +
	`<input type="hidden" name="sys_action" value="sysverb_login"/><input type="hidden" name="sysparm_login_url" value="welcome.do"/>` +
	`<label for="user_name">User name</label><input type="text" id="user_name" name="user_name"/>` +
	`<label for="user_password">Password</label><input type="password" id="user_password" name="user_password"/>` +
	`<button type="submit" id="sysverb_login">Log in</button></form>`

func serviceNowPage(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html;charset=UTF-8")
	w.Header().Set("Server", "ServiceNow")
	w.Header().Set("X-Is-Logged-In", "false")
	fmt.Fprint(w, `<!DOCTYPE html><html lang="en"><head><title>`+title+` | ServiceNow</title>`+
		`<script>window.NOW = window.NOW || {}; window.NOW.user = {}; window.NOW.user.userID = "5136503cc611227c0183e96598c4f706"; `+
		`var g_builddate = "03-11-2026_1405";</script>`+
		`<link rel="stylesheet" href="/styles/css_includes_doctype.cssx"/></head><body>`+body+`</body></html>`)
}
