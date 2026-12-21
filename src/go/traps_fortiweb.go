package main

import (
	"fmt"
	"net/http"
	"strings"
)

// fortiwebTrap covers the Fortinet FortiWeb management GUI, which had no trap.
//
// CVE-2026-142383 (FG-IR-26-280, CVSS 9.8, patched 2026-12-09, public proof
// of concept 2026-12-13, exploited on honeypots from 2026-12-15, CISA KEV
// 2026-12-16) is a path confusion in the GUI: a REST path that ends in an
// encoded "?" followed by a traversal to /cgi-bin/fwbcgi reaches the CGI
// back end directly, and the base64 identity in the CGIINFO header is
// trusted, so an unauthenticated request runs as the built-in admin. It is
// the same request shape as CVE-2025-64446 (2025, also exploited). Observed
// chain (Lava Security honeypot): a status probe
//
//	GET /api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi
//
// with "Cgiinfo: <base64 admin identity>", then a POST that creates a
// backdoor administrator, then the configuration backup
// (/api/v2.0/system/maintenance.backupconfiguration?type=entire) and PUTs
// that point server-pool members at internal hosts.
//
// Four tags:
//
//   - fortiweb-auth-bypass — any path that contains "cgi-bin/fwbcgi", or an
//     /api/v2.0/ request that carries a Cgiinfo header. The raw exploit path
//     and the cleaned /cgi-bin/fwbcgi a redirect-following scanner lands on
//     both match (while main.go serves through DefaultServeMux, the raw
//     form is 301-redirected before it gets here; see issue #6). The
//     answer depends on the target in front of the "?": an admin-creation
//     POST gets the success document, a backup target the honeytoken
//     configuration below, anything else the system-status document the
//     public check reads.
//   - fortiweb-config-theft — the configuration backup endpoint without the
//     bypass. Answered with a configuration text whose LDAP bind password is
//     an IP-specific honeytoken.
//   - fortiweb-pserver-redirect — PUT/POST under
//     /api/v2.0/cmdb/server-policy/server-pool/, the pivot step. Answered
//     with an empty success result; nothing is stored or proxied.
//   - fortiweb-api-scan — any other /api/v2.0/ request, answered 401 like a
//     GUI that wants a session.
//
// Nothing reads the body, writes, proxies or connects; every response is
// fabricated and nothing from the request is reflected.
//
// Ordering: nothing above claims /api/v2.0/ or a path containing
// cgi-bin/fwbcgi; the generic cgi-scan prefix arm further down would
// otherwise take /cgi-bin/fwbcgi, so this trap must stay ahead of it.
func fortiwebTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)
	api := strings.HasPrefix(p, "/api/v2.0/")
	bypass := strings.Contains(p, "cgi-bin/fwbcgi") || (api && r.Header.Get("Cgiinfo") != "")

	switch {
	case bypass:
		markAttack(info, "fortiweb-auth-bypass")
		// The target is whatever precedes the decoded "?" in the raw form;
		// the cleaned /cgi-bin/fwbcgi has none and gets the status document.
		target := p
		if i := strings.Index(p, "?"); i >= 0 {
			target = p[:i]
		}
		switch {
		case strings.Contains(target, "/cmdb/system/admin") && r.Method != http.MethodGet:
			fortiwebJSON(w, http.StatusOK, `{"results":{"q_ref":0,"q_name":"admin","q_path":"system","q_type":1,"can_delete":true}}`)
		case strings.Contains(target, "maintenance.backupconfiguration"):
			fortiwebConfig(w, honeytoken(info.ip, "fortiweb-auth-bypass"))
		default:
			fortiwebJSON(w, http.StatusOK, fortiwebStatusJSON)
		}
		return true

	case strings.HasPrefix(p, "/api/v2.0/system/maintenance.backupconfiguration"):
		markAttack(info, "fortiweb-config-theft")
		fortiwebConfig(w, honeytoken(info.ip, "fortiweb-config-theft"))
		return true

	case strings.HasPrefix(p, "/api/v2.0/cmdb/server-policy/server-pool/") &&
		(r.Method == http.MethodPut || r.Method == http.MethodPost):
		markAttack(info, "fortiweb-pserver-redirect")
		fortiwebJSON(w, http.StatusOK, `{"results":{}}`)
		return true

	case api:
		markAttack(info, "fortiweb-api-scan")
		fortiwebJSON(w, http.StatusUnauthorized, `{"results":{"errcode":-651,"message":"Login session expired or invalid."}}`)
		return true
	}

	return false
}

// fortiwebStatusJSON is the system-status document of an unpatched 8.0.5 box.
const fortiwebStatusJSON = `{"results":{"serialNumber":"FV-2KF3R24000731","version":"v8.0.5,build0201,250930 (GA)",` +
	`"hostName":"FortiWeb","haStatus":"Standalone","operationMode":"Reverse Proxy","fipsMode":"Disabled",` +
	`"bufferSize":"32k","systemTime":"2026-12-21 07:42:18","upTime":"18 day(s) 04 hour(s) 37 min(s)",` +
	`"administrativeDomain":"Disabled","managedByFortiManager":"Disabled"}}`

func fortiwebJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Server", "Apache")
	w.WriteHeader(status)
	fmt.Fprint(w, body)
}

// fortiwebConfig writes a short configuration backup; the LDAP bind password
// is the honeytoken, so a reused bind or login is recognised.
func fortiwebConfig(w http.ResponseWriter, token string) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="FV-2KF3R24000731_20261221.conf"`)
	w.Header().Set("Server", "Apache")
	fmt.Fprint(w, "#config-version=FVVM-8.0.5-FW-build0201-250930:opmode=0:vdom=0\n"+
		"#conf_file_ver=48219\n#buildno=0201\n"+
		"config system global\n  set hostname FortiWeb\n  set admintimeout 30\nend\n"+
		"config system interface\n  edit \"port1\"\n    set type physical\n    set ip 10.20.0.4/24\n    set allowaccess https ping ssh\n  next\nend\n"+
		"config user ldap-user\n  edit \"corp-ldap\"\n    set server 10.20.0.15\n    set port 636\n    set ssl-connection enable\n"+
		"    set common-name sAMAccountName\n    set distinguished-name \"DC=corp,DC=internal\"\n    set bind-type regular\n"+
		"    set username \"CN=svc-fortiweb,OU=Service Accounts,DC=corp,DC=internal\"\n    set password "+token+"\n  next\nend\n"+
		"config server-policy server-pool\n  edit \"pool-portal\"\n    config  pserver-list\n      edit 1\n        set ip 10.20.1.21\n        set port 443\n      next\n    end\n  next\nend\n")
}
