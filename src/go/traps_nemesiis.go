package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// nemesiisCookieless matches the ASP.NET cookieless-session segment the
// NemesIIS requests open with: /(X(A))/, /(S(x))/ and so on. Letter and value
// vary between tools, so any single letter and any value without a slash is
// accepted. The path is lower-cased before matching.
var nemesiisCookieless = regexp.MustCompile(`^/\([a-z]\([^/]*\)\)/`)

// nemesiisTrap covers NemesIIS (CVE-2026-142748), the pre-authentication RCE
// in classic ASP.NET on .NET Framework, reachable through IIS. Microsoft
// patched it on 2026-12-08; GreyNoise recorded exploitation within hours,
// CISA added it to KEV on 2026-12-09, and a ProjectDiscovery nuclei template
// and public one-request exploits were out the same morning, so it is being
// sprayed across the whole IPv4 space, IIS or not.
//
// The attack lives entirely in the request URI (watchTowr, Unit 42, Sophos):
// a cookieless session token (/(X(A))/), multi-dot segments (/.../) padding
// the path past 259 characters so ASP.NET's legacy traversal check falls
// back, a traversal to a built-in .aspx under C:\Windows\WinSxS (usually an
// x86_netfx4-aspnet_webadmin directory, whose build number the attacker has
// to guess), and a "?\..\..\" tail that the cookieless filter folds back into
// the path. The VB.NET code generator then compiles the unescaped path, so
// the payload is VB code inside the URL. The nuclei template only sets a
// random X-Marker header; follow-ups carry commands in an X-Cmd header or a
// POST parameter.
//
// One tag:
//
//   - iis-nemesiis-rce — a path that opens with a cookieless token and also
//     carries a NemesIIS marker: a "/..." segment, "winsxs", a backslash
//     traversal ("\..") in the path or query, or a path longer than 259
//     characters. Answered like an IIS box whose build guess was wrong: the
//     ASP.NET "resource cannot be found" 404 with the IIS and ASP.NET
//     version headers, which is what makes the public tools walk on to the
//     next build number (and through the tar pit again). No marker header is
//     ever echoed and nothing in the URI is executed or reflected.
//
// Not claimed: a cookieless token without any of those markers (ordinary
// ASP.NET URL rewriting), and bare .aspx probes, which other traps own.
//
// Ordering: dispatched first in the 2026 group, ahead of every prefix and
// substring trap below it; nothing above claims a path that opens with "/(".
func nemesiisTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)
	if !nemesiisCookieless.MatchString(p) {
		return false
	}
	if !strings.Contains(p, "/...") && !strings.Contains(p, "winsxs") &&
		!strings.Contains(p, `\..`) && !strings.Contains(r.URL.RawQuery, `\..`) &&
		!strings.Contains(r.URL.RawQuery, `%5c..`) && !strings.Contains(r.URL.RawQuery, `%5C..`) &&
		len(r.URL.Path) <= 259 {
		return false
	}
	markAttack(info, "iis-nemesiis-rce")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "private")
	w.Header().Set("Server", "Microsoft-IIS/10.0")
	w.Header().Set("X-AspNet-Version", "4.0.30319")
	w.Header().Set("X-Powered-By", "ASP.NET")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprint(w, aspNetNotFoundPage)
	return true
}

// aspNetNotFoundPage is the yellow-screen 404 classic ASP.NET prints when the
// compiled page does not exist. The requested URL is fixed rather than
// echoed, so nothing from the attacker's URI is reflected.
const aspNetNotFoundPage = `<!DOCTYPE html>
<html>
    <head>
        <title>The resource cannot be found.</title>
        <meta name="viewport" content="width=device-width" />
    </head>

    <body bgcolor="white">

            <span><H1>Server Error in '/' Application.<hr width=100% size=1 color=silver></H1>

            <h2> <i>The resource cannot be found.</i> </h2></span>

            <font face="Arial, Helvetica, Geneva, SunSans-Regular, sans-serif ">

            <b> Description: </b>HTTP 404. The resource you are looking for (or one of its dependencies) could have been removed, had its name changed, or is temporarily unavailable. &nbsp;Please review the following URL and make sure that it is spelled correctly.
            <br><br>

            <b> Requested URL: </b>/default.aspx<br><br>

            <hr width=100% size=1 color=silver>

            <b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:4.0.30319; ASP.NET Version:4.8.4797.0

            </font>

    </body>
</html>
`
