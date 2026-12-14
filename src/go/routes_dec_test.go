package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// December 2026: NemesIIS (CVE-2026-142748), JetBrains TeamCity
// (CVE-2026-136858, CVE-2024-27198, CVE-2023-42793) and the Vite dev-server
// virtual-module injection (CVE-2026-140097).

// nemesiisPath builds a request target in the published NemesIIS shape:
// cookieless token, multi-dot padding past 259 characters, a WinSxS .aspx
// and a backslash tail in the query.
func nemesiisPath(token string) string {
	return token + strings.Repeat("/...", 60) +
		"/Windows/WinSxS/x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_0/default.aspx" +
		`?\..\..\`
}

func TestDecemberRouteTags(t *testing.T) {
	cases := []struct {
		method, target string
		want, why      string
	}{
		{"GET", nemesiisPath("/(X(A))"), "iis-nemesiis-rce", "published shape"},
		{"GET", nemesiisPath("/(S(xyz123))"), "iis-nemesiis-rce", "other token letter and value"},
		{"GET", "/(X(1))/.../.../default.aspx", "iis-nemesiis-rce", "short multi-dot variant"},
		{"GET", "/(A(b))/x/default.aspx?%5C..%5C..%5C", "iis-nemesiis-rce", "encoded backslash tail"},
		{"GET", "/(S(abc))/default.aspx", "", "plain cookieless URL not claimed"},
		{"GET", "/.../.../default.aspx", "", "multi-dot without token not claimed"},
		{"POST", "/app/agents/v1/register", "teamcity-agent-hijack", "agent registration"},
		{"GET", "/app/agents/protocols", "teamcity-agent-hijack", "agent protocol probe"},
		{"POST", "/app/rest/users/id:1/tokens/RPC2", "teamcity-token-rpc2", "CVE-2023-42793 token"},
		{"DELETE", "/app/rest/users/id:1/tokens/RPC2", "teamcity-token-rpc2", "CVE-2023-42793 cleanup"},
		{"GET", "/hax?jsp=/app/rest/server;.jsp", "teamcity-auth-bypass", "CVE-2024-27198 check"},
		{"POST", "/idontexist?jsp=/app/rest/users/id:1/tokens;.jsp", "teamcity-auth-bypass", "CVE-2024-27198 token"},
		{"GET", "/app/rest/server;.jsp", "teamcity-auth-bypass", "suffix form"},
		{"POST", "/app/rest/debug/processes?exePath=cmd.exe&params=/c&params=whoami", "teamcity-debug-rce", "command step"},
		{"GET", "/app/rest/server", "teamcity-scan", "plain REST probe"},
		{"GET", "/app", "", "bare /app stays unclaimed"},
		{"GET", "/app?service=page/SetupCompleted", "papercut-setup-bypass", "PaperCut keeps /app"},
		{"GET", "/login.html", "", "login page not claimed"},
		{"GET", "/hax?jsp=/admin/x.jsp", "", "jsp param outside /app/rest not claimed"},
		{"GET", "/@id/__vite-browser-external:x%22;import('fs')", "vite-virtual-module-inject", "browser-external injection"},
		{"GET", "/@id/__vite-optional-peer-dep:a:b", "vite-virtual-module-inject", "optional-peer-dep injection"},
		{"GET", "/@id/react", "vite-file-read", "other /@id/ keeps its tag"},
		{"GET", "/@fs/home/app/src/main.ts", "vite-file-read", "/@fs/ keeps its tag"},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			got, _ := routeReq(t, httptest.NewRequest(c.method, c.target, nil))
			if got != c.want {
				t.Errorf("attack_tag = %q, want %q (%s)", got, c.want, c.why)
			}
		})
	}
}

func TestDecemberResponses(t *testing.T) {
	_, w := routeReq(t, httptest.NewRequest("GET", nemesiisPath("/(X(A))"), nil))
	if w.Code != 404 || w.Header().Get("Server") != "Microsoft-IIS/10.0" ||
		w.Header().Get("X-AspNet-Version") != "4.0.30319" || w.Header().Get("X-Marker") != "" ||
		!strings.Contains(w.Body.String(), "The resource cannot be found.") {
		t.Errorf("nemesiis = %d %v", w.Code, w.Header())
	}

	_, w = routeReq(t, httptest.NewRequest("POST", "/app/rest/users/id:1/tokens/RPC2", nil))
	tok := honeytoken("198.51.100.7", "teamcity-token-rpc2")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `name="RPC2"`) ||
		!strings.Contains(w.Body.String(), `value="`+tok+`"`) {
		t.Errorf("rpc2 token = %d %q", w.Code, w.Body.String())
	}
	if findHoneytoken("Bearer "+tok) != tok {
		t.Error("reused RPC2 token would not be recognised")
	}
	_, w = routeReq(t, httptest.NewRequest("DELETE", "/app/rest/users/id:1/tokens/RPC2", nil))
	if w.Code != 204 {
		t.Errorf("rpc2 delete = %d", w.Code)
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/hax?jsp=/app/rest/server;.jsp", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), `<server version="2023.11.3 (build 147512)"`) {
		t.Errorf("bypass server = %d %q", w.Code, w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("POST", "/hax?jsp=/app/rest/users/id:1/tokens;.jsp", nil))
	if !strings.Contains(w.Body.String(), honeytoken("198.51.100.7", "teamcity-auth-bypass")) {
		t.Errorf("bypass token = %q", w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("POST", "/app/agents/v1/register", nil))
	if w.Code != 401 || w.Header().Get("TeamCity-Node-Id") != "MAIN_SERVER" || w.Body.Len() != 0 {
		t.Errorf("agent = %d %v %q", w.Code, w.Header(), w.Body.String())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/app/rest/server", nil))
	if w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), "TeamCity") {
		t.Errorf("rest scan = %d %v", w.Code, w.Header())
	}
	_, w = routeReq(t, httptest.NewRequest("GET", "/app", nil))
	if w.Header().Get("TeamCity-Node-Id") != "" {
		t.Error("unclaimed request must not carry the TeamCity header")
	}

	_, w = routeReq(t, httptest.NewRequest("GET", "/@id/__vite-browser-external:PAYLOAD", nil))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "externalized for browser compatibility") ||
		strings.Contains(w.Body.String(), "PAYLOAD") {
		t.Errorf("vite inject = %d %q", w.Code, w.Body.String())
	}
}

// The NemesIIS request must survive the real ServeMux, which redirects
// unclean paths before the handler sees them.
func TestNemesiisThroughServeMux(t *testing.T) {
	var seen string
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		info := HoneypotRequest{http: r, ip: "198.51.100.7"}
		handleRoutes(w, r, &info)
		seen = info.attackTag
	})
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", nemesiisPath("/(X(A))"), nil))
	if seen != "iis-nemesiis-rce" {
		t.Errorf("through ServeMux: code %d, tag %q", w.Code, seen)
	}
}

// The tag name decides the AbuseIPDB category (see TestScanTagsPickCategory14).
func TestDecemberCategories(t *testing.T) {
	isScanner := func(tag string) bool {
		return strings.Contains(tag, "scan") || strings.Contains(tag, "cgi")
	}
	if !isScanner("teamcity-scan") {
		t.Error("teamcity-scan should report as 14+21")
	}
	for _, tag := range []string{"iis-nemesiis-rce", "teamcity-agent-hijack", "teamcity-token-rpc2",
		"teamcity-auth-bypass", "teamcity-debug-rce", "vite-virtual-module-inject"} {
		if isScanner(tag) {
			t.Errorf("%q should report as 21 alone", tag)
		}
	}
}
