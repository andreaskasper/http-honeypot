package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// teamcityTrap covers JetBrains TeamCity On-Premises, which had no trap.
//
// CVE-2026-136858 (CVSS 9.1, disclosed 2026-12-02, watchTowr saw attempts the
// next day, CISA KEV 2026-12-10): during build-agent registration the server
// did not bind a claimed agent identity to that agent's stored authorization
// token, so anyone who can reach /app/agents/ and guess an agent id (ids are
// small integers) receives that agent's builds and the secrets in them.
// Fixed in 2026.1.7, 2026.2.3 and 2026.3. No proof of concept and no wire
// format have been published, so the trap claims the agent endpoint as a
// whole and answers like a server that refused the registration.
//
// The same scanners still fire the two older TeamCity takeovers, which have
// public nuclei templates and well-documented request shapes:
//
//   - CVE-2023-42793: POST /app/rest/users/id:1/tokens/RPC2 mints an admin
//     token without authentication (the exploit DELETEs it first), followed
//     by /app/rest/debug/processes to run a command.
//   - CVE-2024-27198: a path that does not exist plus ?jsp=/app/rest/...;.jsp
//     (or the ;.jsp suffix on the REST path itself) skips authentication; the
//     check reads /app/rest/server, the exploit then creates a user or a
//     token.
//
// Five tags:
//
//   - teamcity-agent-hijack — anything under /app/agents/ (CVE-2026-136858).
//     Answered 401 with an empty body and the TeamCity-Node-Id header.
//   - teamcity-token-rpc2 — /app/rest/users/<locator>/tokens/RPC2
//     (CVE-2023-42793). POST answers with the token XML, and the token value
//     is an IP-specific honeytoken; DELETE answers 204.
//   - teamcity-auth-bypass — the ;.jsp bypass (CVE-2024-27198). A target
//     under /tokens gets the same honeytoken XML, a target under /users a
//     created-user XML, anything else the /app/rest/server document.
//   - teamcity-debug-rce — /app/rest/debug/processes, the command step.
//     Answered with an empty process result: nothing runs.
//   - teamcity-scan — any other /app/rest/ request without the bypass,
//     answered 401 like a server that wants credentials.
//
// The honeytoken is the whole token value, with no prefix glued to it, so a
// reused "Authorization: Bearer <token>" is recognised.
//
// Not claimed: /login.html, /app (PaperCut's Tapestry servlet keeps it) and
// /RPC2 alone. Ordering: nothing above claims /app/rest/, /app/agents/ or a
// jsp= query parameter.
func teamcityTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)

	// CVE-2024-27198: the REST target travels in ?jsp= or as a ;.jsp suffix.
	// The query is split by hand: url.Query() drops any pair that contains a
	// semicolon, which is exactly the pair this exploit sends.
	target := ""
	for _, pair := range strings.Split(r.URL.RawQuery, "&") {
		if !strings.HasPrefix(strings.ToLower(pair), "jsp=") {
			continue
		}
		j, err := url.QueryUnescape(pair[4:])
		if err != nil {
			j = pair[4:]
		}
		j = strings.ToLower(j)
		if strings.HasPrefix(j, "/app/rest/") && strings.Contains(j, ";.jsp") {
			target = j
			break
		}
	}
	if target == "" && strings.HasPrefix(p, "/app/rest/") && strings.Contains(p, ";.jsp") {
		target = p
	}

	switch {
	case target != "":
		markAttack(info, "teamcity-auth-bypass")
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		w.Header().Set("Content-Type", "application/xml;charset=ISO-8859-1")
		switch {
		case strings.Contains(target, "/tokens"):
			fmt.Fprint(w, teamcityTokenXML(honeytoken(info.ip, "teamcity-auth-bypass")))
		case strings.HasPrefix(target, "/app/rest/users"):
			fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`+
				`<user username="svc-build" name="svc-build" id="7" href="/app/rest/users/id:7">`+
				`<properties count="0" href="/app/rest/users/id:7/properties"/>`+
				`<roles><role roleId="SYSTEM_ADMIN" scope="g" href="/app/rest/users/id:7/roles/SYSTEM_ADMIN/g"/></roles>`+
				`<groups count="1"><group key="ALL_USERS_GROUP" name="All Users" href="/app/rest/userGroups/key:ALL_USERS_GROUP"/></groups>`+
				`</user>`)
		default:
			fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`+
				`<server version="2023.11.3 (build 147512)" versionMajor="2023" versionMinor="11" `+
				`startTime="20261201T081544+0000" currentTime="20261214T071209+0000" buildNumber="147512" `+
				`buildDate="20240129T000000+0000" internalId="c8a1f3e2-5b7d-4e61-9a2f-0d4b6e3c71a9" role="main_node" `+
				`webUrl="https://ci.contoso.internal" artifactsUrl="">`+
				`<projects href="/app/rest/projects"/><vcsRoots href="/app/rest/vcs-roots"/>`+
				`<builds href="/app/rest/builds"/><users href="/app/rest/users"/>`+
				`<userGroups href="/app/rest/userGroups"/><agents href="/app/rest/agents"/>`+
				`<buildQueue href="/app/rest/buildQueue"/><agentPools href="/app/rest/agentPools"/>`+
				`<investigations href="/app/rest/investigations"/><mutes href="/app/rest/mutes"/>`+
				`<nodes href="/app/rest/server/nodes"/></server>`)
		}
		return true

	case strings.HasPrefix(p, "/app/agents/"):
		markAttack(info, "teamcity-agent-hijack")
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		w.WriteHeader(http.StatusUnauthorized)
		return true

	case strings.HasPrefix(p, "/app/rest/users/") && strings.HasSuffix(p, "/tokens/rpc2"):
		markAttack(info, "teamcity-token-rpc2")
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return true
		}
		w.Header().Set("Content-Type", "application/xml;charset=ISO-8859-1")
		fmt.Fprint(w, teamcityTokenXML(honeytoken(info.ip, "teamcity-token-rpc2")))
		return true

	case strings.HasPrefix(p, "/app/rest/debug/processes"):
		markAttack(info, "teamcity-debug-rce")
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		w.Header().Set("Content-Type", "text/plain;charset=UTF-8")
		fmt.Fprint(w, "StdOut:\nStdErr: \nExit code: 0\nTime: 38ms\n")
		return true

	case strings.HasPrefix(p, "/app/rest/"):
		markAttack(info, "teamcity-scan")
		w.Header().Set("TeamCity-Node-Id", "MAIN_SERVER")
		w.Header().Set("WWW-Authenticate", `Basic realm="TeamCity"`)
		w.Header().Set("Content-Type", "text/plain;charset=UTF-8")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprint(w, "Authentication required\nTo login manually go to \"/login.html\" page")
		return true
	}

	return false
}

// teamcityTokenXML is the token document TeamCity returns when a token is
// created through the REST API.
func teamcityTokenXML(value string) string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<token name="RPC2" creationTime="2026-12-14T07:12:09.318Z" value="` + value + `"/>`
}
