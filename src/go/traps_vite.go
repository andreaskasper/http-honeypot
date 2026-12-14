package main

import (
	"fmt"
	"net/http"
	"strings"
)

// viteInjectTrap covers the Vite dev-server virtual-module injection,
// CVE-2026-140097 (GHSA-p4f5-76q4-ffq7, CVSS 9.1, CISA KEV 2026-12-11). Vite
// built its two internal virtual modules, __vite-browser-external and
// __vite-optional-peer-dep, from the request URL without escaping it, so the
// text after the colon in /@id/__vite-browser-external:<x> becomes JavaScript
// in a module Vite trusts. Injected imports widen the server.fs allow list
// for later /@fs/ reads, and new Worker / import.meta.glob run code in the
// dev-server process. Unit 42 saw it used to drop a Havoc implant on exposed
// dev servers within a day of the CVE record. Fixed in 6.4.6, 7.3.8, 8.1.7,
// 8.2.5 and 8.3.7; only dev servers started with --host or server.host are
// reachable.
//
// One tag:
//
//   - vite-virtual-module-inject — /@id/__vite-browser-external:<x> and
//     /@id/__vite-optional-peer-dep:<x>. Answered with the stub module a
//     patched Vite serves for an externalized dependency; it names no module,
//     so nothing from the URL is reflected.
//
// Every other /@id/ and /@fs/ request stays with credentialSweepTrap's
// vite-file-read arm, which answers with a honeytoken; that is where the
// file reads that follow an injection land.
//
// Ordering: dispatched directly before credentialSweepTrap, which claims the
// rest of /@id/.
func viteInjectTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)
	if !strings.HasPrefix(p, "/@id/__vite-browser-external:") &&
		!strings.HasPrefix(p, "/@id/__vite-optional-peer-dep:") {
		return false
	}
	markAttack(info, "vite-virtual-module-inject")
	w.Header().Set("Content-Type", "text/javascript")
	w.Header().Set("Cache-Control", "no-cache")
	fmt.Fprint(w,
		"export default new Proxy({}, {\n"+
			"  get(_, key) {\n"+
			"    throw new Error(`Module has been externalized for browser compatibility. "+
			"Cannot access \".${key}\" in client code.`)\n"+
			"  }\n"+
			"})\n")
	return true
}
