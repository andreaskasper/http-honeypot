package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
)

func handleRoutes(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) {
	path := r.URL.Path
	pathLower := strings.ToLower(path)

	// The PHP2Shell scanner is tagged by its User-Agent before any path is
	// looked at; routing then carries on, so the tag names the request.
	php2ShellScanner(r, info)

	/* ── Safe / informational paths ──────────────────────────────────────── */
	switch path {
	case "/":
		serveFile(w, "assets/nginx_default.html")
		return
	case "/favicon.ico":
		w.Header().Set("Content-Type", "image/ico")
		serveFile(w, "assets/favicon.ico")
		return
	case "/.well-known/security.txt":
		w.Header().Set("Content-Type", "text/plain")
		serveFile(w, "security.txt")
		return
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain")
		serveFile(w, "assets/robots.txt")
		return
	}

	/* ── Spring Boot Actuators ──────────────────────────────────────── */
	switch path {
	case "/actuator/health":
		markAttack(info, "spring-actuator-health")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"UP","groups":["liveness","readiness"]}`)
		return
	case "/actuator/env":
		markAttack(info, "spring-actuator-env")
		w.Header().Set("Content-Type", "application/json")
		token := honeytoken(info.ip, "spring-actuator-env")
		fmt.Fprintf(w,
			`{"activeProfiles":["prod"],"propertySources":[{"name":"systemEnvironment",`+
				`"properties":{"DB_PASSWORD":{"value":"prod_db_pass_2024!"},`+
				`"AWS_SECRET_ACCESS_KEY":{"value":%q},`+
				`"SPRING_DATASOURCE_URL":{"value":"jdbc:postgresql://prod-db.internal:5432/appdb"}}}]}`,
			token)
		return
	case "/actuator/beans", "/actuator/mappings", "/actuator/trace", "/actuator/httptrace":
		markAttack(info, "spring-actuator")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"_links":{},"beans":[]}`)
		return
	case "/actuator/heapdump":
		markAttack(info, "spring-actuator-heapdump")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write([]byte("JAVA PROFILE 1.0.2\x00\x00\x00"))
		return
	case "/actuator/shutdown":
		markAttack(info, "spring-actuator-shutdown")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"message":"Shutting down, bye..."}`)
		return
	}

	/* ── WordPress ──────────────────────────────────────── */
	switch path {
	case "/wp-login.php":
		markAttack(info, "wp-login")
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		fmt.Fprint(w, wpLoginHTML())
		return
	case "/wp-admin/", "/wp-admin":
		markAttack(info, "wp-admin")
		w.Header().Set("Location", "/wp-login.php?redirect_to=%2Fwp-admin%2F")
		w.WriteHeader(302)
		return
	case "/xmlrpc.php":
		markAttack(info, "xmlrpc")
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>405</int></value></member><member><name>faultString</name><value><string>XML-RPC server accepts POST requests only.</string></value></member></struct></value></fault></methodResponse>`)
		return
	case "/wp-includes/wlwmanifest.xml":
		markAttack(info, "wp-wlwmanifest")
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<?xml version="1.0" encoding="utf-8"?><manifest xmlns="http://schemas.microsoft.com/wlw/manifest/weblog"><options><clientType>WordPress</clientType><supportsSlug>Yes</supportsSlug></options></manifest>`)
		return
	}

	/* ── Joomla ──────────────────────────────────────── */
	if path == "/administrator/" || path == "/administrator" {
		markAttack(info, "joomla-admin")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form><h1>Joomla Administration</h1><input name="username"/><input type="password" name="passwd"/></form></body></html>`)
		return
	}

	/* ── Apache Tomcat Manager ──────────────────────────────────────── */
	if path == "/manager/html" || path == "/host-manager/html" {
		markAttack(info, "tomcat-manager")
		w.Header().Set("WWW-Authenticate", `Basic realm="Tomcat Manager Application"`)
		w.WriteHeader(401)
		fmt.Fprint(w, `<html><body><p>You are not authorized to view this page. If you have not changed any configuration files, please examine the file conf/tomcat-users.xml.</p></body></html>`)
		return
	}

	/* ── Apache Solr ──────────────────────────────────────── */
	if strings.HasPrefix(path, "/solr") {
		markAttack(info, "apache-solr")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"responseHeader":{"status":0,"QTime":1},"mode":"std","solr_home":"/var/solr/data","version":"9.4.0"}`)
		return
	}

	/* ── Jenkins ──────────────────────────────────────── */
	switch path {
	case "/script":
		markAttack(info, "jenkins-script")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><h1>Script Console</h1><form method="POST"><textarea name="script"></textarea><input type="submit" value="Run"/></form></body></html>`)
		return
	case "/computer/(master)/api/json", "/computer/api/json":
		markAttack(info, "jenkins-api")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"_class":"hudson.model.Hudson","numExecutors":4,"version":"2.440"}`)
		return
	}

	/* ── H2 / JBoss Console ──────────────────────────────────────── */
	if path == "/console" || path == "/console/" || path == "/h2-console" {
		markAttack(info, "h2-console")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><head><title>H2 Console</title></head><body><h1>H2 Console</h1><form method="POST"><input name="url" value="jdbc:h2:~/test"/><input name="user" value="sa"/><input type="password" name="password"/><input type="submit" value="Connect"/></form></body></html>`)
		return
	}

	/* ── Kubernetes API ──────────────────────────────────────── */
	switch path {
	case "/api/v1/pods", "/api/v1/namespaces/default/pods":
		markAttack(info, "k8s-pods")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"12345"},"items":[{"metadata":{"name":"app-deployment-abc12","namespace":"default"}}]}`)
		return
	case "/api/v1/secrets", "/api/v1/namespaces/default/secrets":
		markAttack(info, "k8s-secrets")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"kind":"SecretList","apiVersion":"v1","metadata":{},"items":[{"metadata":{"name":"db-credentials"},"data":{"password":"cHJvZF9wYXNzd29yZDEyMw=="}}]}`)
		return
	}

	/* ── Docker API ──────────────────────────────────────── */
	if strings.HasPrefix(path, "/v1.") && strings.Contains(path, "/containers") {
		markAttack(info, "docker-api")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `[{"Id":"abc123","Names":["/webapp"],"Image":"nginx:latest","Status":"running","Ports":[{"PrivatePort":80,"PublicPort":8080,"Type":"tcp"}]}]`)
		return
	}

	/* ── Microsoft Exchange ──────────────────────────────────────── */
	switch path {
	case "/owa/", "/owa":
		w.Header().Set("Location", "/owa/auth/logon.aspx")
		http.Error(w, "Moved", 301)
		return
	case "/owa/auth/logon.aspx":
		markAttack(info, "owa-login")
		serveFile(w, "assets/owa_logon_aspx.html")
		return
	case "/ews/exchange.asmx":
		markAttack(info, "exchange-ews")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body>Exchange Web Services are working.</body></html>`)
		return
	case "/autodiscover/autodiscover.json":
		markAttack(info, "exchange-proxylogon")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"Protocol":"Autodiscoverv1","Url":"https://autodiscover.contoso.com/autodiscover/autodiscover.xml"}`)
		return
	case "/ecp/", "/ecp":
		markAttack(info, "exchange-ecp")
		w.Header().Set("WWW-Authenticate", `Basic realm="Exchange Control Panel"`)
		w.WriteHeader(401)
		return
	}

	/* ── Fortinet / VPN Appliances ──────────────────────────────────────── */
	switch {
	case strings.HasPrefix(path, "/remote/fgt_lang"):
		markAttack(info, "fortinet-fgt")
		w.WriteHeader(200)
		w.Write([]byte("-72:LF"))
		return
	case path == "/remote/login" || path == "/remote/logincheck":
		markAttack(info, "sonicwall-vpn")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>SonicWall SSL-VPN</title><body><h2>SonicWall SSL-VPN 10.2</h2></body></html>`)
		return
	case path == "/dana-na/auth/url_default/welcome.cgi":
		markAttack(info, "pulse-secure")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>Ivanti Connect Secure</title><body><h2>Ivanti Connect Secure Portal</h2></body></html>`)
		return
	case path == "/+CSCOE+/logon.html":
		markAttack(info, "cisco-asa-vpn")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>SSL VPN Service</title><body><h2>Cisco Adaptive Security Appliance</h2></body></html>`)
		return
	}

	/* ── Grafana ──────────────────────────────────────── */
	if strings.HasPrefix(path, "/grafana") || path == "/api/snapshots" || path == "/api/ds/query" {
		markAttack(info, "grafana")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		fmt.Fprint(w, `{"message":"Unauthorized","traceID":"00000000000000000000000000000000"}`)
		return
	}

	/* ── Confluence ──────────────────────────────────────── */
	if strings.Contains(pathLower, "/pages/createpage") || strings.Contains(pathLower, "/rest/tinymce") {
		markAttack(info, "confluence-rce")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"statusCode":200,"message":"OK"}`)
		return
	}

	/* ── Liferay (CVE-2020-7961) ──────────────────────────────────────── */
	if strings.HasPrefix(path, "/api/jsonws") {
		markAttack(info, "liferay-rce")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"exception":"com.liferay.portal.security.auth.PrincipalException"}`)
		return
	}

	/* ── phpMyAdmin ──────────────────────────────────────── */
	pmaIndex, _ := regexp.MatchString(`/(pma|pmd|[_-]*php[_-]*myadmin|myadmin)/(index\.php)?$`, pathLower)
	pmaSetup, _ := regexp.MatchString(`/(pma|pmd|[_-]*php[_-]*myadmin|myadmin)/scripts/setup\.php$`, pathLower)
	switch {
	case pmaIndex:
		markAttack(info, "phpmyadmin-index")
		serveFile(w, "assets/phpmyadmin_index.html")
		return
	case pmaSetup:
		markAttack(info, "phpmyadmin-setup")
		serveFile(w, "assets/phpmyadmin_scripts_setup.html")
		return
	}

	/* ── phpunit RCE (CVE-2017-9841) ──────────────────────────────────────── */
	if strings.Contains(pathLower, "phpunit") && strings.Contains(pathLower, "eval-stdin") {
		markAttack(info, "phpunit-rce")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "PHP Fatal error: syntax error")
		return
	}

	/* ── AWS / GCP / DigitalOcean Metadata ──────────────────────────────────────── */
	switch {
	case strings.HasPrefix(path, "/latest/meta-data"):
		markAttack(info, "aws-metadata")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ami-id\nami-launch-index\nhostname\ninstance-id\ninstance-type\nlocal-ipv4\npublic-ipv4\n")
		return
	case strings.HasPrefix(path, "/computeMetadata/v1"):
		markAttack(info, "gcp-metadata")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"instance":{"id":"1234567890","zone":"projects/12345/zones/us-central1-a","serviceAccounts":{"default":{"email":"compute@developer.gserviceaccount.com"}}}}`)
		return
	case strings.HasPrefix(path, "/metadata/v1"):
		markAttack(info, "do-metadata")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"droplet_id":123456789,"hostname":"web-prod-01","region":"fra1"}`)
		return
	}

	/* ── 2026 surfaces: SharePoint / ColdFusion / Kestra / Langflow / Metabase ── */
	// Placed after the exact-match blocks above so /api/v1/pods and friends
	// keep their own tags; each helper returns true only if it answered.
	// nemesiisTrap goes first: it only takes paths that open with an ASP.NET
	// cookieless token ("/(X(A))/") and carry a NemesIIS traversal marker,
	// and must see them before any prefix or substring trap does.
	// metabaseTrap goes last of the five: it claims /api/database and
	// /api/session/*, which nothing above touches.
	// kestraTrap is dispatched before langflowTrap on purpose: Langflow claims
	// the whole /api/v1/flows prefix, and /api/v1/flows/configs is a Kestra
	// CVE-2026-49869 bypass attempt, not a Langflow probe. The bypass arm only
	// matches an /api/ path ending in /configs, so nothing else changes hands.
	if nemesiisTrap(w, r, info) || sharePointTrap(w, r, info) || coldFusionTrap(w, r, info) ||
		kestraTrap(w, r, info) || langflowTrap(w, r, info) ||
		metabaseTrap(w, r, info) {
		return
	}

	/* ── Dynamic REST API IDOR trap ──────────────────────────────────────── */
	if restAPITrap(w, r, info) {
		return
	}

	/* ── Old/legacy admin paths ──────────────────────────────────────── */
	switch path {
	case "/admin/config.php", "/admin//config.php":
		markAttack(info, "admin-config")
		fmt.Fprint(w, "No valid entrypoint")
		return
	case "/bag2":
		markAttack(info, "bag2")
		fmt.Fprint(w, "Thanks for visiting bag2")
		return
	case "/config/getuser":
		markAttack(info, "config-getuser")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "admindemo:$1$YFru^g}j$iY7qJ0IEAcUGO5wJdUTbO1\n")
		return
	case "/login_sid.lua":
		markAttack(info, "fritzbox")
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprint(w, `<?xml version="1.0" encoding="utf-8"?><SessionInfo><SID>0000000000000000</SID><Challenge>bd011af8</Challenge><BlockTime>11</BlockTime><Rights></Rights><Users><User>admin</User><User last="1">fritz6332</User></Users></SessionInfo>`)
		return
	}

	/* ── Suffix-based traps ──────────────────────────────────────── */
	switch {
	case strings.HasSuffix(path, "/.env") || path == "/.env":
		markAttack(info, "env-file")
		w.Header().Set("Content-Type", "text/plain")
		token := honeytoken(info.ip, "env-file")
		fmt.Fprintf(w,
			"APP_ENV=production\nDB_HOST=prod-db.internal\nDB_PASSWORD=Sup3rS3cr3t!\n"+
				"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"+
				"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"+
				"STRIPE_SECRET_KEY=%s\n", token)
		return
	case strings.HasSuffix(path, "/.htpasswd"):
		markAttack(info, "htpasswd")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "admindemo:$1$YFru^g}j$iY7qJ0IEAcUGO5wJdUTbO1\n")
		return
	case strings.HasSuffix(path, "/id_rsa") || strings.HasSuffix(path, "/id_ecdsa"):
		markAttack(info, "ssh-key")
		w.Header().Set("Content-Type", "text/plain")
		serveFile(w, "assets/fake_id_rsa")
		return
	case strings.HasSuffix(pathLower, "swagger.json") || strings.HasSuffix(pathLower, "swagger.yaml") || strings.HasSuffix(pathLower, "openapi.json"):
		markAttack(info, "swagger")
		w.Header().Set("Content-Type", "application/json")
		serveFile(w, "assets/swagger.json")
		return
	case strings.HasSuffix(path, "/owa/auth/x.js"):
		markAttack(info, "owa-xjs")
		w.Header().Set("Content-Type", "text/javascript")
		fmt.Fprint(w, `while (true) { alert("The bee makes sum sum!"); }`)
		return
	case strings.HasSuffix(path, "/.git/config"):
		markAttack(info, "git-config")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://github.com/contoso/internal-api.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n")
		return
	case strings.HasSuffix(path, "/.git/HEAD"):
		markAttack(info, "git-head")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ref: refs/heads/main\n")
		return
	case strings.HasSuffix(pathLower, ".aws/credentials") || strings.HasSuffix(pathLower, ".aws/config"):
		markAttack(info, "aws-credentials")
		w.Header().Set("Content-Type", "text/plain")
		token := honeytoken(info.ip, "aws-credentials")
		fmt.Fprintf(w,
			"[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n"+
				"aws_secret_access_key = %s\nregion = eu-west-1\n", token)
		return
	case strings.HasSuffix(pathLower, ".sql") || strings.HasSuffix(pathLower, "backup.zip") || strings.HasSuffix(pathLower, "backup.tar.gz"):
		markAttack(info, "backup-file")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "-- MySQL dump 10.13  Distrib 8.0.32\n-- Host: localhost  Database: proddb\nCREATE TABLE users (id int, email varchar(255), password_hash varchar(255));\n")
		return
	case strings.HasSuffix(pathLower, "phpinfo.php") || strings.HasSuffix(pathLower, "info.php"):
		markAttack(info, "phpinfo")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><h1>PHP Version 8.2.7</h1><table><tr><td>System</td><td>Linux prod-web 5.15.0</td></tr><tr><td>Document Root</td><td>/var/www/html</td></tr></table></body></html>`)
		return
	case strings.HasSuffix(pathLower, "application.yml") || strings.HasSuffix(pathLower, "application.yaml") || strings.HasSuffix(pathLower, "application.properties"):
		markAttack(info, "spring-config-leak")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "spring.datasource.url=jdbc:postgresql://prod-db:5432/appdb\nspring.datasource.username=appuser\nspring.datasource.password=ProdPass2024!\n")
		return
	case strings.HasSuffix(pathLower, "docker-compose.yml") || strings.HasSuffix(pathLower, "docker-compose.yaml"):
		markAttack(info, "docker-compose-leak")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "version: '3.8'\nservices:\n  db:\n    image: postgres:15\n    environment:\n      POSTGRES_PASSWORD: prod_secret_123\n")
		return
	case path == "/server-status" || strings.HasSuffix(path, "/server-status"):
		markAttack(info, "apache-server-status")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><h1>Apache Server Status</h1><p>Server Version: Apache/2.4.57</p><p>Total accesses: 823519</p></body></html>`)
		return
	case strings.HasSuffix(pathLower, "shell.php") || strings.HasSuffix(pathLower, "cmd.php") ||
		strings.HasSuffix(pathLower, "c99.php") || strings.HasSuffix(pathLower, "r57.php") ||
		strings.HasSuffix(pathLower, "webshell.php"):
		markAttack(info, "webshell")
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><body><form method="GET"><input name="cmd" placeholder="command"/><input type="submit" value="exec"/></form></body></html>`)
		return
	case strings.Contains(path, "/etc/passwd") || strings.Contains(path, "../etc/passwd"):
		markAttack(info, "path-traversal-passwd")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\ndeploy:x:1001:1001::/home/deploy:/bin/bash\n")
		return
	}

	/* ── Credential-file sweep (forged AI-crawler campaign) ─────────────── */
	// Runs directly after the suffix block on purpose: /.env,
	// /.aws/credentials, /.git/config and /@fs/etc/passwd are matched above
	// and keep their existing tags, so only the .env variants and the
	// developer password stores that used to fall through reach this trap.
	// viteInjectTrap goes first: it takes only the two Vite virtual-module
	// injection prefixes (CVE-2026-140097) out of the /@id/ space that
	// credentialSweepTrap otherwise answers as vite-file-read.
	if viteInjectTrap(w, r, info) || credentialSweepTrap(w, r, info) {
		return
	}

	/* ── Software supply chain: Artifactory / LiteLLM / GitLab ────────── */
	// artifactoryTrap has to run before the edge-appliance block below:
	// loadMasterTrap claims the whole of /access/, and Artifactory's token
	// endpoint is /access/api/v1/tokens. Only the /access/api/ subtree is
	// taken here, so the rest of /access/ still reaches LoadMaster.
	// litellmTrap rides along: none of its management paths (/key/*,
	// /model/info, /user/info, /spend/*) is claimed anywhere else, and the
	// bare /mcp and /v1/models probes are answered by aiAgentTrap further
	// down and keep their own tags.
	// gitlabTrap is grouped here rather than ordered here — nothing above
	// touches /api/v4/projects/, /users/sign_in or the /-/ probes. The one
	// interaction worth stating: restAPITrap is dispatched much further up
	// and matches /api/v<N>/(users|accounts|admin|customers|employees)/<id>,
	// so /api/v4/users/5 keeps rest-api-idor-users and never reaches here.
	// That is the right outcome; a bare numbered-user probe is IDOR scanning,
	// not GitLab exploitation.
	if artifactoryTrap(w, r, info) || litellmTrap(w, r, info) ||
		gitlabTrap(w, r, info) {
		return
	}

	/* ── Edge appliances: NetScaler / GlobalProtect / LoadMaster / FMC / ISE ── */
	// Placed after the traversal/exact-match blocks so those keep their tags;
	// each helper returns true only if it answered the request. vCenterTrap
	// joins them here: none of /sdk, /websso/, /rest/com/vmware/ or
	// /vsphere-* is claimed anywhere above.
	// ciscoFMCTrap: none of its paths — /ui/login, /sajaxintf.cgi, /pjb.cgi,
	// /help/about.cgi, /platinum/ and the /api/fmc_* subtrees — is claimed
	// above it, and none lives under /cgi-bin/, so it does not collide with
	// the cgi-scan prefix trap further down either.
	// ciscoISETrap goes last. Nothing above claims /ers/,
	// /admin/login.jsp, the /admin/API/mnt and /admin/API/NetworkAccessConfig
	// subtrees, /pxgrid/control or the four ISE OpenAPI subtrees
	// (/api/v1/deployment, /api/v1/system-certificate, /api/v1/trustsec,
	// /api/v1/license). restAPITrap runs much further up and matches
	// /api/v<N>/(users|accounts|admin|customers|employees)/<digits>, so
	// /api/v1/admin/7 keeps its rest-api-idor-admin tag, which is right: a
	// numbered-admin probe is IDOR scanning, not ISE exploitation.
	// ciscoSDWANTrap and wso2Trap go after ISE: /j_security_check,
	// /dataservice/, /carbon/, /client-registration/ and /api/am/ are claimed
	// nowhere above, and /api/am/ does not match the restAPITrap shape.
	// hfsTrap and paperCutTrap follow: nothing above claims a path under /~/
	// or /app, and paperCutTrap only answers /app with a Tapestry service
	// parameter, so a bare /app still falls through untagged.
	// atlassianTrap goes last: it needs both /download/resources/ and the
	// "..::" traversal marker in the path, and nothing above claims that.
	// nextcloudCodeTrap follows: it only takes paths under
	// /apps/richdocumentscode/ (and the _arm64 sibling), which nothing above
	// claims. hikvisionTrap is the exception to "goes last": it takes only
	// /SDK/webLanguage and has to run before vCenterTrap, which claims the
	// rest of /sdk/ and keeps it.
	// magentoTrap, plexTrap and phpUploadTrap close the chain: they only take
	// /rest/<store>/V1/guest-carts..., /pub/media/custom_options/, the Plex
	// player-companion paths and a multipart POST to /upload.php, none of which
	// anything above claims (vCenter's /rest/ prefix is /rest/com/vmware/).
	// gpustackTrap goes last: it takes POST /v2/api-keys and
	// /v2/inference-backends, /v2/users/me, and other /v2/ or /auth/ requests
	// only when they carry X-GPUStack-Real-IP; a bare /v2/ (Docker registry
	// probes) and /auth/login stay unclaimed.
	// wpUpgradeTrap and rollerTrap close the chain: nothing above claims
	// /wp-content/upgrade/, /roller-services/ or /roller-ui/ (with or without
	// the /roller context). wpUpgradeTrap has to stay ahead of the prefix
	// block below, which tags the rest of /wp-content as wordpress-scan.
	// geoserverTrap closes the chain: it only takes /geoserver and paths
	// below it, which nothing above claims; bare /wfs, /ows and /wms stay
	// unclaimed.
	// drupalInstallerTrap closes the chain: it only takes /install.php,
	// /core/install.php[/...], POST /core/authorize.php and .php files under
	// /sites/<site>/files/, none of which anything above claims;
	// /wp-admin/install.php stays untagged.
	// teamcityTrap closes the chain: it only takes /app/rest/, /app/agents/
	// and a jsp= query aimed at /app/rest/, none of which anything above
	// claims; paperCutTrap keeps the bare /app.
	// fortiwebTrap and onlyofficeTrap close the chain: nothing above claims
	// /api/v2.0/, a path containing cgi-bin/fwbcgi, /auth.aspx or
	// /wizard.aspx. fortiwebTrap must stay ahead of the cgi-scan prefix arm
	// below, which would otherwise take /cgi-bin/fwbcgi.
	// movableTypeTrap, serviceNowTrap and drupalJSONAPITrap close the chain:
	// nothing above claims the mt-*.cgi script names, /login.do and the other
	// ServiceNow pages, /api/now/ or /jsonapi. movableTypeTrap must stay ahead
	// of the cgi-scan prefix arm for the same reason as fortiwebTrap.
	if citrixNetScalerTrap(w, r, info) || globalProtectTrap(w, r, info) ||
		loadMasterTrap(w, r, info) || hikvisionTrap(w, r, info) || vCenterTrap(w, r, info) ||
		ciscoFMCTrap(w, r, info) || ciscoISETrap(w, r, info) ||
		ciscoSDWANTrap(w, r, info) || wso2Trap(w, r, info) ||
		hfsTrap(w, r, info) || paperCutTrap(w, r, info) ||
		atlassianTrap(w, r, info) || nextcloudCodeTrap(w, r, info) ||
		magentoTrap(w, r, info) || plexTrap(w, r, info) || phpUploadTrap(w, r, info) ||
		gpustackTrap(w, r, info) || wpUpgradeTrap(w, r, info) || rollerTrap(w, r, info) ||
		geoserverTrap(w, r, info) || drupalInstallerTrap(w, r, info) ||
		teamcityTrap(w, r, info) || fortiwebTrap(w, r, info) || onlyofficeTrap(w, r, info) ||
		movableTypeTrap(w, r, info) || serviceNowTrap(w, r, info) || drupalJSONAPITrap(w, r, info) {
		return
	}

	/* ── AI-agent recon / N-able N-central ──────────────────────────────────────── */
	// Same reason for the placement: aiAgentTrap claims /credentials.json,
	// but .aws/credentials is matched in the suffix block above and keeps its
	// own aws-credentials tag. claudeSettingsTrap runs first so the two
	// Claude Code settings files get their own tag and shape; the rest of
	// /.claude/ stays with aiAgentTrap.
	if claudeSettingsTrap(w, r, info) || aiAgentTrap(w, r, info) || nCentralTrap(w, r, info) {
		return
	}

	/* ── Prefix-based traps ──────────────────────────────────────── */
	switch {
	case strings.HasPrefix(pathLower, "/wp-content") || strings.HasPrefix(pathLower, "/wp-json"):
		markAttack(info, "wordpress-scan")
		http.Error(w, "Not Found", 404)
		return
	case strings.HasPrefix(path, "/cgi-bin/"):
		markAttack(info, "cgi-scan")
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "CGI script not found")
		return
	}

	/* ════════════════════════════════════════════════════════════════════════
	   WEBHOOK_NEW_URL - Call for unknown/new URLs
	════════════════════════════════════════════════════════════════════════ */
	if !info.isAttack && getenv("WEBHOOK_NEW_URL", "") != "" {
		webhookResp := sendNewURLWebhook(*info)
		if webhookResp != nil {
			// Set custom headers
			if webhookResp.Headers != nil {
				for k, v := range webhookResp.Headers {
					w.Header().Set(k, v)
				}
			}

			// Set content type
			if webhookResp.ContentType != "" {
				w.Header().Set("Content-Type", webhookResp.ContentType)
			}

			// Write status code
			w.WriteHeader(webhookResp.Status)

			// Write body
			if webhookResp.Body != "" {
				fmt.Fprint(w, webhookResp.Body)
			}

			return
		}
	}

	/* ── Default fallback ──────────────────────────────────────── */
	if strings.EqualFold(getenv("DEFAULT_REDIRECT", "false"), "true") {
		w.Header().Set("Location", "/")
		w.WriteHeader(301)
		return
	}

	/* ── Default 404 ──────────────────────────────────────── */
	atomic.AddInt64(&counterRequests404, 1)
	http.Error(w, "File not found.", 404)
}

func markAttack(info *HoneypotRequest, tag string) {
	if info.isHoneytokenUse {
		// Already handled as honeytoken; don't double-count.
		return
	}
	info.isAttack = true
	if info.attackTag == "" {
		info.attackTag = tag
	}
	atomic.AddInt64(&counterRequestsAttacks, 1)
	go logIPBlacklist(*info)
	go sendWebhook(*info, "attack")
	go abuser.report(*info)
}
