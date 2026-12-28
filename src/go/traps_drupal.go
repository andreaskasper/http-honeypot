package main

import (
	"fmt"
	"net/http"
	"strings"
)

// drupalInstallerTrap covers the two Drupal core installer flaws that went on
// the CISA KEV list in the last two weeks of November 2026 ("Fail2Install").
//
// CVE-2026-132165 (SA-CORE-2026-017, Highly critical, patched 2026-11-18,
// first exploitation reported the next day, CISA KEV 2026-11-24): core's
// installer treats a database error during its early checks as "Drupal is not
// installed yet". An attacker exhausts the site's database connections (a
// flood of POST /core/authorize.php or any slow uncached page), and while the
// check fails walks /core/install.php through its configuration steps,
// picking SQLite with a file path under the web root and a site name that
// ends up as PHP in a .php file.
//
// CVE-2026-136716 (SA-CORE-2026-019, 2026-11-25, CISA KEV 2026-11-27): the
// follow-on fix; sites whose stored installer progress stopped short of the
// final step stayed open to a full reinstall even after the first patch.
// Fixed in 10.6.23, 11.3.23 and 11.4.14; Drupal 8, 9, 10.5 and 11.2 and
// below are end of life. About 55,800 internet-facing Drupal services, more
// than half reported vulnerable; attackers scan for a reachable install.php.
//
// Request shapes (Drupal's own checklist and the StepSecurity / Corgea
// write-ups): GET /core/install.php?langcode=en&profile=standard to read the
// page title ("Database configuration" means takeover is possible, "Drupal
// already installed" means it is not), POSTs to the installer that are
// answered with 302/303, batch steps carrying id= and op=, and the root
// /install.php, which only redirects to core/install.php.
//
// Four tags:
//
//   - drupal-installer-takeover — a POST to /core/install.php, or a GET
//     carrying id= or op= (the install batch). A POST is answered with a 303
//     into the batch, the batch with the "Installing Drupal" page, so the
//     reinstall looks like it is running.
//   - drupal-installer-scan — every other request for /core/install.php
//     (including /core/install.php/<extra>) and /install.php. With a profile
//     parameter the "Database configuration" form, without one the "Choose
//     language" page; the root /install.php redirects like the real file.
//   - drupal-authorize-flood — POST /core/authorize.php, the connection
//     exhaustion step. Answered 403 with the page Drupal prints without an
//     authorize session.
//   - drupal-files-php — a .php file requested under /sites/<site>/files/,
//     where a planted file is looked for afterwards. Answered 403, like the
//     .htaccess Drupal writes into every files directory. Well-known webshell
//     names (shell.php, cmd.php, ...) are matched earlier and keep the
//     generic webshell tag.
//
// Not claimed: /core/CHANGELOG.txt, /user/login, /update.php, other paths
// under /core/ and /modules/ (generic Drupal fingerprinting, and the
// /modules/<file>.php/core/... shape from one lab write-up is too vague to
// pin), and /wp-admin/install.php (WordPress).
//
// Ordering: nothing above claims /core/, /install.php or /sites/.
//
// The body is never read, nothing is written, no database is touched; every
// response is fabricated.
func drupalInstallerTrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(r.URL.Path)

	switch {
	case p == "/install.php":
		markAttack(info, "drupal-installer-scan")
		w.Header().Set("Location", "core/install.php")
		w.WriteHeader(http.StatusFound)
		return true

	case p == "/core/install.php" || strings.HasPrefix(p, "/core/install.php/"):
		q := r.URL.Query()
		w.Header().Set("X-Generator", "Drupal 11 (https://www.drupal.org)")
		w.Header().Set("Cache-Control", "no-cache, private")
		if r.Method == http.MethodPost {
			markAttack(info, "drupal-installer-takeover")
			w.Header().Set("Location", "/core/install.php?langcode=en&profile=standard&id=1&op=start")
			w.WriteHeader(http.StatusSeeOther)
			return true
		}
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		if q.Has("id") || q.Has("op") {
			markAttack(info, "drupal-installer-takeover")
			fmt.Fprint(w, drupalInstallPage("Installing Drupal",
				`<div class="progress" data-drupal-progress>`+
					`<div class="progress__label">Installing Drupal</div>`+
					`<div class="progress__track"><div class="progress__bar" style="width: 12%"></div></div>`+
					`<div class="progress__percentage">12%</div>`+
					`<div class="progress__description">Completed 4 of 33.<br>Installed <em class="placeholder">System</em> module.</div>`+
					`</div>`))
			return true
		}
		markAttack(info, "drupal-installer-scan")
		if q.Get("profile") != "" {
			fmt.Fprint(w, drupalInstallPage("Database configuration",
				`<form action="/core/install.php?langcode=en&amp;profile=standard" method="post" id="install-settings-form" accept-charset="UTF-8">`+
					`<fieldset><legend>Database type</legend>`+
					`<input type="radio" id="edit-driver-mysql" name="driver" value="mysql" checked="checked"> <label for="edit-driver-mysql">MySQL, MariaDB, Percona Server, or equivalent</label>`+
					`<input type="radio" id="edit-driver-pgsql" name="driver" value="pgsql"> <label for="edit-driver-pgsql">PostgreSQL</label>`+
					`<input type="radio" id="edit-driver-sqlite" name="driver" value="sqlite"> <label for="edit-driver-sqlite">SQLite</label>`+
					`</fieldset>`+
					`<label for="edit-database">Database name</label><input type="text" id="edit-database" name="mysql[database]" value="" size="45" maxlength="255" class="form-text required">`+
					`<label for="edit-username">Database username</label><input type="text" id="edit-username" name="mysql[username]" value="" size="45" maxlength="255" class="form-text">`+
					`<label for="edit-password">Database password</label><input type="password" id="edit-password" name="mysql[password]" size="45" maxlength="255" class="form-text">`+
					`<input type="submit" id="edit-save" name="op" value="Save and continue" class="button button--primary">`+
					`</form>`))
			return true
		}
		fmt.Fprint(w, drupalInstallPage("Choose language",
			`<form action="/core/install.php" method="post" id="install-select-language-form" accept-charset="UTF-8">`+
				`<label for="edit-langcode">Choose language</label>`+
				`<select id="edit-langcode" name="langcode" class="form-select"><option value="en" selected="selected">English</option><option value="de">German</option><option value="fr">French</option></select>`+
				`<input type="submit" id="edit-submit" name="op" value="Save and continue" class="button button--primary">`+
				`</form>`))
		return true

	case p == "/core/authorize.php" && r.Method == http.MethodPost:
		markAttack(info, "drupal-authorize-flood")
		w.Header().Set("Content-Type", "text/html; charset=UTF-8")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, drupalInstallPage("Access denied",
			`<p>You are not allowed to access this page.</p>`))
		return true

	case strings.HasPrefix(p, "/sites/") && strings.Contains(p, "/files/") && strings.HasSuffix(p, ".php"):
		markAttack(info, "drupal-files-php")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return true
	}
	return false
}

// drupalInstallPage wraps body in the Claro maintenance layout core/install.php
// prints before a site exists.
func drupalInstallPage(title, body string) string {
	return `<!DOCTYPE html>` + "\n" +
		`<html lang="en" dir="ltr">` + "\n" +
		`<head>` + "\n" +
		`<meta charset="utf-8" />` + "\n" +
		`<meta name="Generator" content="Drupal 11 (https://www.drupal.org)" />` + "\n" +
		`<meta name="viewport" content="width=device-width, initial-scale=1.0" />` + "\n" +
		`<title>` + title + ` | Drupal</title>` + "\n" +
		`<link rel="stylesheet" media="all" href="/core/themes/claro/css/theme/maintenance-page.css" />` + "\n" +
		// Version checks read the core version off this script; 11.4.13 is
		// open to CVE-2026-136716 and CVE-2026-154269.
		`<script src="/core/misc/drupalSettingsLoader.js?v=11.4.13"></script>` + "\n" +
		`</head>` + "\n" +
		`<body class="install-page">` + "\n" +
		`<div class="layout-container"><header role="banner"><div class="site-name">Drupal 11</div></header>` + "\n" +
		`<main role="main"><h1 class="title">` + title + `</h1>` + "\n" +
		body + "\n" +
		`</main></div>` + "\n" +
		`</body>` + "\n" +
		`</html>` + "\n"
}
