package main

import (
	"fmt"
	"net/http"
	"strings"
)

// drupalJSONAPITrap covers Drupal core's JSON:API module.
//
// CVE-2026-154269 (SA-CORE-2026-020, released 2026-12-16 as already
// exploited, CISA KEV 2026-12-17; fixed in 10.6.24, 11.4.15, 11.5.1 and
// 12.0.1): client filters are not checked against the access rules of the
// entities they pass through. An anonymous client reads restricted values one
// character at a time, with runs of /jsonapi/<type>/<bundle> requests that
// differ only in the filter value, and the list of omitted resources gives
// away their UUIDs.
//
// Two tags:
//
//   - drupal-jsonapi-oracle — a /jsonapi request with a filter or sort
//     parameter, the shape of the value-guessing runs.
//   - drupal-jsonapi-scan — every other /jsonapi request.
//
// Answers follow the shapes the public checks read: a collection of the two
// display-configuration types lists one omitted resource, the resource behind
// that UUID answers 403, /jsonapi/user/user lists two invented accounts, and
// a filtered collection is empty with a non-zero count. The answer never
// depends on the filter value, so guessing yields nothing. Links use a fixed
// host; nothing from the request is reflected.
//
// A one-segment language prefix (/en/jsonapi, /fr/jsonapi/...) is accepted.
//
// Ordering: nothing above claims /jsonapi. Liferay's /api/jsonws is another
// name.
func drupalJSONAPITrap(w http.ResponseWriter, r *http.Request, info *HoneypotRequest) bool {
	p := strings.ToLower(strings.TrimSuffix(r.URL.Path, "/"))
	if !strings.HasPrefix(p+"/", "/jsonapi/") {
		_, rest, found := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		if !found || !strings.HasPrefix(rest+"/", "jsonapi/") {
			return false
		}
		p = "/" + rest
	}
	resource := strings.TrimPrefix(strings.TrimPrefix(p, "/jsonapi"), "/")

	filtered := false
	for key := range r.URL.Query() {
		if key == "sort" || strings.HasPrefix(key, "sort[") || strings.HasPrefix(key, "filter[") {
			filtered = true
		}
	}
	if filtered {
		markAttack(info, "drupal-jsonapi-oracle")
	} else {
		markAttack(info, "drupal-jsonapi-scan")
	}

	w.Header().Set("Content-Type", "application/vnd.api+json")
	w.Header().Set("X-Generator", "Drupal 11 (https://www.drupal.org)")
	w.Header().Set("Cache-Control", "must-revalidate, no-cache, private")

	const version = `{"jsonapi":{"version":"1.1","meta":{"links":{"self":{"href":"http:\/\/jsonapi.org\/format\/1.1\/"}}}},`
	const base = `http:\/\/localhost\/jsonapi`

	switch {
	case resource == "":
		fmt.Fprint(w, version+`"data":[],"links":{`+
			`"entity_form_display--entity_form_display":{"href":"`+base+`\/entity_form_display\/entity_form_display"},`+
			`"entity_view_display--entity_view_display":{"href":"`+base+`\/entity_view_display\/entity_view_display"},`+
			`"node--article":{"href":"`+base+`\/node\/article"},`+
			`"node--page":{"href":"`+base+`\/node\/page"},`+
			`"self":{"href":"`+base+`"},`+
			`"user--user":{"href":"`+base+`\/user\/user"}}}`)

	case strings.Count(resource, "/") >= 2:
		permission := "access content"
		switch {
		case strings.HasPrefix(resource, "entity_view_display/"):
			permission = "administer node display"
		case strings.HasPrefix(resource, "entity_form_display/"):
			permission = "administer node form display"
		case strings.HasPrefix(resource, "user/"):
			permission = "access user profiles"
		}
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, version+`"errors":[{"title":"Forbidden","status":"403",`+
			`"detail":"The current user is not allowed to GET the selected resource. The \u0027`+permission+`\u0027 permission is required.",`+
			`"links":{"info":{"href":"http:\/\/www.w3.org\/Protocols\/rfc2616\/rfc2616-sec10.html#sec10.4.4"}}}]}`)

	case filtered:
		fmt.Fprint(w, version+`"data":[],"meta":{"count":3,`+drupalJSONAPIOmitted(base+`\/node\/article`, "access content")+`}}`)

	case resource == "entity_view_display/entity_view_display":
		fmt.Fprint(w, version+`"data":[],"meta":{`+
			drupalJSONAPIOmitted(base+`\/entity_view_display\/entity_view_display`, "administer node display")+`}}`)

	case resource == "entity_form_display/entity_form_display":
		fmt.Fprint(w, version+`"data":[],"meta":{`+
			drupalJSONAPIOmitted(base+`\/entity_form_display\/entity_form_display`, "administer node form display")+`}}`)

	case resource == "user/user":
		fmt.Fprint(w, version+`"data":[`+
			`{"type":"user--user","id":"0c7be2f4-5a86-4d11-9e0b-6f3d2a917c58","attributes":{"display_name":"webadmin"}},`+
			`{"type":"user--user","id":"b41e9d07-83c2-4f6a-a5d9-17e0c68f2b3a","attributes":{"display_name":"redaktion"}}]}`)

	default:
		fmt.Fprint(w, version+`"data":[]}`)
	}
	return true
}

// drupalJSONAPIOmitted is the member Drupal adds when it withholds a resource
// from a collection.
func drupalJSONAPIOmitted(href, permission string) string {
	return `"omitted":{"detail":"Some resources have been omitted because of insufficient authorization.",` +
		`"links":{"help":{"href":"https:\/\/www.drupal.org\/docs\/8\/modules\/json-api\/filtering#filters-access-control"},` +
		`"item--Qm3xT7a":{"href":"` + href + `\/5d2f8c1e-9b47-4e3a-8f60-c2a7d4b91e35",` +
		`"meta":{"rel":"item","detail":"The current user is not allowed to GET the selected resource. The \u0027` + permission + `\u0027 permission is required."}}}}`
}
