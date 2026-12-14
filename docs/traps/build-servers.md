---
title: Build Servers
parent: Attack Traps
nav_order: 24
---

# Build Servers
{: .no_toc }

A build server holds the secrets of every pipeline it runs, which makes it worth attacking even when the bug only hands over one build agent. The honeypot covers JetBrains TeamCity On-Premises.

## Table of contents
{: .no_toc .text-delta }

1. TOC
{:toc}

---

## JetBrains TeamCity 🍯

**Tags:** `teamcity-agent-hijack`, `teamcity-token-rpc2`, `teamcity-auth-bypass`, `teamcity-debug-rce`, `teamcity-scan`

- **CVE-2026-136858** (CVSS 9.1) — during build-agent registration the server did not bind a claimed agent identity to that agent's stored authorization token, so anyone who can reach `/app/agents/` and guess an agent id (small integers, `1` is the usual guess) receives that agent's builds and the secrets in them. Disclosed **2026-12-02**, watchTowr saw exploitation attempts the next day, CISA KEV **2026-12-10**. Fixed in **2026.1.7, 2026.2.3 and 2026.3** (or the security patch plugin). Sources: [JetBrains via The Hacker News](https://thehackernews.com/2026/12/critical-jetbrains-teamcity-flaw-lets.html), [watchTowr FAQ](https://watchtowr.com/intelligence/jetbrains-teamcity-cve-2026-136858-faq/), [Ostorlab](https://blog.ostorlab.co/teamcity-build-agent-auth-bypass-cve-2026-136858.html), [CISA](https://www.cisa.gov/news-events/alerts/2026/12/10/cisa-adds-four-known-exploited-vulnerabilities-catalog).
- **CVE-2023-42793** — `POST /app/rest/users/id:1/tokens/RPC2` mints an administrator token without authentication (the public exploit `DELETE`s it first), followed by `/app/rest/debug/processes` to run a command.
- **CVE-2024-27198** — a non-existent path plus `?jsp=/app/rest/...;.jsp` (or the `;.jsp` suffix on the REST path itself) skips authentication; the check reads `/app/rest/server`, the exploit then creates a user or a token.

The two older bugs have public nuclei templates and are still in every scanner that probes for TeamCity, so they arrive together with the new one.

### Agent takeover

**Tag:** `teamcity-agent-hijack`

Anything under `/app/agents/`. No proof of concept or wire format has been published for CVE-2026-136858, so the trap claims the agent endpoint as a whole and answers `401` with an empty body and the `TeamCity-Node-Id` header, like a server that refused the registration.

### RPC2 token 🍯

**Tag:** `teamcity-token-rpc2`

`/app/rest/users/<locator>/tokens/RPC2`. A `POST` gets the token XML TeamCity returns, with an **IP-specific honeytoken** as the token `value`; a `DELETE` gets `204`.

### `;.jsp` authentication bypass 🍯

**Tag:** `teamcity-auth-bypass`

A `jsp=` query parameter aimed at `/app/rest/…;.jsp`, or a `/app/rest/` path with a `;.jsp` suffix. A target under `/tokens` gets the same honeytoken XML, a target under `/users` a created-user document, anything else the `/app/rest/server` document (TeamCity 2023.11.3, a vulnerable build). The query is split by hand, because Go's `url.Query()` drops any pair that contains a semicolon — exactly the pair this exploit sends.

### Debug process endpoint

**Tag:** `teamcity-debug-rce`

`/app/rest/debug/processes`, the command step after a stolen token. Answered with an empty process result (`Exit code: 0`); nothing runs.

### REST probes

**Tag:** `teamcity-scan`

Any other `/app/rest/` request without the bypass. Answered `401` with `WWW-Authenticate: Basic realm="TeamCity"`, like a server that wants credentials.

{: .note }
> **Deliberately not claimed:** `/login.html`, `/RPC2` alone and the bare `/app` (PaperCut's Tapestry servlet keeps it).
>
> **Ordering:** `teamcityTrap` closes the edge-appliance dispatch line; nothing above it claims `/app/rest/`, `/app/agents/` or a `jsp=` query parameter.
>
> The honeytoken is the whole token value with nothing glued to it, so a reused `Authorization: Bearer <token>` is recognised by `detectHoneytokenInRequest`.
