---
title: Attack Traps
nav_order: 6
has_children: true
---

# Attack Traps

The honeypot simulates **175+ real attack surfaces** that are actively scanned on the public internet every day. Each trap responds with convincing fake data — the same response format a real vulnerable server would return — to keep scanners engaged and wasting time.

Every matched trap sets an `attack_tag` in the JSON log and webhook payload, letting you route and analyse by attack type.

## Trap categories

| Category | Page | Tags |
|---|---|---|
| Spring Boot Actuator | [Spring Boot](spring-boot) | `spring-actuator-*` |
| WordPress & CMS | [CMS](cms) | `wp-login`, `xmlrpc`, `joomla-admin`, ... |
| Microsoft Exchange | [Exchange](exchange) | `owa-login`, `exchange-ews`, `exchange-proxylogon` |
| Edge Appliances & VPN | [Edge Appliances & VPN](vpn) | `fortinet-fgt`, `sonicwall-vpn`, `pulse-secure`, `cisco-asa-vpn`, `citrix-netscaler-*`, `panos-globalprotect-*`, `cisco-fmc-*`, `cisco-ise-*` |
| AI Agents & MCP | [AI Agents & MCP](ai-agents) | `mcp-server-probe`, `ai-assistant-config`, `ai-assistant-settings`, `ai-assistant-credentials`, `llm-openai-models`, `ollama-tags`, `ssrf-metadata-probe` |
| Supply Chain & AI Gateways | [Supply Chain & AI Gateways](supply-chain) | `artifactory-token-mint`, `artifactory-system`, `artifactory-scan`, `litellm-key-generate`, `litellm-key-info`, `litellm-model-info`, `litellm-scan`, `gitlab-commits-traversal`, `gitlab-api-scan`, `gitlab-login`, `gitlab-scan`, `kestra-auth-bypass`, `kestra-kv-read`, `kestra-scan` |
| Management Planes & API Gateways | [Management Planes & API Gateways](management-planes) | `cisco-sdwan-authbypass`, `cisco-sdwan-token`, `cisco-sdwan-api`, `wso2-apim-dcr`, `wso2-apim-api`, `wso2-carbon-login` |
| File & Print Servers | [File & Print Servers](file-print-servers) | `hfs-session-forge`, `hfs-admin-config`, `hfs-scan`, `papercut-setup-bypass`, `papercut-scan` |
| Collaboration Platforms | [Collaboration Platforms](collaboration-platforms) | `atlassian-webinf-read`, `atlassian-traversal-scan` |
| Self-hosted Apps & IoT | [Self-hosted Apps & IoT](selfhosted-iot) | `nextcloud-code-proxy-rce`, `nextcloud-code-webshell`, `nextcloud-code-scan`, `hikvision-weblanguage`, `plex-timeline-ssrf`, `plex-scan` |
| PHP Platforms | [PHP Platforms](php-platforms) | `magento-polyshell-upload`, `magento-polyshell-scan`, `php2shell-scan`, `php-multipart-upload` |
| AI Infrastructure | [AI Infrastructure](ai-infrastructure) | `gpustack-apikey-mint`, `gpustack-backend-rce`, `gpustack-auth-bypass`, `gpustack-scan` |
| Publishing Platforms | [Publishing Platforms](publishing-platforms) | `wp-upgrade-setup-config`, `wp-upgrade-install`, `wp-upgrade-scan`, `roller-xmlrpc-rce`, `roller-scan`, `movabletype-wizard-rce`, `movabletype-xmlrpc-rce`, `movabletype-dataapi-auth`, `movabletype-dataapi-list`, `movabletype-scan` |
| Geospatial Servers | [Geospatial Servers](geospatial) | `geoserver-ogc-rce`, `geoserver-wfs-xinclude`, `geoserver-service-bypass`, `geoserver-wfs-post`, `geoserver-rest-masterpw`, `geoserver-scan` |
| Drupal | [Drupal](drupal) | `drupal-installer-takeover`, `drupal-installer-scan`, `drupal-authorize-flood`, `drupal-files-php`, `drupal-jsonapi-oracle`, `drupal-jsonapi-scan` |
| IIS & ASP.NET | [IIS & ASP.NET](iis-aspnet) | `iis-nemesiis-rce` |
| Build Servers | [Build Servers](build-servers) | `teamcity-agent-hijack`, `teamcity-token-rpc2`, `teamcity-auth-bypass`, `teamcity-debug-rce`, `teamcity-scan` |
| Web Application Firewalls | [Web Application Firewalls](waf-appliances) | `fortiweb-auth-bypass`, `fortiweb-config-theft`, `fortiweb-pserver-redirect`, `fortiweb-api-scan` |
| Office Suites | [Office Suites](office-suites) | `onlyoffice-viewstate-rce`, `onlyoffice-login`, `onlyoffice-scan` |
| ServiceNow | [ServiceNow](servicenow) | `servicenow-assessment-rce`, `servicenow-login`, `servicenow-api-scan`, `servicenow-scan` |
| Kubernetes & Docker | [Kubernetes & Docker](kubernetes-docker) | `k8s-pods`, `k8s-secrets`, `docker-api` |
| Cloud Metadata | [Cloud Metadata](cloud-metadata) | `aws-metadata`, `gcp-metadata`, `do-metadata` |
| Credential & File Leaks | [Credential Leaks](credential-leaks) | `env-file`, `env-file-variant`, `git-config`, `git-credentials`, `password-store-leak`, `registry-token-leak`, `aws-credentials`, `ssh-key`, `vite-file-read`, `vite-virtual-module-inject`, ... |
| REST API IDOR | [REST API](rest-api) | `rest-api-idor-users`, `rest-api-idor-accounts`, ... |
| SharePoint, ColdFusion, Langflow, Metabase, N-central, vCenter, LoadMaster & co. | [Other Services](other-services) | `sharepoint-toolpane`, `coldfusion-admin`, `langflow-apikey`, `metabase-sqli`, `nable-ncentral-auth`, `vmware-vcenter-session`, `loadmaster-api`, `apache-solr`, `jenkins-script`, `h2-console`, `grafana`, ... |
| Log4Shell | [Log4Shell](log4shell) | `log4shell` |
