# Threat intelligence source audit

Checked all 103 table entries in the supplied list, plus Caramba Switcher mentioned in prose. No inventory is sent to these publishers. The machine-readable registry is `configs/threat-intelligence-sources.json`; runtime destinations remain explicit in `security-news.json` and `beacon.default.json`.

## Connected channels

The news configuration now contains 163 channels (44 additions). Each addition was checked with bounded HTTPS GET and parsed as XML or a JSON list. Empty repository advisory lists are valid channels, not a promise of current stories. A 100-story signed publication is still bounded and deduplicated; it is a rotating selection, not an archive of every feed item.

NVD, CVE List, GitHub Advisory Database, OSV ecosystems, CISA KEV, EPSS, Apple and Canonical OSV/VEX/OVAL already populate the signed scanner database. Repository advisory windows add news; EUVD windows enrich exact-CVE stories with additional references and do not become raw CVE news cards. Neither silently becomes affected-version rules.

GitHub malware uses `type=malware` explicitly. The existing bulk GitHub repository parser reads all JSON beneath `advisories/`, including malware/unreviewed directories. OpenSSF is covered indirectly for imported OSV ecosystems; a separate full OpenSSF mirror is not claimed.

Mixed product blogs use security selection terms. Operational status outages, ordinary package publication feeds and arbitrary repository commits are not treated as confirmed vulnerabilities.

## Shared backend collection

Feed payloads share a process-safe file cache across the database and news publishers: 15 minutes for RSS/EUVD, one hour for GitHub API windows, two minutes for upstream failures. Errors remain visible; failures are not empty success or stale data presented as fresh. Standard responses are capped at 2 MiB; only explicitly configured large feeds can use up to 16 MiB. No API credentials, inventory queries or publisher requests are added to the Mac client.

## Complete audit

| Source | Status | Runtime integrations / reason |
| --- | --- | --- |
| NIST NVD | enabled | nvd |
| CVE Program | enabled | cve-list |
| CVE List V5 | enabled | cve-list |
| CISA KEV | enabled | news-cisa-advisories, cisa-kev |
| GitHub Advisory Database | enabled | github-advisories |
| OSV | enabled | news-osv-blog, canonical-osv, osv-go, osv-pypi, osv-packagist, osv-maven, osv-nuget, osv-rubygems, osv-crates.io, osv-github-actions, osv-npm |
| FIRST EPSS | enabled | epss |
| ENISA EUVD | enabled | news-euvd-lastvulnerabilities, news-euvd-criticalvulnerabilities, news-euvd-exploitedvulnerabilities |
| VulnCheck | enabled | news-vulncheck |
| OpenSSF Malicious Packages | enabled | osv-npm, osv-pypi, osv-crates.io, osv-go, osv-maven, osv-nuget, osv-packagist, osv-rubygems |
| Apple / macOS | enabled | apple-security, sofa-macos |
| Apple Security Releases | enabled | news-apple-security-research |
| Ubuntu CVE Tracker | enabled | canonical-osv, ubuntu-vex |
| Ubuntu Security Notices | enabled | canonical-osv |
| Ubuntu OVAL | enabled | ubuntu-oval-jammy |
| Linux kernel CVE | enabled | cve-list, nvd |
| Linux kernel fixes | enabled | cve-list |
| Docker | enabled | news-docker-advisories, news-docker-blog, nvd, cve-list |
| Docker Engine / Moby | enabled | advisory-moby-moby, nvd, cve-list |
| Docker BuildKit | enabled | advisory-moby-buildkit, nvd, cve-list |
| Docker Buildx | enabled | advisory-docker-buildx, nvd, cve-list |
| containerd | enabled | advisory-containerd-containerd, nvd, cve-list |
| runc | enabled | advisory-opencontainers-runc, nvd, cve-list |
| JetBrains / PhpStorm | enabled | news-jetbrains-security, nvd, cve-list |
| OpenAI / ChatGPT | enabled | news-openai |
| OpenAI Status | excluded-operational-status | Operational incidents are not security advisories. Do not import generic outages as security news. |
| OpenAI Codex | enabled | advisory-openai-codex, nvd, cve-list |
| Cursor | no-supported-public-channel | Homepage checked, but no verified supported security feed/API was found. No generic release or marketing stream is silently enabled. |
| Cursor Status | excluded-operational-status | Observed status.cursor.com points to an x.ai feed. Do not silently attribute that feed to Cursor. |
| iTerm2 | enabled | nvd, cve-list |
| Opera | enabled | news-opera-security, news-opera-desktop, nvd, cve-list |
| Opera Desktop | enabled | news-opera-desktop, news-opera-security, nvd, cve-list |
| Chromium Security | enabled | news-chrome-releases, nvd, cve-list |
| VLC / VideoLAN | enabled | nvd, cve-list |
| MacPaw | enabled | nvd, cve-list |
| Trust Wallet | enabled | nvd, cve-list |
| TronLink | enabled | nvd, cve-list |
| WhiteBIT | enabled | nvd, cve-list |
| WhiteBIT Status | excluded-operational-status | Operational uptime incidents are excluded from security news. |
| Google Project Zero | enabled | news-google-project-zero |
| Google Threat Intelligence | enabled | news-google-threat-intelligence |
| Microsoft Security | enabled | microsoft-security-rss |
| Cisco Talos | enabled | news-cisco-talos |
| Unit 42 | enabled | news-palo-alto-unit-42 |
| Check Point Research | enabled | news-check-point-research |
| ESET Research | enabled | news-welivesecurity |
| Kaspersky Securelist | enabled | news-securelist |
| Bitdefender Labs | enabled | news-bitdefender-labs |
| SentinelOne | enabled | news-sentinellabs |
| Elastic Security Labs | enabled | news-elastic-labs |
| Rapid7 | enabled | news-rapid7 |
| Zero Day Initiative | enabled | news-zdi-advisories, news-zdi-research |
| Trail of Bits | enabled | news-trail-of-bits |
| Aikido Security | enabled | news-aikido |
| Socket Security | enabled | news-socket |
| StepSecurity | enabled | news-stepsecurity |
| GitGuardian | enabled | news-gitguardian |
| Wiz Research | enabled | news-wiz-research |
| Aqua Nautilus | enabled | news-aqua |
| Endor Labs | enabled | news-endor-labs-research |
| Snyk Security Research | enabled | news-snyk |
| Qualys Research | enabled | news-qualys |
| GreyNoise | enabled | news-greynoise |
| Huntress | enabled | news-huntress |
| Malwarebytes Labs | enabled | news-malwarebytes |
| Intezer | no-supported-public-channel | Homepage checked, but no verified supported security feed/API was found. No generic release or marketing stream is silently enabled. |
| pwn.ai | no-supported-public-channel | Homepage checked, but no verified supported security feed/API was found. No generic release or marketing stream is silently enabled. |
| SigmaHQ | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| YARA Rules | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| Elastic Detection Rules | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| MITRE ATT&CK | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| MITRE CTI | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| Velociraptor | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| Velociraptor Artifact Exchange | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| Wazuh Ruleset | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| OpenSSF Package Analysis | requires-diagnostic-adapter | Reference material only. Foreign rules/playbooks are not downloaded or executed automatically; require supported local engine, adaptation, provenance and validation. |
| URLhaus | requires-credentials-and-terms | IOC lookup is not news or package-version matching. Requires an authenticated feed, redistribution review and a bounded IOC matcher. Do not download malware samples. |
| MalwareBazaar | requires-credentials-and-terms | IOC lookup is not news or package-version matching. Requires an authenticated feed, redistribution review and a bounded IOC matcher. Do not download malware samples. |
| ThreatFox | requires-credentials-and-terms | IOC lookup is not news or package-version matching. Requires an authenticated feed, redistribution review and a bounded IOC matcher. Do not download malware samples. |
| AlienVault OTX | requires-credentials-and-terms | IOC lookup is not news or package-version matching. Requires an authenticated feed, redistribution review and a bounded IOC matcher. Do not download malware samples. |
| Censys Research | enabled | news-censys |
| Node.js | enabled | news-nodejs, advisory-nodejs-node, nvd, cve-list |
| PHP | enabled | news-php, advisory-php-php-src, nvd, cve-list |
| Python | enabled | news-python, advisory-python-cpython, nvd, cve-list |
| Ruby | enabled | news-ruby, advisory-ruby-ruby, nvd, cve-list |
| Go | enabled | osv-go |
| RustSec | enabled | news-rustsec, osv-crates.io |
| PostgreSQL | enabled | news-postgresql, nvd, cve-list |
| MariaDB | enabled | nvd, cve-list |
| MySQL | enabled | nvd, cve-list |
| Redis | enabled | advisory-redis-redis, nvd, cve-list |
| NGINX | enabled | advisory-nginx-nginx, nvd, cve-list |
| Apache HTTP Server | enabled | nvd, cve-list |
| ClickHouse | enabled | advisory-clickhouse-clickhouse, nvd, cve-list |
| Git | enabled | advisory-git-git, nvd, cve-list |
| Git LFS | enabled | advisory-git-lfs-git-lfs, nvd, cve-list |
| OpenSSL | enabled | advisory-openssl-openssl, nvd, cve-list |
| OpenSSH | enabled | nvd, cve-list |
| Curl | enabled | advisory-curl-curl, nvd, cve-list |
| FFmpeg | enabled | news-ffmpeg, nvd, cve-list |
| Electron | enabled | news-electron, advisory-electron-electron, nvd, cve-list |
| npm Registry | enabled | osv-npm, github-advisories |
| PyPI | enabled | osv-pypi, github-advisories |
| Caramba Switcher | no-supported-public-channel | No confirmed security/advisory feed supplied; no guessed vendor destination added. |

## Sources that need separate work

Sigma, YARA, Elastic/Wazuh rules, MITRE CTI/ATT&CK, Velociraptor and OpenSSF Package Analysis are not RSS feeds or affected-version databases. Their names are retained in the registry, but foreign code/rules are not executed. Integration needs an appropriate bounded local matcher and rule validation.

URLhaus, MalwareBazaar, ThreatFox and OTX need authenticated IOC feeds and applicable redistribution terms. VulnCheck research is public and enabled; its intelligence API remains gated. No accounts, subscriptions or tokens were created.

Primary references: [GitHub advisory API](https://docs.github.com/en/rest/security-advisories/global-advisories), [EPSS bulk guidance](https://www.first.org/epss/data), [OpenSSF reports](https://github.com/ossf/malicious-packages), [EUVD](https://euvd.enisa.europa.eu/apidoc), [URLhaus authentication](https://urlhaus.abuse.ch/api/), [ThreatFox API](https://threatfox.abuse.ch/api/), [MalwareBazaar API](https://bazaar.abuse.ch/api/), [VulnCheck API](https://docs.vulncheck.com/api/v3).
