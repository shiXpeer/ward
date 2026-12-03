# Threat coverage audit — 3 December 2026

This audit separates **source ingestion**, **installed-product identity**, **affected
version**, **operating conditions**, and **compromise indicators**. A story, a CVE
record, an outdated release, and a compromised device are different facts.

## Findings in the existing design

All eight numbered CVEs from the requested list were present in the authenticated
local publication checked during this audit (CVE List and NVD; some also GitHub,
Apple and distribution sources). The source download was not the general failure.
The prior diagnostic policy contained only two libarchive word-size recipes.

Existing application inventory reads release/bundle identifiers, not editor extensions,
all bundled runtimes, every CLI binary, trust stores or arbitrary project trees.
Homebrew matching needs a signed product mapping and proven receipt provenance;
Apple Git must not inherit Homebrew's version/backport assumptions. A package not
observed is not a verified absence. Reading an advisory does not automatically create
a safe executable diagnostic. Automatic news classification is deliberately separate
from applicability rules, and ordinary CVE records cannot establish local compromise.

## Case-by-case coverage

| Case / verified primary evidence | Why the previous path was insufficient | Implemented check / remaining boundary |
| --- | --- | --- |
| [Cursor extension incident](https://cursor.com/blog/claude-code-extension-security-notice) | Cursor app version is not the extension version; this incident has no CVE requirement. No extension inventory or IOC observer existed. | Reviewed extension metadata ranges 2.1.312–2.1.313 in default Cursor/VS Code directories; exact published SSH-key material and endpoint markers in named persistence files. Key comment alone is configuration review. Removed extensions, alternate profiles/accounts, historical downloads and runtime activity remain outside scope. A matching version does not prove malicious marketplace origin. |
| [iTerm2 Kitty response injection](https://ii4gsp.github.io/iterm2-rce/) / [vendor notes](https://iterm2.com/downloads.html) | A research disclosure without a CVE is not necessarily a database rule. | Version check 3.6.1 through 3.7.8, fixed 3.7.9. No exploit, terminal output injection or inference that a missing setting disables the protocol. No published local IOC claim. |
| [iTerm2 CVE-2026-123014 CNA record](https://github.com/CVEProject/cvelistV5/blob/main/cves/2026/123xxx/CVE-2026-123014.json) | Existing numeric-only comparison cannot order the beta fixed release reliably. | Fixed boundary is **3.7.7beta2**, not simply 3.7.7. Reviewed release comparator handles alpha/beta/rc; unsupported suffixes stay unknown. No x-man-page URL is invoked. Handler reachability/default-handler state is not established by this version check. |
| [Opera CVE-2026-125350](https://blogs.opera.com/security/2026/11/update-your-browser-security-fix-for-chrome-zero-day-cve-2026-125350/) | Chrome's CVE identity/version cannot be compared directly to Opera's version. | Vendor-specific policy data checks Opera One against 140.0.6074.18. GX 139.0.6053.63, Air 139.0.6053.62 and Neon 139.0.6053.6 are documented guidance; their exact bundle identities need verified mappings before automatic evaluation. No local exploitation claim. |
| [Xcode CVE-2026-112603](https://support.apple.com/en-us/149589) | Source records and installed application matching are separate from an Instruments applicability probe. | Read-only release check against 27.2. No privilege-escalation test or execution of Instruments. Private/multiple installation coverage is bounded by the application collector. |
| [Toolbox CVE-2026-123855 CNA record](https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2026/123xxx/CVE-2026-123855.json) | The generic product page does not establish a macOS issue. | CNA explicitly limits the issue to **Windows**, fixed 3.6.1. Informational card, no fabricated macOS diagnostic. Ward's current host engine supports macOS/Linux, not Windows. |
| [JetBrains eMudhra advisory](https://blog.jetbrains.com/security/2026/10/compromised-emudhra-certificates-ides/) / [verification guidance](https://support.jetbrains.com/hc/en-us/articles/40457160195602-Compromised-eMudhra-certificates-update-and-verify-JetBrains-IDEs) | Java version alone misses patched builds; OS trust is not JBR/JCEF/jetbrainsd trust. | Dedicated guidance with branch distinctions. **Not represented as a complete automatic check**: bundled runtime builds, effective/custom trust stores, JCEF certificate updates and jetbrainsd require separate observers. 2025.2.6.* runtime fixes do not establish the browser fix. Installing a listed IDE release alone is insufficient to certify every trust path. |
| [Codex EMBRACE research](https://forever.security/blog/embrace-hacking-5-ai-assistants-embedded-browsers) | No defensible fixed Codex version or confirmed incident-specific local IOC was established by the primary publication. | Informational card, publication-time caveat and mitigation. No invented vulnerable range, current-fix claim, browser exploit or green result. OpenAI Codex repository advisories are not automatically identical to the desktop browser surface. |
| [Git CVE-2026-111760 upstream advisory](https://github.com/git/git/security/advisories/GHSA-vp2w-7xxj-jvxr) | One global fixed version would misclassify maintained branches; Git is not necessarily a Homebrew formula. | Reviewed branch ranges through 2.50.2 / 2.51.3 / 2.52.1 / 2.53.1 / 2.54.1 / 2.55.1 / 2.56.1, proven Homebrew core metadata only. Distribution scans keep their existing vendor rules. Apple/bundled Git is unknown here. No Git command runs in the selected project: even git status can trigger attacker-controlled fsmonitor. |
| [Git LFS 3.8.1 release](https://github.com/git-lfs/git-lfs/releases/tag/v3.8.1) / [105802](https://github.com/advisories/GHSA-xrgv-7vx6-5vx6) / [105803](https://github.com/advisories/GHSA-x72p-hmqp-46hw) | Native Git LFS installs, Go-module advisories, product mappings and distribution backports are different coverage paths. | Upstream package range checks since 0.6.0 / 1.3.0, fixed 3.8.1; selected-project .gitmodules/.lfsconfig markers for review. These are conservative triage, **not a full Git config parser** and not proof of malicious URLs or executed transfer adapters. No hooks or Git commands are executed. |
| [Docker Sandboxes CVE-2026-136998](https://docs.docker.com/security/security-announcements/) / [fixed release](https://github.com/docker/sbx-releases/releases/tag/v0.55.0) | Docker Engine/Desktop presence does not identify a separately installed sbx binary or prove prior service approval/kit changes. | Proven package metadata ranges 0.43.0–<0.55.0. Missing metadata is unknown. Approved-binding history, kit provenance, destination changes and exposed keys remain unverified; no invented suspicious-domain list. |
| [MacPaw incident](https://macpaw.com/news/security-incident-update) | App installation cannot identify a leaked account. This is not a local app-version CVE. | Relevant informational notice for observed product identities. No local scan falsely certifies account non-exposure or device compromise. Check the vendor's direct notification/support. |
| [Bitdefender AI-agent repository campaign](https://www.bitdefender.com/en-us/blog/labs/how-ai-agents-become-new-targets-in-github-malware-campaign) | Normal app inventory never reads project instructions or payloads. File names alone are not IOC. | Explicitly selected project: instruction/setup and SessionStart markers are configuration review; scripts/setup.js is compared with the published payload MD5 set. MD5 here is a reported IOC, never package integrity/authentication. A match does not prove execution. Other paths, .cursor/rules trees, variants, encoded/new payloads and unselected projects remain outside this bounded check. |

## Universal implementation and safety

Product IDs, versions, branches, paths and indicators live in reviewed publisher data,
not per-application scanner branches. New supported-operation rules can be published
without rebuilding the agent. New operation types still require an agent update.

The additive signed `diagnostics_v2` field keeps the original `diagnostics` v1 usable
by older clients. Transporting v2 diagnostic histories in server reports requires a v2-capable relay/reader. v2 results retain separate `version_status`,
`configuration_status`, and `compromise` observations. `indicators_not_observed` is scoped to the
files inspected: it never means “not compromised”. Positive IOC evidence
survives a fixed/removed product version and is displayed separately from version risk.

Files are opened read-only beneath local capabilities using os.OpenRoot; absolute and
escaping paths, non-regular files, oversized inputs and final symlinks are rejected.
No shell, network probe, downloaded script, hook, project instruction or payload is
executed. Project files require an explicitly selected directory. Raw file contents,
SSH material and credentials are not copied into evidence. Limits: 256 KiB/file,
1024 extension directories, 8 observations/recipe and the existing two-minute deadline.
Uninspected/unreadable content remains unknown. Evidence/history stays local and can
be included in the existing encrypted server-report path; inventories are not sent
to the news backend.

## Notifications and automatic execution

Existing scan notifications are version-finding notifications, not a general incident
or breach detection promise. New positive manual version/IOC outcomes use the existing
finding-notification preference and route clicks to Threats. Results and scoped details
are saved in the normal diagnostic history. This change does **not** silently enable
background project/IOC scans: a full configurable diagnostic scheduler remains separate
work. No account-exposure check is inferred from an informational breach story.

## Check manually

1. Refresh the authenticated database publication, then open Threats → Can check.
2. Open an iTerm2, Opera or Xcode report and Start check. Current fixed versions should
   produce no affected version within the checked scope, without claiming no compromise.
3. Open the Cursor incident: compare extension metadata and published traces. Even
   without an affected extension, the IOC observations must run.
4. Open the AI-repository campaign and choose a disposable fixture project. A reference
   to scripts/setup.js or a SessionStart hook must be review-only, not “compromised”.
5. An unreadable/oversized file or missing selected scope must be unknown/incomplete.
6. Restart Ward and verify saved v2 results reload. If enabled, a *new positive* result
   should notify and open Threats; repeated unchanged outcomes should not spam alerts.

Automated tests use local fixtures only, including prerelease/branch boundaries,
duplicate JSON, root-escaping symlinks, FIFOs, size limits, metadata-only extension
inspection, independent IOC outcomes after a fixed version and capability rejection.

## Follow-up: component and CLI coverage

The v3 implementation adds full JBR build streams, public JKS root inspection,
newest/fresh per-installed-profile JCEF TLS revocation keys, daemon version metadata
and detection of custom runtime/trust-store options. These replace the previous
“no automatic check” gap with separate bounded observations; an unverified custom
store still cannot become a green default-store verdict.

Standalone CLI locations and version output grammars are signed data. Version probes
are isolated rather than running arbitrary installed software with normal user access.
Apple/distributor-qualified Git releases retain a known observed version and unknown
CVE applicability until vendor backport evidence is available. The tool inventory is
not falsely treated as absent just because Homebrew did not install it.

Sandboxes now compares a user-selected kit's credential destinations with recorded
approvals, in addition to its isolated/static version check. Approvals alone are
context. A mismatch does not demonstrate historical execution, secret existence or
compromise. Supported v2/v3 descriptors are parsed as inert, bounded YAML/JSON only.

CleanMyMac's main bundle has no standard SUFeedURL, so previous generic discovery
could not identify its custom update service. A reviewed backend version rule now
uses its official Sparkle feed. This is public metadata only; the Mac contacts Ward,
not the vendor feed. This informational fallback does not authorize installing an
archive without the existing local package/signature verification channel.

Primary references: [vendor component advisory](https://blog.jetbrains.com/security/2026/10/compromised-emudhra-certificates-ides/),
[vendor runtime verification](https://support.jetbrains.com/hc/en-us/articles/40457160195602-Compromised-eMudhra-certificates-update-and-verify-JetBrains-IDEs),
[compromised certificate/SPKI records](https://emudhra.we-have-a-problem.com/impacted-intermediates.json),
[Sandbox approvals](https://docs.docker.com/ai/sandboxes/configuration/credentials/),
[kit schemas](https://docs.docker.com/ai/sandboxes/customize/kits-v2/),
[official update feed](https://updates.cleanmymac.com/com.macpaw.cleanmymac5/updates.xml).
