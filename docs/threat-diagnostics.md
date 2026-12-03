# Manual threat diagnostics v1

Ward's Check button checks This Mac with a fresh local inventory and one authenticated
installed database publication. The same agent command works on Linux:

```
shixpeer-ward-agent diagnose -source SOURCE -id ADVISORY_ID
shixpeer-ward-agent diagnostic-history
```

Normal saved agent configuration supplies the state directory and signing key. Neither
command fetches network data or changes software, services or system configuration.
An expired/unverifiable database fails the check. A pending failed-attempt record is saved
before collection; cancellation/crash cannot leave the new attempt labelled successful.

## Source identity and scope

The query is limited to the requested source/advisory and its explicitly signed aliases.
Cross-source association uses CVE identity, not coincidental vendor IDs or product strings.
Version matching and operating conditions remain separate. Known exploitation elsewhere
never establishes local compromise. A no-match result with incomplete coverage is inconclusive.

An optional `diagnostics` policy in signed manifest v3 carries recipes v1. Older clients
ignore it. Supply the reviewed operator file using Beacon's `-diagnostic-recipes FILE`
option for export/run. The checked-in `configs/threat-diagnostics.json` carries the first reviewed word-size
recipes; source-specific applicability is not inferred automatically from article prose.
Adding reviewed recipes to this file requires only publisher deployment, not agent rebuilding
when the existing operation set suffices. New operation types require compatible agents.

Supported primitives:

- `component_binary_bits`: bounded Mach-O/ELF metadata reads for each matched Homebrew
  keg. Relative paths stay inside that exact installed version using `os.OpenRoot`.
  Mixed-width fat binaries and mixed component widths remain unknown, preventing cross-component attribution. Missing/unsupported binaries,
  uninspected origins, omitted matches and malformed headers prevent an absence verdict.
  No binary is loaded or executed. This is not a general binary-integrity or compromise check.

- `host_architecture`: exact host architecture comparison. Does not determine every
  application/container architecture.
- `listener`: reports a matching local listener. Does not prove service ownership or
  Internet reachability; a missing listener is unknown without a completeness certificate.
- `json_boolean`: compare an explicitly named boolean in a regular JSON file below `/etc/`.
  Uses `os.OpenRoot`, refuses root escape, non-regular files, duplicate JSON keys, unsupported
  shapes, excessive nesting and more than 64 KiB. No raw file contents or actual setting
  values enter the saved evidence. Missing/unreadable files are unavailable, never false.

Recipe checks are an AND expression; any unknown/failed probe prevents a conclusive condition
result. Even a negative condition result is scoped to the performed observations, not a
clean bill of health. Multiple matching recipes remain review-only instead of guessing
which interpretation wins. Probe conclusions are only as specific as their reviewed rule;
all-positive conditions are not proof of exploitation or compromise.

## Limits and history

Policy: version 1, 128 KiB, 128 recipes, 16 advisory IDs and 8 typed checks per recipe.
No shell, arbitrary arguments, executable text, write operations, escalation or network
probe is accepted. Collection/analysis is limited to two minutes; the UI worker is killed
at 150 seconds or oversized output. It runs with the existing user's privileges, not in
an OS sandbox. Typed filesystem and execution restrictions are the security boundary.

History is local `STATE/diagnostics/history.json`, atomic mode 0600 under a private directory,
serialized by a file lock, at most 100 results / 2 MiB. It records source/advisory identity,
publication revision, times, recipe revision, scoped outcome and typed observations.
Results require a new check after publication changes, a newer report or 24 hours. Normal
server reports include saved diagnostic results for encrypted relay transport. Ward does
not send remote-execution requests: manual server diagnostics must run on that server
using an updated agent. Background automation is a later delivery.

## Verification

Fixture tests use temporary signed databases and configuration roots. They cover affected
versions, recipe positive/negative/unknown results, duplicate keys, escaped symlinks, size
limits, interrupted history, persistence permissions and unsafe recipe rejection.
In Ward: Threats → Check this Mac → Details. Restart Ward and verify the result remains;
run again for history. Cancelling leaves a failed/interrupted attempt, not success. Server
views display saved server results and Open server report rather than pretending to check
servers from the Mac.

## First reviewed production condition

CVE-2026-5121 is a 32-bit `size_t` overflow. The
[upstream fix/reproducer](https://github.com/libarchive/libarchive/pull/2934) explains
that the arithmetic does not wrap on 64-bit builds; the
[vendor advisory](https://access.redhat.com/security/cve/cve-2026-5121) also limits this
flaw to 32-bit systems. The signed recipes inspect the actual matched library files,
not the Mac's host architecture. Product paths and CVE identity live only in policy data;
the scanner implements format/manager primitives. Both the macOS and Linux Homebrew
library layouts are represented. Other installation origins remain unknown.

A negative result applies only to these inspected installed libraries. It does not
exclude private/bundled copies, other vulnerabilities, or prior compromise.

## News-first presentation

News is the primary content, not a checklist of security findings. The News page shows
source articles in editorial cards with an abstract cover, headline, excerpt, source and
source-update date. All news is the default; device relevance is a secondary highlight.
Findings are not appended as if they were news. Reading opens a separate article view.

A manual check appears only when the installed authenticated publication contains exactly
one matching recipe for that source/advisory and the local platform, and the publication
is still valid. Relevance alone does not create a check capability. Ordinary news has no
"not checked" status or diagnostic action. Saved results and evidence remain inside the
article's optional check section. The article reader fits the visible screen and scrolls.

## Editorial security news

Beacon accepts `-news /etc/ward/security-news.json`. This versioned publisher data
contains reviewed headlines, short plain-language briefs, context, advice, dates,
source references and optional manual commands. It replaces the automatic critical-CVE
selection for News only; scan rules and Findings do not change. The legacy catalog
scope token stays compatible with installed older agents. News fields are additive
and covered by the same signature, expiry, size and rollback checks.

The configured RSS/Atom adapters fetch on Beacon during publication (currently six
hours), never on a user's Mac. Trusted destinations and HTTPS redirects are explicit.
Responses are bounded to 2 MiB; only 20 recent entries per source and 100 total stories
are retained. The app receives titles/snippets and links, not full article mirrors.
Source publication dates are retained, so an old breach cannot appear new after a sync.
Unavailable feeds are logged and skipped; reviewed stories still publish. We do not
claim this is complete coverage or that every news item has a diagnosis.

RSS titles/snippets are source attribution. Reviewed briefs may improve those texts;
there is no automatic LLM authoring and no shell execution from feed contents. Exact
CVE IDs explicitly present in snippets may associate a story with report findings.
Reviewed subject selectors may associate exact bundle IDs/prefixes, package names or
OS/distribution IDs with local reports. No product names are hardcoded in the app.
Association is labelled as relevance, never proof of exposure or an affected account.

All news / For my devices / Ready to check are the three UI filters. Ready to check
requires exactly one matching, unexpired, supported recipe for this Mac. Manual
commands have a separate copy button in the story and do not qualify as an automated
check. Attack and breach stories without a local diagnostic remain readable news.

To add a story, update publisher JSON with provenance, clear impact/uncertainty and
advice, validate and republish. To automate a check, separately review a typed recipe.
Commands from research papers can guide that review; they are not executable policy.

## News reader, images and check activity

News opens as an article page inside Ward, preserving the sidebar and feed filters.
Whole cards expose a pointer and a reading action. The Check this Mac shortcut only
opens the reviewed plan; an explicit Start check is required to launch the agent.

Beacon reads publisher-declared Open Graph/Twitter preview images on explicitly
configured HTTPS hosts. It does not choose arbitrary inline/tracking images. Bounded
JPEG/PNG/GIF/WebP inputs are decoded after dimension checks, resized and re-encoded as
JPEG (at most 1200×800 / 512 KiB, metadata removed). Content-addressed media and source
credit/hash are carried by the signed news publication. The Mac fetches only from its
selected Beacon, rejects redirects, bounds response bytes and verifies the signed
SHA-256 before decoding. Missing images retain the themed fallback. Public retention
is bounded; the private media index is never served. This is article-preview use with
source attribution, not an unrestricted image search or a full-article mirror.

`diagnose -diagnostic-events` adds bounded JSON-lines step/result events; the default
single-result CLI remains compatible. Inventory and version stages and each typed
condition report real starts/completions. The UI shows pending steps before launch,
live activity during work and retained evidence afterwards. Green is completed work
or a risk condition absent; orange is a present risk factor, uncertainty or review;
red denotes matching issue conditions or an explicitly failed step. Missing and
skipped checks never become green success, and source/recipe/software freshness still
invalidates historical results. Interrupted streams without a final result are errors.

News can carry multiple named `products` with a typed role (application, OS, package,
service, platform) and optional presence selectors. Publisher-configured product
aliases tag news titles/briefs at word boundaries; these are editorial associations,
not vulnerability matching or diagnostic policy. The client presents About chips on
cards and articles and resolves exact app bundle IDs/families, packages, host systems
and container systems against device reports. Local app icons come from Launch
Services; absent/remote icons use type-specific symbols. No vendor icon service or
inventory upload is used. Missing mappings produce no badges, rather than a guessed
product. New mappings require data publication, not a client rebuild.

Manual checks keep all status inside the existing check panel. The same primary
button becomes the spinning cancel action; observation icons transition as real events
arrive. The outer activity footer is suppressed for threat checks. Row, button and
result slots preserve their geometry, and reduced-motion preferences disable looping
animation. No animation invents completed observations or a safety verdict.

The article now merges product identity and report presence into compact wrapping
chips (for example, libarchive · This Mac). Unknown badges and their headings are
omitted on both cards and articles. News sidebar selection explicitly resets the
reader, search and filter even when News is already selected. The article back
button uses the shared glass button style.

The command panel replaces the details disclosure. It displays the exact agent
executable/argument vector used by Start check, shell-quoted for manual copying,
and any reviewed manual check commands, each with a separate copy button. The
agent performs inventory, matching and typed file observations internally; the UI
does not fabricate one shell command per internal operation. Evidence remains in
persisted diagnostic results. Compact rows reserve one subtitle line while checking.

News presentation now hides search and places category/icon metadata beneath the
cover. Cards share one cover and total height; natural headline/excerpt heights
keep their text together and actions aligned at the bottom. Feed/article routes
use reduced-motion-aware transitions. A completed diagnostic receipt adds a green
gradient card outline and replaces the check-available label with its completion
label. Its tooltip includes the timestamp and actual result; the article retains
the full verdict. Failed attempts do not receive a completion outline.
Completed cards omit the check shortcut. Product names appear only as badges
when they are repeated in the publisher byline.
Earlier receipts are labelled separately from current checks. The check panel’s
terminal icon opens a bounded command/explanation sheet with per-command copy;
command details are no longer permanently appended below the panel.

Missing or unavailable news images use a neutral newspaper illustration. Historical
completion labels remain green with the same visible gradient outline, while their
wording still distinguishes earlier results. Check commands uses a labelled button;
articles without an automatic check keep a readable 768-point text column.
The article metadata reuses the card’s deduplicated publisher and sits before the
introductory description. The labelled commands action sits directly below Start
check / Check again. News cards reinforce the hand cursor continuously across their
entire hover region, including the cover and blank areas.

News articles show installed software versions using the same signed product
selectors as relevance matching. Local application rows compare the live bundle
version against the existing backend update results. Current results last one
hour; stale, unsupported and failed checks never become “Latest version”. The
article’s Check versions action reuses the normal backend check without leaving
the article. Remote devices and packages use report inventory only and explicitly
leave the latest version unknown; local Mac update results are never reused for
another device. Version currency is separate from vulnerability applicability.

A supported, fresh local application update in an article exposes Update directly
on its version row. This opens ReportView in update-only presentation mode and
reuses the exact applicationUpdateSheet, request policy, verified installer,
progress, quit/reopen handling and reconciliation used in Applications. It does
not navigate to the Applications section. Unsupported channels, stale results,
remote-device inventory and already-current versions do not offer installation.
The request is captured on opening so reconciliation cannot replace the progress
sheet mid-install; Close/Done dismiss back to the same news article.

News Refresh calls `threats -refresh-news`, not the database update command. The
agent fetches only the signed manifest and keeps a separate metadata replay cache
under `database/news/`; installed `database/current.json` and objects are untouched.
Both the installed revision and prior news revision constrain accepted metadata,
and later database updates cannot roll back behind authenticated news. News errors
never silently trigger an object download. Available automatic diagnostics still
come from the installed verified database, so a newer remote recipe is not offered
before its rules are installed. Loading remains in the news button, not the global
database progress screen. Plain `threats` retains its offline behavior.

Expanded news text is independent of diagnostic recipes: article blocks, including
source code examples, are display-only and never enter the check execution path.
The reader downloads an inert article document by its signed content hash from
Beacon; `source_url` is attribution, not an automatic network destination. See
`api/news-article-v1.schema.json` and the backend article-cache documentation.

News translations are display-only and signed with a separate key pinned by the
verified catalog. Relevance, recipe selection, matching evidence, command copy
and execution always use original identities/fields. A translated explanation is
not a translated or newly generated diagnostic rule.

## Threat-first presentation

The Mac sidebar's Threats section opens For my devices. It groups known
vulnerability stories by the same complete, explicit CVE identity set, retaining
original source articles and references. Multi-CVE bulletins and distinct
attack/breach incidents stay separate. For my devices uses current local/server
reports; Can check lists platform-compatible verified diagnostics; News is a
secondary stream for other publications. No device inventory leaves the Mac.

Software/OS association alone is Review recommended, not confirmation. A current
conditions_observed result is Action needed. A current complete negative check is
Not found in this check; coverage gaps, stale results and failed checks never
become green clearance. A check on this Mac cannot clear a matching server.
Compromise findings are not invented: the current engine does not assess them.
The sidebar count is unique related cases still requiring attention, not articles
or feed unread counts. Opening a check card only opens its preview; execution
still requires the existing explicit check button.

Inferred vendor-family prefix tags remain context badges, not proof that the
specific product is installed. Device association and inline version/update
suggestions use scoped selectors; explicit reviewed article subjects may still
use a family prefix. Exact CVE/source evidence remains eligible independently.

## Version, configuration and IOC observations v2

The optional signed `diagnostics_v2` manifest field is separate from v1, so older
agents continue using their original bounded operation set. Publisher policy v2 is
split into legacy and extended fields on export. The client exposes the combined
reviewed plan only when its matching database publication is installed.

The v2 engine implements typed `installed_version`, `extension_version`,
`user_file_contains`, `user_file_sha256`, `workspace_file_contains` and
`workspace_file_md5`. The MD5 operation is a published-malware-IOC comparison, never
an integrity or signature check. Version ranges explicitly name introduced/fixed
releases, with bounded numeric alpha/beta/rc ordering; unknown vendor formats remain
unknown. Homebrew versions require proven core-receipt provenance.

Observations have independent `version`, `configuration` and `indicator` purposes.
They are not interpreted as one AND expression. In particular, a fixed software
version cannot suppress IOC collection. Configuration markers are review signals,
not confirmed malicious settings. Missing indicators never prove absence of compromise.
A user-selected project is passed with `-diagnostic-workspace /path/to/project`;
without this explicit local capability project checks remain unknown.

See [the coverage audit](research/threat-coverage-2026-12.md) for verified ranges,
source references and the checks that are deliberately still unsupported.

## Component metadata and isolated version probes v3

New operation types live in the additive signed `diagnostics_v3` field. Export splits
legacy v1/v2 recipes from v3; an older client never receives an unknown operation in
its supported policy. Product names, paths, build fixes, selectors, certificate names,
SPKI hashes, version patterns and credential rules remain publisher data.

- `java_runtime_build` reads a JDK release file and compares the vendor build within
  the explicitly reviewed Java/build stream. A different/unlisted stream stays unknown.
- `jks_subjects` parses public trusted-certificate entries of bounded JKS/PKCS12 stores. PKCS12 KDF work is checked before decoding and private-key bags are rejected.
  It never decodes private keys/passwords or claims that a bundled store overrides
  every custom runtime setting. Unsupported store formats are unknown.
- `chromium_crlset` inspects bounded headers of full Chromium revocation components.
  It selects the greatest sequence per observed installed profile, requires an
  unexpired component, and compares the reviewed TLS SPKI block set. Old unused IDE
  profiles do not override the installed application's profile. Missing/expired,
  delta or malformed metadata is not proof of protection. This observes local
  metadata, not browser execution or cryptographic runtime attestation.
- `metadata_version` reads JSON/plist/properties metadata without starting a component.
  For daemon metadata this is an observed/reported version, not independent process
  identity attestation. Duplicate JSON/property keys and unsupported formats fail closed.
- `runtime_overrides` identifies reviewed JVM/trust-store overrides. Finding one
  makes the default-store assessment incomplete; it does not guess the effective store.
- `isolated_cli_version` first accepts comparable Go main-module build metadata when
  configured. Otherwise macOS uses the OS sandbox; Linux requires `/usr/bin/bwrap`
  with user/PID/network/IPC namespaces, read-only host mounts and a seccomp filter.
  Socket/IPC routes, host writes and output-descriptor replacement are denied. A failed
  or unavailable isolator never falls back to ordinary execution. Only `--version`
  or `version` is accepted, without a shell or inherited config/environment. Three
  seconds and 256 KiB output per probe; product-info and public trust metadata have a separate 2 MiB limit; output is parsed and never retained verbatim.
  A distributor-qualified banner can expose the version while applicability remains
  unknown. Signed exact Homebrew/CVE backport corrections are respected.
- `credential_approvals` reads recorded domain approvals (context, not risk); it
  never reads Keychain/Secret Service credentials. `credential_destinations` compares
  the explicitly selected v2/v3 kit's injection domains with those approvals, per
  service and API-key/OAuth mechanism. Wildcards obey DNS label boundaries. YAML
  aliases, custom tags, duplicate keys and unsupported templates remain unknown.
  A mismatch is configuration evidence, not proof the kit ran or that a key leaked.

Locations are rooted local capabilities (`home`, `system`, selected `workspace`,
installed application IDs/prefixes and their product-info profile metadata). Glob
expansion is depth/count bounded and confined by os.OpenRoot. Application bundle
paths remain local inventory/report data; they are not sent to news/version sources.

The eMudhra policy uses vendor runtime build releases and six distinct compromised
TLS SPKIs from the primary incident's machine-readable list; code-signing keys are
not incorrectly required in a TLS CRLSet. JBR, default trust, JCEF, daemon and runtime
overrides are separate evidence. The Sandboxes check asks for the kit directory and
reads its `spec.yaml` plus the default local `credentials.yaml`. Other stores/config
roots and historical kit runs are not inferred. No credentials or tests against an
external exploit endpoint are performed.

On Linux, installing bubblewrap is an explicit administrator action when needed;
Ward does not install it or obtain privileges automatically. Distribution-installed
packages continue to use their existing vendor advisory/backport rules. Other
uninspected CLI locations or unsupported runtime formats remain scoped coverage gaps.

### Optional folder observations in Ward

The primary **Start check / Check again** action never opens a folder picker. It
runs observations available in the current account and saves a scoped result.
Checks requiring `workspace` are recorded as unknown/not checked when no folder
was selected; they never become a negative finding or establish safety.

A separate **Check agent kit…** (credential destinations) or **Check project
folder…** action explains the scope before opening a directory-only picker.
For a kit, select the folder containing `spec.yaml`. Ward repeats the local
observations with that explicit scope; it never runs kit/project code or reads
credential values. Canceling the picker does not start the agent.
