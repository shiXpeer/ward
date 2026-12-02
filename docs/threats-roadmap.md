# Threats delivery plan

The primary flow is publication → local relevance → explicit diagnostic check → evidence and action.
Existing scans, Fix, update installation, server history and technical reports remain available.

## Delivery 1 — signed advisory feed and local relevance (implemented preview)

- Add an optional versioned, bounded threat catalog to the existing signed Beacon manifest.
- Populate the first feed from critical advisories and known-exploitation source facts.
  This is a selected advisory feed, not a complete news/breach-monitoring service.
- Expose it through an offline agent command that verifies the installed publication.
- Add a separate Threats page, all/relevant filters, device associations and technical evidence.
- Associate advisories using explicit IDs/aliases in local reports, never fuzzy product names.
  No match means relevance is unknown, not that the device is unaffected.
- Keep version match, applicability, exposure and compromise evidence independent.
- Preserve source identities and conflicting source evidence. Do not equate KEV with local compromise.
- Show unsupported diagnostics explicitly; do not offer a fake safety check.
- Acceptance: signature/expiry rejection, older publications, bounded output, fixture relevance,
  stale reports, unverified conditions, no inventory upload, retained existing navigation.

Delivery 1 is implemented in the local macOS preview and the Ward publisher on Spark.
It is not a public macOS release yet. Diagnostic execution and its automation are not
implemented in this delivery; the UI explicitly reports that limitation.

Manual acceptance:
1. Open Threats from the root sidebar; the selected sidebar row must remain visible.
2. Use Filter to switch All news / Related to my devices or choose a device.
3. Expand a card: source, report time, installed version and uncertainty must be visible.
4. Open the device report; existing Findings and Fix remain available.
5. Search for a nonexistent advisory: the empty view must not claim device safety.
6. Refresh: update the signed database through the existing verified pipeline, then reload news.

## Delivery 2 — manual, constrained diagnostics (implemented preview)

- Versioned recipes and typed observations delivered by Beacon; no shell/code in recipes.
- Implement the first end-to-end Linux service/configuration scenario with synthetic positive,
  negative, unavailable, stale and permission-denied fixtures.
- Engine owns allowed operations, paths, argument construction, time/output limits and cancellation.
- Read-only does not imply isolated: audit side effects and enforce filesystem/process boundaries.
- Keep unknown/error/not-supported distinct from condition absent.
- Record recipe ID/revision, publication revision, device/resource identity, times, evidence,
  confidence with reasons and actionable recommendations.
- Runtime verification is local on the Mac/server, not remote execution through relay.
- New recipes need no agent rebuild when existing operations suffice; new capabilities need an upgrade.

Delivery 2 implements the common engine and persisted manual checks, with a simpler
news UI. Check this Mac always rechecks installed versions; additional operating conditions
require an explicitly reviewed signed recipe. The first reviewed production rule checks a necessary binary word-size condition;
no article prose automatically becomes a rule. The Linux service/configuration
path is exercised with synthetic JSON configuration and signed recipe fixtures, not a
claim of full NGINX syntax/support. Remote server execution is not provided. See
[manual diagnostics](threat-diagnostics.md) for boundaries and verification.

## Delivery 3 — background checks, history and notifications

- User chooses manual/automatic, participating devices and notification policy.
- Default proposed policy pending user preference: basic checks without new privileges may be
  automatic only after opt-in; sensitive/elevated checks require separate authorization.
- Notification modes: confirmed problem; confirmed problem plus completed-negative checks;
  in-app only. Per-threat/device exclusions and batch digests prevent repeated alerts.
- Trigger on new relevant threat/recipe or changed observations; invalidate stale results.
- Agents pull signed rules and run independently of the Mac; relay transports encrypted results.
- Persist bounded history and deduplication state atomically. Show last success and failures.
- Interrupted/missing checks never become successful-negative outcomes.

## Delivery 4 — IOC and additional sources

- Add reviewed IOC recipes and corroboration rules; weak indicators are not proof of compromise.
- Separate applicability from compromise. A negative IOC search is not proof of no intrusion.
- Add selected security research/news/breach sources with provenance, publication/event times,
  corrections, withdrawal and duplicate-story grouping.
- Account/breach lookup needs separate explicit consent and data-flow design.
- LLM may draft summaries/recipes offline for review; it cannot authorize or execute commands.

## Presentation and compatibility

- Simple overview answers: current state, what happened, next action; technical evidence expands.
- Four display states: no known actionable problem; review recommended; action required;
  possible compromise indicators. Coverage, freshness and failed checks remain visible separately.
- Existing `affected` is a version-rule match, not confirmed exploitability.
- Existing reports remain supported; absent assessment fields mean not checked.
- Stable threat/device/resource identity; software version and recipe revisions are evidence,
  not reasons to lose history. Preserve original source-specific findings.
- Local inventory/logs remain local; feed downloads are identical across devices.
- No new privileges, automated remediation or SQL storage in this work.

Each delivery requires local fixtures, `make check`, macOS build/UI verification and a concise
user check procedure. Release/deploy only the implemented capabilities; unfinished switches
must not imply working background diagnostics.
