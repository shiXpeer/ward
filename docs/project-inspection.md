# Local project and skill inspection

Ward's **Projects & Skills** page is independent of threat news and vulnerability
inventory. Select a project or skill directory; the agent performs offline static
analysis. It does not invoke an AI model, shell, package manager, project tools,
network service or the inspected code. No files, hashes, snippets, embeddings,
paths or results are uploaded. Only the optional **Update rules** action uses the
existing signed Beacon database download.

## Operator setup

Publish `configs/project-inspection.json` using Beacon's
`-project-rules /path/to/project-inspection.json`. The Docker publisher includes
this option by default. `project_inspection_v1` is an additive, versioned field of
the authenticated manifest, separate from news and diagnostic recipes. Signature,
expiry and rollback protection are the existing database protection. Missing or
unsupported rules are errors, never an empty clean result. A new pattern, path,
exclusion or fingerprint can be published by editing this data and incrementing
its revision; no scanner build is needed for supported primitives.

Each rule has paths, either **all-of Go RE2 text patterns** or **MD5/SHA-256
fingerprints**, a title, reason, advice and HTTPS research references. Patterns
must match one file; they are not executable code. Configurations, instruction
files and ordinary program constructs are not automatically malware. A heuristic
match requests review; a published fingerprint match identifies a suspicious file
without establishing execution, compromise or credential exposure. MD5 is an IOC
comparison, not artifact authenticity. Rules must be reviewed before signing;
news text never becomes a rule automatically.

## Bounds and coverage

* Legacy single-pass engine: 5,000 files, 20,000 entries, 12 levels, 2 minutes.
  Ward uses the incremental engine: 1,000 entries / approximately 2 seconds per
  checkpoint, no total file-count/depth cutoff (relative paths up to 4,096 bytes).
* At most 256 MiB read; streaming fingerprints up to 64 MiB per file.
* Text pattern matching up to 512 KiB per UTF-8 file; no truncation passed as full coverage.
* At most 100 displayed findings. Limits, unreadable/changed files, binary text
  candidates and skipped symlinks are reported as coverage gaps.
* No symlink traversal, devices, FIFOs or sockets. Directory enumeration uses
  bounded chunks. Root-relative file opens are confined and final symlinks rejected.
* Configured exclusions are visible. Archives are fingerprinted but not unpacked;
  dependencies in excluded directories and external locations are outside coverage.
* No proof of runtime behaviour, historical compromise, URL reputation, complete
  semantic understanding or arbitrary encoding detection is claimed.

Policy revision 3 contains **40 rules: 33 heuristic rules and seven fingerprint
groups, with 42 unique full-file fingerprints (13 MD5 and 29 SHA-256)**. The
initial revision had seven rules and 13 MD5 fingerprints. The runtime contract
remains v1; compatible clients receive this expansion as signed data.

Coverage now includes:

| Area | Reviewed signals |
| --- | --- |
| Agent instructions | Concealed execution, secret transfer, protection disablement; additional instruction filenames and English/Russian/Ukrainian/Polish concealed-execution patterns |
| MCP and editor configuration | Tool-description steering, download hooks, folder-open execution combined with remote or encoded commands |
| Shell and PowerShell | Remote/encoded execution, hidden encoded PowerShell, permission bypass, insecure TLS plus execution, reverse-shell shapes |
| Python and Node install paths | Dynamic decode/execute expressions, Python remote response execution, .pth execution, setup.py custom hooks, inline install decoders |
| Credential handling | Sensitive file reads plus network primitives, environment serialization plus sending, Keychain extraction plus network code, credential archive uploads |
| CI workflows | Complete secrets-context export, privileged pull-request checkout, direct untrusted event interpolation into inline shell steps |
| Persistence/remote loaders | Profile writes plus downloads, cron plus remote execution, transaction-data decoding plus interpreter spawning |
| Published artifact fingerprints | Bitdefender agent-repository campaign, ChainDrop, compromised agent-framework/LiteLLM/durabletask artifacts, PolinRider loaders, npm campaign droppers/stealers |

Heuristics are literal RE2 shapes/co-occurrences, **not an AST/data-flow proof**,
semantic understanding or malware verdict. Ordinary API access, an import,
Base64 decoding, a hook or a cryptocurrency API request alone is insufficient for
the corresponding combined rules. The inline CI interpolation rule does not
claim to parse all YAML blocks or shell syntax. Script comments and testing
fixtures can still match. Dependencies in excluded directories and archived
contents remain outside text inspection. Do not equate rule counts with detection
rates against real malware.

Full provenance, selected artifacts and controlled coverage results are recorded
in [the revision 3 research note](research/project-rules-2026-12.md).

## Local command interface

```
shixpeer-ward-agent project-rules -state /path/to/state -trusted-key /path/to/feed.pub
shixpeer-ward-agent inspect-project -folder /path/to/project -state /path/to/state -trusted-key /path/to/feed.pub
shixpeer-ward-agent project-history -state /path/to/state
```

`-diagnostic-events` adds bounded progress/result JSON lines. The latest completed
result is atomically saved with mode 0600 under `project-inspections/latest.json`
in the chosen Beacon's local state. A cancellation or failure does not replace
that result. Folder paths are private local records. The UI shows the policy and
publication revisions and marks an earlier policy result for another check.

## News attribution and large diagnostic fingerprints

Configured editorial stories now carry `content_origin: ward_review`, validated
and signed with the catalog. Cards/articles identify them as Ward overviews based
on the source; language controls do not imply that a Ward overview is an original
publisher article. Automatically imported source stories keep source attribution.
The Bitdefender overview no longer mixes Ward capability claims into its body.

Existing per-threat MD5/SHA-256 observations share the bounded streaming hasher,
so the 256 KiB text limit no longer blocks campaign files of several MiB. Both
engines retain unknown/incomplete outcomes for oversized or unstable files.

## Validation

Fixture tests cover combined conditions, harmless non-matches, policy updates,
large fingerprints, read limits, cancellation, path escapes, symlinks/FIFOs and
finding caps. Exporter tests verify rules survive signing and reject tampering
or unsupported versions. No malware or production host is used in tests.

## Watched folders

The **Watched folders** list stores up to 16 explicitly selected directories and
local bookmarks, bound to the Beacon chosen when each folder was added. Watching
starts before its initial check. FSEvents observes nested file changes without
following symlinks. Events outside the selected root, excluded directories, Ward's private state are filtered out.
All checks still run through the same bounded offline agent and signed rules.

A three-second quiet period coalesces saves. A continuous event burst is scheduled
within 30 seconds; file-event checks for one folder start no more often than every
30 seconds, and all checks run serially behind existing Ward tasks. Events during
a check remain queued for another check. Queue delays can be longer while another
task is running. Pause and remove stop future checks and cancel an active check
for that folder; remove never deletes the selected directory or its contents.

Ward rechecks enabled roots on startup and wake, on a change to the installed
signed rule revision, after dropped/overflow events (there is no hourly full scan). Rule metadata is read from the local authenticated database
once a minute, not fetched from the server. Missing roots and unavailable/expired
rules stay visible as errors; they never become an empty successful result. Folder
bookmarks resolve without showing permission dialogs or mounting disconnected
volumes automatically. Unavailable folders are retried locally once a minute.

Each watched folder keeps its latest result and error in private bounded file
state (`project-watch/folders.json`, mode 0600). A failure does not erase the last
completed result. New finding identities can produce a system notification if
**New security findings** is enabled; repeated unchanged matches do not notify.
Notification clicks route to Projects & Skills. No event paths or results are
uploaded. The watch list resumes after Ward restarts. Closing its window preserves
watching; fully quitting Ward stops it. Use the existing **Launch Ward at login**
setting to resume after login.

The selected directory is level zero. Files under twelve nested directories are
included; a thirteenth directory is skipped and reported as a coverage gap.

### Incremental inspection

Both explicit folder checks and watched folders use private per-root checkpoints
under the source state `project-inspections/indexes/` (mode 0600). Initial traversal
resumes in batches; manual checks continue until the queue is empty, while watches
yield between batches. Only signed path-rule candidates are read. Cached per-file
results survive restarts and are merged, so checking one file does not erase other
findings. Deleted and renamed paths are reconciled. Native file events invalidate
the named candidate even when its size and timestamp were preserved. Ordinary
non-candidate file content is never read. Directory creation/rename/removal queues
that subtree; directory metadata-only events do not trigger a project-wide scan.

There is no periodic full scan after completion. Startup/wake, explicit Check now,
lost events and policy changes reconcile metadata; unchanged candidates reuse
results. Changed signed rule content invalidates observations. Checkpoints cap at
64 MiB / 100,000 candidate records; hitting a storage/coverage limit is explicit,
never a clean result. Existing per-file text/hash limits and exclusions still apply.
