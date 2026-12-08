# MISP Warning Lists

`MISPWarningListsProvider` imports the public recursive Git tree once per 24
hours. List downloads are pinned to that tree and verified against Git blob
identities, then SHA-256 indexed and distributed inside Ward's existing signed,
expiring database. Only Beacon contacts GitHub. No IOC, hostname, IP address,
file hash or inventory is uploaded for matching.

Configuration: `configs/beacon.misp-warninglists.json`; also enabled in default
and extended profiles. `max_bytes` bounds discovery (8 MiB); individual lists
are bounded to 64 MiB, collection to 512 MiB/512 documents, and list entries to
2 million. Unchanged blobs are locally verified and reused across revisions.
Obsolete cached blobs are pruned only after a complete import. A failed or
truncated discovery, invalid blob identity or bad list fails the source; it
cannot produce an empty successful update or extend an expired publication.
The repository license exceptions in `doc/licenses/*.txt` are retained in the
signed `s` index under `warninglists:v1:license:`.

Matching uses the existing disk index and bounded lookups, not an in-memory
copy of all lists. `string`, `hostname` and `cidr` support exact hashes/IPs,
IDNA DNS-label suffixes, IPv4/IPv6 and CIDR containment. A CIDR indicator matches
only covering warning-list networks, not merely overlapping ranges.
`matching_attributes` are honored exactly; absent attributes apply to any
supported input type. `known` (shared infrastructure) is preserved separately
from `false_positive`. Unsupported substring/regex lists and invalid entries
are represented explicitly in metadata; they are not silently used as broad
exceptions. No downloaded regex or command is executed.

Local CLI, using an already synchronized signed database:

```sh
shixpeer-ward-agent warning-context --attribute ip-dst --value 192.0.2.1
shixpeer-ward-agent warning-context --attribute domain --value example.com
shixpeer-ward-agent warning-context --attribute sha256 --value '<64 hex characters>'
```

Use the normal `--state` and `--trusted-key` options for a non-default Beacon.
`coverage: unavailable` differs from an available index with no matching context.
Neither outcome establishes safety. Errors remain errors; partial/truncated
results are never complete coverage.

File fingerprint diagnostics automatically attach `warning_context` evidence.
The IOC's original status, matches, compromise assessment and high-priority
finding remain intact even when the same hash is on a benign-file list. The UI
shows a short conflict explanation; full list identity, category, version,
source URL and matching entry remain in the saved technical result.
This does not implement continuous network capture or a new traffic monitor.
IP/domain matching is available for typed consumers and the explicit CLI.
Projects & Skills remains hidden as previously requested.

Official format and license:
https://github.com/MISP/misp-warninglists#format-of-a-warning-list and
https://github.com/MISP/misp-warninglists#license . Source data is generally CC0
1.0, with individual/upstream exceptions. Preserve the supplied notices.
Tests use synthetic data only; upstream connectivity checks are separate manual
operations, never part of `make check`.
