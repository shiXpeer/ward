# Official Ward backend

Ward uses https://ward.shixpeer.com for update metadata and the signed scanner
feed. Installer archives still come directly from their vendors; Ward verifies
archive checksums where declared, Sparkle signatures, and macOS bundle identity,
team and code signature locally. Native macOS Software Update remains a system
service exception. Relay connections remain user-configured.

## Containers

`packaging/docker/compose.yaml` defines an isolated API, publisher and edge proxy.
The publisher refreshes the complete Beacon source set every six hours and signs
snapshots valid for 24 hours. File-backed Docker volumes retain state and signing
identity. The API cannot read the signing key or raw source state. Do not delete
these volumes during upgrades. Back up the signing volume securely; key rotation
requires a deliberate client trust update.

Build a Linux binary matching the server architecture into `build/`:

```sh
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -o build/shixpeer-ward-beacon ./cmd/shixpeer-ward-beacon
```

The deployment directory contains `compose.yaml`, `edge.conf`, and a `build/`
context containing `Dockerfile.backend` renamed `Dockerfile`, executable
`init.sh`, the binary, and `configs/{beacon.default,update-metadata-sources}.json`.
Run `docker compose build ward-init && docker compose up -d`. Initial publication
needs a full upstream sync. The external frontend network is `compose_default`;
use `spark-nginx.conf` in the existing frontend, then validate and reload Nginx.
The Cloudflare public hostname routes to that frontend at `http://nginx:80`.
No host port is opened by the Ward containers.

For an API-only upgrade after building the image:

```sh
docker compose up -d --no-deps --no-build --pull never ward-api
```

## Metadata policy

`configs/update-metadata-sources.json` lists allowed provider origins/path scopes.
New sources require an operator configuration update, not scanner recompilation.
The API rejects unknown destinations, non-public DNS addresses, unapproved
redirects, credentials, oversized responses and arbitrary methods. It has bounded
memory, concurrency and timeouts, and does not log requested URLs. Backend failure
never silently switches the client to direct metadata requests.

Homebrew metadata uses a bounded on-disk mirror retaining original JWS bytes.
The scoped curl wrapper also redirects Homebrew's default API fallback. Bottle
and source archive downloads remain direct and Homebrew checks their hashes.
No global proxy or Homebrew configuration is modified.

## Verification

Check `/healthz`, then `/v1/manifest.json` and its signature using the bundled
`apps/macos/OfficialFeed.pub`. Health alone does not establish database readiness.
Inspect `docker compose logs ward-publisher` for a successful signed export and
`docker compose ps` for running containers. In Ward, Database should select Ward;
refresh the database, scan, then check application versions. Unknown channels
must report a failed/unsupported check rather than a clean result.

`make check` and the macOS fixture test scripts exercise errors, allowlists,
checksums and protocol behavior without contacting production.

## Server-side version subscriptions and optional failure counts

`POST /v1/app-version` takes a public bundle ID, architecture and declared channel
(Sparkle, Electron, App Store, JetBrains, Docker, VS Code-style, product XML,
plain version or bounded PKG metadata). No installed version is needed. All
vendor fetching and version parsing happen on the server; Ward compares the
normalized result locally. `installable` is only a UI capability hint: installation
still independently verifies the vendor artifact locally.

Active channel queries are cached in memory (512 entries max); a background
worker refreshes them every 15 minutes and drops inactive channels after 24h.
There are no client subscription IDs. Ward polls with ETags every minute in the
foreground or five minutes in the background, without invoking native macOS
Software Update on each poll. The subscription can be disabled in Settings.
This is polling, not APNs or a persistent push connection.

Operator `version_rules` in `configs/update-metadata-sources.json` can override
normal channels or add previously unsupported apps. Each rule has `bundle_id`,
optional `architecture`, an allowlisted HTTPS `url`, and either `json_path` (array
of keys/indices) or a RE2 `pattern` with exactly one capture. A plain version
response needs neither. Example using a fixture-only provider:

```json
{"bundle_id":"com.example.product","url":"https://feed.example/releases.json","json_path":["stable","version"]}
```

Add its provider to `sources`, rebuild/restart the API, and existing new-protocol
clients pick up the result without updating Ward. Rules never add executable
commands or bypass archive verification. Supporting a completely new transport
may still require a server adapter; local discovery of an entirely new kind of
app configuration may require a client update.

`POST /v1/update-failures` is opt-in from the client and accepts exactly
`bundle_id` and `reason` (`unsupported_channel` or `check_failed`). No public read
endpoint exists. Inspect counters over SSH:

```sh
docker compose exec -T ward-api cat /metadata-cache/diagnostics/failures.json
```

At most 2,048 daily counters are retained, capped at one million events each;
files have mode 0600. Startup/hourly pruning removes old days even when no new
reports arrive. Input bodies, unknown fields and categories are rejected, and
the edge rate limit applies. These are untrusted event counts, not unique users
or authenticated evidence. Never automatically publish a rule based on a report.
Ward 0.5.0 uses the earlier metadata proxy protocol; one client upgrade is needed
for server-side parsing, subscriptions and opt-in diagnostics.

## Security news collection

`configs/security-news.json` configures 163 channels: RSS/Atom/RDF, public GitHub
advisory lists and EUVD enrichment windows. See the complete supplied-list audit
in `docs/research/threat-intelligence-source-audit.md`. EUVD and the CIRCL recent vulnerability index only add
references to exact-CVE stories; they are not standalone raw CVE cards. Empty or failed
publishers produce source-specific warnings; they do not imply a healthy empty feed.

The former eight-feed configuration limit is replaced by a 256-source safety
ceiling and the existing 256 KiB config bound. Collection uses eight workers,
15 seconds per feed and a three-minute overall budget, with 2 MiB by default
per response (explicit large-feed overrides up to 16 MiB) and 20 recent eligible
articles per feed. Sources are merged in config
order rather than completion order, so timing cannot change the preferred story.
RSS, nested Atom XHTML content/category terms and RDF/DC dates are supported.
A dated title-only feed uses neutral missing-summary text; undated entries are
skipped rather than assigned an invented publication date. Mixed blogs can use
`require_terms`; only explicit `upgrade_http_links` configuration permits converting
a legacy item link to HTTPS, still within the configured host allowlist and with
normal TLS validation. No HTTP request or fallback is made. Entries are
sorted before the per-feed cap so old-first feeds do not hide their latest posts.

Deduplication removes tracking/AMP URL variations, normalizes exact headlines,
and groups the exact CVE set for vulnerability stories within 14 days. Different
attacks involving the same CVE remain separate. Shared advisory indexes are not
article identities. Reviewed stories take precedence and keep their stable IDs,
commands and selectors; up to three distinct original links are retained. Feed
text never becomes executable policy or a verified exploitation claim.

The signed publication keeps up to 100 stories within the unchanged v1 256 KiB
catalog budget. Selection reserves reviewed checks and gives other publishers
space before filling remaining slots by recency. Logs show configured feeds,
collected records, merged duplicates, selected stories and per-source warnings.
The existing image-host allowlist and signed-image cache remain independent.

`ward-news` is a separate, network-isolated Docker service refreshing news every
30 minutes (`news-run`). It has access to public artifacts and the signing key,
not the raw scanner source state, and exposes no listener or host port. Its
`refresh-news` operation verifies the current signed manifest, then takes the
same `.export.lock` as database publication and atomically replaces only news
and the monotonic revision. Database created/expiry times, source checked_at,
objects, generation and diagnostic/product policy remain unchanged. Expired,
missing or wrongly signed database publications cannot be revived by news.
A complete upstream outage or cancellation leaves the existing manifest intact.

This decouples timely news from potentially lengthy full CVE normalization.
The regular database publisher still includes news when it publishes a new
snapshot; both writers serialize through the same artifact lock. The news
container does not imply database synchronization succeeded or extend validity.

## Expanded article text

Selected automatic news stories are enriched on the publisher, never by a reader.
Full publisher-supplied RSS/Atom content is preferred; otherwise a bounded HTTPS
request fetches the primary article from that feed's approved hosts. Generic
JSON-LD Article/NewsArticle/BlogPosting and semantic/CMS content containers are
parsed into inert paragraph, heading, list and code-text blocks. Scripts,
navigation, advertisements, related stories, forms, embeds and styles are removed.
No browser engine, logged-in session, paywall bypass or per-device scraping exists.
Reviewed editorial text is retained instead of replacing its meaning with a source page.

The shared `.news-content-cache/` under the public volume is private to publishers
and inaccessible through the API. A process lock prevents duplicate origin work
across the database and news workers. Canonical URL cache keys remove tracking
variations. Successful documents are reused while retained; failures are negatively
cached for six hours. The index is bounded to 1 MiB / 1,000 entries. Only documents
in the retained index or current publication survive pruning. This is a shared
server cache, not a forever-unbounded archive; eviction/corruption can require a
later refetch. RSS indexes still poll on the normal server schedule.

Article-page fetching uses six slots, 12 seconds per request, 2 MiB per HTML
response and a two-minute enrichment budget. The body document has at most 96
blocks, 48 KiB of text and 64 KiB of serialized JSON. Very long text is marked
as continuing at the source. When article HTML was fetched, its declared preview
is reused by image enrichment, avoiding a second page request for the cover.

The signed catalog's optional `article` descriptor contains name, SHA-256, byte
count and attribution URL. Plain-text documents are immutable
`/v1/news-article-<sha256>.json` assets; the manifest stays within the existing
v1 metadata bound. Older clients ignore this optional descriptor. The new reader
loads manifest, body and cover only from the selected Beacon backend. It verifies
the document name, size, hash, version and block types; redirects and any fallback
to the publisher are rejected. Publisher links are attribution and open only on
an explicit user click. No publisher HTML, CSS, fonts, scripts or RSS are loaded
in the Mac app. Unsupported/blocked sources show a brief explicit unavailable
message instead of a fabricated full article.

Feed payloads share the private `.news-feed-cache/` across both publishing workers:
15-minute RSS/EUVD cache, one-hour GitHub API cache and two-minute negative cache.
Locks prevent duplicate simultaneous GETs. Authentication errors, rate limits and
parsing errors remain source warnings; they are never empty success. Standard
response bounds are preserved on cache reads. Stale unconfigured payloads are
removed after 24 hours; small lock files remain to preserve process coordination.
This state is not exposed by the public API or shipped to clients.
