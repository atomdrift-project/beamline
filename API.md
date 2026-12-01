# Beamline API

Three routes. `/v1/lookup` reports what is already known; `/v1/analyze` finds
out; `/v1/flush` forgets.

`GET /` serves the API documentation.

```
GET  /v1/lookup?purl={purl}                   free, cacheable, never analyzes
GET  /v1/lookup?url={url}                     exact URL; same cache behavior
GET  /v1/lookup?sha256={64hex}
GET  /v1/lookup?purl=a&purl=b                 up to 50 per URL
POST /v1/analyze?purl={purl}                  answers from cache or spends an
POST /v1/analyze?url={url}                    exact URL; scan fetches and hashes it
POST /v1/analyze?sha256={64hex}&refresh=1     reconcile Hopper; analyze if stale
POST /v1/analyze                              analysis slot; streams. The
                                              artifact may be the raw body
POST /v1/flush?purl=|url=|sha256={64hex}      forget every cached answer for
                                              one artifact; token required

GET  /healthz    (also /_/health)             liveness; no token required
GET  /_/routes                                the router's own reasoning;
                                              token required
```

Only `/v1/analyze` costs anything, and only when the answer is not already
known.

Client authentication is optional. If `BEAMLINE_TOKEN` is set, API routes
require `Authorization: Bearer …`; if it is absent, lookups and analyses take no
token. The documentation and health routes are public either way.

Operational requests take a token either way: `/v1/flush`, `/_/routes`, and
any request carrying `X-Beamline-Pin`. Any token beamline recognizes will do —
a customer token from https://console.atomdrift.com/ or one in `BEAMLINE_TOKEN`.
Without one they are a `401`, refused before the quota counts them.

A client token authenticates you to us and travels no further; beamline holds
separate credentials for its backends.

## Quotas

Requests are counted per UTC day: per org for a customer token, and per
address otherwise (an IPv6 caller by its /64). Documentation and health routes
are not counted, and neither is a refused request.

| caller | requests per day |
| --- | --- |
| No token | 1,024 |
| Community | 2,048 |
| Supporter | 4,096 |
| Superfan | 8,192 |
| Zero-Day Basic | 20,000 |
| POC | 20,000 |
| Zero-Day Enhanced | 100,000 |
| Zero-Day Critical | 1,000,000 |

Past it, every request is a `429` with code `quota_exceeded` and a
`Retry-After` naming the seconds until UTC midnight. Get a token, or a larger
quota, at https://console.atomdrift.com/; past Zero-Day Critical, write to
support@isotope13.io.

## Keys

Both keys travel as query parameters. A PURL's grammar carries `?` and `#`, and
in a path segment everything after a raw `?` is parsed as the URL's query
string — a qualified PURL would silently become a different one.

The `pkg:` prefix is optional and the scheme and type are case-folded, so
`npm/left-pad@1.3.0` and `PKG:NPM/left-pad@1.3.0` are one key. The rest is left
as sent: npm grandfathered in mixed-case names.

An exact `url` is an absolute `http` or `https` URL. Encode it as a query
parameter; scan fetches that URL verbatim and returns the resulting SHA-256.
The URL, resolved PURL when known, and SHA-256 are cache aliases, so later
lookups can use whichever spelling they have.

Name the artifact one way per request: `purl`, `url`, or `sha256`. Each names
something different — a release, whatever a server sends today, exact bytes —
and an answer to one is not an answer to another, so a request naming more
than one kind is refused with `409 multiple_locators`. Holding both a digest
and a PURL, ask by the digest for those bytes, or by the PURL for the release.

## GET /v1/lookup

```
$ curl 'https://api.atomdrift.org/v1/lookup?purl=npm/left-pad@1.3.0'
{
  "status": "analyzed",
  "purl": "npm/left-pad@1.3.0",
  "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
  "severity": "benign",
  "fires_at": -1,
  "findings": [],
  "engine_version": "2.8.0",
  "analyzed_at": "2026-08-01T00:00:00Z"
}
```

`purl` comes back in its canonical spelling, which is the one you sent unless
you spelled it another way. The `pkg:` prefix is optional and the scheme and
type are case-insensitive, so `pypi/x@1`, `pkg:pypi/x@1` and `pkg:PyPI/x@1` are
one coordinate, one cache entry, and one answer — reply and request match on
the coordinate rather than on the characters. Namespace, name and version are
left alone: those belong to the package manager, and folding them would merge
packages that really are different. `sha256` is the identity; compare it when
two spellings must be proven to be one package.

Repeat `purl` to ask about several. One package answers with one object; a
repeated parameter answers with a list, in the order asked. The shape follows
the question, not the data, so a caller that always asks about one always gets
one.

A versioned PURL can name several payloads, such as a wheel and a source
distribution. The corpus selects the analyzed payload with the lowest level
greater than `-1`. If none fires, a clean (`-1`) result precedes a missing level.
Equal levels prefer the most recent analysis, then the SHA-256 for a stable
tie-break. The returned digest and findings belong to that selected payload.
A versionless lookup retains its newest-analysis behavior. Use `sha256` for
the verdict on specific bytes; an exact-artifact answer does not populate the
release's PURL cache.

Repeat `sha256` the same way to ask about several exact artifacts — a
directory of files, say. They answer with a list in the order asked.

A batch that misses the cache is split across the workers and asked in
parallel, so the list may be assembled from several of them. A share no worker
could answer comes back `unavailable` row by row; the rest are still answered.

Over 50 packages or digests is a `413`. There is no batch limit on `/v1/analyze` because it
takes one package.

`HEAD` takes the same parameters and returns the same status and headers with
no body. It is a full lookup: it reads the cache, may ask a worker, and counts
against your quota like a `GET`.

For an exact URL, use one `url` parameter. The response includes `url` exactly
as sent; it may also include a resolved `purl` and includes `sha256` when the
analysis fetched the artifact successfully.

## POST /v1/analyze

Name a package, or send the artifact itself. A caller holding bytes nobody
has published — a build output, a file off disk, something pulled from a
mirror — has nothing to locate them by, and publishing first in order to find
out what you have is the wrong way round.

To analyze an already-resolved artifact URL, use
`POST /v1/analyze?url=https%3A%2F%2F…`. Scan fetches that exact URL, computes the
SHA-256, and Beamline stores the result under the URL and digest (and under a
PURL when scan supplies one).

### Refreshing a stored sample

`POST /v1/analyze?sha256={64hex}&refresh=1` is the rescan path for a sample
already stored in Hopper. `refresh=1` skips Beamline's Cache API and KV reads,
so the request always reaches Scan. A current Scan-local verdict may answer
immediately; otherwise Scan asks Hopper's authoritative side and reuses its
verdict only when `traits_version` matches the traits version Scan currently
has loaded. If it does not match (or no verdict exists), Scan fetches the
immutable bytes from Hopper and processes them through the normal analysis
path. Cleave's content-addressed analysis cache remains enabled.

The terminal assessment is written back under the ordinary SHA cache key;
`refresh` is not part of that key. A newly processed assessment is also
published to Hopper through Scan's normal result path. Only the exact spelling
`refresh=1` opts in.

```
$ curl -sN -X POST --data-binary @suspect.tgz \
    -H 'Content-Type: application/octet-stream' \
    'https://api.atomdrift.org/v1/analyze'
```

The digest is the identity, so two callers uploading the same artifact share one
analysis exactly as two naming one PURL do. `?purl=` may accompany the bytes:
it is grafted onto the report as registry provenance and echoed in each
finding's `pkg`.

Uploads are capped at 16 MiB — the artifact is held in memory so a worker that
refuses can be offered the same bytes. Anything larger belongs in a registry,
which is what `?purl=` is for. An empty body is `empty_artifact`; one over the
cap is `artifact_too_large`.

The reply is newline-delimited JSON: progress while the run is going, then the
assessment. **Read lines until one carries `status`. That is the answer.**

```
$ curl -sN -X POST \
    'https://api.atomdrift.org/v1/analyze?purl=pypi/tensorflow@2.15.0'
{"state":"analyzing","elapsed_ms":1002,"total_elapsed_ms":1002,"phase":"fetch","phase_state":"started","phase_elapsed_ms":0,"request_id":"…","purl":"pypi/tens…"}
{"state":"analyzing","elapsed_ms":6004,"total_elapsed_ms":6004,"phase":"fetch","phase_state":"completed","phase_elapsed_ms":5002,"request_id":"…","purl":"pypi/tens…"}
{"state":"analyzing","elapsed_ms":6004,"total_elapsed_ms":6004,"phase":"unpack","phase_state":"started","phase_elapsed_ms":0,"request_id":"…","purl":"pypi/tens…"}
{"state":"analyzing","elapsed_ms":11006,"total_elapsed_ms":11006,"phase":"unpack","phase_state":"completed","phase_elapsed_ms":5002,"request_id":"…","purl":"pypi/tens…"}
{"status":"analyzed","purl":"pypi/tensorflow@2.15.0","fires_at":-1,…}
```

Progress frames carry `state`, `purl`, `elapsed_ms`, `total_elapsed_ms`, `phase`,
`phase_state`, `phase_elapsed_ms`, `phase_started_at`, and `request_id`. Phase
states are `started`, `running`, and `completed`. When scan does not report a
phase, Beamline uses `phase: "unknown"` rather than emitting a null phase.
For uploads without a PURL, progress identifies the artifact with `sha256`, not
`purl`. A PURL supplied alongside an upload remains provenance and is returned
as `purl`.
Beamline emits a completion frame when a phase changes and immediately before
the assessment. These fields are stream telemetry only; they are not stored in
the verdict cache.

A `{"state":"resumed","worker":"…"}` frame means the scan worker serving the run
was lost — taken down, upgraded, gone silent, or unable to reach a dependency —
and Beamline handed the run to another one without interrupting your stream.
It carries no `status`, so the
rule above still holds: keep reading until a line carries one. Expect the phase
sequence to restart after it, since the replacement worker reports its own
phases. Elapsed times do not go backwards across a resume; Beamline keeps the
request clock, not the worker.

For PURL analyses, `purl:registry` identifies registry metadata lookup,
`purl:payload` identifies fetching the initial package payload, and
`purl:registry-document` identifies the registry-document fallback. The later
`fetch+graft` phase is dependency retrieval and grafting, not initial payload
acquisition.

### Following discovered references

The requested artifact is always retrieved and analyzed. `follow` controls
which references discovered *inside* that artifact are also retrieved,
analyzed, and folded into its verdict:

| value | follows |
| --- | --- |
| `none` | Nothing beyond the requested artifact. |
| `dependencies` | Dependencies declared in manifests and lockfiles. |
| `references` | Packages and URLs named by install or download commands. |
| `ci-actions` | Third-party CI actions; also implies `dependencies`. |
| `all` | Every category above. |

Values may be comma-separated or repeated:

```
POST /v1/analyze?purl=…&follow=none
POST /v1/analyze?purl=…&follow=dependencies,references
POST /v1/analyze?purl=…&follow=dependencies&follow=references
```

#### Defaults

Omitting `follow` selects a default from how you named the artifact, on the
principle that we follow what your own resolution cannot show you:

| named by | default | why |
| --- | --- | --- |
| `purl`, `sha256` | `references` | You walked a dependency graph to produce this name, and you are asking about it package by package. What that walk cannot show you is an install or download command fetching something no manifest declares. |
| `url` | `none` | You hold the exact set of URLs already — a proxy resolved every one of them for you. |
| uploaded bytes | `all` | Bytes name nothing. There is no resolution behind them and no lockfile beside them, so whatever is inside them is discoverable nowhere else. |

A PURL sent alongside an upload names provenance, not the artifact in hand, so
an upload keeps the upload default.

An explicit `follow` selection replaces the configured categories after scan
validates it. Scan's depth, size, and fan-out limits still apply.

Verdicts are cached per policy. `follow=none` and `follow=all` are separate
entries for one artifact and neither is served for the other's question, so
asking a non-default policy twice still costs one analysis. `/v1/lookup` takes
`follow` too, and resolves the same defaults — a lookup and an analysis that
name a package the same way read and write the same entry.

Progress frames exist
because a silent connection is one an intermediary will eventually cut, and
because a six-minute analysis and a hung one are otherwise indistinguishable.
Ignore them if you like; they are never the answer.

An analysis that finishes before the first frame is due emits only the assessment,
so a fast call is a single JSON object.

**A stream that ends without a status was cut short, not answered.** Retry it.
Nothing is lost: the worker finishes regardless and files the verdict, so the
retry usually answers from the index in milliseconds. Reconnecting rejoins the
run already in progress rather than starting a second one.

Analyses run to 30 minutes on the heaviest packages. The connection is simply
held.

## POST /v1/flush

Drops every cached answer for one artifact. Name it with `?purl=`, `?url=`, or
`?sha256=` — exactly one, the same locators `/v1/lookup` takes. It needs a
bearer token even on a deployment whose other routes are open.

```
$ curl -X POST -H "Authorization: Bearer $TOKEN" \
    'https://api.atomdrift.org/v1/flush?purl=pypi/ddtrace@3.18.1'
{"status":"flushed",
 "caches":{"edge":{"dropped":4},
           "kv":{"dropped":4},
           "zone":{"purge":"ok","purged":42}},
 "locators":[{"locator":"purl=pkg:pypi/ddtrace@3.18.1","dropped":2},
             {"locator":"sha256=46b28db6…","dropped":1},
             {"locator":"url=https://files.pythonhosted.org/…","dropped":1}],
 "keys_examined":42,"keys_dropped":4}
```

Nothing is re-analyzed. The next `/v1/lookup` reports `unanalyzed` and the next
`/v1/analyze` spends a slot.

An artifact is not one cache entry. It has one per follow policy, one per
response shape (`full=1` is stored separately), and one per name that reaches
it. A flush clears all of them for the locator you named, then reads what it
found: a stored verdict names the artifact's other names — the digest it
resolved to, the URL it was fetched from, the PURL scan normalized it to — and
those are cleared too, and so on until nothing new turns up. Without that a
flush by PURL would leave the digest entry holding the answer just dropped, and
the next caller with a lockfile hash would read it.

`locators` lists every name reached and how many of its keys held something.
`keys_examined` counts the keys looked at, `keys_dropped` those that held an
answer in any layer. `caches` says the same per layer, in the order a lookup
reads them: `edge` is the Cache API in the data center that answered the
flush, `kv` is Workers KV, and `zone` is every other data center. The first two
count keys that held an answer and were dropped. The zone is reached by URL
without looking, so it counts keys purged. Flushing something never cached is
a `200` with `keys_dropped: 0`: a flush is a statement about the state
afterwards, so asking twice is not an error.

The walk is bounded at 16 names. Reaching that bound is not reported as an
error — it is not reachable by any artifact with a normal set of aliases.

A flush runs in one Cloudflare data center, and the edge cache does not
replicate: deleting an entry there leaves every other data center's copy in
place. So after clearing its own layers a flush asks the zone purge API to drop
every key it examined from all of them. `caches.zone.purge` reports how that
went. `ok` means every data center is clear. `unconfigured` means the deployment has no
purge credential and only the data center that answered was cleared, which is
what a local `node local.js` always says. A purge that fails is a `502` with
`purge_failed`: KV and the local cache are already clear, so retrying costs
one more purge and nothing else.

Workers KV caches reads for a minute per data center. A data center that read
the old verdict just before the flush may serve it for up to that minute, and
may refile it in its edge cache from that read. Flush twice, a minute apart,
when that window matters.

## Status and severity

The response reports facts about the artifact and about Beamline separately.
It does not make an install decision for the caller.

| `status` | means | `severity` |
| --- | --- | --- |
| `analyzed` | Beamline has an assessment. | Derived from `fires_at` at the requested budget. |
| `unanalyzed` | Nobody has analyzed this. | `unknown` |
| `unavailable` | **We could not answer.** | `unknown` |

`unanalyzed` and `unavailable` are deliberately distinct. You may reasonably
install unanalyzed packages while refusing to install anything during an
outage — or the reverse. A partial answer is never an HTTP error: if we can
assess four of five packages, that is a `200` carrying four assessments and one
`unavailable`.

An `unavailable` status carries `severity: "unknown"`, omits `fires_at`,
`engine_version`, and `analyzed_at`, and carries an empty `findings` array. It
is a statement about us, not about the artifact; there is nothing in it to read.

It also carries a `cause`, which says which outage it was — the one thing in the
row worth acting on:

| `cause` | means | what to do |
| --- | --- | --- |
| `saturated` | Every worker was busy. They answered promptly and correctly; they had no free slot. | Retry with backoff. A slot frees shortly. |
| `mixed` | Some workers were busy, others could not be reached. | Retry with backoff. |
| `unreachable` | No worker could be reached at all. | Treat as an outage. Retrying adds load to a fleet that is already down. |
| `no_workers` | Beamline has no scan workers configured. | Configuration, not weather. It will not fix itself. |

`cause` is distinct from `reason`, which explains a verdict about an artifact
and is absent here — an `unavailable` row carries no verdict to explain.

## The response object

Fields with no value are omitted to save bandwidth. Unknown severity is
`"unknown"`; empty collections are `[]`. Optional metadata and finding details
must therefore be read by presence, not by expecting a `null` placeholder.

| field | type | |
| --- | --- | --- |
| `status` | string | `analyzed`, `unanalyzed`, or `unavailable`. |
| `purl` | string | The package, spelled as you asked; omitted when absent. |
| `url` | string | The exact URL, spelled as you asked; omitted when absent. |
| `sha256` | string | The exact bytes analyzed; omitted when absent. |
| `severity` | string | `benign`, `suspicious`, `hostile`, `dual-use`, or `unknown`; computed from `fires_at` and the requested budget, except `dual-use`, which a review sets. |
| `fires_at` | int | Tightest budget at which this grades hostile; omitted when no level applies. |
| `reason` | string | One sentence from the analysis, when we have one; omitted otherwise. A review does not replace it. |
| `label` | string | A person's ruling on these exact bytes: `good` (cleared; `fires_at` is `-1`), `bad` (confirmed malicious; `fires_at` is `0`), or `dual-use` (legitimate, but capable of misuse; `fires_at` stays as measured). Omitted when no review settled them. |
| `cause` | string | Why we could not answer; present only on `unavailable`. |
| `findings` | array | At most three, worst first. Empty unless one fired. |
| `engine_version` | string | Scanner build that produced it; omitted when absent. |
| `traits_version` | string | Traits revision it was reached under; omitted when the answer names none, which means rules you cannot identify, not your own. |
| `traits_at` | string | RFC 3339; when that traits revision's rules were written, the same way on every feed: later than yours means newer rules. Omitted when not known. |
| `analyzed_at` | string | RFC 3339; omitted when absent. |
| `schema` | int | The version of this shape; see [schema and min_schema](#schema-and-min_schema). |

### fires_at, false_positive_budget, and severity

Same scale, different things. `fires_at` is **measured**: the tightest
budget, in false positives per 100 million benign files, at which this
artifact grades hostile. Lower is worse. `-1` fires at no budget at all;
An omitted `fires_at` means no level applies to the record.

`false_positive_budget` is **chosen**: how many false positives per 100 million
you will tolerate. Pass it to either route; the default is 25. We recommend
choosing a value from 1 to 250. Values through 3000 are accepted; larger values
are rejected.

```
?false_positive_budget=25     strict policy
?false_positive_budget=250    recommended upper end
```

Beamline derives `severity` from the measured level: `-1` is `benign`; a level
at or below the requested budget is `hostile`; a level above the budget but no
higher than 100 times it (never below 500, never above 25000) is `suspicious`;
and anything looser is `benign`. At the default budget of 25, `suspicious`
runs through 2500. The
caller can still use `fires_at` directly for additional policy decisions.

A review outranks the measurement, and arrives as `label` rather than as a
sentence to parse. `good` and `bad` set the level (`-1` and `0`), so
the severity follows. `dual-use` leaves the level as measured and is its own
severity at every budget: the artifact does what it looks like, a person judged
it legitimate, and whether that is acceptable is your policy to set.
`reason` and `findings` still say what the analysis found, so a ruling that
confirms the analysis can be told from one that overturns it.

### schema and min_schema

Every answer names `schema`, the version of its shape: `2` today, and `1` for
an answer that names none. From 2 on it rises only by adding a field or a
value, so code written against an earlier schema still reads a later one.

`min_schema` is the oldest shape you read. Pass it to either route and an
answer held from before that shape is not served: we ask again, and the newer
answer replaces the old one for everyone. Without it, whatever is held is
served. A value that is not a whole number is rejected.

| `schema` | |
| --- | --- |
| `1` | The original shape. |
| `2` | `fires_at` is the level; `label` and `findings` say why. A review is `label`, never a sentence in `reason`; outside evidence is an `intel/` finding. `own_fires_at` and `feed` are gone: `traits_at` dates rules the same way on every feed. |

### findings

| field | type | |
| --- | --- | --- |
| `id` | string | Stable trait id, e.g. `objectives/execution/shell/bash`. |
| `crit` | int | 3 notable, 4 suspicious, 5 hostile. |
| `file` | string | Path inside the artifact; omitted when unavailable. |
| `pkg` | string | The component it is about; omitted when unavailable. |
| `desc` | string | One line; omitted when unavailable. |
| `off` | int | Byte offset within `file`; omitted when unavailable. |
| `line` | int | 1-based source line; omitted when unavailable. Text matches only. |

`id` and `crit` are the only fields always present. The rest are **omitted**
when there is nothing to say — `file`, `desc`, `off` and `line` are all absent
when the verdict came from the corpus rather than from a local index, because
the corpus keeps the trait and its criticality and not the detail.

That follows the same sparse-field rule as the enclosing assessment object. A
finding has no fixed set: how much is known about one depends on where it came
from. Read optional fields with a presence check.

Only matches native to the file they are reported on appear. An archive repeats
its members' findings on itself; those copies are dropped in favour of the
member's own.

### Answers nobody measured

Some artifacts have never been analyzed, and outside threat intelligence knows
about them anyway. Rather than answer `unanalyzed` about a package several
independent feeds call malware, we answer with what those feeds say — marked as
what it is.

Such an answer omits `engine_version` and `analyzed_at` alongside
a real `status`. **`engine_version` is the field to branch on:** it is present
whenever an engine of ours produced the verdict and absent whenever nothing
did. A finding names the evidence:

```json
{
  "status": "analyzed",
  "purl": "npm/left-pad@1.3.0",
  "severity": "hostile",
  "fires_at": 10,
  "reason": "Cited as malicious by 2 independent threat intelligence feeds.",
  "findings": [{"id": "intel/feed/malicious", "crit": 5, "desc": "…"}]
}
```

Ids under `intel/` describe where a claim came from rather than what an
artifact does, which is why they are namespaced apart from the analyzer's own
taxonomy: `intel/feed/…` is a threat-feed citation, and `intel/reference/…`
a hostile dependency, URL or file the artifact points at or holds, named in
its `desc` ("Depends on pkg:npm/evil@1.0.0, which atomscan holds hostile.").
With `label`, findings say why `fires_at` is what it is, so a hostile answer
always names its reason. `fires_at` follows how much independent agreement there is: several
unrelated operators reach a tighter level than one, and a feed that publishes
adjudicated reports reaches a tighter one than a detector's prediction. Feeds
that share a corpus count once — two mirrors of one advisory database are one
opinion, not two.

The same evidence annotates artifacts we *have* analyzed. There, `fires_at` is
the tighter of the two: outside citations can only make an answer stricter,
never more permissive, and `engine_version` is present because an engine did
produce the verdict.

`POST /v1/analyze` never answers from a citation alone. An artifact nobody has
analyzed is exactly what that route exists to change, so it runs the analysis
and returns the measured answer.

## Errors

```json
{
  "error": {
    "code": "too_many_packages",
    "message": "51 packages exceeds the limit of 50 for a URL."
  }
}
```

`code` is stable and safe to branch on. `message` is for people and may be
reworded.

| code | status | |
| --- | --- | --- |
| `missing_package` | 400 | Neither `purl`, `url`, nor `sha256`. |
| `multiple_locators` | 409 | More than one kind of `purl`, `url`, and `sha256` was supplied. |
| `invalid_url` | 400 | Not an absolute `http` or `https` URL, or one carrying credentials. |
| `url_with_body` | 400 | An exact URL cannot be combined with uploaded bytes. |
| `invalid_follow_policy` | 400 | Unknown, empty, or contradictory `follow` selection. |
| `invalid_purl` | 400 | Not a package URL. |
| `invalid_sha256` | 400 | Not 64 hexadecimal characters. |
| `missing_sha256` | 400 | `refresh=1` was supplied without a SHA-256 locator. |
| `refresh_required` | 400 | A SHA-256 analyze request must include `refresh=1`. |
| `too_many_packages` | 413 | Over 50 in one URL. Use several requests. |
| `empty_artifact` | 400 | The uploaded body had no bytes. |
| `artifact_too_large` | 413 | Over the 16 MiB upload cap; use `purl`. |
| `invalid_body` | 400 | The body could not be read. |

Beamline's own refusals, such as an unknown route, answer an error object
without a package-level assessment.

| status | |
| --- | --- |
| 200 | An assessment, or a list of them. Includes `unanalyzed` and `unavailable`. |
| 400 | Your request. See `code`. |
| 401 | Bad or missing bearer token: on any route when `BEAMLINE_TOKEN` is configured, and on `/v1/flush`, `/_/routes`, or with `X-Beamline-Pin` always. |
| 404 | No such route. |
| 405 | Right route, wrong method. `Allow` names the one that works. |
| 413 | Too many packages. |
| 429 | `quota_exceeded`: your daily quota is spent. Wait out `Retry-After`. Otherwise at capacity: retry; it is jittered on our side. |

There is no `503` for a package we could not reach a worker for. That is a
`200` carrying `unavailable`.

## Headers

| header | |
| --- | --- |
| `X-Request-Id` | Send your own to correlate with our logs. |
| `Atomdrift-Origin` | Request. Who an analysis is on behalf of: a short name, `[a-z0-9-]`, at most 32 characters. Recorded with every artifact the analysis files in the corpus. Optional: without it, the product token of your `User-Agent` is used, and a browser is `website`. |
| `X-Beamline-Source` | `cache`, `kv`, `scan:index`, `scan:cached`, `scan:bloom`, `scan:replica`, `scan:primary`, `scan:analysis`, `none`. Operators only. |
| `X-Cache-Layer` | How deep the answer came from, `0`–`6`. Absent when nothing answered. Operators only. |
| `X-Beamline-Worker` | Which worker answered; a batch split across the fleet lists each, comma-separated. For operators. |
| `X-Beamline-Follow` | The `follow` policy that actually answered, when a wider stored policy served a narrower question. Absent on an exact match. |
| `Cache-Control` | See below. |
| `Content-Type` | `application/json`; `x-ndjson` from `/v1/analyze`. |

`scan:index` means the scan server answered from a verdict it already held and
`scan:cached` from an analysis it had already run — neither spent a slot.
`scan:bloom` means it answered from Bloom-derived knowledge, and
`scan:replica` / `scan:primary` mean it reached Hopper. `scan:analysis` means no
layer held the answer and a worker produced it. `cache` and `kv` identify
Beamline's own edge layers, and `none` means no backend produced an answer.

`scan:index` and `scan:analysis` were one value until they were separated. They
are the two ends of the same route — a held verdict and a fresh run — and while
they shared a name every miss was counted as a hit.

`X-Cache-Layer` numbers those on one scale, deepest last, so it can be averaged:

| layer | | source |
| --- | --- | --- |
| `0` | Workers Cache | `cache` |
| `1` | Workers KV | `kv` |
| `2` | the worker | `scan:index`, `scan:cached` |
| `3` | Bloom | `scan:bloom` |
| `4` | Hopper replica | `scan:replica` |
| `5` | Hopper primary | `scan:primary` |
| `6` | uncached work | `scan:analysis` |

Work is numbered rather than left off the scale, because an average is only a
cost proxy if the most expensive outcome is also the largest number. `none` is
not a depth and carries no header: it is a failure to reach any layer, and
counting it as one would pull the average toward cheap exactly when the fleet
is unreachable.

## Caching

A verdict is immutable for the engine that produced it and is cached for
three days (`VERDICT_MAX_AGE`) — except under a `url`, where it is cached for
thirty minutes. A URL names whatever its server sends today, so its answer is
only as good as the bytes it last served. Bind your decision to the bytes you
deliver: compare the response's `sha256` with their digest. Not knowing is cached for a minute — it stops being true the moment
anything analyzes the artifact. `unavailable` is never cached; it describes this
moment's reachability.

The cached document contains the measured `fires_at` value. Callers on different
budgets share one cached assessment; Beamline derives the returned `severity`
for each caller's budget, while callers may use `fires_at` for their own final
action policy.

The Cache API is L0. When configured, Workers KV is L1: it stores the same small
document behind a hashed key and repopulates L0 on a hit. Every KV write carries
an expiry — 90 days for a verdict, thirty minutes under a `url`, a minute for
`unanalyzed` — measured from the write, and a read does not refresh it. A verdict is therefore at most 90 days
old before the next caller pays for a fresh one; `KV_MAX_AGE` moves that
horizon.

The scope is `private` on an authenticated deployment — a verdict is knowledge
about your artifact, not public data.

A status produced by `/v1/analyze` populates the lookup cache for that
artifact. URL, PURL, and SHA-256 spellings are stored as aliases of one
question, and `/v1/analyze` reads those same aliases before it dispatches.
Names alias; policies do not — an answer that followed nothing is filed under
every name for the artifact at `follow=none`, and never over the answer to a
question nobody ran an analysis for.

Asking the expensive way twice therefore costs one analysis, not two: the
second call returns the stored verdict as a single NDJSON line carrying
`X-Beamline-Source: cache`, with no progress frames, because there was no run to
report progress about.

Three things never answer from the cache:

- an **upload**, which is a request to analyze *those bytes*. A PURL sent
  alongside one names provenance, not the artifact in hand.
- a cached `unanalyzed` or `unavailable`. Neither is an analysis: the first says
  nobody has analyzed the package, which is what you are asking us to change,
  and the second says we could not find out.
- a request carrying `X-Beamline-Pin`, which exists to time a specific
  backend.
- a request carrying `refresh=1`; it reaches Scan and then repopulates the
  ordinary cache key with the terminal assessment.

A `follow` policy is not on that list: it is part of the cache key rather than
a reason to skip it. Two policies can reach opposite verdicts about one
artifact and both be right — bytes that are clean, an install script that is
not — so each is stored under the question it answers.

The policies are ordered, though, and a stored answer is served for any
question it contains — the fullest one we hold, not the closest match. Read `follow` as a set of reference kinds: `none` is the
empty set, `all` is every kind, and an answer produced under one policy
answers another exactly when its set contains the other's. So an `all` answer
serves every question, a `none` question is served by any answer at all, and
`dependencies` and `references` — neither of which contains the other — serve
only themselves and `none`. `ci-actions` implies `dependencies`, so it serves
that too.

The answer you get is the one that was measured, not a narrowed copy of it. Ask
`follow=none` about an artifact whose dependency is hostile, and if we hold an
`all` verdict you are told hostile — `findings[].pkg` names the component
responsible. The alternative is re-running an analysis to be told something we
already know. The reverse never happens: a narrow answer is never served for a
wider question, because it did not look where that question points.

`follow` is a spend control rather than a narrowing of the question. It caps
what an analysis may walk; it does not ask to be told less about an artifact
somebody has already paid to walk further. So when several stored answers all
answer your question, the one that walked furthest wins, and you are not
charged for the difference.

Engine version outranks width. A verdict is kept for up to 90 days and
detections ship several times a day, so between two stored answers the newer
engine is served even when an older one looked wider — otherwise a stale `all`
entry would outrank a verdict produced minutes ago. Width decides only among
answers from the same engine.

`X-Beamline-Follow` names the policy that answered whenever it is not the one
you asked for. Its absence means you got an exact match.
