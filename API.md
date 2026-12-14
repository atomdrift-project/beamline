# Beamline API

Beamline tells you whether a software artifact is hostile. `/v1/lookup` reports
what is already known, `/v1/analyze` finds out, and `/v1/appeal` asks for a
second look.

```
GET  /v1/lookup?purl={purl}                 what is known about a release
GET  /v1/lookup?url={url}                   ... about an exact URL
GET  /v1/lookup?sha256={64hex}              ... about exact bytes
GET  /v1/lookup?purl=a&purl=b               up to 50 per request

POST /v1/analyze?purl={purl}                analyze a release; streams
POST /v1/analyze?url={url}                  analyze what a URL serves
POST /v1/analyze?sha256={64hex}&refresh=1   re-analyze bytes already held
POST /v1/analyze                            analyze the request body

POST /v1/appeal?sha256={64hex}              ask for a second look at a verdict
                                            you believe is a false positive;
                                            token required

GET  /healthz                               liveness
```

A lookup never starts an analysis. An analyze call starts one only when the
answer is not already known. A typical client looks up first and analyzes only
what comes back `unanalyzed`.

## Authentication

A token is optional for lookups and analyses. Send one as
`Authorization: Bearer …` to raise your quota. `/v1/appeal` always requires one.
Get a token at https://console.atomdrift.com/.

A self-hosted deployment may require a token on every API route. Your token
goes no further than Beamline.

## Quotas

Requests are counted per UTC day: per organization with a token, otherwise per
address (per /64 for IPv6). Refused requests and the health route are not
counted.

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

Over quota, requests are a `429` with code `quota_exceeded` and a
`Retry-After` giving the seconds until UTC midnight. A request is counted just
after it is answered, so the first few past the limit may still be served. Get a larger quota at
https://console.atomdrift.com/. For more than Zero-Day Critical, write to
support@isotope13.io.

## Keys

Name an artifact by `purl`, `url`, or `sha256`, and use only one kind per
request. Each names something different:

| key | names | format |
| --- | --- | --- |
| `purl` | A release. | A package URL; see below. |
| `url` | Whatever a server sends today. | An absolute `http` or `https` URL without credentials, percent-encoded. Beamline fetches it verbatim. |
| `sha256` | Exact bytes. | 64 hexadecimal characters. |

Mixing kinds is refused with `409 multiple_locators`. If you hold both a digest
and a PURL, ask by digest for those bytes or by PURL for the release.

Once an artifact is analyzed, its URL, its PURL when known, and its SHA-256 all
find the answer.

### PURL spelling

- The `pkg:` prefix is optional, and the type is case-insensitive:
  `npm/left-pad@1.3.0` and `PKG:NPM/left-pad@1.3.0` are the same package.
- Namespace, name, and version keep their case.
- `@` and `+` may be sent raw or percent-encoded: `npm/@types/node@22.0.0`
  equals `npm/%40types/node@22.0.0`, and `@v4.4.0+incompatible` equals
  `@v4.4.0%2Bincompatible`.

Responses carry the canonical spelling, such as
`pkg:npm/%40types/node@22.0.0`. Match a reply to its request by position or by
parsed coordinate, not by string. To prove that two spellings are one package,
compare `sha256`.

## GET /v1/lookup

```
$ curl 'https://api.atomdrift.org/v1/lookup?purl=npm/left-pad@1.3.0'
{
  "status": "analyzed",
  "purl": "pkg:npm/left-pad@1.3.0",
  "sha256": "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
  "severity": "benign",
  "fires_at": -1,
  "likelihood": 0,
  "findings": [],
  "engine_version": "2.8.0",
  "analyzed_at": "2026-08-01T00:00:00Z",
  "ingested_at": "2026-07-29T18:20:00Z",
  "schema": 4
}
```

Repeat `purl` or `sha256` to ask about several artifacts, up to 50 per request;
more is a `413`. One parameter answers with one object. A repeated parameter
answers with a list, in the order asked.

For an exact URL, use one `url` parameter. The response echoes `url` as sent.
It may include a resolved `purl`, and includes `sha256` when the artifact was
fetched.

`HEAD` takes the same parameters and returns the same status and headers with
no body. It counts against your quota like a `GET`.

### Releases with several payloads

A versioned PURL can name several payloads, such as a wheel and a source
distribution. An analysis of the PURL judges every one of them. The answer
describes the worst one:

1. The analyzed payload with the lowest `fires_at` above `-1`.
2. If none fires, a clean (`-1`) payload before one with no level.
3. On equal levels, the most recent analysis.

The returned `sha256` and `findings` belong to that payload. A versionless
lookup returns the newest analysis. For the verdict on specific bytes, ask by
`sha256`.

The answer also lists every payload in `files`, from `/v1/lookup` and
`/v1/analyze` alike:

```
$ curl 'https://api.atomdrift.org/v1/lookup?purl=pypi/example@1.0.0'
{
  "status": "analyzed",
  "purl": "pypi/example@1.0.0",
  "sha256": "9f2c…",
  "severity": "hostile",
  "fires_at": 3,
  …,
  "files": [
    {"file_name": "example-1.0.0-py3-none-any.whl", "status": "analyzed",
     "purl": "pkg:pypi/example@1.0.0?file_name=example-1.0.0-py3-none-any.whl",
     "sha256": "9f2c…", "severity": "hostile", "fires_at": 3, …},
    {"file_name": "example-1.0.0.tar.gz", "status": "analyzed",
     "purl": "pkg:pypi/example@1.0.0?file_name=example-1.0.0.tar.gz",
     "sha256": "41aa…", "severity": "benign", "fires_at": -1, …}
  ]
}
```

- Each entry in `files` is a [response object](#the-response-object) for
  that file, with its `file_name`. Its `purl` names that one file. `yanked:
  true` marks a file the registry withdrew.
- Files are listed from the registry and looked up by the digest it
  publishes. A file nobody has analyzed is `unanalyzed`. A file the registry
  publishes no SHA-256 for is always `unanalyzed`.
- A PURL that names one file (`file_name`, `checksum`) lists that file alone.
- `files` is absent from `sha256` and `url` answers, which describe one
  artifact, and from a versionless PURL's. It is also absent when the
  registry could not list the release; the rest of the answer still stands.
- `/v1/analyze` analyzes the release when any listed file with a published
  digest is `unanalyzed`, even if the release already has an answer.

## POST /v1/analyze

Analyzes one artifact per request: named by `purl`, `url`, or `sha256`, or sent
as the request body.

### Reading the response

The reply is newline-delimited JSON: progress frames while the analysis runs,
then the assessment. **Read lines until one carries `status`. That line is the
answer.**

```
$ curl -sN -X POST \
    'https://api.atomdrift.org/v1/analyze?purl=pypi/tensorflow@2.15.0'
{"state":"analyzing","elapsed_ms":1002,"phase":"fetch","phase_state":"started",…}
{"state":"analyzing","elapsed_ms":6004,"phase":"unpack","phase_state":"started",…}
{"status":"analyzed","purl":"pkg:pypi/tensorflow@2.15.0","fires_at":-1,…}
```

- **A stream that ends without a `status` line was cut short, not answered.**
  Retry it. The analysis finishes regardless, so the retry usually answers in
  milliseconds, and a retry during the run rejoins it rather than starting a
  second one.
- An answer that is already known, or an analysis that finishes quickly, is a
  single line with no progress frames.
- The heaviest packages take up to 30 minutes. The connection stays open
  throughout, so set your client timeout accordingly.

Progress frames keep the connection alive and show that a long analysis is not
hung. You may ignore them. If you display them:

- `phase` names the current step and `phase_state` is `started`, `running`, or
  `completed`. Treat `phase` as a display string.
- `elapsed_ms` and `total_elapsed_ms` never go backwards.
- A frame with `"state":"resumed"` means the analysis moved to another worker.
  Phases start over. It carries no `status`, so keep reading.

### Uploading an artifact

To analyze unpublished bytes (a build output, a file from disk, a mirror
download), send them as the request body:

```
$ curl -sN -X POST --data-binary @suspect.tgz \
    -H 'Content-Type: application/octet-stream' \
    'https://api.atomdrift.org/v1/analyze'
```

- Uploads are capped at 100 MiB. Name anything larger by `purl`.
- An upload over 16 MiB must declare its `Content-Length`, as `curl
  --data-binary @file` does; one sent chunked without a length is refused.
  If such an upload is answered `unavailable`, send it again.
- `?purl=` may accompany the bytes. It records where they came from and is
  echoed in each finding's `pkg`; the verdict is still about the bytes.
- `?url=` may accompany the bytes (`http`, `https`, `ftp`, `scp`, `sftp`, or
  `tcp` for a raw socket, without credentials). It records where the bytes were observed in provenance;
  the verdict is still keyed and cached by the bytes' digest alone.
- Two callers uploading the same bytes share one analysis.

### Analyzing a URL

`POST /v1/analyze?url=https%3A%2F%2F…` fetches that exact URL and reports the
SHA-256 of what it received. A URL can serve different bytes tomorrow, so
compare the response's `sha256` with the digest of the bytes you deliver.

### Re-analyzing by digest

`POST /v1/analyze?sha256={64hex}&refresh=1` re-analyzes bytes Beamline already
holds. It skips the cache. If the existing verdict was produced under the
current detection rules it is returned; otherwise the bytes are analyzed again
and the new answer replaces the cached one. Either way the answer carries the
current `label`, so this is also how to see a review added since the cached
answer was stored.

`refresh=1` is required with `sha256`, and only that exact spelling counts.

### Following references

The requested artifact is always analyzed. `follow` selects which references
found *inside* it are also fetched, analyzed, and folded into its verdict:

| value | follows |
| --- | --- |
| `none` | Nothing beyond the requested artifact. |
| `dependencies` | Dependencies declared in manifests and lockfiles. |
| `references` | Packages and URLs named by install or download commands. |
| `ci-actions` | Third-party CI actions; implies `dependencies`. |
| `all` | Every category above. |

Values may be comma-separated or repeated: `follow=dependencies,references` or
`follow=dependencies&follow=references`. Limits on depth, size, and fan-out
still apply.

Without `follow`, the default depends on how you named the artifact:

| named by | default | why |
| --- | --- | --- |
| `purl`, `sha256` | `references` | Your dependency graph already names each package. It cannot show an install or download command that fetches something no manifest declares. |
| `url` | `none` | You already hold every URL. |
| uploaded bytes | `all` | Bytes come with no dependency graph and no lockfile, so nothing else reveals what they reference. A PURL sent alongside does not change this. |

`/v1/lookup` takes `follow` too, with the same defaults.

A wider answer can serve a narrower question. If you ask `follow=none` and an
`all` verdict is already known, you get the `all` verdict: a hostile dependency
makes the answer hostile, and `findings[].pkg` names the component. The
`X-Beamline-Follow` response header names the policy that answered when it is
not the one you asked for. A narrower answer is never served for a wider
question.

`follow` therefore limits what a new analysis does. It does not hide what an
earlier, wider analysis found.

## POST /v1/appeal

Asks for a priority review of a verdict you believe is a false positive. Name
the bytes by `?sha256=`, which every lookup and analyze answer carries.
Requires a token.

```
$ curl -X POST -H "Authorization: Bearer $TOKEN" \
    'https://api.atomdrift.org/v1/appeal?sha256=46b28db6…'
{"status":"queued","sha256":"46b28db6…"}
```

The answer is always a `200`, and `status` says what happened:

| `status` | means | what to do |
| --- | --- | --- |
| `queued` | The appeal is open and will be reviewed ahead of routine work. | Nothing. A ruling that changes the verdict replaces the cached answers itself. |
| `upheld` | Your earlier appeal of these bytes was reviewed, and the verdict stands. | Nothing. Appealing again does not reopen it. |
| `cleared` | These bytes are already ruled benign. | Re-analyze by digest with [`refresh=1`](#re-analyzing-by-digest) to see the ruling now. |
| `unanalyzed` | Beamline does not hold these bytes. | Analyze them, then appeal. |
| `unavailable` | The appeal could not be filed. `cause` says why, as in [Status and severity](#status-and-severity). | Retry later. |

- An appeal is about exact bytes, so it takes no `purl` or `url`. An archive's
  review covers the files inside it.
- Each organization gets one review per artifact. Appealing again while the
  appeal is open answers `queued` and changes nothing.
- Appeals are limited to two a second per organization, with short bursts
  allowed. Past that, the answer is a `429` with code `rate_limited` and a
  `Retry-After`.
- An appeal is a claim, not evidence. The review applies the same standard as
  any other and can leave the verdict as it was.

## Status and severity

A response reports facts about the artifact and about Beamline separately. It
does not make the install decision for you.

| `status` | means | `severity` |
| --- | --- | --- |
| `analyzed` | Beamline has an assessment. | Derived from `fires_at` and your budget. |
| `unanalyzed` | Nobody has analyzed this. | `unknown` |
| `unavailable` | **Beamline could not answer.** | `unknown` |

`unanalyzed` and `unavailable` are distinct so that your policy can treat them
differently: you might install unanalyzed packages but refuse everything during
an outage, or the reverse.

A partial answer is never an HTTP error. Four of five packages assessed is a
`200` with four assessments and one `unavailable`.

An `unavailable` row says nothing about the artifact. Its `cause` says what to
do:

| `cause` | means | what to do |
| --- | --- | --- |
| `saturated` | Every worker was busy. | Retry with backoff. Capacity frees shortly. |
| `mixed` | Some workers were busy; others could not be reached. | Retry with backoff. |
| `unreachable` | No worker could be reached. | Treat as an outage. Retrying adds load to a service that is already down. |
| `no_workers` | The deployment has no workers configured. | A configuration error. It will not fix itself. |

## The response object

Fields with no value are omitted, never `null`. Check optional fields for
presence.

| field | type | |
| --- | --- | --- |
| `status` | string | `analyzed`, `unanalyzed`, or `unavailable`. |
| `purl` | string | The package, in its canonical spelling. |
| `url` | string | The exact URL, as sent. |
| `sha256` | string | Digest of the exact bytes analyzed. |
| `severity` | string | `benign`, `suspicious`, `hostile`, `dual-use`, or `unknown`. |
| `fires_at` | int | The level severity is read from; lower is worse, `-1` never fires. See [Rescoring](#rescoring). |
| `likelihood` | number | Estimated probability (`0.0`–`1.0`) the artifact is hostile at a 1-in-1,000 base rate, read from `fires_at`. `1.0` for confirmed bad; omitted without a level. |
| `cutoff` | int | Model's recommended hostile cutoff (per 100M benign files), when known. |
| `reason` | string | One sentence from the analysis. |
| `label` | string | A person's ruling on these exact bytes: `good`, `bad`, or `dual-use`. |
| `cause` | string | Why Beamline could not answer. Only on `unavailable`. |
| `findings` | array | At most three, worst first. Empty unless one fired. |
| `engine_version` | string | Scanner build that produced the verdict. |
| `traits_version` | string | Revision of the detection rules the verdict was reached under. When omitted, the rules cannot be identified. |
| `traits_at` | string | RFC 3339. When those rules were written. Later means newer rules. |
| `analyzed_at` | string | RFC 3339. When the analysis ran. |
| `ingested_at` | string | RFC 3339. When these bytes were first received. A sample first seen minutes ago can still be found out, so keep its answer briefly; keep one about long-known bytes longer. |
| `schema` | int | Version of this shape; see [schema and min_schema](#schema-and-min_schema). |
| `files` | array | For a versioned PURL, every file of the release, each a response object with its `file_name`. See [Releases with several payloads](#releases-with-several-payloads). |

### False-positive budget

`level` sets how many false positives per 100 million benign files you accept,
relative to the model's recommendation. Pass it to either route.

| `level` | budget |
| --- | --- |
| Omitted or `5` | The model's recommendation. |
| `0`–`9` | Halves or doubles per step: `cutoff * 2^(level - 5)`. |

With a recommendation of 3000, `level=4` is 1500. Budgets round to a whole
number, at least 1 and at most 32767. A record without `cutoff` uses 25.

The budget changes how a verdict reads, not what the analysis collects. In a
batch, each row uses its own `cutoff`.

### Rescoring

`severity` is `fires_at` read at your budget. Apply the same rule to rescore an
answer at any budget without asking again:

```
budget   = cutoff * 2^(level - 5)            cutoff defaults to 25
severity = fires_at < 0                       → benign
           fires_at <= budget                 → hostile
           fires_at <= min(32767, max(500, 32 * budget))  → suspicious
           otherwise                          → benign
```

Every verdict is a level, including grades nothing measured: a conviction is
`0`, a clearing `-1`, and a suspicious grade sits mid-band: the geometric
middle of the suspicious range at `cutoff` (144 at a cutoff of 25, 9916 at
3000). The one exception is
a `dual-use` label, below.

### label

A person's review outranks the measurement:

| `label` | means | effect |
| --- | --- | --- |
| `good` | Cleared. | `fires_at` is `-1`, so `severity` is `benign`. |
| `bad` | Confirmed malicious. | `fires_at` is `0`, so `severity` is `hostile`. |
| `dual-use` | Legitimate, but capable of misuse. | `fires_at` stays as measured; `severity` is `dual-use` at every budget. Whether to accept it is your policy. |

`reason` and `findings` still report what the analysis found, so you can tell a
ruling that confirms the analysis from one that overturns it.

A new ruling reaches `/v1/lookup` when the cached answer is replaced: within
minutes of the ruling, or when it expires, up to 3 days later. To see it sooner, re-analyze by digest with
[`refresh=1`](#re-analyzing-by-digest).

### findings

| field | type | |
| --- | --- | --- |
| `id` | string | Stable trait id, e.g. `objectives/execution/shell/bash`. |
| `crit` | int | 3 notable, 4 suspicious, 5 hostile. |
| `file` | string | Path inside the artifact. |
| `pkg` | string | The component the finding is about. |
| `desc` | string | One line. |
| `off` | int | Byte offset within `file`. |
| `line` | int | 1-based source line. Text matches only. |
| `url` | string | On a reference: the URL it points at, when that is not a package. |
| `sha256` | string | On a reference: the bytes it resolved to. |
| `fires_at` | int | On a reference: the level of those bytes. |
| `feeds` | int | How many independent threat feeds call it hostile. `0` when they do but are not counted. |

Only `id` and `crit` are always present. Some verdicts carry no further detail.

A finding is reported on the file it was found in, not repeated on the archive
that contains it.

### Verdicts from threat intelligence

Some artifacts have never been analyzed but are known to outside threat
intelligence. For those, Beamline answers with what the feeds say instead of
`unanalyzed`:

```json
{
  "status": "analyzed",
  "purl": "pkg:npm/left-pad@1.3.0",
  "severity": "hostile",
  "fires_at": 10,
  "likelihood": 0.99,
  "findings": [{"id": "intel/feed/malicious", "crit": 5, "feeds": 2}],
  "schema": 4
}
```

**Branch on `engine_version`** to tell the two apart: it is present exactly
when an analysis produced the verdict.

Finding ids under `intel/` say where a claim came from, not what the artifact
does:

- `intel/feed/…` is a threat-feed citation. `feeds` counts the feeds.
- `intel/corpus/…` is an earlier Atomdrift conviction of the same artifact.
- `intel/ref/…` (`dep`, `cmd`, `url`, `member`) is a hostile dependency,
  install command, URL, or file the artifact points at or holds. `desc` names
  it ("Depends on hostile pkg:npm/evil@1.0.0"), and `pkg` or `url`, `sha256`,
  and `fires_at` identify it. Earlier scan releases wrote `intel/reference/…`.

More independent agreement gives a lower `fires_at`. Feeds that mirror one
advisory database count once.

The same evidence can tighten the verdict on an analyzed artifact. It never
loosens one.

`POST /v1/analyze` never answers from a citation alone. It runs the analysis
and returns the measured answer.

### schema and min_schema

Every answer carries `schema`, the version of its shape: `4` today. An answer
without one is `1`. Optional fields can appear without a version change, so
ignore fields you don't recognize.

`min_schema` is the oldest shape you accept. Pass it to either route, and an
older stored answer is not served; Beamline fetches a current one instead.

| `schema` | |
| --- | --- |
| `1` | The original shape. |
| `2` | `fires_at` is the level; `label` and `findings` say why. A review is `label`, never a sentence in `reason`; outside evidence is an `intel/` finding. `own_fires_at` and `feed` are gone. |
| `3` | A finding says where the evidence is. A reference names what it points at (`pkg` or `url`, with `sha256` and `fires_at`), and a citation counts its `feeds`. `reason` is only the analysis's own sentence. |
| `4` | `ingested_at` says when the bytes were first received. |

## Errors

```json
{
  "error": {
    "code": "too_many_packages",
    "message": "51 packages exceeds the limit of 50 for a URL."
  }
}
```

`code` is stable; branch on it. `message` is for people and may be reworded.

| code | status | |
| --- | --- | --- |
| `missing_package` | 400 | No `purl`, `url`, or `sha256`. |
| `multiple_locators` | 409 | More than one of `purl`, `url`, and `sha256`. |
| `invalid_purl` | 400 | Not a package URL. |
| `invalid_url` | 400 | Not an absolute `http` or `https` URL (or `ftp`/`scp`/`sftp`/`tcp` with uploaded bytes), or one carrying credentials. |
| `invalid_sha256` | 400 | Not 64 hexadecimal characters. |
| `invalid_follow_policy` | 400 | Unknown, empty, or contradictory `follow` selection. |
| `invalid_false_positive_budget` | 400 | `level` is not 0–9, or is repeated. |
| `invalid_min_schema` | 400 | Not a whole number. |
| `too_many_packages` | 413 | Over 50 in one request. Use several requests. |
| `artifact_too_large` | 413 | Over the 100 MiB upload cap, or over 16 MiB without a `Content-Length`. |
| `invalid_body` | 400 | The body could not be read. |
| `refresh_required` | 400 | A SHA-256 analyze request must include `refresh=1`. |
| `missing_sha256` | 400 | `refresh=1`, or an appeal, without `sha256`. |
| `unauthorized` | 401 | Bad or missing bearer token. |
| `no_such_route` | 404 | No such route. `message` suggests the likely one. |
| `method_not_allowed` | 405 | Wrong method. `Allow` names the right one. |
| `quota_exceeded` | 429 | The daily quota is spent. Wait out `Retry-After`. |
| `rate_limited` | 429 | Over two appeals a second. Wait out `Retry-After`. |
| `internal` | 500 | Beamline failed. Retry, and quote `X-Request-Id` if it persists. |

| status | |
| --- | --- |
| 200 | An assessment, or a list of them. Includes `unanalyzed` and `unavailable`. |
| 400 | Your request. See `code`. |
| 401 | Bad or missing bearer token. |
| 404 | No such route. |
| 405 | Right route, wrong method. `Allow` names the one that works. |
| 409 | More than one kind of key. |
| 413 | Too many packages, or an upload over the cap. |
| 429 | `quota_exceeded` or `rate_limited`. Wait out `Retry-After`. |
| 500 | `internal`: retry. |

A package that could not be assessed is a `200` carrying `unavailable`, never a
`503`.

## Headers

| header | |
| --- | --- |
| `X-Request-Id` | Request. Send your own so a request can be found in Beamline's logs; quote it when you ask for support. |
| `Atomdrift-Origin` | Request. Honoured only from Atomdrift's own services; every other caller's uploads are filed as `api`. |
| `X-Beamline-Follow` | Response. The `follow` policy that answered, when it is wider than the one you asked for. |
| `Cache-Control` | Response. How long you may reuse the answer; see [Caching](#caching). |
| `Content-Type` | Response. `application/json`; `application/x-ndjson` from `/v1/analyze`. |

## Caching

`Cache-Control` says how long you may reuse an answer:

| answer | reuse for |
| --- | --- |
| Verdict | 3 days |
| Verdict under a `url` | 30 minutes |
| `unanalyzed` | 1 minute |
| `unavailable` | never |

- Beamline may serve a stored verdict for up to 90 days. `analyzed_at` and
  `engine_version` say how current it is. When stored verdicts compete, the
  newest engine wins.
- A URL's answer is only as good as the bytes it last served. Compare the
  response's `sha256` with the digest of the bytes you deliver.
- `/v1/analyze` answers from the same cache as `/v1/lookup`, so asking twice
  costs one analysis. Uploads and `refresh=1` requests skip the cache.
- While any of a package answer's `files` is `unanalyzed`, the answer is
  reused for 1 minute; one `unavailable` file makes it uncacheable.
- `/v1/lookup` has no `refresh`; it ignores the parameter. A `label` or verdict
  that changed after Beamline stored an answer shows once that answer is
  replaced, usually within minutes, or expires. `POST /v1/analyze?sha256=…&refresh=1` gets it now.
- On a deployment that requires tokens, responses are `Cache-Control: private`.
