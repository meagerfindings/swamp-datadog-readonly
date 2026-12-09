# @mgreten/datadog-readonly

**Read-only Datadog incident-context surface — monitors, logs, error events,
deploy correlation. No write methods by design.**

A read-only incident-context layer over the [Datadog](https://www.datadoghq.com)
API and GitHub, for [swamp](https://swamp.club). When an incident is firing,
an agent (or a workflow) needs queryable context fast: what the monitor says,
what the logs show, what errors a service is throwing, and — crucially — which
recent change is the likely cause. This model provides seven read-only methods
that answer those questions and persist every answer as a typed swamp resource,
so downstream CEL / `data.latest()` consumers can read individual fields.

Nothing here mutates Datadog or GitHub. `correlateDeploys` is a deterministic
join of GitHub Deployments and merged PRs — it needs the `gh` CLI but no
Datadog auth at all.

## Installation

```sh
swamp extension pull @mgreten/datadog-readonly
```

Then create a model instance:

```sh
swamp model create datadog --type @mgreten/datadog-readonly
```

## Setup

### Datadog credentials (vault-wired)

The Datadog-calling methods (`validateAuth`, `searchLogs`, `getTrace`,
`countLogs`, `errorEvents`, `monitorContext`) need two Datadog credentials:

- an **org API Key** (the `DD-API-KEY` header), and
- a **scoped Application Key** (the `DD-APPLICATION-KEY` header) with only these
  READ scopes: `monitors_read`, `events_read`, `logs_read_data`,
  `logs_read_index_data`. The scopes are deliberately read-only, so both the key
  AND the model are incapable of writes.

This model does **not** read a vault itself. The recommended pattern is to store
both secrets in a swamp vault and wire them into the instance's
`globalArguments` with a CEL `vault.get(...)` reference; swamp resolves the CEL
at instance-load time and passes the resolved strings in as globalArgs:

```sh
swamp vault create local_encryption datadog
swamp vault put-secret datadog datadog-api-key
swamp vault put-secret datadog datadog-app-key
```

```yaml
# models/<collective>/datadog/<id>.yaml
type: "@mgreten/datadog-readonly"
name: datadog
globalArguments:
  ddApiKey: "${{ vault.get(datadog, datadog-api-key) }}"
  ddAppKey: "${{ vault.get(datadog, datadog-app-key) }}"
  ddSite: datadoghq.com
  githubRepo: owner/repo
  deployEnvironment: production
```

If either key is missing/blank, the Datadog methods fail fast with a clear error
naming the exact `swamp vault put-secret` commands — never a cryptic Datadog 403.

### GitHub (for correlateDeploys)

`correlateDeploys` shells out to the `gh` CLI, which must be installed and
authenticated on the host. Set `githubRepo` (an `owner/repo` slug) and
`deployEnvironment` (the GitHub Deployments environment to filter on); both have
no default and are required for that method.

## Usage

Validate the credential pair:

```sh
swamp model method run datadog validateAuth
```

Search logs for a service over the last 60 minutes:

```sh
swamp model method run datadog searchLogs \
  --input query=timeout --input service=api --input env=prod --input limit=25
```

Return custom attributes, page through up to 5000 rows, and keep stdout small:

```sh
swamp model method run datadog searchLogs --literal-inputs \
  --input 'query=@user_id:12345 service:web-api' \
  --input 'attributes=user_id,controller,action,http.url_details.path,payload.params' \
  --input from=2026-12-01T00:00:00Z --input to=2026-12-08T00:00:00Z \
  --input maxRows=5000 --skip-reports --json
```

Count logs by status code and controller instead of fetching rows:

```sh
swamp model method run datadog countLogs --literal-inputs \
  --input 'query=@user_id:12345 service:web-api' \
  --input groupBy=http.status_code,controller --input lookbackMinutes=1440
```

Find every log of one trace, across services, in the last 24 hours:

```sh
swamp model method run datadog getTrace \
  --input traceId=0a1b2c3d000000001234abcd5678ef90 --skip-reports
```

Find the commit that was live in production at a moment:

```sh
swamp model method run datadog correlateDeploys \
  --input incidentStart=2026-12-08T22:39:34Z --skip-reports --json \
  | jq '.dataArtifacts[0].attributes.liveDeploy'
```

### Queries that start with `@`

The swamp CLI reads an `--input` value that starts with `@` as a file path
(`--input 'query=@user_id:1'` fails with "Input file not found"). Either pass
`--literal-inputs`, which turns that off for every input, or escape it as
`\@`. The CLI keeps `\@` verbatim in the middle of a value, so this model
turns every `\@` in the query back into `@` before calling Datadog; both
`query=\@user_id:1` and `query=service:x -\@controller:Graphql*` work.

Pull a service's recent errors:

```sh
swamp model method run datadog errorEvents \
  --input service=api --input limit=20 --input lookbackMinutes=120
```

Fetch a monitor's definition and recent alert events:

```sh
swamp model method run datadog monitorContext --input monitorId=123456
```

Correlate an incident window against recent deploys + merged PRs:

```sh
swamp model method run datadog correlateDeploys \
  --input incidentStart=2026-07-14T21:00:00Z --input windowMinutes=180
```

## Global Arguments

| Argument            | Type   | Default          | Notes                                                                 |
| ------------------- | ------ | ---------------- | --------------------------------------------------------------------- |
| `ddApiKey`          | string | `""` (sensitive) | Datadog org API key (`DD-API-KEY`). Wire from a vault.                |
| `ddAppKey`          | string | `""` (sensitive) | Datadog scoped app key (`DD-APPLICATION-KEY`). Wire from a vault.     |
| `ddSite`            | string | `datadoghq.com`  | Datadog site host; API base is `https://api.<ddSite>`.                |
| `githubRepo`        | string | `""`             | `owner/repo` for `correlateDeploys`. Required for that method.        |
| `deployEnvironment` | string | `""`             | GitHub Deployments environment for `correlateDeploys`. Required.      |

## Method: validateAuth

No arguments. Cheap authenticated ping (`GET /api/v1/validate`) — returns
`valid: true/false`. Throws (naming the vault commands) if the keys are absent.

## Method: searchLogs

| Argument          | Type   | Default | Notes                                                                                         |
| ----------------- | ------ | ------- | --------------------------------------------------------------------------------------------- |
| `query`           | string | —       | Datadog log search query (required). See "Queries that start with `@`".                       |
| `service`         | string | —       | Optional; appended as `service:<v>`.                                                          |
| `env`             | string | —       | Optional; appended as `env:<v>`.                                                              |
| `attributes`      | string | —       | Comma-separated attribute paths, without `@`. `http.status_code` is always returned.          |
| `limit`           | int    | `50`    | Max rows when `maxRows` is unset (max 1000).                                                  |
| `maxRows`         | int    | —       | Total rows across cursor-paginated pages of up to 1000 (max 10000). Overrides `limit`.        |
| `cursor`          | string | —       | Resume from an earlier call's `nextCursor`. Pass the same query and explicit `from`/`to`.     |
| `sampleSize`      | int    | `5`     | Rows copied into the summary resource (max 50).                                               |
| `from` / `to`     | string | —       | ISO 8601 window; both set overrides lookback.                                                 |
| `lookbackMinutes` | int    | `60`    | Minutes before `to` / now.                                                                    |

Each call writes two uniquely named records, so repeated calls never overwrite
each other:

- `logs-<searchId>` (`log_search` resource): the effective query, window,
  `resultCount`, `pages`, `truncated`, `nextCursor`, `statusCodeCounts`,
  `statusCounts`, `serviceCounts`, `errorClassCounts`, Datadog `warnings`,
  `rowsDataName`, `rowsPath` (the rows file's absolute path), and a short
  `sample`.
- `logs-<searchId>-rows` (`log_rows` file, **JSON Lines**: one object per line,
  not an array): every row.

### Row fields

Rails apps often log a nested JSON message (Semantic Logger or lograge) that
Datadog leaves as text, because it holds raw newlines or was cut at the size
limit. `searchLogs` parses it tolerantly: control characters are escaped, ANSI
colors dropped, and a cut-off object is closed at its last complete value.
Each row has:

| Field           | Meaning                                                                                       |
| --------------- | --------------------------------------------------------------------------------------------- |
| `message`       | The raw message, control characters escaped (`\n`), safe for `jq`.                            |
| `messageFormat` | `json`, `json-truncated` (cut short and repaired), or `text`.                                 |
| `error`         | `{ class, message, causes }`: the exception class and message, and the cause chain's classes. |
| `appFrames`     | Up to 5 stack frames under `app/` (gems dropped), deploy prefix removed.                      |
| `version`       | Release version, such as `1.2.345-0` (`named_tags.dd.version`).                               |
| `gitSha`        | `git.commit.sha` when the log carries one.                                                    |
| `controller`    | Rails controller, from the attributes or the message `payload`.                               |
| `action`        | Rails action.                                                                                 |
| `durationMs`    | Request duration in milliseconds.                                                             |
| `sql`           | Up to 3 SQL statements found in the error, its causes, or the message.                        |
| `traceId`       | The Datadog trace id, for `getTrace`.                                                         |
| `attributes`    | Each requested path mapped to its value (`null` when absent).                                 |

A requested attribute missing at the top level is read from the nested message,
also under `payload.` and `named_tags.`, with aliases: `dd.trace_id` and
`trace_id` read `named_tags.dd.trace_id`, `error.kind` reads `exception.name`,
`http.url_details.path` reads `payload.path`, and `version` reads
`named_tags.dd.version`. Dotted paths such as `http.url_details.path` read
nested objects; `payload.params` returns the whole object.

The run log prints a short summary with the counts, the error classes, the
rows file's absolute path, and a `jq` hint. The path works from any directory:

```sh
jq -c '{timestamp, service, error: .error.class, appFrames, sql}' /abs/path/logs-<searchId>-rows/1/raw
swamp data query 'modelName == "datadog" && name == "logs-<searchId>-rows"' --select content | jq -c 'select(.attributes["http.status_code"] >= 400)'
```

`searchId` is the UTC time plus a random suffix, such as
`20261208T053658Z-086967`. When `truncated` is true, raise `maxRows` or resume
with `--input cursor=<nextCursor>`; there is no need to halve the window by
hand. Add `--skip-reports` to `--json` runs to keep the output to a few KB.

A query that matches every attribute with a wildcard, such as `*:*12345*`, can
time out with 408. Search one attribute (`@user_id:12345`), add `service:`, or
shorten the window; the 408 error says the same.

## Method: getTrace

Finds every log of one trace across services. The query matches the id as the
reserved `trace_id`, as `@dd.trace_id`, and as text inside a nested message, in
both its 128-bit hex and 64-bit decimal forms. It writes the same two records
as `searchLogs` and logs an oldest-first timeline.

| Argument          | Type   | Default | Notes                                                              |
| ----------------- | ------ | ------- | ------------------------------------------------------------------ |
| `traceId`         | string | —       | A row's `traceId`, `trace_id`, or `dd.trace_id` (hex or decimal).  |
| `env`             | string | —       | Optional env facet.                                                |
| `attributes`      | string | —       | As in `searchLogs`.                                                |
| `maxRows`         | int    | `1000`  | Total rows across pages (max 10000).                               |
| `sampleSize`      | int    | `5`     | Rows copied into the summary resource.                             |
| `from` / `to`     | string | —       | ISO 8601 window.                                                   |
| `lookbackMinutes` | int    | `1440`  | Minutes before `to` / now.                                         |

## Method: countLogs

Counts every log matching a query with the logs aggregate endpoint
(`POST /api/v2/logs/analytics/aggregate`), so it costs two requests whatever
the volume and fetches no rows.

| Argument          | Type   | Default            | Notes                                                                                   |
| ----------------- | ------ | ------------------ | --------------------------------------------------------------------------------------- |
| `query`           | string | —                  | Datadog log search query (required).                                                    |
| `service` / `env` | string | —                  | Optional facets appended to the query.                                                  |
| `groupBy`         | string | `http.status_code` | Up to 4 comma-separated facets without `@`, such as `controller`, `action`, `status`.   |
| `limit`           | int    | `25`               | Max buckets per facet, largest first.                                                   |
| `from` / `to`     | string | —                  | ISO 8601 window.                                                                        |
| `lookbackMinutes` | int    | `60`               | Minutes before `to` / now.                                                              |

It writes `counts-<countId>` (`log_count` resource) with `total`, `buckets`
(`{ key, count }`), and `otherCount` (logs without the facet or past the bucket
limit), and prints the buckets in the run log.

Datadog returns no buckets for a `groupBy` path that is not a log facet, and
one such path empties a multi-facet `groupBy`. When logs match but no buckets
come back, `countLogs` finds which field is missing, lists it in
`missingFacets`, and adds a warning that names a related facet that does return
buckets, if one exists (such as `exception.name` for `error.kind`), and
suggests `searchLogs attributes=<field>`, which reads it per row.

## Method: errorEvents

Proxies an error-tracking view through the v2 logs-search endpoint: it forces
`status:error` scoped to the given service over the window.

| Argument         | Type   | Default | Notes                                    |
| ---------------- | ------ | ------- | ---------------------------------------- |
| `service`        | string | —       | Service to pull errors for (required).   |
| `env`            | string | —       | Optional env facet.                      |
| `limit`          | int    | `50`    | Max rows, bounded to 1000.               |
| `from` / `to`    | string | —       | ISO 8601 window.                         |
| `lookbackMinutes`| int    | `60`    | Minutes before `to` / now.               |

## Method: monitorContext

| Argument         | Type   | Default | Notes                                    |
| ---------------- | ------ | ------- | ---------------------------------------- |
| `monitorId`      | int    | —       | Datadog monitor numeric ID (required).   |
| `from` / `to`    | string | —       | ISO 8601 window for the events pull.     |
| `lookbackMinutes`| int    | `60`    | Minutes before `to` / now.               |

## Method: correlateDeploys

| Argument       | Type   | Default | Notes                                                        |
| -------------- | ------ | ------- | ------------------------------------------------------------ |
| `incidentStart`| string | —       | ISO 8601 incident start (required). Suspects deployed ≤ this. |
| `windowMinutes`| int    | `180`   | How far before the incident to consider a deploy.            |
| `maxDeploys`   | int    | `50`    | Recent deployments to pull, in pages of 100 (max 1000).      |
| `maxPrs`       | int    | `50`    | Recent merged PRs to pull (max 200).                         |

### Which commit was live at a moment (`liveDeploy`)

A deployment goes live when GitHub records its `success` status, often 15 to 40
minutes after it is created, and stops when a later one marks it `inactive`.
So the newest deployment created before a moment may still have been rolling
out. `liveDeploy` reads deployment statuses for the deployments created before
`incidentStart`, newest first, and returns the one serving at that moment:
`sha`, `deploymentId`, `liveSince`, `replacedAt`, the matching PR, and `basis`
(`status`, or `created_at` when the repo records no statuses). When
`incidentStart` is older than every deployment fetched, `liveDeploy` is null
and `note` says to raise `maxDeploys`.

### correlateDeploys diagnostics (`deploy_correlation` resource)

`correlateDeploys` joins two **recency-sorted** GitHub pages — the most-recent
`maxDeploys` deployments and the most-recent `maxPrs` merged PRs — on
`deploy SHA == PR merge-commit SHA`. **Small caps can starve that join:** if the
two pages don't overlap on any SHA (or a page is truncated before the correlated
deploy appears), the ranked `suspects` list can come back **empty even when
correlated deploys exist in-window**. That empty result used to be
indistinguishable from "genuinely no correlated deploys" — during an incident
that silent ambiguity is dangerous.

Every `correlateDeploys` result now carries additive diagnostics so an
empty/thin result is **explainable, not silently ambiguous**:

| Field             | Meaning                                                                                          |
| ----------------- | ------------------------------------------------------------------------------------------------ |
| `deploysScanned`  | Deploy rows the gh fetch returned (the raw scan size; == `deployCount`).                          |
| `prsScanned`      | Merged-PR rows the gh fetch returned (== `prCount`).                                              |
| `shaMatches`      | Count of deploy↔PR SHA joins found across **all** scanned deploys, before window filtering.       |
| `deploysInWindow` | Deploys that fell inside the window and were ranked (== `suspects.length`).                        |
| `note`            | Non-empty when the result smells under-fetched; empty when healthy. See below.                    |

`note` fires (with an actionable "retry with larger maxDeploys/maxPrs or a wider
window" hint) when either:

- **a fetch page came back exactly full** (`deploysScanned == maxDeploys` or
  `prsScanned == maxPrs`) — the page is recency-sorted and likely truncated
  before the correlated change, e.g. `deploy fetch hit maxDeploys cap (15) —
  suspects may be incomplete; …`; or
- **zero SHA matches while both scans were non-empty** — the two recency pages
  didn't overlap on any SHA, the hallmark of small-cap starvation.

A healthy result (neither page full, SHA join found matches) has `note: ""`.
The `deploy_correlation` resource is also tagged `underFetched: "true"|"false"`
so a CEL consumer can filter on it.

**Operational lesson (found in a live incident scout):** with
`windowMinutes=90 maxDeploys=15 maxPrs=25` the method returned `suspects: []`
for an incident that the **default** `180/50/50` params correctly attributed to
11 suspects. The small caps under-fetched the deploy↔PR overlap. The fix is
**diagnostics, not a hidden fetch floor**: the caps are still honored exactly
(no surprise over-fetch, no rejected-below-a-floor error), but a starved result
now says so and tells you to widen. Prefer the defaults for incident scouting;
if you must cap tight, read `note` before concluding "no suspects."

## How It Works

- **Auth** is header-based (`DD-API-KEY` + `DD-APPLICATION-KEY`). The model
  never touches a vault — you wire resolved secrets in via `globalArguments`.
  `requireAuth()` validates presence up front so a misconfigured instance fails
  with a readable error rather than a Datadog 403.
- **Logs / errors** use the v2 logs-search endpoint
  (`POST /api/v2/logs/events/search`), following `meta.page.after` cursors.
  `errorEvents` is a search with a forced `status:error` filter — an
  error-tracking proxy, not a distinct API. `countLogs` uses the v2 aggregate
  endpoint (`POST /api/v2/logs/analytics/aggregate`), which reads logs too.
- **Monitor context** reads `GET /api/v1/monitor/<id>` for the definition and
  `POST /api/v2/events/search` (query `source:alert @monitor.id:<id>`) for the
  monitor's recent state-transition (alert) events. The older
  `GET /api/v1/events?tags=monitor:<id>` query returned nothing —
  `monitor:<id>` is not a real event tag — so transitions were silently missed.
- **correlateDeploys** shells out to the `gh` CLI (`gh api .../deployments` and
  `gh pr list`), joins deploys to PRs on `deploy SHA == PR merge-commit SHA`,
  and ranks suspects by a deterministic linear proximity decay over the window
  (a SHA-matched PR gets a +0.5 boost; ties break by SHA). It requires `gh` on
  the host but needs no Datadog auth. Because the join is over two recency-sorted
  pages, small caps can starve it — the result carries `deploysScanned`,
  `prsScanned`, `shaMatches`, `deploysInWindow`, and a `note` that explains an
  empty/thin result rather than leaving it silently ambiguous (see the
  correlateDeploys diagnostics table above).

## License

MIT — see LICENSE for details.
