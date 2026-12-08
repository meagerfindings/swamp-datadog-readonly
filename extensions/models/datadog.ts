/**
 * @module @mgreten/datadog-readonly
 *
 * Read-only Datadog incident-context surface — monitors, logs, error events,
 * deploy correlation. No write methods by design.
 *
 * A read-only incident-context layer over the Datadog API and GitHub.
 *
 * Given a firing Datadog monitor or an incident window, agents need queryable
 * incident context: the monitor definition plus its recent state transitions, a
 * scoped log search, an error-event stream for a service, a cheap authenticated
 * ping, and a deploy/PR correlation that ranks change suspects by proximity to
 * the incident start. Every method persists its result as a swamp resource
 * (writeResource) with a zod schema so downstream CEL / data.latest() consumers
 * can read fields.
 *
 * ## Auth
 *
 * The Datadog API needs two headers: DD-API-KEY and DD-APPLICATION-KEY. Supply
 * them via the sensitive `ddApiKey` / `ddAppKey` globalArguments — the intended
 * pattern is to wire them from a swamp VAULT using a CEL
 * `${{ vault.get(<vault>, <key>) }}` reference on the model instance. This
 * model does NOT read the vault itself: swamp resolves the CEL at instance-YAML
 * load time and hands the resolved strings in via globalArgs. When the secrets
 * are missing/unresolved the args arrive empty-string; `requireAuth()` catches
 * that up front and throws a clear, actionable error rather than letting the
 * call reach Datadog and come back as a cryptic 403.
 *
 * The Datadog credentials required are an **org API Key** plus a **scoped
 * Application Key** with only these READ scopes: `monitors_read`,
 * `events_read`, `logs_read_data`, `logs_read_index_data`. The scopes are
 * deliberately read-only, so both the key AND the model are incapable of
 * writes. The `ddSite` argument
 * (default `datadoghq.com`) selects the org's site so a US5 / EU / etc. org
 * just overrides it; the API base URL is `https://api.<ddSite>`.
 *
 * ## GitHub half
 *
 * `correlateDeploys` uses the `gh` CLI (Deno.Command) and needs NO Datadog
 * auth — it is a read-only pull of GitHub Deployments + merged PRs. It requires
 * the `gh` CLI to be installed and authenticated on the host, and the
 * `githubRepo` (owner/repo) + `deployEnvironment` globalArguments to be set on
 * the instance; unconfigured, it throws a clear error naming both.
 *
 * `errorEvents` proxies an error-tracking view through the v2 logs-search
 * endpoint (`status:error` scoped to the service), rather than a dedicated
 * error-tracking API.
 */

import { z } from "npm:zod@4";

/**
 * Global arguments for the datadog model. `ddApiKey` / `ddAppKey` are sensitive
 * (wire from a vault); `ddSite` selects the Datadog site; `githubRepo` /
 * `deployEnvironment` configure `correlateDeploys` and have no default (they
 * must be set for that method to run).
 */
const GlobalArgsSchema: z.ZodObject<{
  // swamp-quality-ignore credentials-sensitive-field
  ddApiKey: z.ZodDefault<z.ZodString>;
  ddAppKey: z.ZodDefault<z.ZodString>;
  ddSite: z.ZodDefault<z.ZodString>;
  githubRepo: z.ZodDefault<z.ZodString>;
  deployEnvironment: z.ZodDefault<z.ZodString>;
}> = z.object({
  ddApiKey: z
    .string()
    .default("")
    .describe(
      "Datadog API key (DD-API-KEY header). Wire from a vault, e.g. " +
        "${{ vault.get(datadog, datadog-api-key) }}. Requires an org API Key.",
    )
    .meta({ sensitive: true }),
  ddAppKey: z
    .string()
    .default("")
    .describe(
      "Datadog application key (DD-APPLICATION-KEY header). Wire from a vault, " +
        "e.g. ${{ vault.get(datadog, datadog-app-key) }}. Requires a scoped " +
        "Application Key with monitors_read, events_read, logs_read_data, " +
        "logs_read_index_data.",
    )
    .meta({ sensitive: true }),
  ddSite: z
    .string()
    .default("datadoghq.com")
    .describe(
      "Datadog site host, e.g. datadoghq.com, us5.datadoghq.com, datadoghq.eu. " +
        "The API base URL is https://api.<ddSite>.",
    ),
  githubRepo: z
    .string()
    .default("")
    .describe(
      "owner/repo slug used by correlateDeploys, e.g. owner/repo. Required for " +
        "correlateDeploys; no default.",
    ),
  deployEnvironment: z
    .string()
    .default("")
    .describe(
      "GitHub Deployments environment filter used by correlateDeploys, e.g. " +
        "production. Required for correlateDeploys; no default.",
    ),
});
type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

/** Method execution context (mirrors the shape swamp injects into `execute`). */
type MethodContext = {
  globalArgs: GlobalArgs;
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
    warning: (msg: string, props?: Record<string, unknown>) => void;
    error: (msg: string, props?: Record<string, unknown>) => void;
  };
  writeResource: (
    specName: string,
    instanceName: string,
    data: Record<string, unknown>,
    options?: { tags?: Record<string, string> },
  ) => Promise<Record<string, unknown>>;
  createFileWriter: (
    specName: string,
    instanceName: string,
    overrides?: { tags?: Record<string, string> },
  ) => { writeText: (text: string) => Promise<Record<string, unknown>> };
  definition: { name: string };
  modelType: string;
  modelId: string;
};

/** Minimal fetch signature the HTTP methods depend on (injectable in tests). */
export type FetchLike = (
  url: string,
  init?: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
  },
) => Promise<{
  ok: boolean;
  status: number;
  text: () => Promise<string>;
}>;

/** The real `fetch`, adapted to the injectable {@link FetchLike} shape. */
const realFetch: FetchLike = (url, init) =>
  fetch(url, init) as unknown as ReturnType<FetchLike>;

/** Runs `gh <args>` and returns stdout. Injectable in tests. */
export type GhRunner = (
  args: string[],
) => Promise<{ ok: true; stdout: string } | { ok: false; error: string }>;

/** The real `gh` CLI runner (shells out via Deno.Command). */
export const realGh: GhRunner = async (args) => {
  const cmd = new Deno.Command("gh", {
    args,
    stdout: "piped",
    stderr: "piped",
  });
  const { code, stdout, stderr } = await cmd.output();
  if (code !== 0) {
    const errText = new TextDecoder().decode(stderr).trim();
    return { ok: false, error: errText || `gh exited ${code}` };
  }
  return { ok: true, stdout: new TextDecoder().decode(stdout) };
};

/**
 * Validate that both Datadog keys are present. Throws a clear, actionable
 * error (naming the vault commands) when either is missing/blank so a
 * misconfigured instance fails fast instead of returning a 403 from Datadog.
 */
export function requireAuth(g: Pick<GlobalArgs, "ddApiKey" | "ddAppKey">): {
  ddApiKey: string;
  ddAppKey: string;
} {
  const missing: string[] = [];
  if (!g.ddApiKey || g.ddApiKey.trim() === "") missing.push("datadog-api-key");
  if (!g.ddAppKey || g.ddAppKey.trim() === "") missing.push("datadog-app-key");
  if (missing.length > 0) {
    throw new Error(
      `@mgreten/datadog-readonly: missing Datadog credential(s): ${
        missing.join(", ")
      }. ` +
        `Add them to a vault and wire them into the instance globalArguments:\n` +
        `  swamp vault put-secret datadog datadog-api-key\n` +
        `  swamp vault put-secret datadog datadog-app-key\n` +
        `then set ddApiKey: '\${{ vault.get(datadog, datadog-api-key) }}' and ` +
        `ddAppKey: '\${{ vault.get(datadog, datadog-app-key) }}' on the instance. ` +
        `The app key must be scoped monitors_read, events_read, logs_read_data, ` +
        `logs_read_index_data.`,
    );
  }
  return { ddApiKey: g.ddApiKey, ddAppKey: g.ddAppKey };
}

/**
 * Validate that `githubRepo` and `deployEnvironment` are configured. Throws a
 * clear error naming both when either is blank, so correlateDeploys fails fast
 * on an unconfigured instance instead of shelling out to gh with a bad slug.
 */
export function requireCorrelateConfig(
  g: Pick<GlobalArgs, "githubRepo" | "deployEnvironment">,
): { githubRepo: string; deployEnvironment: string } {
  const missing: string[] = [];
  if (!g.githubRepo || g.githubRepo.trim() === "") missing.push("githubRepo");
  if (!g.deployEnvironment || g.deployEnvironment.trim() === "") {
    missing.push("deployEnvironment");
  }
  if (missing.length > 0) {
    throw new Error(
      `@mgreten/datadog-readonly: correlateDeploys is unconfigured — set ${
        missing.join(" and ")
      } on the instance globalArguments (e.g. githubRepo: owner/repo, ` +
        `deployEnvironment: production).`,
    );
  }
  return { githubRepo: g.githubRepo, deployEnvironment: g.deployEnvironment };
}

/** The Datadog API base URL for a given site. */
export function apiBase(ddSite: string): string {
  return `https://api.${ddSite}`;
}

/** The two Datadog auth headers plus content-type. */
export function ddHeaders(
  g: Pick<GlobalArgs, "ddApiKey" | "ddAppKey">,
): Record<string, string> {
  const { ddApiKey, ddAppKey } = requireAuth(g);
  return {
    "DD-API-KEY": ddApiKey,
    "DD-APPLICATION-KEY": ddAppKey,
    "Content-Type": "application/json",
  };
}

/**
 * Perform a Datadog request and parse JSON, turning transport + HTTP errors
 * into thrown Errors with the status and (truncated) body so callers see a
 * real message rather than a silent green success.
 */
export async function ddRequest(
  fetchImpl: FetchLike,
  g: Pick<GlobalArgs, "ddApiKey" | "ddAppKey" | "ddSite">,
  path: string,
  opts?: { method?: string; body?: unknown },
): Promise<unknown> {
  const url = `${apiBase(g.ddSite)}${path}`;
  const init: {
    method: string;
    headers: Record<string, string>;
    body?: string;
  } = {
    method: opts?.method ?? "GET",
    headers: ddHeaders(g),
  };
  if (opts?.body !== undefined) init.body = JSON.stringify(opts.body);

  const res = await fetchImpl(url, init);
  const text = await res.text();
  if (!res.ok) {
    const hint = res.status === 403
      ? " (403 — check the API/APP key pair and that the app key is authorized for this org/site)"
      : res.status === 408
      ? " (408 — Datadog timed out the query. Wildcards across every attribute such as *:*12345* are too slow: search one attribute (@user_id:12345), add service:, or shorten the window)"
      : "";
    throw new Error(
      `@mgreten/datadog-readonly: ${init.method} ${path} failed with ${res.status}${hint}: ${
        text.slice(0, 500)
      }`,
    );
  }
  if (text.trim() === "") return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(
      `@mgreten/datadog-readonly: ${init.method} ${path} returned non-JSON: ${
        text.slice(0, 200)
      }`,
    );
  }
}

/** A resolved time window in epoch milliseconds. */
export type Window = { fromMs: number; toMs: number };

/**
 * Resolve a time window. Precedence:
 *   1. explicit from/to (ISO strings) if both given
 *   2. `lookbackMinutes` before `to` (or before now)
 *   3. default 60m before now
 * `now` is injectable for deterministic tests.
 */
export function resolveWindow(
  args: { from?: string; to?: string; lookbackMinutes?: number },
  now: number = Date.now(),
): Window {
  const toMs = args.to ? Date.parse(args.to) : now;
  if (Number.isNaN(toMs)) {
    throw new Error(
      `@mgreten/datadog-readonly: invalid 'to' timestamp: ${args.to}`,
    );
  }
  if (args.from) {
    const fromMs = Date.parse(args.from);
    if (Number.isNaN(fromMs)) {
      throw new Error(
        `@mgreten/datadog-readonly: invalid 'from' timestamp: ${args.from}`,
      );
    }
    return { fromMs, toMs };
  }
  const lookback = args.lookbackMinutes ?? 60;
  return { fromMs: toMs - lookback * 60_000, toMs };
}

/** A GitHub Deployment row (subset used for correlation). */
export type DeployRow = {
  sha: string;
  createdAt: string;
  ref: string;
};

/** A merged GitHub PR row (subset used for correlation). */
export type PrRow = {
  number: number;
  title: string;
  author: string;
  mergedAt: string;
  mergeSha: string;
};

/** A ranked deploy/PR change suspect for an incident. */
export type Suspect = {
  sha: string;
  deployedAt: string | null;
  prNumber: number | null;
  prTitle: string | null;
  prAuthor: string | null;
  mergedAt: string | null;
  minutesBeforeIncident: number | null;
  score: number;
  reasons: string[];
};

/**
 * Rank deploy/PR suspects for an incident that started at `incidentStartMs`.
 *
 * Model: a deploy is a suspect when it landed AT or BEFORE the incident start
 * (a change already live can cause the incident; the boundary instant counts)
 * but not so long before that it is implausible (bounded by `windowMinutes`,
 * default 180 — a deploy exactly at the window edge is kept, at proximity 0;
 * anything past it is dropped). We join deploys to PRs on the deploy SHA == PR
 * merge commit SHA (the merge commit becomes the deployed ref). Score is higher
 * the closer the deploy landed to the incident start — a simple, deterministic
 * linear decay over the window. Deploys after the incident start are dropped
 * (they cannot have caused it). Ties break by SHA for stable ordering.
 */
export function rankSuspects(
  deploys: DeployRow[],
  prs: PrRow[],
  incidentStartMs: number,
  windowMinutes = 180,
): Suspect[] {
  const prBySha = new Map<string, PrRow>();
  for (const pr of prs) {
    if (pr.mergeSha) prBySha.set(pr.mergeSha, pr);
  }

  const windowMs = windowMinutes * 60_000;
  const suspects: Suspect[] = [];

  for (const d of deploys) {
    const deployedMs = Date.parse(d.createdAt);
    if (Number.isNaN(deployedMs)) continue;
    // Only deploys at or before the incident start can be causes: a deploy
    // landing at the exact same instant is kept (and scores maximum
    // proximity); anything after is dropped.
    if (deployedMs > incidentStartMs) continue;
    const beforeMs = incidentStartMs - deployedMs;
    if (beforeMs > windowMs) continue;

    const minutesBefore = beforeMs / 60_000;
    // Linear decay: 1.0 at the incident start, 0.0 at the window edge.
    const proximity = 1 - beforeMs / windowMs;
    const pr = prBySha.get(d.sha) ?? null;

    const reasons: string[] = [];
    reasons.push(
      `deployed ${
        minutesBefore.toFixed(1)
      }m before incident start (within ${windowMinutes}m window)`,
    );
    let score = proximity;
    if (pr) {
      reasons.push(
        `matched PR #${pr.number} "${pr.title}" by ${pr.author} (merge SHA == deploy SHA)`,
      );
      // A SHA-matched PR is a stronger, more actionable suspect than a bare
      // deploy: nudge it above an unmatched deploy at the same proximity.
      score += 0.5;
    } else {
      reasons.push("no merged PR matched this deploy SHA");
    }

    suspects.push({
      sha: d.sha,
      deployedAt: d.createdAt,
      prNumber: pr?.number ?? null,
      prTitle: pr?.title ?? null,
      prAuthor: pr?.author ?? null,
      mergedAt: pr?.mergedAt ?? null,
      minutesBeforeIncident: Number(minutesBefore.toFixed(2)),
      score: Number(score.toFixed(4)),
      reasons,
    });
  }

  suspects.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    return a.sha < b.sha ? -1 : a.sha > b.sha ? 1 : 0;
  });
  return suspects;
}

/**
 * Count deploy↔PR joins (deploy SHA == PR merge-commit SHA) across ALL scanned
 * deploys, independent of the incident window. This is the raw overlap the SHA
 * join found; it is a diagnostic, not the ranked-suspect count. Zero here while
 * both scans are non-empty is the classic under-fetch signature — the two
 * recency-sorted pages simply didn't overlap on any SHA.
 */
export function countShaMatches(deploys: DeployRow[], prs: PrRow[]): number {
  const prShas = new Set<string>();
  for (const pr of prs) {
    if (pr.mergeSha) prShas.add(pr.mergeSha);
  }
  let n = 0;
  for (const d of deploys) {
    if (d.sha && prShas.has(d.sha)) n++;
  }
  return n;
}

/**
 * Build the under-fetch diagnostic `note` for a correlateDeploys result.
 *
 * Returns a non-empty, actionable string when the result smells starved:
 *   - a fetch page came back exactly full (`count == cap`) — recency-sorted and
 *     likely truncated, so the SHA-join overlap may be incomplete; or
 *   - zero SHA matches while BOTH scans were non-empty — the two recency pages
 *     didn't overlap on any SHA, the hallmark of small-cap starvation.
 *
 * Empty string when the result looks healthy (nothing to warn about).
 */
export function buildCorrelationNote(d: {
  deploysScanned: number;
  prsScanned: number;
  shaMatches: number;
  maxDeploys: number;
  maxPrs: number;
}): string {
  const parts: string[] = [];
  const cappedFetch = d.deploysScanned >= d.maxDeploys ||
    d.prsScanned >= d.maxPrs;
  if (cappedFetch) {
    const which: string[] = [];
    if (d.deploysScanned >= d.maxDeploys) {
      which.push(`deploy fetch hit maxDeploys cap (${d.maxDeploys})`);
    }
    if (d.prsScanned >= d.maxPrs) {
      which.push(`PR fetch hit maxPrs cap (${d.maxPrs})`);
    }
    parts.push(
      `${
        which.join(" and ")
      } — suspects may be incomplete; retry with larger ` +
        `maxDeploys/maxPrs or a wider window`,
    );
  }
  if (d.shaMatches === 0 && d.deploysScanned > 0 && d.prsScanned > 0) {
    parts.push(
      `0 deploy↔PR SHA matches across ${d.deploysScanned} deploys and ${d.prsScanned} PRs ` +
        `— the recency-sorted fetches may not overlap; retry with larger ` +
        `maxDeploys/maxPrs so the SHA join can find the merge commits`,
    );
  }
  return parts.join("; ");
}

/** Parse `gh api .../deployments` JSON into {@link DeployRow}s. */
export function parseDeployments(stdout: string): DeployRow[] {
  const raw = JSON.parse(stdout) as Array<
    { sha?: string; created_at?: string; ref?: string }
  >;
  return raw
    .filter((d) => typeof d.sha === "string")
    .map((d) => ({
      sha: d.sha as string,
      createdAt: d.created_at ?? "",
      ref: d.ref ?? "",
    }));
}

/** Parse `gh pr list --json ...` JSON into {@link PrRow}s. */
export function parseMergedPrs(stdout: string): PrRow[] {
  const raw = JSON.parse(stdout) as Array<{
    number?: number;
    title?: string;
    author?: { login?: string } | null;
    mergedAt?: string;
    mergeCommit?: { oid?: string } | null;
  }>;
  return raw
    .filter((p) => typeof p.number === "number")
    .map((p) => ({
      number: p.number as number,
      title: p.title ?? "",
      author: p.author?.login ?? "",
      mergedAt: p.mergedAt ?? "",
      mergeSha: p.mergeCommit?.oid ?? "",
    }));
}

/** Result schema for `monitorContext`. */
const MonitorContextResultSchema = z.object({
  ok: z.boolean(),
  ts: z.string(),
  monitorId: z.number().int(),
  name: z.string(),
  overallState: z.string(),
  type: z.string(),
  query: z.string(),
  message: z.string(),
  tags: z.array(z.string()),
  window: z.object({ from: z.string(), to: z.string() }),
  events: z.array(z.object({
    id: z.union([z.number(), z.string()]).nullable(),
    title: z.string(),
    text: z.string(),
    alertType: z.string(),
    dateHappened: z.string(),
  })),
  eventCount: z.number().int(),
}).passthrough();

/** One searchLogs row: reserved fields plus the requested attribute paths. */
const LogRowSchema = z.object({
  id: z.string(),
  timestamp: z.string(),
  service: z.string(),
  status: z.string(),
  message: z.string(),
  host: z.string(),
  attributes: z.record(z.string(), z.unknown()).describe(
    "Requested attribute paths (without @) mapped to their values; null when " +
      "the log lacks the path. Always includes http.status_code.",
  ),
});
export type LogRow = z.infer<typeof LogRowSchema>;

/**
 * Result schema for `searchLogs`: a compact summary. The full rows live in the
 * `log_rows` file named by `rowsDataName`, so `--json` output stays small.
 */
const SearchLogsResultSchema = z.object({
  ok: z.boolean(),
  ts: z.string(),
  searchId: z.string(),
  query: z.string(),
  service: z.string().nullable(),
  env: z.string().nullable(),
  window: z.object({ from: z.string(), to: z.string() }),
  maxRows: z.number().int(),
  pages: z.number().int(),
  resultCount: z.number().int(),
  truncated: z.boolean().describe(
    "True when more rows matched than maxRows; resume with cursor=nextCursor.",
  ),
  nextCursor: z.string().nullable(),
  attributePaths: z.array(z.string()),
  statusCodeCounts: z.record(z.string(), z.number().int()).describe(
    'Row counts by http.status_code ("none" when absent) across all rows.',
  ),
  statusCounts: z.record(z.string(), z.number().int()).describe(
    "Row counts by log status (info, warn, error, ...) across all rows.",
  ),
  warnings: z.array(z.string()),
  rowsDataName: z.string().describe(
    "Name of the log_rows file holding every row as JSON Lines.",
  ),
  sample: z.array(LogRowSchema).describe(
    "The first few rows, messages cut to 300 characters.",
  ),
}).passthrough();

/** Result schema for `countLogs`. */
const CountLogsResultSchema = z.object({
  ok: z.boolean(),
  ts: z.string(),
  countId: z.string(),
  query: z.string(),
  service: z.string().nullable(),
  env: z.string().nullable(),
  window: z.object({ from: z.string(), to: z.string() }),
  groupBy: z.array(z.string()),
  total: z.number().int().describe("Every log matching the query."),
  buckets: z.array(z.object({
    key: z.record(z.string(), z.unknown()),
    count: z.number().int(),
  })),
  otherCount: z.number().int().describe(
    "total minus the listed buckets: logs lacking the facet or past the limit.",
  ),
  warnings: z.array(z.string()),
}).passthrough();

/** Result schema for `errorEvents`. */
const ErrorEventsResultSchema = z.object({
  ok: z.boolean(),
  ts: z.string(),
  service: z.string(),
  env: z.string().nullable(),
  window: z.object({ from: z.string(), to: z.string() }),
  limit: z.number().int(),
  resultCount: z.number().int(),
  errors: z.array(z.object({
    id: z.string(),
    timestamp: z.string(),
    status: z.string(),
    message: z.string(),
    errorKind: z.string(),
  })),
}).passthrough();

/** Result schema for `correlateDeploys`. */
const CorrelateDeploysResultSchema = z.object({
  ok: z.boolean(),
  ts: z.string(),
  githubRepo: z.string(),
  deployEnvironment: z.string(),
  incidentStart: z.string(),
  windowMinutes: z.number().int(),
  deployCount: z.number().int(),
  prCount: z.number().int(),
  // ── Under-fetch diagnostics (additive; backward compatible) ──────────
  // A recency-sorted deploy/PR pull with small caps can under-fetch the
  // deploy↔PR SHA-join overlap and return `suspects: []` even when correlated
  // deploys exist. These fields make an empty/truncated result explainable
  // rather than silently ambiguous during an incident.
  deploysScanned: z.number().int().describe(
    "Deploy rows returned by the gh fetch (== deployCount; the raw scan size).",
  ),
  prsScanned: z.number().int().describe(
    "Merged-PR rows returned by the gh fetch (== prCount; the raw scan size).",
  ),
  shaMatches: z.number().int().describe(
    "Count of deploy↔PR joins found (deploy SHA == PR merge-commit SHA), " +
      "across ALL scanned deploys — before window filtering.",
  ),
  deploysInWindow: z.number().int().describe(
    "Deploys that fell inside the [incidentStart - windowMinutes, incidentStart] " +
      "window (== suspects.length; the deploys actually ranked).",
  ),
  note: z.string().describe(
    "Non-empty when the result smells under-fetched (a fetch hit its cap, or " +
      "zero SHA matches while both scans were non-empty). Empty when healthy.",
  ),
  suspects: z.array(z.object({
    sha: z.string(),
    deployedAt: z.string().nullable(),
    prNumber: z.number().int().nullable(),
    prTitle: z.string().nullable(),
    prAuthor: z.string().nullable(),
    mergedAt: z.string().nullable(),
    minutesBeforeIncident: z.number().nullable(),
    score: z.number(),
    reasons: z.array(z.string()),
  })),
}).passthrough();

/** Result schema for `validateAuth`. */
const ValidateAuthResultSchema = z.object({
  ok: z.boolean(),
  ts: z.string(),
  ddSite: z.string(),
  valid: z.boolean(),
}).passthrough();

/** Shared window argument fields for the log/monitor methods. */
const WindowArgs = {
  from: z.string().optional().describe(
    "Window start (ISO 8601). If set with 'to', overrides lookbackMinutes.",
  ),
  to: z.string().optional().describe("Window end (ISO 8601). Defaults to now."),
  lookbackMinutes: z.number().int().positive().optional().describe(
    "Minutes before 'to' (or now). Default 60.",
  ),
};

/** Argument schema for `monitorContext`. */
const MonitorContextArgs = z.object({
  monitorId: z.number().int().describe("Datadog monitor numeric ID."),
  ...WindowArgs,
});

/** Query fields shared by `searchLogs` and `countLogs`. */
const QueryArgs = {
  query: z.string().describe(
    "Datadog log search query string. The CLI reads a value starting with @ " +
      "as a file: pass --literal-inputs, or write \\@ (this model turns \\@ " +
      "back into @ anywhere in the query).",
  ),
  service: z.string().optional().describe(
    "Optional service facet (added to the query as service:<v>).",
  ),
  env: z.string().optional().describe(
    "Optional env facet (added to the query as env:<v>).",
  ),
};

/** Argument schema for `searchLogs`. */
const SearchLogsArgs = z.object({
  ...QueryArgs,
  attributes: z.string().optional().describe(
    "Comma-separated attribute paths to return per row, without @, e.g. " +
      "user_id,controller,action,http.url_details.path,payload.params. " +
      "http.status_code is always included.",
  ),
  limit: z.number().int().positive().max(1000).default(50).describe(
    "Max log rows when maxRows is unset (default 50, max 1000).",
  ),
  maxRows: z.number().int().positive().max(10000).optional().describe(
    "Total rows to fetch across cursor-paginated pages of up to 1000 " +
      "(max 10000). Overrides limit.",
  ),
  cursor: z.string().optional().describe(
    "Resume from a previous call's nextCursor (same query and window).",
  ),
  sampleSize: z.number().int().min(0).max(50).default(5).describe(
    "Rows copied into the summary resource (default 5). All rows go to the " +
      "log_rows file.",
  ),
  ...WindowArgs,
});

/** Argument schema for `countLogs`. */
const CountLogsArgs = z.object({
  ...QueryArgs,
  groupBy: z.string().default("http.status_code").describe(
    "Comma-separated facets to count by, without @, e.g. http.status_code, " +
      "controller, status, host. Default http.status_code. Up to 4.",
  ),
  limit: z.number().int().positive().max(1000).default(25).describe(
    "Max buckets per facet, largest first (default 25).",
  ),
  ...WindowArgs,
});

/** Argument schema for `errorEvents`. */
const ErrorEventsArgs = z.object({
  service: z.string().describe("Service to pull error events for."),
  env: z.string().optional().describe("Optional env facet."),
  limit: z.number().int().positive().max(1000).default(50).describe(
    "Max error rows (bounded, default 50, max 1000).",
  ),
  ...WindowArgs,
});

/** Argument schema for `correlateDeploys`. */
const CorrelateDeploysArgs = z.object({
  incidentStart: z.string().describe(
    "Incident start time (ISO 8601). Suspects are deploys before this.",
  ),
  windowMinutes: z.number().int().positive().default(180).describe(
    "How far before incidentStart to consider a deploy a suspect. Default 180.",
  ),
  maxDeploys: z.number().int().positive().max(200).default(50).describe(
    "How many recent deployments to pull from GitHub. Default 50.",
  ),
  maxPrs: z.number().int().positive().max(200).default(50).describe(
    "How many recent merged PRs to pull from GitHub. Default 50.",
  ),
});

/** Compose the effective log query from the base query + optional facets. */
export function buildLogQuery(
  query: string,
  service?: string,
  env?: string,
): string {
  // `\@` is the CLI's escape for a leading @; the CLI keeps it verbatim
  // elsewhere, so undo it everywhere before Datadog reads it as literal text.
  const parts = [query.replace(/\\@/g, "@").trim()].filter((p) => p.length > 0);
  if (service) parts.push(`service:${service}`);
  if (env) parts.push(`env:${env}`);
  return parts.join(" ");
}

/** Build the v2 logs search request body. */
export function buildLogsBody(
  effectiveQuery: string,
  window: Window,
  limit: number,
  cursor?: string,
): Record<string, unknown> {
  return {
    filter: {
      query: effectiveQuery,
      from: new Date(window.fromMs).toISOString(),
      to: new Date(window.toMs).toISOString(),
    },
    sort: "-timestamp",
    page: cursor ? { limit, cursor } : { limit },
  };
}

/** Attribute paths every searchLogs row carries, requested or not. */
export const DEFAULT_LOG_ATTRIBUTES = ["http.status_code"];

/** Split a comma/space list of attribute paths, dropping a leading @ or \@. */
export function parseAttributePaths(input?: string): string[] {
  const requested = (input ?? "")
    .split(/[,\s]+/)
    .map((p) => p.trim().replace(/^\\?@/, ""))
    .filter((p) => p.length > 0);
  return [...new Set([...DEFAULT_LOG_ATTRIBUTES, ...requested])];
}

/**
 * Read a dotted path such as `http.url_details.path` from a log's attribute
 * bag. Datadog keeps some keys with literal dots, so each step tries the
 * longest matching key first.
 */
export function getAttributePath(obj: unknown, path: string): unknown {
  const walk = (node: unknown, segs: string[]): unknown => {
    if (segs.length === 0) return node;
    if (node === null || typeof node !== "object") return undefined;
    const rec = node as Record<string, unknown>;
    for (let i = segs.length; i >= 1; i--) {
      const key = segs.slice(0, i).join(".");
      if (Object.hasOwn(rec, key)) {
        const found = walk(rec[key], segs.slice(i));
        if (found !== undefined) return found;
      }
    }
    return undefined;
  };
  return walk(obj, path.split("."));
}

/** Datadog facets that are reserved attributes or tags, so take no @. */
const BARE_FACETS = new Set([
  "status",
  "service",
  "host",
  "source",
  "env",
  "version",
  "trace_id",
]);

/** Turn `controller` / `@controller` / `status` into Datadog facet names. */
export function parseFacets(input: string): string[] {
  const facets = input
    .split(/[,\s]+/)
    .map((f) => f.trim().replace(/^\\?@/, ""))
    .filter((f) => f.length > 0)
    .map((f) => BARE_FACETS.has(f) ? f : `@${f}`);
  if (facets.length === 0) {
    throw new Error("@mgreten/datadog-readonly: groupBy needs a facet name");
  }
  if (facets.length > 4) {
    throw new Error(
      "@mgreten/datadog-readonly: groupBy takes at most 4 facets",
    );
  }
  return facets;
}

/** Build the v2 logs aggregate request body (count, optionally grouped). */
export function buildAggregateBody(
  effectiveQuery: string,
  window: Window,
  facets: string[],
  limit: number,
): Record<string, unknown> {
  const body: Record<string, unknown> = {
    compute: [{ aggregation: "count", type: "total" }],
    filter: {
      query: effectiveQuery,
      from: new Date(window.fromMs).toISOString(),
      to: new Date(window.toMs).toISOString(),
    },
  };
  if (facets.length > 0) {
    body.group_by = facets.map((facet) => ({
      facet,
      limit,
      sort: { aggregation: "count", order: "desc", type: "measure" },
    }));
  }
  return body;
}

/** A data-name-safe id: compact UTC time plus a random suffix. */
export function makeRunId(
  now: number,
  rand: () => string = () => crypto.randomUUID().slice(0, 6),
): string {
  const compact = new Date(now).toISOString().replace(/[-:]/g, "").replace(
    /\.\d+Z$/,
    "Z",
  );
  return `${compact}-${rand()}`;
}

/** Search response metadata used for pagination and warnings. */
type DdSearchMeta = {
  meta?: {
    status?: string;
    page?: { after?: string };
    warnings?: Array<{ code?: string; title?: string; detail?: string }>;
  };
};

/** Collect Datadog warnings and partial-result status as readable strings. */
function metaWarnings(resp: unknown): string[] {
  const meta = (resp as DdSearchMeta)?.meta;
  const out = (meta?.warnings ?? []).map((w) =>
    [w.code, w.title, w.detail].filter(Boolean).join(": ")
  );
  if (meta?.status === "timeout") {
    out.push("Datadog returned partial results (status: timeout)");
  }
  return out;
}

/** A raw v2 log row as returned by the Datadog logs-search endpoint. */
type DdLog = {
  id?: string;
  attributes?: {
    timestamp?: string;
    service?: string;
    status?: string;
    message?: string;
    host?: string;
    attributes?: Record<string, unknown>;
  };
};

/**
 * Map a v2 logs search response to log rows. Each row keeps the reserved
 * fields and adds the requested attribute paths, read from the custom
 * attributes first and then from the reserved ones (status, host, tags...).
 */
export function parseLogsResponse(
  body: unknown,
  attributePaths: string[] = DEFAULT_LOG_ATTRIBUTES,
): LogRow[] {
  const data = (body as { data?: DdLog[] })?.data ?? [];
  return data.map((d) => {
    const custom = d.attributes?.attributes ?? {};
    const attributes: Record<string, unknown> = {};
    for (const path of attributePaths) {
      attributes[path] = getAttributePath(custom, path) ??
        getAttributePath(d.attributes, path) ?? null;
    }
    return {
      id: d.id ?? "",
      timestamp: d.attributes?.timestamp ?? "",
      service: d.attributes?.service ?? "",
      status: d.attributes?.status ?? "",
      message: d.attributes?.message ?? "",
      host: d.attributes?.host ?? "",
      attributes,
    };
  });
}

/** Count rows by a key, largest first. */
function countBy<T>(
  rows: T[],
  key: (row: T) => string,
): Record<string, number> {
  const counts = new Map<string, number>();
  for (const row of rows) {
    const k = key(row);
    counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  return Object.fromEntries([...counts].sort((a, b) => b[1] - a[1]));
}

/** `200×130, 503×7` style text for a count map. */
function formatCounts(counts: Record<string, number>): string {
  const entries = Object.entries(counts);
  return entries.length === 0
    ? "none"
    : entries.map(([k, n]) => `${k}×${n}`).join(", ");
}

/** Flatten a v2 logs search response into error rows (error-tracking view). */
export function parseErrorLogsResponse(body: unknown): Array<{
  id: string;
  timestamp: string;
  status: string;
  message: string;
  errorKind: string;
}> {
  const data = (body as { data?: DdLog[] })?.data ?? [];
  return data.map((d) => {
    const attrs = d.attributes?.attributes ?? {};
    const errorKind =
      typeof (attrs as { error?: { kind?: string } }).error?.kind === "string"
        ? (attrs as { error: { kind: string } }).error.kind
        : "";
    return {
      id: d.id ?? "",
      timestamp: d.attributes?.timestamp ?? "",
      status: d.attributes?.status ?? "",
      message: d.attributes?.message ?? "",
      errorKind,
    };
  });
}

/** A raw v1 monitor definition as returned by the Datadog monitor endpoint. */
type DdMonitor = {
  id?: number;
  name?: string;
  overall_state?: string;
  type?: string;
  query?: string;
  message?: string;
  tags?: string[];
};

/**
 * A raw v2 event row as returned by `POST /api/v2/events/search`.
 *
 * Monitor state-transition ("alert") events live in the Events Explorer under
 * `source:alert`. The transition kind (Triggered / Recovered / Warn / …) and
 * the human title are carried in the free-form `attributes.attributes` bag;
 * Datadog is inconsistent about exactly which keys are populated per event, so
 * {@link parseEventsResponse} reads several candidates defensively.
 */
type DdEvent = {
  id?: string;
  type?: string;
  attributes?: {
    timestamp?: string | number;
    message?: string;
    tags?: string[];
    attributes?: {
      title?: string;
      status?: string;
      alert_type?: string;
      evt?: { type?: string };
      monitor?: { id?: number | string; result?: { alert_type?: string } };
      aggregation_key?: string;
      [k: string]: unknown;
    };
  };
};

/** Coerce a v2 event timestamp (ISO string or epoch millis) to an ISO string. */
function toIso(ts: string | number | undefined): string {
  if (ts === undefined || ts === null || ts === "") return "";
  if (typeof ts === "number") return new Date(ts).toISOString();
  // Numeric-looking string => epoch millis; otherwise assume ISO already.
  if (/^\d+$/.test(ts)) return new Date(Number(ts)).toISOString();
  const parsed = Date.parse(ts);
  return Number.isNaN(parsed) ? ts : new Date(parsed).toISOString();
}

/**
 * Flatten a v2 events-search response into our event row schema.
 *
 * `alertType` is the state transition (`error`/`recovery`/`warning`/…); we read
 * it from whichever of the documented locations Datadog populated. `title`
 * falls back to the message when no explicit title is present.
 */
export function parseEventsResponse(body: unknown): Array<{
  id: number | string | null;
  title: string;
  text: string;
  alertType: string;
  dateHappened: string;
}> {
  const data = (body as { data?: DdEvent[] })?.data ?? [];
  return data.map((d) => {
    const attrs = d.attributes ?? {};
    const inner = attrs.attributes ?? {};
    const alertType = inner.status ?? inner.alert_type ??
      inner.monitor?.result?.alert_type ?? "";
    const message = attrs.message ?? "";
    return {
      id: d.id ?? null,
      title: inner.title ?? message,
      text: message,
      alertType,
      dateHappened: toIso(attrs.timestamp),
    };
  });
}

/**
 * Build the `POST /api/v2/events/search` request body scoped to one monitor's
 * state-transition (alert) events in a window.
 *
 * The v1 `/api/v1/events?tags=monitor:<id>` query this replaced returned
 * nothing: `monitor:<id>` is not a real event tag, so it silently matched no
 * events even while the monitor was flapping. The Events Explorer surfaces
 * monitor transitions under `source:alert`, keyed by `@monitor.id`.
 */
export function buildMonitorEventsBody(
  monitorId: number,
  fromMs: number,
  toMs: number,
  limit = 100,
): Record<string, unknown> {
  return {
    filter: {
      query: `source:alert @monitor.id:${monitorId}`,
      from: new Date(fromMs).toISOString(),
      to: new Date(toMs).toISOString(),
    },
    sort: "timestamp",
    page: { limit },
  };
}

/** Fetch a monitor definition plus its recent events in a window. */
export async function runMonitorContext(
  fetchImpl: FetchLike,
  g: GlobalArgs,
  args: z.infer<typeof MonitorContextArgs>,
  now: number = Date.now(),
): Promise<z.infer<typeof MonitorContextResultSchema>> {
  const win = resolveWindow(args, now);
  const monitor = (await ddRequest(
    fetchImpl,
    g,
    `/api/v1/monitor/${args.monitorId}`,
  )) as DdMonitor;

  // Pull recent monitor state-transition (alert) events from the v2 events
  // search API, scoped to this monitor and window. See buildMonitorEventsBody
  // for why the old v1 `tags=monitor:<id>` query returned nothing.
  const eventsBody = await ddRequest(
    fetchImpl,
    g,
    "/api/v2/events/search",
    {
      method: "POST",
      body: buildMonitorEventsBody(args.monitorId, win.fromMs, win.toMs),
    },
  );
  const events = parseEventsResponse(eventsBody);

  return {
    ok: true,
    ts: new Date(now).toISOString(),
    monitorId: monitor.id ?? args.monitorId,
    name: monitor.name ?? "",
    overallState: monitor.overall_state ?? "",
    type: monitor.type ?? "",
    query: monitor.query ?? "",
    message: monitor.message ?? "",
    tags: monitor.tags ?? [],
    window: {
      from: new Date(win.fromMs).toISOString(),
      to: new Date(win.toMs).toISOString(),
    },
    events,
    eventCount: events.length,
  };
}

/**
 * Run a scoped Datadog log search over a window, following the response
 * cursor page by page until `maxRows` rows (or `limit` when unset) or the end.
 * Returns the compact summary record plus every row for the log_rows file.
 */
export async function runSearchLogs(
  fetchImpl: FetchLike,
  g: GlobalArgs,
  args: z.infer<typeof SearchLogsArgs>,
  now: number = Date.now(),
  rand?: () => string,
): Promise<{ record: z.infer<typeof SearchLogsResultSchema>; rows: LogRow[] }> {
  const win = resolveWindow(args, now);
  const effectiveQuery = buildLogQuery(args.query, args.service, args.env);
  const attributePaths = parseAttributePaths(args.attributes);
  const maxRows = args.maxRows ?? args.limit;
  const rows: LogRow[] = [];
  const warnings: string[] = [];
  let cursor = args.cursor;
  let nextCursor: string | null = null;
  let pages = 0;
  while (rows.length < maxRows) {
    const pageLimit = Math.min(1000, maxRows - rows.length);
    const resp = await ddRequest(fetchImpl, g, "/api/v2/logs/events/search", {
      method: "POST",
      body: buildLogsBody(effectiveQuery, win, pageLimit, cursor),
    });
    pages++;
    const pageRows = parseLogsResponse(resp, attributePaths);
    rows.push(...pageRows);
    warnings.push(...metaWarnings(resp));
    nextCursor = (resp as DdSearchMeta)?.meta?.page?.after ?? null;
    if (!nextCursor || pageRows.length === 0) break;
    cursor = nextCursor;
  }

  const searchId = makeRunId(now, rand);
  const record = {
    ok: true,
    ts: new Date(now).toISOString(),
    searchId,
    query: effectiveQuery,
    service: args.service ?? null,
    env: args.env ?? null,
    window: {
      from: new Date(win.fromMs).toISOString(),
      to: new Date(win.toMs).toISOString(),
    },
    maxRows,
    pages,
    resultCount: rows.length,
    truncated: nextCursor !== null,
    nextCursor,
    attributePaths,
    statusCodeCounts: countBy(
      rows,
      (r) => String(r.attributes["http.status_code"] ?? "none"),
    ),
    statusCounts: countBy(rows, (r) => r.status || "none"),
    warnings,
    rowsDataName: `logs-${searchId}-rows`,
    sample: rows.slice(0, args.sampleSize).map((r) => ({
      ...r,
      message: r.message.length > 300
        ? `${r.message.slice(0, 300)}…`
        : r.message,
    })),
  };
  return { record, rows };
}

/** Short, human-readable lines describing a searchLogs result. */
export function formatSearchSummary(
  record: z.infer<typeof SearchLogsResultSchema>,
  modelName: string,
): string {
  const lines = [
    `${record.resultCount} rows in ${record.pages} page(s) for: ${record.query}`,
    `window ${record.window.from} → ${record.window.to}`,
    `http.status_code: ${formatCounts(record.statusCodeCounts)}`,
    `status: ${formatCounts(record.statusCounts)}`,
  ];
  if (record.truncated) {
    lines.push(
      `more rows match: raise maxRows (max 10000) or resume with --input cursor=${record.nextCursor}`,
    );
  }
  for (const w of record.warnings) lines.push(`warning: ${w}`);
  lines.push(
    `summary: data.latest("${modelName}", "logs-${record.searchId}")`,
    `all rows (JSON Lines): swamp data query 'modelName == "${modelName}" && name == "${record.rowsDataName}"' --select content`,
  );
  return lines.join("\n");
}

/**
 * Count logs matching a query, grouped by up to 4 facets, through the v2
 * aggregate endpoint. A second ungrouped call gives the overall total so logs
 * missing the facet or past the bucket limit show up as `otherCount`.
 */
export async function runCountLogs(
  fetchImpl: FetchLike,
  g: GlobalArgs,
  args: z.infer<typeof CountLogsArgs>,
  now: number = Date.now(),
  rand?: () => string,
): Promise<z.infer<typeof CountLogsResultSchema>> {
  const win = resolveWindow(args, now);
  const effectiveQuery = buildLogQuery(args.query, args.service, args.env);
  const facets = parseFacets(args.groupBy);
  const path = "/api/v2/logs/analytics/aggregate";
  type AggResp = {
    data?: {
      buckets?: Array<
        { by?: Record<string, unknown>; computes?: Record<string, unknown> }
      >;
    };
  };
  const totalResp = await ddRequest(fetchImpl, g, path, {
    method: "POST",
    body: buildAggregateBody(effectiveQuery, win, [], args.limit),
  }) as AggResp;
  const groupedResp = await ddRequest(fetchImpl, g, path, {
    method: "POST",
    body: buildAggregateBody(effectiveQuery, win, facets, args.limit),
  }) as AggResp;
  const toCount = (c?: Record<string, unknown>) => Number(c?.c0 ?? 0);
  const total = (totalResp.data?.buckets ?? []).reduce(
    (sum, b) => sum + toCount(b.computes),
    0,
  );
  const buckets = (groupedResp.data?.buckets ?? [])
    .map((b) => ({ key: b.by ?? {}, count: toCount(b.computes) }))
    .sort((a, b) => b.count - a.count);
  const listed = buckets.reduce((sum, b) => sum + b.count, 0);
  return {
    ok: true,
    ts: new Date(now).toISOString(),
    countId: makeRunId(now, rand),
    query: effectiveQuery,
    service: args.service ?? null,
    env: args.env ?? null,
    window: {
      from: new Date(win.fromMs).toISOString(),
      to: new Date(win.toMs).toISOString(),
    },
    groupBy: facets,
    total,
    buckets,
    otherCount: Math.max(0, total - listed),
    warnings: [...metaWarnings(totalResp), ...metaWarnings(groupedResp)],
  };
}

/** Short, human-readable lines describing a countLogs result. */
export function formatCountSummary(
  record: z.infer<typeof CountLogsResultSchema>,
  modelName: string,
): string {
  const lines = [
    `${record.total} logs for: ${record.query}`,
    `window ${record.window.from} → ${record.window.to}`,
    `by ${record.groupBy.join(", ")}:`,
    ...record.buckets.map((b) =>
      `  ${
        record.groupBy.map((f) => String(b.key[f] ?? "none")).join(" / ")
      }: ${b.count}`
    ),
  ];
  if (record.otherCount > 0) {
    lines.push(`  (missing facet or past limit): ${record.otherCount}`);
  }
  for (const w of record.warnings) lines.push(`warning: ${w}`);
  lines.push(`data: data.latest("${modelName}", "counts-${record.countId}")`);
  return lines.join("\n");
}

/** Pull a service's error-status log stream over a window. */
export async function runErrorEvents(
  fetchImpl: FetchLike,
  g: GlobalArgs,
  args: z.infer<typeof ErrorEventsArgs>,
  now: number = Date.now(),
): Promise<z.infer<typeof ErrorEventsResultSchema>> {
  const win = resolveWindow(args, now);
  // Error-tracking view: scope to the service, status:error, in the window.
  const query = buildLogQuery("status:error", args.service, args.env);
  const body = buildLogsBody(query, win, args.limit);
  const resp = await ddRequest(fetchImpl, g, "/api/v2/logs/events/search", {
    method: "POST",
    body,
  });
  const errors = parseErrorLogsResponse(resp);
  return {
    ok: true,
    ts: new Date(now).toISOString(),
    service: args.service,
    env: args.env ?? null,
    window: {
      from: new Date(win.fromMs).toISOString(),
      to: new Date(win.toMs).toISOString(),
    },
    limit: args.limit,
    resultCount: errors.length,
    errors,
  };
}

/** Cheap authenticated ping against GET /api/v1/validate. */
export async function runValidateAuth(
  fetchImpl: FetchLike,
  g: GlobalArgs,
  now: number = Date.now(),
): Promise<z.infer<typeof ValidateAuthResultSchema>> {
  // requireAuth (inside ddRequest→ddHeaders) throws first if keys are absent.
  const resp = (await ddRequest(fetchImpl, g, "/api/v1/validate")) as {
    valid?: boolean;
  };
  return {
    ok: true,
    ts: new Date(now).toISOString(),
    ddSite: g.ddSite,
    valid: resp.valid === true,
  };
}

/** Correlate an incident window against recent deploys + merged PRs. */
export async function runCorrelateDeploys(
  gh: GhRunner,
  g: GlobalArgs,
  args: z.infer<typeof CorrelateDeploysArgs>,
  now: number = Date.now(),
): Promise<z.infer<typeof CorrelateDeploysResultSchema>> {
  const { githubRepo, deployEnvironment } = requireCorrelateConfig(g);
  const incidentStartMs = Date.parse(args.incidentStart);
  if (Number.isNaN(incidentStartMs)) {
    throw new Error(
      `@mgreten/datadog-readonly: invalid incidentStart: ${args.incidentStart}`,
    );
  }

  const deployRes = await gh([
    "api",
    `repos/${githubRepo}/deployments?environment=${deployEnvironment}&per_page=${args.maxDeploys}`,
  ]);
  if (!deployRes.ok) {
    throw new Error(
      `@mgreten/datadog-readonly: gh deployments fetch failed: ${deployRes.error}`,
    );
  }

  const prRes = await gh([
    "pr",
    "list",
    "--repo",
    githubRepo,
    "--state",
    "merged",
    "--limit",
    String(args.maxPrs),
    "--json",
    "number,title,author,mergedAt,mergeCommit",
  ]);
  if (!prRes.ok) {
    throw new Error(
      `@mgreten/datadog-readonly: gh pr list failed: ${prRes.error}`,
    );
  }

  const deploys = parseDeployments(deployRes.stdout);
  const prs = parseMergedPrs(prRes.stdout);
  const suspects = rankSuspects(
    deploys,
    prs,
    incidentStartMs,
    args.windowMinutes,
  );

  // Under-fetch diagnostics: the SHA join joins recency-sorted deploy/PR pages,
  // so small caps can starve the overlap and yield `suspects: []` even when
  // correlated deploys exist. Surface the scan sizes, the raw SHA-match count,
  // the in-window count, and an actionable note so an empty result is
  // explainable rather than silently ambiguous.
  const shaMatches = countShaMatches(deploys, prs);
  const note = buildCorrelationNote({
    deploysScanned: deploys.length,
    prsScanned: prs.length,
    shaMatches,
    maxDeploys: args.maxDeploys,
    maxPrs: args.maxPrs,
  });

  return {
    ok: true,
    ts: new Date(now).toISOString(),
    githubRepo,
    deployEnvironment,
    incidentStart: args.incidentStart,
    windowMinutes: args.windowMinutes,
    deployCount: deploys.length,
    prCount: prs.length,
    deploysScanned: deploys.length,
    prsScanned: prs.length,
    shaMatches,
    deploysInWindow: suspects.length,
    note,
    suspects,
  };
}

/**
 * The swamp model: a read-only Datadog + GitHub incident-context layer with
 * six methods (validateAuth, searchLogs, countLogs, errorEvents, monitorContext,
 * correlateDeploys), each persisting a typed resource.
 */
export const model = {
  type: "@mgreten/datadog-readonly",
  version: "2026.12.08.1",
  globalArguments: GlobalArgsSchema,
  resources: {
    monitor_context: {
      description:
        "One row per monitorContext call: monitor def + recent events.",
      schema: MonitorContextResultSchema,
      lifetime: "infinite" as const,
      garbageCollection: 2000,
    },
    log_search: {
      description:
        "One per searchLogs call, named logs-<searchId>: the effective query, " +
        "counts by status code and status, pagination state, and a short sample.",
      schema: SearchLogsResultSchema,
      lifetime: "infinite" as const,
      garbageCollection: 2000,
    },
    log_count: {
      description:
        "One per countLogs call, named counts-<countId>: log counts grouped by facet.",
      schema: CountLogsResultSchema,
      lifetime: "infinite" as const,
      garbageCollection: 2000,
    },
    error_events: {
      description:
        "One row per errorEvents call: a service's error rows in a window.",
      schema: ErrorEventsResultSchema,
      lifetime: "infinite" as const,
      garbageCollection: 2000,
    },
    deploy_correlation: {
      description:
        "One row per correlateDeploys call: ranked deploy/PR suspect list.",
      schema: CorrelateDeploysResultSchema,
      lifetime: "infinite" as const,
      garbageCollection: 2000,
    },
    auth_check: {
      description:
        "One row per validateAuth call: whether the key pair authenticated.",
      schema: ValidateAuthResultSchema,
      lifetime: "infinite" as const,
      garbageCollection: 500,
    },
  },
  files: {
    log_rows: {
      description:
        "Every row from one searchLogs call as JSON Lines (one row per " +
        "line), named logs-<searchId>-rows.",
      contentType: "application/x-ndjson",
      lifetime: "infinite" as const,
      garbageCollection: 2000,
      display: false,
    },
  },
  methods: {
    monitorContext: {
      description:
        "Fetch a monitor's definition plus its recent state transitions / alert events in a time window. Feeds an incident with the firing monitor's query, message, tags, and what it did recently.",
      arguments: MonitorContextArgs,
      execute: async (
        args: z.infer<typeof MonitorContextArgs>,
        context: MethodContext,
      ) => {
        const record = await runMonitorContext(
          realFetch,
          context.globalArgs,
          args,
        );
        context.logger.info("monitorContext", {
          monitorId: args.monitorId,
          overallState: record.overallState,
          eventCount: record.eventCount,
        });
        const handle = await context.writeResource(
          "monitor_context",
          `monitor-${args.monitorId}-${record.ts}`,
          record,
          {
            tags: {
              monitorId: String(args.monitorId),
              state: record.overallState,
            },
          },
        );
        return { dataHandles: [handle] };
      },
    },
    searchLogs: {
      description:
        "Scoped Datadog log search over a time window. Returns selected attribute paths per row (http.status_code always), follows Datadog's cursor up to maxRows, and logs a short summary. Each call writes a uniquely named summary resource (logs-<searchId>) and a file with every row (logs-<searchId>-rows).",
      arguments: SearchLogsArgs,
      execute: async (
        args: z.infer<typeof SearchLogsArgs>,
        context: MethodContext,
      ) => {
        const { record, rows } = await runSearchLogs(
          realFetch,
          context.globalArgs,
          args,
        );
        const tags = {
          searchId: record.searchId,
          resultCount: String(record.resultCount),
        };
        const rowsHandle = await context
          .createFileWriter("log_rows", record.rowsDataName, { tags })
          .writeText(rows.map((r) => JSON.stringify(r)).join("\n") + "\n");
        const handle = await context.writeResource(
          "log_search",
          `logs-${record.searchId}`,
          record,
          { tags },
        );
        for (
          const line of formatSearchSummary(record, context.definition.name)
            .split("\n")
        ) {
          context.logger.info(line);
        }
        return { dataHandles: [handle, rowsHandle] };
      },
    },
    countLogs: {
      description:
        "Count logs matching a query, grouped by up to 4 facets (default http.status_code; e.g. controller, status). Uses the logs aggregate endpoint, so it counts every match without fetching rows. Writes a uniquely named resource (counts-<countId>) and logs the buckets.",
      arguments: CountLogsArgs,
      execute: async (
        args: z.infer<typeof CountLogsArgs>,
        context: MethodContext,
      ) => {
        const record = await runCountLogs(realFetch, context.globalArgs, args);
        const handle = await context.writeResource(
          "log_count",
          `counts-${record.countId}`,
          record,
          { tags: { countId: record.countId, total: String(record.total) } },
        );
        for (
          const line of formatCountSummary(record, context.definition.name)
            .split("\n")
        ) {
          context.logger.info(line);
        }
        return { dataHandles: [handle] };
      },
    },
    errorEvents: {
      description:
        "Pull a service's error-status log/event stream over a time window (bounded). The error-tracking companion to searchLogs.",
      arguments: ErrorEventsArgs,
      execute: async (
        args: z.infer<typeof ErrorEventsArgs>,
        context: MethodContext,
      ) => {
        const record = await runErrorEvents(
          realFetch,
          context.globalArgs,
          args,
        );
        context.logger.info("errorEvents", {
          service: args.service,
          resultCount: record.resultCount,
        });
        const handle = await context.writeResource(
          "error_events",
          `errors-${args.service}-${record.ts}`,
          record,
          {
            tags: {
              service: args.service,
              resultCount: String(record.resultCount),
            },
          },
        );
        return { dataHandles: [handle] };
      },
    },
    correlateDeploys: {
      description:
        "Given an incident window, pull recent GitHub Deployments for the configured environment and recent merged PRs, join them on deploy-SHA == PR-merge-SHA, and rank suspects by how close before the incident each deploy landed. Deterministic; needs the gh CLI but no Datadog auth. Requires githubRepo + deployEnvironment globalArguments.",
      arguments: CorrelateDeploysArgs,
      execute: async (
        args: z.infer<typeof CorrelateDeploysArgs>,
        context: MethodContext,
      ) => {
        const record = await runCorrelateDeploys(
          realGh,
          context.globalArgs,
          args,
        );
        context.logger.info("correlateDeploys", {
          incidentStart: args.incidentStart,
          deployCount: record.deployCount,
          prCount: record.prCount,
          shaMatches: record.shaMatches,
          suspectCount: record.suspects.length,
          note: record.note,
        });
        const handle = await context.writeResource(
          "deploy_correlation",
          `deploys-${record.ts}`,
          record,
          {
            tags: {
              suspectCount: String(record.suspects.length),
              underFetched: String(record.note !== ""),
            },
          },
        );
        return { dataHandles: [handle] };
      },
    },
    validateAuth: {
      description:
        "Cheap authenticated ping (GET /api/v1/validate) so the Datadog key pair can be smoke-tested the moment the vault secrets exist. Throws a clear error naming the vault commands if the keys are missing.",
      arguments: z.object({}),
      execute: async (_args: unknown, context: MethodContext) => {
        const record = await runValidateAuth(realFetch, context.globalArgs);
        context.logger.info("validateAuth", {
          ddSite: record.ddSite,
          valid: record.valid,
        });
        const handle = await context.writeResource(
          "auth_check",
          `auth-${record.ts}`,
          record,
          { tags: { valid: String(record.valid) } },
        );
        return { dataHandles: [handle] };
      },
    },
  },
};
