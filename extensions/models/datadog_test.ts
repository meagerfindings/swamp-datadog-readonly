import {
  assert,
  assertEquals,
  assertRejects,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  absolutePath,
  apiBase,
  buildCorrelationNote,
  buildLogQuery,
  buildLogsBody,
  buildMonitorEventsBody,
  buildTraceQuery,
  countShaMatches,
  ddHeaders,
  type FetchLike,
  formatSearchSummary,
  formatTraceTimeline,
  type GhRunner,
  liveWindowAt,
  makeRunId,
  parseAttributePaths,
  parseDeployments,
  parseErrorLogsResponse,
  parseEventsResponse,
  parseFacets,
  parseInnerMessage,
  parseLogsResponse,
  parseMergedPrs,
  rankSuspects,
  requireAuth,
  requireCorrelateConfig,
  resolveWindow,
  runCorrelateDeploys,
  runCountLogs,
  runErrorEvents,
  runGetTrace,
  runMonitorContext,
  runSearchLogs,
  runValidateAuth,
} from "./datadog.ts";

const KEYS = { ddApiKey: "api-123", ddAppKey: "app-456" };

// A recording fetch stub: captures the request and returns a canned response.
function stubFetch(status: number, bodyText: string): {
  fetch: FetchLike;
  calls: Array<
    {
      url: string;
      method?: string;
      headers?: Record<string, string>;
      body?: string;
    }
  >;
} {
  const calls: Array<
    {
      url: string;
      method?: string;
      headers?: Record<string, string>;
      body?: string;
    }
  > = [];
  const fetch: FetchLike = (url, init) => {
    calls.push({
      url,
      method: init?.method,
      headers: init?.headers,
      body: init?.body,
    });
    return Promise.resolve({
      ok: status >= 200 && status < 300,
      status,
      text: () => Promise.resolve(bodyText),
    });
  };
  return { fetch, calls };
}

const g = (over: Record<string, unknown> = {}) =>
  ({
    ddApiKey: KEYS.ddApiKey,
    ddAppKey: KEYS.ddAppKey,
    ddSite: "datadoghq.com",
    githubRepo: "owner/repo",
    deployEnvironment: "production",
    ...over,
    // deno-lint-ignore no-explicit-any
  }) as any;

// ── auth ────────────────────────────────────────────────────────────

Deno.test("requireAuth: returns keys when both present", () => {
  assertEquals(requireAuth(KEYS), KEYS);
});

Deno.test("requireAuth: throws actionable error naming both missing secrets", () => {
  const err = assertThrows(() => requireAuth({ ddApiKey: "", ddAppKey: "" }));
  const msg = String(err);
  assert(msg.includes("datadog-api-key"), "names the api key secret");
  assert(msg.includes("datadog-app-key"), "names the app key secret");
  assert(msg.includes("swamp vault put-secret"), "names the fix command");
});

Deno.test("requireAuth: whitespace-only key counts as missing", () => {
  const err = assertThrows(() =>
    requireAuth({ ddApiKey: "   ", ddAppKey: "app-present" })
  );
  // The "missing credential(s): ..." line lists only the blank key. (The
  // remediation block below it always names both put-secret commands.)
  const missingLine = String(err)
    .split("\n")
    .find((l) => l.includes("missing Datadog credential")) ?? "";
  assert(missingLine.includes("datadog-api-key"), "reports the blank key");
  assert(
    !missingLine.includes("datadog-app-key"),
    "does not report the present key",
  );
});

Deno.test("requireCorrelateConfig: returns config when both present", () => {
  assertEquals(
    requireCorrelateConfig({
      githubRepo: "owner/repo",
      deployEnvironment: "production",
    }),
    { githubRepo: "owner/repo", deployEnvironment: "production" },
  );
});

Deno.test("requireCorrelateConfig: rejects a repo that is not an owner/repo slug", () => {
  assertThrows(
    () =>
      requireCorrelateConfig({
        githubRepo: "acme/widgets/../../user",
        deployEnvironment: "prod",
      }),
    Error,
    "owner/repo slug",
  );
});

Deno.test("requireCorrelateConfig: throws naming both when unconfigured", () => {
  const err = assertThrows(() =>
    requireCorrelateConfig({ githubRepo: "", deployEnvironment: "" })
  );
  const msg = String(err);
  assert(msg.includes("githubRepo"), "names githubRepo");
  assert(msg.includes("deployEnvironment"), "names deployEnvironment");
});

Deno.test("requireCorrelateConfig: reports only the missing one in the 'set ...' clause", () => {
  const err = assertThrows(() =>
    requireCorrelateConfig({ githubRepo: "owner/repo", deployEnvironment: "" })
  );
  // The "set <X> on the instance" clause lists only the blank arg. (The
  // trailing "e.g. ..." example always names both for clarity.)
  const setClause = String(err).split(" (e.g.")[0];
  assert(setClause.includes("deployEnvironment"), "reports the blank one");
  assert(
    !setClause.includes("githubRepo"),
    "does not report the present one in the set clause",
  );
});

Deno.test("ddHeaders: sets both Datadog auth headers", () => {
  const h = ddHeaders(KEYS);
  assertEquals(h["DD-API-KEY"], "api-123");
  assertEquals(h["DD-APPLICATION-KEY"], "app-456");
  assertEquals(h["Content-Type"], "application/json");
});

Deno.test("apiBase: composes the site into the api host", () => {
  assertEquals(apiBase("datadoghq.com"), "https://api.datadoghq.com");
  assertEquals(apiBase("us5.datadoghq.com"), "https://api.us5.datadoghq.com");
});

// ── window resolution ────────────────────────────────────────────────

Deno.test("resolveWindow: default 60m lookback before now", () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const w = resolveWindow({}, now);
  assertEquals(w.toMs, now);
  assertEquals(w.fromMs, now - 60 * 60_000);
});

Deno.test("resolveWindow: explicit lookbackMinutes", () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const w = resolveWindow({ lookbackMinutes: 15 }, now);
  assertEquals(w.fromMs, now - 15 * 60_000);
});

Deno.test("resolveWindow: explicit from+to overrides lookback", () => {
  const w = resolveWindow({
    from: "2026-07-14T10:00:00Z",
    to: "2026-07-14T11:00:00Z",
    lookbackMinutes: 999,
  });
  assertEquals(w.fromMs, Date.parse("2026-07-14T10:00:00Z"));
  assertEquals(w.toMs, Date.parse("2026-07-14T11:00:00Z"));
});

Deno.test("resolveWindow: invalid timestamp throws", () => {
  assertThrows(() => resolveWindow({ to: "not-a-date" }));
  assertThrows(() =>
    resolveWindow({ from: "nope", to: "2026-07-14T11:00:00Z" })
  );
});

// ── query builders ────────────────────────────────────────────────────

Deno.test("buildLogQuery: appends service/env facets", () => {
  assertEquals(buildLogQuery("error"), "error");
  assertEquals(buildLogQuery("error", "api"), "error service:api");
  assertEquals(
    buildLogQuery("error", "api", "prod"),
    "error service:api env:prod",
  );
  assertEquals(buildLogQuery("  ", "api"), "service:api");
});

Deno.test("buildLogsBody: correct filter/sort/page shape", () => {
  const body = buildLogsBody("status:error service:api", {
    fromMs: Date.parse("2026-07-14T10:00:00Z"),
    toMs: Date.parse("2026-07-14T11:00:00Z"),
  }, 25) as {
    filter: { query: string; from: string; to: string };
    sort: string;
    page: { limit: number };
  };
  assertEquals(body.filter.query, "status:error service:api");
  assertEquals(body.filter.from, "2026-07-14T10:00:00.000Z");
  assertEquals(body.filter.to, "2026-07-14T11:00:00.000Z");
  assertEquals(body.sort, "-timestamp");
  assertEquals(body.page.limit, 25);
});

// ── response parsers ──────────────────────────────────────────────────

Deno.test("parseLogsResponse: flattens v2 log rows", () => {
  const logs = parseLogsResponse({
    data: [
      {
        id: "AAA",
        attributes: {
          timestamp: "2026-07-14T10:30:00Z",
          service: "api",
          status: "error",
          message: "boom",
          host: "web-1",
        },
      },
      { id: "BBB", attributes: {} },
    ],
  });
  assertEquals(logs.length, 2);
  assertEquals(logs[0], {
    id: "AAA",
    timestamp: "2026-07-14T10:30:00Z",
    service: "api",
    status: "error",
    message: "boom",
    messageFormat: "text",
    host: "web-1",
    error: { class: null, message: null, causes: [] },
    appFrames: [],
    version: null,
    gitSha: null,
    controller: null,
    action: null,
    durationMs: null,
    sql: [],
    traceId: null,
    attributes: { "http.status_code": null },
  });
  assertEquals(logs[1].id, "BBB");
  assertEquals(logs[1].service, "");
});

Deno.test("parseLogsResponse: empty/missing data → []", () => {
  assertEquals(parseLogsResponse({}), []);
  assertEquals(parseLogsResponse({ data: [] }), []);
});

Deno.test("parseErrorLogsResponse: extracts nested error.kind", () => {
  const errs = parseErrorLogsResponse({
    data: [{
      id: "E1",
      attributes: {
        timestamp: "2026-07-14T10:00:00Z",
        status: "error",
        message: "NoMethodError",
        attributes: { error: { kind: "NoMethodError" } },
      },
    }],
  });
  assertEquals(errs.length, 1);
  assertEquals(errs[0].errorKind, "NoMethodError");
  assertEquals(errs[0].message, "NoMethodError");
});

Deno.test("parseEventsResponse: flattens v2 event rows (ISO timestamp)", () => {
  const events = parseEventsResponse({
    data: [{
      id: "AAAA",
      type: "event",
      attributes: {
        timestamp: "2026-07-14T21:37:43Z",
        message: "Triggered: Sidekiq Retry Queue Is High",
        tags: ["env:production"],
        attributes: {
          title: "[Triggered] Sidekiq Retry Queue Is High",
          status: "error",
          monitor: { id: 69569080 },
        },
      },
    }],
  });
  assertEquals(events.length, 1);
  assertEquals(events[0].id, "AAAA");
  assertEquals(events[0].alertType, "error");
  assertEquals(events[0].title, "[Triggered] Sidekiq Retry Queue Is High");
  assertEquals(events[0].dateHappened, "2026-07-14T21:37:43.000Z");
});

Deno.test("parseEventsResponse: reads epoch-millis timestamp + alert_type fallback", () => {
  const events = parseEventsResponse({
    data: [{
      id: "BBBB",
      attributes: {
        timestamp: 1784065360000, // 2026-07-14T21:42:40Z
        message: "Recovered",
        attributes: { alert_type: "recovery" },
      },
    }],
  });
  assertEquals(events.length, 1);
  assertEquals(events[0].alertType, "recovery");
  // title falls back to message when no explicit title is present
  assertEquals(events[0].title, "Recovered");
  assertEquals(events[0].dateHappened, new Date(1784065360000).toISOString());
});

Deno.test("parseEventsResponse: empty on missing data array", () => {
  assertEquals(parseEventsResponse({}).length, 0);
  assertEquals(parseEventsResponse({ data: [] }).length, 0);
});

Deno.test("buildMonitorEventsBody: v2 search body scoped to monitor alerts", () => {
  const from = Date.parse("2026-07-14T12:55:00Z");
  const to = Date.parse("2026-07-15T00:55:00Z");
  const body = buildMonitorEventsBody(69569080, from, to) as {
    filter: { query: string; from: string; to: string };
    sort: string;
    page: { limit: number };
  };
  assertEquals(body.filter.query, "source:alert @monitor.id:69569080");
  assertEquals(body.filter.from, new Date(from).toISOString());
  assertEquals(body.filter.to, new Date(to).toISOString());
  assertEquals(body.sort, "timestamp");
  assertEquals(body.page.limit, 100);
});

Deno.test("parseDeployments: filters rows without sha", () => {
  const rows = parseDeployments(JSON.stringify([
    { sha: "abc", created_at: "2026-07-14T20:00:00Z", ref: "abc" },
    { created_at: "2026-07-14T19:00:00Z" },
  ]));
  assertEquals(rows.length, 1);
  assertEquals(rows[0].sha, "abc");
});

Deno.test("parseMergedPrs: flattens author + mergeCommit", () => {
  const rows = parseMergedPrs(JSON.stringify([{
    number: 25027,
    title: "Pin client",
    author: { login: "octocat" },
    mergedAt: "2026-07-14T20:09:45Z",
    mergeCommit: { oid: "8bbdc1dd520f8c084deb4d6ee13c66d598530d56" },
  }]));
  assertEquals(rows[0], {
    number: 25027,
    title: "Pin client",
    author: "octocat",
    mergedAt: "2026-07-14T20:09:45Z",
    mergeSha: "8bbdc1dd520f8c084deb4d6ee13c66d598530d56",
  });
});

// ── correlateDeploys ranking (the deterministic core) ─────────────────

const INCIDENT = Date.parse("2026-07-14T21:00:00Z");

Deno.test("rankSuspects: drops deploys after incident start", () => {
  const deploys = [
    { sha: "after", createdAt: "2026-07-14T21:05:00Z", ref: "after" },
    { sha: "before", createdAt: "2026-07-14T20:55:00Z", ref: "before" },
  ];
  const suspects = rankSuspects(deploys, [], INCIDENT);
  assertEquals(suspects.length, 1);
  assertEquals(suspects[0].sha, "before");
});

Deno.test("rankSuspects: drops deploys older than the window", () => {
  const deploys = [
    { sha: "old", createdAt: "2026-07-14T17:00:00Z", ref: "old" }, // 240m before, window 180
    { sha: "recent", createdAt: "2026-07-14T20:00:00Z", ref: "recent" },
  ];
  const suspects = rankSuspects(deploys, [], INCIDENT, 180);
  assertEquals(suspects.map((s) => s.sha), ["recent"]);
});

Deno.test("rankSuspects: closer deploy scores higher", () => {
  const deploys = [
    { sha: "far", createdAt: "2026-07-14T19:30:00Z", ref: "far" }, // 90m before
    { sha: "near", createdAt: "2026-07-14T20:50:00Z", ref: "near" }, // 10m before
  ];
  const suspects = rankSuspects(deploys, [], INCIDENT, 180);
  assertEquals(suspects[0].sha, "near");
  assert(suspects[0].score > suspects[1].score);
  assertEquals(suspects[0].minutesBeforeIncident, 10);
});

Deno.test("rankSuspects: SHA-matched PR outranks a closer unmatched deploy", () => {
  const deploys = [
    { sha: "unmatched", createdAt: "2026-07-14T20:55:00Z", ref: "unmatched" }, // 5m, no PR
    { sha: "matched", createdAt: "2026-07-14T20:30:00Z", ref: "matched" }, // 30m, has PR (+0.5)
  ];
  const prs = [{
    number: 100,
    title: "Suspicious change",
    author: "alice",
    mergedAt: "2026-07-14T20:29:00Z",
    mergeSha: "matched",
  }];
  const suspects = rankSuspects(deploys, prs, INCIDENT, 180);
  assertEquals(suspects[0].sha, "matched");
  assertEquals(suspects[0].prNumber, 100);
  assertEquals(suspects[0].prAuthor, "alice");
  assert(suspects[0].reasons.some((r) => r.includes("#100")));
  assertEquals(suspects[1].prNumber, null);
});

Deno.test("rankSuspects: deterministic tie-break by SHA", () => {
  // Two deploys at the exact same time → identical proximity score.
  const deploys = [
    { sha: "zzz", createdAt: "2026-07-14T20:30:00Z", ref: "zzz" },
    { sha: "aaa", createdAt: "2026-07-14T20:30:00Z", ref: "aaa" },
  ];
  const suspects = rankSuspects(deploys, [], INCIDENT, 180);
  assertEquals(suspects.map((s) => s.sha), ["aaa", "zzz"]);
  // Running again yields the same order.
  const again = rankSuspects([...deploys].reverse(), [], INCIDENT, 180);
  assertEquals(again.map((s) => s.sha), ["aaa", "zzz"]);
});

Deno.test("rankSuspects: deploy exactly at incidentStart is kept, max proximity", () => {
  const deploys = [
    { sha: "atstart", createdAt: "2026-07-14T21:00:00Z", ref: "atstart" }, // == INCIDENT
    {
      sha: "justafter",
      createdAt: "2026-07-14T21:00:00.001Z",
      ref: "justafter",
    },
  ];
  const suspects = rankSuspects(deploys, [], INCIDENT, 180);
  assertEquals(suspects.map((s) => s.sha), ["atstart"]);
  assertEquals(suspects[0].minutesBeforeIncident, 0);
  assertEquals(suspects[0].score, 1); // full proximity, no PR bonus
});

Deno.test("rankSuspects: deploy exactly at the window edge is kept at score 0; 1ms past is dropped", () => {
  const windowMinutes = 180;
  const edgeMs = INCIDENT - windowMinutes * 60_000;
  const deploys = [
    { sha: "atedge", createdAt: new Date(edgeMs).toISOString(), ref: "atedge" },
    {
      sha: "pastedge",
      createdAt: new Date(edgeMs - 1).toISOString(),
      ref: "pastedge",
    },
  ];
  const suspects = rankSuspects(deploys, [], INCIDENT, windowMinutes);
  assertEquals(suspects.map((s) => s.sha), ["atedge"]);
  assertEquals(suspects[0].score, 0);
  assertEquals(suspects[0].minutesBeforeIncident, windowMinutes);
});

Deno.test("rankSuspects: strong proximity can beat the +0.5 PR-match bonus", () => {
  // near unmatched: 18m before / 180m window → proximity 0.9, no bonus → 0.9
  // far matched:  174.6m before / 180m window → proximity 0.03 + 0.5   → 0.53
  const deploys = [
    { sha: "farmatched", createdAt: "2026-07-14T18:05:24Z", ref: "farmatched" },
    { sha: "nearplain", createdAt: "2026-07-14T20:42:00Z", ref: "nearplain" },
  ];
  const prs = [{
    number: 200,
    title: "Old but matched",
    author: "bob",
    mergedAt: "2026-07-14T18:00:00Z",
    mergeSha: "farmatched",
  }];
  const suspects = rankSuspects(deploys, prs, INCIDENT, 180);
  assertEquals(suspects[0].sha, "nearplain");
  assertEquals(suspects[0].prNumber, null);
  assertEquals(suspects[1].sha, "farmatched");
  assertEquals(suspects[1].prNumber, 200);
  assert(suspects[0].score > suspects[1].score);
});

Deno.test("rankSuspects: skips undate-parseable deploys", () => {
  const deploys = [{ sha: "bad", createdAt: "garbage", ref: "bad" }];
  assertEquals(rankSuspects(deploys, [], INCIDENT), []);
});

// ── under-fetch diagnostics (countShaMatches / buildCorrelationNote) ──

Deno.test("countShaMatches: counts deploy↔PR SHA joins across all scanned rows", () => {
  const deploys = [
    { sha: "aaa", createdAt: "2026-07-14T20:00:00Z", ref: "aaa" },
    { sha: "bbb", createdAt: "2026-07-14T19:00:00Z", ref: "bbb" },
    { sha: "ccc", createdAt: "2026-07-14T18:00:00Z", ref: "ccc" },
  ];
  const prs = [
    {
      number: 1,
      title: "one",
      author: "a",
      mergedAt: "2026-07-14T20:00:00Z",
      mergeSha: "aaa",
    },
    {
      number: 2,
      title: "two",
      author: "b",
      mergedAt: "2026-07-14T18:00:00Z",
      mergeSha: "ccc",
    },
  ];
  // aaa and ccc join; bbb does not — independent of any window.
  assertEquals(countShaMatches(deploys, prs), 2);
});

Deno.test("countShaMatches: zero when recency pages don't overlap on any SHA", () => {
  const deploys = [
    { sha: "d1", createdAt: "2026-07-14T20:00:00Z", ref: "d1" },
    { sha: "d2", createdAt: "2026-07-14T19:00:00Z", ref: "d2" },
  ];
  const prs = [{
    number: 9,
    title: "p",
    author: "a",
    mergedAt: "2026-07-14T10:00:00Z",
    mergeSha: "p9", // no deploy carries this SHA
  }];
  assertEquals(countShaMatches(deploys, prs), 0);
  // Empty-scan edge cases.
  assertEquals(countShaMatches([], prs), 0);
  assertEquals(countShaMatches(deploys, []), 0);
});

Deno.test("buildCorrelationNote: full-page truncation note fires when a fetch hits its cap", () => {
  // deploy page came back exactly full (15 == maxDeploys) → likely truncated.
  const note = buildCorrelationNote({
    deploysScanned: 15,
    prsScanned: 10,
    shaMatches: 3,
    maxDeploys: 15,
    maxPrs: 25,
  });
  assert(note.length > 0, "note is non-empty on a full page");
  assert(note.includes("maxDeploys"), "names the capped arg");
  assert(note.includes("15"), "reports the cap value");
  assert(
    note.includes("retry with larger"),
    "carries the actionable remediation",
  );
  // The PR page (10 < 25) did NOT hit its cap → not named.
  assert(
    !note.includes("maxPrs cap"),
    "does not warn about the uncapped PR page",
  );
});

Deno.test("buildCorrelationNote: names both caps when both pages are full", () => {
  const note = buildCorrelationNote({
    deploysScanned: 15,
    prsScanned: 25,
    shaMatches: 5,
    maxDeploys: 15,
    maxPrs: 25,
  });
  assert(note.includes("maxDeploys cap (15)"), "names the deploy cap");
  assert(note.includes("maxPrs cap (25)"), "names the PR cap");
});

Deno.test("buildCorrelationNote: zero-match note fires when both scans non-empty but no SHA join", () => {
  // Neither page is full (below caps) but the join found nothing.
  const note = buildCorrelationNote({
    deploysScanned: 12,
    prsScanned: 20,
    shaMatches: 0,
    maxDeploys: 50,
    maxPrs: 50,
  });
  assert(note.length > 0, "note is non-empty on a zero-match starve");
  assert(note.includes("0 deploy↔PR SHA matches"), "explains the zero overlap");
  assert(note.includes("12 deploys and 20 PRs"), "reports both scan sizes");
  assert(note.includes("retry with larger"), "carries remediation");
});

Deno.test("buildCorrelationNote: healthy case has empty note", () => {
  // Neither page full, and the join found matches → nothing to warn about.
  assertEquals(
    buildCorrelationNote({
      deploysScanned: 12,
      prsScanned: 20,
      shaMatches: 4,
      maxDeploys: 50,
      maxPrs: 50,
    }),
    "",
  );
});

Deno.test("buildCorrelationNote: zero matches with an empty scan is NOT flagged", () => {
  // A genuinely empty deploy scan is not an under-fetch smell — no PRs to miss.
  assertEquals(
    buildCorrelationNote({
      deploysScanned: 0,
      prsScanned: 20,
      shaMatches: 0,
      maxDeploys: 50,
      maxPrs: 50,
    }),
    "",
  );
});

// ── HTTP method wrappers (with stubbed fetch) ─────────────────────────

Deno.test("runMonitorContext: v1 monitor def + v2 events search, parses response", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  // First call → monitor def (v1 GET), second → events (v2 POST search).
  const calls: Array<{ url: string; method?: string; body?: string }> = [];
  const fetchImpl: FetchLike = (url, init) => {
    calls.push({ url, method: init?.method, body: init?.body });
    assertEquals(init?.headers?.["DD-API-KEY"], "api-123");
    if (url.includes("/api/v1/monitor/")) {
      return Promise.resolve({
        ok: true,
        status: 200,
        text: () =>
          Promise.resolve(JSON.stringify({
            id: 777,
            name: "High error rate",
            overall_state: "Alert",
            type: "metric alert",
            query: "avg(last_5m):...",
            message: "page oncall",
            tags: ["service:api", "team:core"],
          })),
      });
    }
    // v2 events search response
    return Promise.resolve({
      ok: true,
      status: 200,
      text: () =>
        Promise.resolve(JSON.stringify({
          data: [
            {
              id: "E1",
              attributes: {
                timestamp: "2026-07-14T21:37:43Z",
                message: "Triggered",
                attributes: { status: "error", monitor: { id: 777 } },
              },
            },
            {
              id: "E2",
              attributes: {
                timestamp: "2026-07-14T21:43:43Z",
                message: "Recovered",
                attributes: { status: "success", monitor: { id: 777 } },
              },
            },
          ],
        })),
    });
  };
  const rec = await runMonitorContext(fetchImpl, g(), { monitorId: 777 }, now);
  assertEquals(rec.ok, true);
  assertEquals(rec.monitorId, 777);
  assertEquals(rec.overallState, "Alert");
  assertEquals(rec.tags, ["service:api", "team:core"]);
  assertEquals(rec.eventCount, 2);
  assertEquals(rec.events[0].alertType, "error");
  assertEquals(rec.events[1].alertType, "success");
  // v1 monitor definition GET
  assert(
    calls[0].url.startsWith("https://api.datadoghq.com/api/v1/monitor/777"),
  );
  // v2 events search POST scoped to the monitor's alert events
  assertEquals(calls[1].url, "https://api.datadoghq.com/api/v2/events/search");
  assertEquals(calls[1].method, "POST");
  const evBody = JSON.parse(calls[1].body ?? "{}");
  assertEquals(evBody.filter.query, "source:alert @monitor.id:777");
});

Deno.test("runSearchLogs: POSTs to v2 search with facet-joined query", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const { fetch, calls } = stubFetch(
    200,
    JSON.stringify({
      data: [{ id: "L1", attributes: { message: "x", service: "api" } }],
    }),
  );
  const { record, rows } = await runSearchLogs(fetch, g(), {
    query: "timeout",
    service: "api",
    env: "prod",
    limit: 10,
    sampleSize: 5,
  }, now);
  assertEquals(record.resultCount, 1);
  assertEquals(rows.length, 1);
  assertEquals(record.query, "timeout service:api env:prod");
  assertEquals(calls.length, 1, "no cursor in the response, so one page");
  assertEquals(calls[0].method, "POST");
  assert(calls[0].url.endsWith("/api/v2/logs/events/search"));
  const sentBody = JSON.parse(calls[0].body!);
  assertEquals(sentBody.filter.query, "timeout service:api env:prod");
  assertEquals(sentBody.page.limit, 10);
});

// ── searchLogs: attributes, pagination, naming ────────────────────────

/** A fetch stub that serves one canned response per call, in order. */
function sequenceFetch(bodies: unknown[]): {
  fetch: FetchLike;
  sent: Array<Record<string, unknown>>;
} {
  const sent: Array<Record<string, unknown>> = [];
  const fetch: FetchLike = (_url, init) => {
    sent.push(JSON.parse(init?.body ?? "{}"));
    const body = bodies[sent.length - 1] ?? { data: [] };
    return Promise.resolve({
      ok: true,
      status: 200,
      text: () => Promise.resolve(JSON.stringify(body)),
    });
  };
  return { fetch, sent };
}

/** A v2 log row with custom attributes. */
function ddLog(id: string, status: string, custom: Record<string, unknown>) {
  return {
    id,
    attributes: {
      timestamp: "t",
      service: "company_cam",
      status,
      attributes: custom,
    },
  };
}

Deno.test("parseLogsResponse: returns requested nested and dotted attribute paths", () => {
  const rows = parseLogsResponse(
    {
      data: [{
        id: "A",
        attributes: {
          status: "info",
          host: "web-1",
          attributes: {
            user_id: 2070906,
            controller: "ProjectsController",
            http: { status_code: 422, url_details: { path: "/v2/projects/9" } },
            payload: { params: { id: "9", project: { name: "X" } } },
            "dd.trace_id": "abc",
          },
        },
      }],
    },
    parseAttributePaths(
      "user_id, @controller,\\@http.url_details.path payload.params,dd.trace_id,missing.path,host",
    ),
  );
  assertEquals(rows[0].attributes, {
    "http.status_code": 422,
    user_id: 2070906,
    controller: "ProjectsController",
    "http.url_details.path": "/v2/projects/9",
    "payload.params": { id: "9", project: { name: "X" } },
    "dd.trace_id": "abc",
    "missing.path": null,
    host: "web-1",
  });
});

Deno.test("parseAttributePaths: status code first, deduplicated, @ stripped", () => {
  assertEquals(parseAttributePaths(), ["http.status_code"]);
  assertEquals(
    parseAttributePaths("@http.status_code,user_id,user_id"),
    ["http.status_code", "user_id"],
  );
});

Deno.test("buildLogQuery: turns the CLI's \\@ escape back into @ everywhere", () => {
  assertEquals(
    buildLogQuery("\\@user_id:1 -\\@controller:Graphql*", "company_cam"),
    "@user_id:1 -@controller:Graphql* service:company_cam",
  );
});

Deno.test("runSearchLogs: follows the cursor until maxRows, then reports nextCursor", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const page = (prefix: string, n: number, after?: string) => ({
    data: Array.from(
      { length: n },
      (_, i) => ddLog(`${prefix}${i}`, "info", { http: { status_code: 200 } }),
    ),
    meta: after ? { page: { after } } : {},
  });
  const { fetch, sent } = sequenceFetch([
    page("a", 1000, "c1"),
    page("b", 1000, "c2"),
    page("c", 500, "c3"),
  ]);
  const { record, rows } = await runSearchLogs(
    fetch,
    g(),
    {
      query: "x",
      limit: 50,
      maxRows: 2500,
      sampleSize: 2,
    },
    now,
    () => "abc123",
  );
  assertEquals(sent.map((b) => b.page), [
    { limit: 1000 },
    { limit: 1000, cursor: "c1" },
    { limit: 500, cursor: "c2" },
  ]);
  assertEquals(rows.length, 2500);
  assertEquals(record.resultCount, 2500);
  assertEquals(record.pages, 3);
  assertEquals(record.truncated, true);
  assertEquals(record.nextCursor, "c3");
  assertEquals(record.sample.length, 2);
  assertEquals(record.searchId, "20260714T120000Z-abc123");
  assertEquals(record.rowsDataName, "logs-20260714T120000Z-abc123-rows");
});

Deno.test("runSearchLogs: stops at the last page and counts status codes", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const { fetch, sent } = sequenceFetch([
    {
      data: [
        ddLog("1", "info", { http: { status_code: 200 } }),
        ddLog("2", "error", { http: { status_code: 503 } }),
      ],
      meta: { page: { after: "c1" } },
    },
    {
      data: [
        ddLog("3", "info", { http: { status_code: 200 } }),
        ddLog("4", "info", {}),
      ],
      meta: { warnings: [{ code: "unknown_index", title: "Unknown index" }] },
    },
  ]);
  const { record } = await runSearchLogs(fetch, g(), {
    query: "x",
    limit: 50,
    maxRows: 1000,
    sampleSize: 5,
    cursor: "c0",
  }, now);
  assertEquals((sent[0].page as { cursor: string }).cursor, "c0");
  assertEquals(sent.length, 2);
  assertEquals(record.truncated, false);
  assertEquals(record.nextCursor, null);
  assertEquals(record.statusCodeCounts, { "200": 2, "503": 1, none: 1 });
  assertEquals(record.statusCounts, { info: 3, error: 1 });
  assertEquals(record.warnings, ["unknown_index: Unknown index"]);
});

Deno.test("makeRunId: data-name safe and unique per call", () => {
  const now = Date.parse("2026-07-14T12:00:00.123Z");
  const a = makeRunId(now);
  const b = makeRunId(now);
  assert(!/[:]/.test(a), "no colons in data names");
  assert(a.startsWith("20260714T120000Z-"));
  assert(a !== b, "same instant still gives distinct names");
});

Deno.test("formatSearchSummary: names the data and the resume cursor", () => {
  const text = formatSearchSummary({
    ok: true,
    ts: "t",
    searchId: "S",
    query: "q",
    service: null,
    env: null,
    window: { from: "f", to: "t" },
    maxRows: 10,
    pages: 1,
    resultCount: 10,
    truncated: true,
    nextCursor: "CUR",
    attributePaths: ["http.status_code"],
    statusCodeCounts: { "200": 9, "500": 1 },
    statusCounts: { info: 10 },
    serviceCounts: { company_cam: 10 },
    errorClassCounts: { "ActiveRecord::QueryCanceled": 3 },
    warnings: [],
    rowsDataName: "logs-S-rows",
    rowsPath: "/data/logs-S-rows/1/raw",
    sample: [],
  }, "datadog");
  assert(text.includes("http.status_code: 200×9, 500×1"));
  assert(text.includes("error.class: ActiveRecord::QueryCanceled×3"));
  assert(!text.includes("service:"), "one service is not worth a line");
  assert(text.includes("cursor=CUR"));
  assert(text.includes('name == "logs-S-rows"'));
  assert(text.includes("jq -c . /data/logs-S-rows/1/raw"));
  assert(text.split("\n").length < 12, "stays short");
});

// ── countLogs ─────────────────────────────────────────────────────────

Deno.test("parseFacets: bare reserved facets, @ for attributes, at most 4", () => {
  assertEquals(parseFacets("status, controller,\\@http.status_code"), [
    "status",
    "@controller",
    "@http.status_code",
  ]);
  assertThrows(() => parseFacets(" , "), Error, "needs a facet");
  assertThrows(() => parseFacets("a,b,c,d,e"), Error, "at most 4");
});

Deno.test("runCountLogs: groups by facet and reports logs outside the buckets", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const { fetch, sent } = sequenceFetch([
    { data: { buckets: [{ by: {}, computes: { c0: 120 } }] } },
    {
      data: {
        buckets: [
          { by: { "@http.status_code": 503 }, computes: { c0: 15 } },
          { by: { "@http.status_code": 200 }, computes: { c0: 100 } },
        ],
      },
    },
  ]);
  const rec = await runCountLogs(
    fetch,
    g(),
    {
      query: "service:company_cam \\@controller:HealthController",
      groupBy: "http.status_code",
      limit: 25,
      lookbackMinutes: 15,
    },
    now,
    () => "xyz",
  );
  assertEquals(
    sent[0].group_by,
    undefined,
    "first call is the ungrouped total",
  );
  assertEquals(sent[1].group_by, [{
    facet: "@http.status_code",
    limit: 25,
    sort: { aggregation: "count", order: "desc", type: "measure" },
  }]);
  assertEquals(
    (sent[1].filter as { query: string }).query,
    "service:company_cam @controller:HealthController",
  );
  assertEquals(rec.total, 120);
  assertEquals(rec.buckets.map((b) => b.count), [100, 15]);
  assertEquals(rec.otherCount, 5);
  assertEquals(rec.countId, "20260714T120000Z-xyz");
});

Deno.test("ddRequest: 408 explains slow wildcard queries", async () => {
  const fetchImpl: FetchLike = () =>
    Promise.resolve({
      ok: false,
      status: 408,
      text: () => Promise.resolve("Request Timeout"),
    });
  const err = await assertRejects(
    () =>
      runSearchLogs(fetchImpl, g(), {
        query: "*:*12345*",
        limit: 10,
        sampleSize: 5,
      }, Date.now()),
    Error,
  );
  assert(String(err).includes("408"));
  assert(String(err).includes("@user_id:12345"));
});

Deno.test("runErrorEvents: forces status:error and scopes to service", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const { fetch, calls } = stubFetch(
    200,
    JSON.stringify({
      data: [{
        id: "E9",
        attributes: {
          status: "error",
          message: "NPE",
          attributes: { error: { kind: "NullPointer" } },
        },
      }],
    }),
  );
  const rec = await runErrorEvents(fetch, g(), {
    service: "billing",
    limit: 50,
  }, now);
  assertEquals(rec.service, "billing");
  assertEquals(rec.resultCount, 1);
  assertEquals(rec.errors[0].errorKind, "NullPointer");
  const sentBody = JSON.parse(calls[0].body!);
  assertEquals(sentBody.filter.query, "status:error service:billing");
});

Deno.test("runValidateAuth: parses valid flag", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const { fetch, calls } = stubFetch(200, JSON.stringify({ valid: true }));
  const rec = await runValidateAuth(fetch, g(), now);
  assertEquals(rec.valid, true);
  assertEquals(rec.ddSite, "datadoghq.com");
  assert(calls[0].url.endsWith("/api/v1/validate"));
});

Deno.test("HTTP methods: missing secret throws BEFORE any fetch", async () => {
  let fetched = false;
  const fetchImpl: FetchLike = () => {
    fetched = true;
    return Promise.resolve({
      ok: true,
      status: 200,
      text: () => Promise.resolve("{}"),
    });
  };
  await assertRejects(
    () => runValidateAuth(fetchImpl, g({ ddApiKey: "" }), Date.now()),
    Error,
    "datadog-api-key",
  );
  assert(!fetched, "must not reach Datadog when a key is missing");
});

Deno.test("ddRequest: non-2xx surfaces status + body, 403 gets a hint", async () => {
  const fetchImpl: FetchLike = () =>
    Promise.resolve({
      ok: false,
      status: 403,
      text: () => Promise.resolve("Forbidden"),
    });
  const err = await assertRejects(
    () => runValidateAuth(fetchImpl, g(), Date.now()),
    Error,
  );
  assert(String(err).includes("403"));
  assert(String(err).includes("Forbidden"));
  assert(String(err).includes("app key"), "403 carries the actionable hint");
});

// ── correlateDeploys (with stubbed gh) ────────────────────────────────

Deno.test("runCorrelateDeploys: joins gh deployments+PRs and ranks", async () => {
  const now = Date.parse("2026-07-14T22:00:00Z");
  const gh: GhRunner = (args) => {
    if (args[0] === "api") {
      return Promise.resolve({
        ok: true,
        stdout: JSON.stringify([
          {
            sha: "8bbdc1d",
            created_at: "2026-07-14T20:12:29Z",
            ref: "8bbdc1d",
          },
          { sha: "old000", created_at: "2026-07-14T10:00:00Z", ref: "old000" },
        ]),
      });
    }
    return Promise.resolve({
      ok: true,
      stdout: JSON.stringify([{
        number: 25027,
        title: "Pin client",
        author: { login: "octocat" },
        mergedAt: "2026-07-14T20:09:45Z",
        mergeCommit: { oid: "8bbdc1d" },
      }]),
    });
  };
  const rec = await runCorrelateDeploys(gh, g(), {
    incidentStart: "2026-07-14T20:30:00Z",
    windowMinutes: 180,
    maxDeploys: 50,
    maxPrs: 50,
  }, now);
  assertEquals(rec.deployCount, 2);
  assertEquals(rec.prCount, 1);
  // old000 is >180m before → dropped; 8bbdc1d is ~17m before and PR-matched.
  assertEquals(rec.suspects.length, 1);
  assertEquals(rec.suspects[0].sha, "8bbdc1d");
  assertEquals(rec.suspects[0].prNumber, 25027);
  assertEquals(rec.suspects[0].prAuthor, "octocat");
  // Diagnostics: scans (2 deploys / 1 PR) are below the 50 caps, and the SHA
  // join found 8bbdc1d across all scanned rows → healthy, empty note.
  assertEquals(rec.deploysScanned, 2);
  assertEquals(rec.prsScanned, 1);
  assertEquals(rec.shaMatches, 1);
  assertEquals(rec.deploysInWindow, 1);
  assertEquals(rec.note, "");
});

Deno.test("runCorrelateDeploys: full deploy page → truncation note, empty suspects explained", async () => {
  const now = Date.parse("2026-07-14T22:00:00Z");
  // Return exactly maxDeploys (2) deploy rows, both OUTSIDE the window and none
  // matching the PR SHA — the small-cap under-fetch shape. suspects is empty,
  // but the note must explain the truncation rather than leave it ambiguous.
  const gh: GhRunner = (args) => {
    if (args[0] === "api") {
      return Promise.resolve({
        ok: true,
        stdout: JSON.stringify([
          { sha: "z1", created_at: "2026-07-14T10:00:00Z", ref: "z1" },
          { sha: "z2", created_at: "2026-07-14T09:00:00Z", ref: "z2" },
        ]),
      });
    }
    return Promise.resolve({
      ok: true,
      stdout: JSON.stringify([{
        number: 42,
        title: "Unrelated",
        author: { login: "carol" },
        mergedAt: "2026-07-14T08:00:00Z",
        mergeCommit: { oid: "nomatch" },
      }]),
    });
  };
  const rec = await runCorrelateDeploys(gh, g(), {
    incidentStart: "2026-07-14T21:00:00Z",
    windowMinutes: 90,
    maxDeploys: 2, // page comes back exactly full → truncation smell
    maxPrs: 50,
  }, now);
  assertEquals(rec.suspects.length, 0);
  assertEquals(rec.deploysInWindow, 0);
  assertEquals(rec.deploysScanned, 2);
  assertEquals(rec.shaMatches, 0);
  assert(rec.note.length > 0, "empty suspects is explained, not silent");
  assert(rec.note.includes("maxDeploys"), "note names the capped fetch");
  // Zero-match clause ALSO fires (both scans non-empty, no SHA overlap).
  assert(
    rec.note.includes("0 deploy↔PR SHA matches"),
    "zero-match clause fires",
  );
});

Deno.test("runCorrelateDeploys: uses configured githubRepo + deployEnvironment", async () => {
  const seen: string[][] = [];
  const gh: GhRunner = (args) => {
    seen.push(args);
    if (args[0] === "api") return Promise.resolve({ ok: true, stdout: "[]" });
    return Promise.resolve({ ok: true, stdout: "[]" });
  };
  await runCorrelateDeploys(
    gh,
    g({ githubRepo: "acme/widgets", deployEnvironment: "staging" }),
    {
      incidentStart: "2026-07-14T20:30:00Z",
      windowMinutes: 180,
      maxDeploys: 50,
      maxPrs: 50,
    },
  );
  assert(
    seen[0][1].includes("repos/acme/widgets/deployments"),
    "deployments call targets the configured repo",
  );
  assert(
    seen[0][1].includes("environment=staging"),
    "deployments call uses the configured environment",
  );
  assertEquals(seen[1][2], "--repo");
  assertEquals(seen[1][3], "acme/widgets");
});

Deno.test("runCorrelateDeploys: unconfigured repo/env throws before gh", async () => {
  let called = false;
  const gh: GhRunner = () => {
    called = true;
    return Promise.resolve({ ok: true, stdout: "[]" });
  };
  await assertRejects(
    () =>
      runCorrelateDeploys(gh, g({ githubRepo: "", deployEnvironment: "" }), {
        incidentStart: "2026-07-14T20:30:00Z",
        windowMinutes: 180,
        maxDeploys: 50,
        maxPrs: 50,
      }),
    Error,
    "githubRepo",
  );
  assert(!called, "must not shell out to gh when unconfigured");
});

Deno.test("runCorrelateDeploys: gh failure throws with the gh error", async () => {
  const gh: GhRunner = () =>
    Promise.resolve({ ok: false, error: "gh: not authenticated" });
  await assertRejects(
    () =>
      runCorrelateDeploys(gh, g(), {
        incidentStart: "2026-07-14T20:30:00Z",
        windowMinutes: 180,
        maxDeploys: 50,
        maxPrs: 50,
      }),
    Error,
    "not authenticated",
  );
});

Deno.test("runCorrelateDeploys: invalid incidentStart throws", async () => {
  const gh: GhRunner = () => Promise.resolve({ ok: true, stdout: "[]" });
  await assertRejects(
    () =>
      runCorrelateDeploys(gh, g(), {
        incidentStart: "nope",
        windowMinutes: 180,
        maxDeploys: 50,
        maxPrs: 50,
      }),
    Error,
    "invalid incidentStart",
  );
});

// ── nested Rails messages (synthetic fixtures, no real data) ──────────

/** A synthetic Semantic Logger error line, shaped like a Rails app's. */
function semanticLoggerMessage(): string {
  const full = JSON.stringify({
    application: "demo_app",
    environment: "production",
    level: "error",
    file: "/Demo-App/config/initializers/error_reporter.rb",
    named_tags: {
      dd: {
        env: "production",
        service: "demo_app",
        version: "9.9.1-0",
        trace_id: "0a1b2c3d000000001234abcd5678ef90",
        span_id: "42",
      },
    },
    name: "Rails",
    message: "ActionView::Template::Error: PG::QueryCanceled: timeout",
    payload: {
      controller: "WidgetsController",
      action: "index",
      path: "/widgets/7",
      duration_ms: 1234.5,
    },
    exception: {
      name: "ActionView::Template::Error",
      message:
        "PG::QueryCanceled: ERROR:  canceling statement due to timeout\n",
      stack_trace: [
        "/bundle/ruby/3.4.0/gems/activerecord-8.1/lib/pg.rb:1:in 'exec'",
        "/Demo-App/app/models/widget.rb:12:in 'Widget.slow'",
        "/Demo-App/app/controllers/widgets_controller.rb:5:in 'index'",
        "/Demo-App/config/middleware/noop.rb:3:in 'call'",
      ],
      cause: {
        name: "ActiveRecord::QueryCanceled",
        message: 'PG::QueryCanceled: ERROR:  canceling\nSELECT "widgets".* ' +
          'FROM "widgets" WHERE "widgets"."id" = 7\n',
        stack_trace: ["/Demo-App/app/models/widget.rb:12:in 'Widget.slow'"],
        cause: {
          name: "PG::QueryCanceled",
          message: "ERROR:  canceling statement due to timeout\n",
          stack_trace: ["/bundle/gems/pg/lib/pg.rb:9:in 'exec' PADDING_FRAME"],
        },
      },
    },
  });
  // Real lines carry raw newlines inside strings and are cut at a size limit.
  const raw = full.replace(/\\n/g, "\n");
  return raw.slice(0, raw.indexOf("PADDING_FRAME") + 4);
}

Deno.test("parseInnerMessage: repairs a truncated message with raw newlines", () => {
  const msg = semanticLoggerMessage();
  assertThrows(() => JSON.parse(msg), "fixture reproduces the jq failure");
  const im = parseInnerMessage(msg);
  assertEquals(im.format, "json-truncated");
  // deno-lint-ignore no-control-regex
  assert(!/[\x00-\x1f]/.test(im.sanitized), "no control characters left");
  const p = im.parsed as {
    exception: { cause: { cause: { name: string; stack_trace: string[] } } };
  };
  assertEquals(p.exception.cause.cause.name, "PG::QueryCanceled");
  assertEquals(p.exception.cause.cause.stack_trace, [
    "/bundle/gems/pg/lib/pg.rb:9:in 'exec' PADD",
  ]);
});

Deno.test("parseInnerMessage: closes cut keys, values, and escapes", () => {
  assertEquals(parseInnerMessage('{"a":"x","b":"abc\\u00').parsed, {
    a: "x",
    b: "abc",
  });
  assertEquals(parseInnerMessage('{"a":1,"bc').parsed, { a: 1 });
  assertEquals(parseInnerMessage('{"a":1,"b":').parsed, { a: 1 });
  // A number at the cut may be partial (2 of 25), so it is dropped.
  assertEquals(parseInnerMessage('{"a":[1,2').parsed, { a: [1] });
  const text = parseInnerMessage("boom\n\x1b[1mSELECT 1\x1b[0m\tx");
  assertEquals(text.format, "text");
  assertEquals(text.sanitized, "boom\\nSELECT 1\\tx");
});

Deno.test("parseLogsResponse: structured fields and attribute fallback from the nested message", () => {
  const [row] = parseLogsResponse(
    {
      data: [{
        id: "A",
        attributes: {
          timestamp: "t",
          service: "demo_app",
          status: "error",
          message: semanticLoggerMessage(),
          tags: ["env:production", "git.commit.sha:abcdef1234567"],
          attributes: { user_id: 11 },
        },
      }],
    },
    parseAttributePaths(
      "dd.trace_id,controller,http.url_details.path,error.kind,user_id",
    ),
  );
  assertEquals(row.messageFormat, "json-truncated");
  assertEquals(row.error, {
    class: "ActionView::Template::Error",
    message: "PG::QueryCanceled: ERROR:  canceling statement due to timeout",
    causes: ["ActiveRecord::QueryCanceled", "PG::QueryCanceled"],
  });
  assertEquals(row.appFrames, [
    "app/models/widget.rb:12:in 'Widget.slow'",
    "app/controllers/widgets_controller.rb:5:in 'index'",
  ]);
  assertEquals(row.version, "9.9.1-0");
  assertEquals(row.gitSha, "abcdef1234567");
  assertEquals(row.controller, "WidgetsController");
  assertEquals(row.action, "index");
  assertEquals(row.durationMs, 1234.5);
  assertEquals(row.sql, [
    'SELECT "widgets".* FROM "widgets" WHERE "widgets"."id" = 7',
  ]);
  assertEquals(row.traceId, "0a1b2c3d000000001234abcd5678ef90");
  assertEquals(row.attributes, {
    "http.status_code": null,
    "dd.trace_id": "0a1b2c3d000000001234abcd5678ef90",
    controller: "WidgetsController",
    "http.url_details.path": "/widgets/7",
    "error.kind": "ActionView::Template::Error",
    user_id: 11,
  });
});

Deno.test("parseLogsResponse: a top-level attribute wins over the nested message", () => {
  const [row] = parseLogsResponse(
    {
      data: [{
        id: "A",
        attributes: {
          message: JSON.stringify({ payload: { controller: "Inner" } }),
          attributes: { controller: "Facet" },
        },
      }],
    },
    ["controller"],
  );
  assertEquals(row.attributes.controller, "Facet");
});

Deno.test("parseLogsResponse: lograge exception pair, duration, and SQL", () => {
  const lograge = '{"method":"GET","path":"/widgets/7","controller":' +
    '"WidgetsController","action":"show","status":500,"duration":20030.44,' +
    '"git_sha":"0123abcd","exception":["ActiveRecord::StatementInvalid",' +
    '"PG::UndefinedColumn: ERROR:  column widgets.colour does not exist\n' +
    'LINE 1: SELECT \\"widgets\\".\\"colour\\" FROM \\"widgets\\" LIMIT 1"]}';
  const [row] = parseLogsResponse({
    data: [{ id: "L", attributes: { message: lograge } }],
  });
  assertEquals(row.messageFormat, "json");
  assertEquals(row.error.class, "ActiveRecord::StatementInvalid");
  assert(row.error.message?.startsWith("PG::UndefinedColumn"));
  assertEquals(row.controller, "WidgetsController");
  assertEquals(row.action, "show");
  assertEquals(row.durationMs, 20030.44);
  assertEquals(row.gitSha, "0123abcd");
  assertEquals(row.sql, ['SELECT "widgets"."colour" FROM "widgets" LIMIT 1']);
});

Deno.test("parseLogsResponse: plain-text error message yields class, message, SQL", () => {
  const [row] = parseLogsResponse({
    data: [{
      id: "T",
      attributes: {
        message:
          "PG::QueryCanceled: ERROR:  canceled\n\x1b[1mSELECT 1 FROM widgets\x1b[0m",
      },
    }],
  });
  assertEquals(row.messageFormat, "text");
  assertEquals(
    row.message,
    "PG::QueryCanceled: ERROR:  canceled\\nSELECT 1 FROM widgets",
  );
  assertEquals(row.error.class, "PG::QueryCanceled");
  assertEquals(row.error.message, "ERROR:  canceled\nSELECT 1 FROM widgets");
  assertEquals(row.sql, ["SELECT 1 FROM widgets"]);
});

// ── countLogs: groupBy on a path that is not a facet ──────────────────

Deno.test("runCountLogs: names the groupBy field that is not a facet and suggests one", async () => {
  const { fetch, sent } = sequenceFetch([
    { data: { buckets: [{ by: {}, computes: { c0: 15 } }] } },
    { data: { buckets: [] } }, // status + error.kind together: empty
    { data: { buckets: [{ by: { status: "error" }, computes: { c0: 15 } }] } },
    { data: { buckets: [] } }, // error.kind alone: empty
    { data: { buckets: [{ by: {}, computes: { c0: 15 } }] } }, // exception.name
  ]);
  const rec = await runCountLogs(
    fetch,
    g(),
    {
      query: "service:demo_app",
      groupBy: "status,error.kind",
      limit: 25,
      lookbackMinutes: 15,
    },
    Date.parse("2026-07-14T12:00:00Z"),
    () => "xyz",
  );
  assertEquals(rec.total, 15);
  assertEquals(rec.buckets, []);
  assertEquals(rec.missingFacets, ["@error.kind"]);
  assertEquals(
    (sent[4].group_by as Array<{ facet: string }>)[0].facet,
    "@exception.name",
  );
  assertEquals(sent.length, 5, "stops probing at the first working facet");
  assertEquals(rec.warnings.length, 1);
  assert(rec.warnings[0].includes("groupBy error.kind returned no buckets"));
  assert(rec.warnings[0].includes("groupBy=exception.name returns buckets"));
  assert(rec.warnings[0].includes("searchLogs with attributes=error.kind"));
});

Deno.test("runCountLogs: no probing when buckets come back", async () => {
  const { fetch, sent } = sequenceFetch([
    { data: { buckets: [{ by: {}, computes: { c0: 3 } }] } },
    { data: { buckets: [{ by: { status: "error" }, computes: { c0: 3 } }] } },
  ]);
  const rec = await runCountLogs(fetch, g(), {
    query: "q",
    groupBy: "status",
    limit: 25,
  });
  assertEquals(sent.length, 2);
  assertEquals(rec.missingFacets, []);
  assertEquals(rec.warnings, []);
});

// ── getTrace ──────────────────────────────────────────────────────────

Deno.test("buildTraceQuery: matches hex and decimal forms in every location", () => {
  // Expected decimal computed independently: int("1234abcd5678ef90", 16).
  const q = buildTraceQuery("0A1B2C3D000000001234ABCD5678EF90");
  for (
    const part of [
      "trace_id:0a1b2c3d000000001234abcd5678ef90",
      "@dd.trace_id:0a1b2c3d000000001234abcd5678ef90",
      '"0a1b2c3d000000001234abcd5678ef90"',
      "trace_id:1311862289879068560",
      "@dd.trace_id:1311862289879068560",
    ]
  ) assert(q.includes(part), part);
  // format(1311768467294899695, "016x") == "1234567890abcdef"
  const d = buildTraceQuery("dd.trace_id:1311768467294899695");
  assert(d.includes("@dd.trace_id:1311768467294899695"));
  assert(d.includes("trace_id:1234567890abcdef"));
  // 16 decimal digits read as decimal, not hex:
  // format(1234567890123456, "016x") == "000462d53c8abac0"
  assert(buildTraceQuery("1234567890123456").includes("000462d53c8abac0"));
  assertThrows(() => buildTraceQuery("not-a-trace"), Error, "traceId");
});

Deno.test("runGetTrace: searches across services over 24h and counts services", async () => {
  const now = Date.parse("2026-07-14T12:00:00Z");
  const { fetch, sent } = sequenceFetch([{
    data: [
      ddLog("B", "error", {}),
      {
        id: "W",
        attributes: { timestamp: "t0", service: "worker", status: "info" },
      },
    ],
  }]);
  const { record, rows } = await runGetTrace(
    fetch,
    g(),
    {
      traceId: "0a1b2c3d000000001234abcd5678ef90",
      maxRows: 1000,
      sampleSize: 5,
      lookbackMinutes: 1440,
    },
    now,
    () => "abc",
  );
  const body = sent[0] as {
    filter: { query: string; from: string };
    page: { limit: number };
  };
  assert(body.filter.query.startsWith("(trace_id:0a1b2c3d"));
  assert(!body.filter.query.includes("service:"), "not scoped to a service");
  assertEquals(body.filter.from, "2026-07-13T12:00:00.000Z");
  assertEquals(body.page.limit, 1000);
  assertEquals(rows.length, 2);
  assertEquals(record.serviceCounts, { company_cam: 1, worker: 1 });
});

Deno.test("formatTraceTimeline: oldest first, with controller and error", () => {
  const [a, b] = parseLogsResponse({
    data: [
      {
        id: "2",
        attributes: {
          timestamp: "2026-01-01T00:00:02Z",
          service: "api",
          status: "error",
          message: "Foo::Bar: nope",
        },
      },
      {
        id: "1",
        attributes: {
          timestamp: "2026-01-01T00:00:01Z",
          service: "web",
          status: "info",
          attributes: { controller: "WidgetsController", action: "show" },
        },
      },
    ],
  });
  const lines = formatTraceTimeline([a, b]).split("\n");
  assertEquals(
    lines[1],
    "  2026-01-01T00:00:01Z web info WidgetsController#show",
  );
  assertEquals(lines[2], "  2026-01-01T00:00:02Z api error Foo::Bar");
});

// ── rows file path ────────────────────────────────────────────────────

Deno.test("absolutePath: resolves a repo-relative data path", () => {
  assertEquals(
    absolutePath(".swamp/data/x/1/raw", "/repo"),
    "/repo/.swamp/data/x/1/raw",
  );
  assertEquals(
    absolutePath("../../.swamp-local/x/1/raw", "/Users/me/git/repo"),
    "/Users/me/.swamp-local/x/1/raw",
  );
  assertEquals(absolutePath("/abs/raw", "/repo"), "/abs/raw");
  assertEquals(absolutePath("./d/raw", "/a 100%/repo"), "/a 100%/repo/d/raw");
});

// ── correlateDeploys: which commit was live at a time ─────────────────

Deno.test("liveWindowAt: live from success until inactive", () => {
  const statuses = [
    { state: "inactive", createdAt: "2026-07-14T03:00:00Z" },
    { state: "success", createdAt: "2026-07-14T01:00:00Z" },
  ];
  assertEquals(liveWindowAt(statuses, Date.parse("2026-07-14T02:00:00Z")), {
    liveSince: "2026-07-14T01:00:00Z",
    replacedAt: "2026-07-14T03:00:00Z",
  });
  assertEquals(
    liveWindowAt(statuses, Date.parse("2026-07-14T00:30:00Z")),
    null,
  );
  assertEquals(
    liveWindowAt(statuses, Date.parse("2026-07-14T03:00:00Z")),
    null,
  );
  assertEquals(
    liveWindowAt(
      [{ state: "failure", createdAt: "2026-07-14T01:00:00Z" }],
      Date.parse("2026-07-14T02:00:00Z"),
    ),
    null,
  );
});

Deno.test("runCorrelateDeploys: liveDeploy skips a deployment still rolling out", async () => {
  // newer (created 01:36) only succeeded at 01:53, so at 01:45 the older
  // deployment (success 01:11, inactive 01:53) was still serving.
  const statuses: Record<string, unknown[]> = {
    "30": [
      { state: "success", created_at: "2026-07-14T01:53:13Z" },
    ],
    "20": [
      { state: "inactive", created_at: "2026-07-14T01:53:13Z" },
      { state: "success", created_at: "2026-07-14T01:11:56Z" },
    ],
  };
  const gh: GhRunner = (args) => {
    const m = /deployments\/(\d+)\/statuses/.exec(args[1] ?? "");
    if (m) {
      return Promise.resolve({
        ok: true,
        stdout: JSON.stringify(statuses[m[1]]),
      });
    }
    if (args[0] === "api") {
      return Promise.resolve({
        ok: true,
        stdout: JSON.stringify([
          { id: 30, sha: "newer00", created_at: "2026-07-14T01:36:10Z" },
          { id: 20, sha: "older00", created_at: "2026-07-14T00:56:05Z" },
        ]),
      });
    }
    return Promise.resolve({
      ok: true,
      stdout: JSON.stringify([{
        number: 7,
        title: "Widget tweak",
        author: { login: "dev" },
        mergedAt: "2026-07-14T00:40:00Z",
        mergeCommit: { oid: "older00" },
      }]),
    });
  };
  const rec = await runCorrelateDeploys(gh, g(), {
    incidentStart: "2026-07-14T01:45:00Z",
    windowMinutes: 180,
    maxDeploys: 50,
    maxPrs: 50,
  });
  assertEquals(rec.liveDeploy, {
    sha: "older00",
    deploymentId: 20,
    createdAt: "2026-07-14T00:56:05Z",
    liveSince: "2026-07-14T01:11:56Z",
    replacedAt: "2026-07-14T01:53:13Z",
    basis: "status",
    prNumber: 7,
    prTitle: "Widget tweak",
  });
});

Deno.test("runCorrelateDeploys: pages deployments past 100 and explains a missing liveDeploy", async () => {
  const calls: string[] = [];
  const page = (n: number, start: number) =>
    Array.from({ length: n }, (_, i) => ({
      sha: `s${start + i}`,
      created_at: new Date(
        Date.parse("2026-07-20T00:00:00Z") - (start + i) * 60_000,
      )
        .toISOString(),
    }));
  const gh: GhRunner = (args) => {
    if (args[0] === "api") {
      calls.push(args[1]);
      const stdout = args[1].includes("&page=1") ? page(100, 0) : page(20, 100);
      return Promise.resolve({ ok: true, stdout: JSON.stringify(stdout) });
    }
    return Promise.resolve({ ok: true, stdout: "[]" });
  };
  const rec = await runCorrelateDeploys(gh, g(), {
    incidentStart: "2026-07-01T00:00:00Z",
    windowMinutes: 180,
    maxDeploys: 150,
    maxPrs: 50,
  });
  assertEquals(calls.length, 2);
  assert(calls[0].includes("per_page=100&page=1"));
  assert(calls[1].includes("per_page=100&page=2"));
  assertEquals(rec.deployCount, 120);
  assertEquals(rec.liveDeploy, null);
  assert(rec.note.includes("incidentStart is before the oldest"));
  assert(rec.note.includes("raise maxDeploys"));
});
