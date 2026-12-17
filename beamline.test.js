import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import assert from "node:assert/strict";
import { afterEach, beforeEach, test } from "node:test";
import { handle, Quota, _test } from "./beamline.js";

const HELLO_SHA = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

// Node's fetch stalls a second concurrent request to a backend until the event
// loop wakes (up to ~200ms), which the hedge timings below would otherwise
// race against. local.js does the same while it has work in flight.
setInterval(() => {}, 1).unref();

beforeEach(() => {
  _test.muteLogs(true);
});

afterEach(() => {
  _test.reset();
});

test("a worker with no request history for a size is ranked on its idle work", () => {
  const thin = { jobs: 1, avg_ms: 900, recent: { samples: 1, p80_ms: 900, mean_ms: 900 } };
  const settled = (ms) => ({ jobs: 40, avg_ms: ms, recent: { samples: 40, p80_ms: ms, mean_ms: ms } });
  const hint = { bytes: 512 * 1024 };
  // Nothing to go on but idle work: the starved worker still gets a number,
  // which is the whole point - otherwise it is never tried and never measured.
  assert.equal(
    _test.classMs({ avg_job_ms_by_size: { le_1mb: thin }, avg_job_ms_by_size_idle: { le_1mb: settled(4200) } }, hint),
    4200,
  );
  // Real load beats idle where both are settled: idle work runs uncontended.
  assert.equal(
    _test.classMs({ avg_job_ms_by_size: { le_1mb: settled(7000) }, avg_job_ms_by_size_idle: { le_1mb: settled(4200) } }, hint),
    7000,
  );
  // A worker too old to publish an idle series behaves exactly as before.
  assert.equal(_test.classMs({ avg_job_ms_by_size: { le_1mb: settled(7000) } }, hint), 7000);
  assert.equal(_test.classMs({ avg_job_ms_by_size: { le_1mb: thin } }, hint), null);
});
test("a decision is filed under scan's canonical spelling as well as the caller's", () => {
  const body = JSON.stringify({ purl: "pkg:golang/github.com/gofrs/uuid@v4.4.0+incompatible", sha256: "a".repeat(64), status: "analyzed", severity: "benign", fires_at: -1 });
  const urls = (keys) => keys.map((k) => k.url);
  const purlKeys = (keys) => urls(keys).filter((u) => new URL(u).searchParams.has("purl"));
  // Scan's spelling and the stored row's agree with the normalizer: one key.
  const locator = { type: "purl", value: _test.normalizePurl("pkg:golang/github.com/gofrs/uuid@v4.4.0+incompatible") };
  const requested = _test.v1CachePath(null, [locator], "all");
  const same = _test.v1CacheAliasPaths("https://b.example", requested, locator, body, "all", "pkg:golang/github.com/gofrs/uuid@v4.4.0%2Bincompatible");
  assert.equal(purlKeys(same).length, 1);
  assert.match(purlKeys(same)[0], /v4\.4\.0%252Bincompatible/);
  // A spelling only scan knows still gets its own key.
  const other = _test.v1CacheAliasPaths("https://b.example", requested, locator, body, "all", "pkg:golang/github.com/gofrs/UUID@v4.4.0%2Bincompatible");
  const added = urls(other).filter((u) => !urls(same).includes(u));
  assert.equal(added.length, 1);
  assert.match(added[0], /UUID/);
});

test("a canonical purl that is not a purl is not made into a cache key", () => {
  const body = JSON.stringify({ sha256: "b".repeat(64), status: "analyzed", severity: "benign", fires_at: -1 });
  const locator = { type: "purl", value: "pkg:npm/left-pad@1.3.0" };
  const base = _test.v1CacheAliasPaths("https://b.example", "/v1/lookup?purl=x", locator, body, "all");
  for (const bad of ["", "   ", "not-a-purl", "https://evil.example/x", "pkg:" + "a".repeat(600)]) {
    assert.equal(_test.cleanPurl(bad), null, `rejects ${JSON.stringify(bad)}`);
    const got = _test.v1CacheAliasPaths("https://b.example", "/v1/lookup?purl=x", locator, body, "all", _test.cleanPurl(bad));
    assert.deepEqual(got.map((k) => k.url), base.map((k) => k.url));
  }
  assert.equal(_test.cleanPurl("pkg:golang/x.io/y@v1%2Bz"), "pkg:golang/x.io/y@v1%2Bz");
});
test("scan timeout default is 1800s", () => {
  assert.equal(_test.DEFAULT_SCAN_TIMEOUT_MS, 1_800_000);
});

test("an exact-artifact verdict cannot warm the release's PURL cache", () => {
  const purl = "pkg:pypi/litellm@1.107.0";
  const sha = "a".repeat(64);
  const body = JSON.stringify({ purl, sha256: sha, status: "analyzed", fires_at: -1 });
  for (const [path, locator] of [
    [_test.v1CachePath(sha, [], "references"), null],
    [_test.v1CachePath(sha, [{ type: "purl", value: purl }], "references"), { type: "purl", value: purl }],
    [_test.v1CachePath(null, [{ type: "url", value: "https://example.test/payload.whl" }], "references"), { type: "url", value: "https://example.test/payload.whl" }],
  ]) {
    const keys = _test.v1CacheAliasPaths("https://b.example", path, locator, body, "references", purl);
    assert.ok(!keys.some((key) => {
      const query = new URL(key.url).searchParams;
      return query.has("purl") && !query.has("sha256");
    }), path);
    assert.ok(keys.some((key) => new URL(key.url).searchParams.get("sha256") === sha));
  }
});

test("PURL cache keys separate answers listing every file from answers filed before", () => {
  const locator = { type: "purl", value: "pkg:pypi/litellm@1.107.0" };
  assert.match(_test.v1CachePath(null, [locator], "references"), /purl_selection=files/);
  assert.doesNotMatch(_test.v1CachePath(null, [locator], "references"), /purl_selection=critical/);
  assert.doesNotMatch(_test.v1CachePath(null, [locator], null), /purl_selection/);
  assert.doesNotMatch(_test.v1CachePath(HELLO_SHA, [locator], "references"), /purl_selection/);
  assert.doesNotMatch(_test.v1CachePath(HELLO_SHA, [], "references"), /purl_selection/);
});

test("GET /healthz", async () => {
  const res = await handle(new Request("http://beamline/healthz"), {}, {});
  assert.equal(res.status, 200);
  assert.equal((await res.json()).status, "ok");
});

test("GET / serves the public API documentation", async () => {
  const res = await handle(new Request("http://beamline/"), { BEAMLINE_TOKEN: "secret" }, {});
  assert.equal(res.status, 200);
  assert.match(res.headers.get("content-type"), /^text\/html/);
  const body = await res.text();
  assert.match(body, /<title>Atomdrift API/);
  assert.doesNotMatch(body, /Beamline|Hopper|\bScan\b/, "no internal names");
  assert.match(body, /Find 0-day malware in the software supply chain/);
  assert.doesNotMatch(body, /class="hero-points"|class="facts"|id="use-cases"/);
  assert.doesNotMatch(body, /false_positive_budget|fpr=/, "undocumented policy parameters");
  assert.match(body, /href="#false-positive-budget"/);
  assert.match(body, /level=7/);
  assert.match(body, /Following references/);
  assert.match(body, /<code>\?follow=<\/code> controls/);
  assert.match(body, /href="https:\/\/sha256\.is\/api"/);
  assert.match(body, /href="https:\/\/console\.atomdrift\.com\/plans"/);
  assert.match(body, /"schema": 3/);
  assert.match(body, /mailto:support@isotope13\.io/);
  // Nearly every reader is new to all of it, so no section is marked new.
  assert.doesNotMatch(body, /new-label/);
  assert.match(body, /<a class="token-link" href="https:\/\/console\.atomdrift\.com\/">Get a token<\/a>/);
  assert.equal((body.match(/class="heading-link"/g) || []).length, (body.match(/<h[123](?:\s|>)/g) || []).length);
  assert.match(body, /href="#lookup-url"/);
  assert.match(body, /href="#content-upload"/);
  assert.match(body, /follow=all/);
  assert.match(body, /Authentication is required/);
  assert.match(body, /Authorization: Bearer/);
  assert.match(body, /class="run-button"/);
  assert.match(body, /class="request"/);
  assert.match(body, /overflow-wrap:anywhere/);
  assert.match(body, /class="route-example"/);
  assert.doesNotMatch(body, /Runnable curl|class="runbar"/);
  assert.match(body, /class="response"/);
  assert.match(body, /class="meanings"/);
  assert.match(body, /status: "analyzed"/);
  assert.match(body, /runner\.has-response/);
  assert.match(body, /runner\.hasAttribute\("data-stream"\) \? output\.scrollHeight : 0/);
  assert.match(body, /data-path="\/v1\/lookup\?url=/);
  assert.match(body, /data-path="\/v1\/lookup\?sha256=/);
  assert.match(body, /application\/x-ndjson/);
  assert.match(body, /--code:#fafaf9/);
  assert.match(body, /<title>[^<]*· atomdrift<\/title>/);
  assert.match(body, /atom<span class="brand-accent">drift<\/span>/);
  assert.doesNotMatch(body, /isotope<sup>13|isotope¹³/);
  assert.match(body, /grid-template-columns:136px minmax\(0,1fr\)/);
  assert.match(body, /p \{[^}]*max-width:none/);
  assert.doesNotMatch(body, /healthz/);
});

// One page, two names: a reader copies examples that call the host they are
// reading, and is told which host their plan uses and where to get a token.
test("GET / names the host it is served from in every example", async () => {
  for (const [host, origin] of [
    ["api.atomdrift.com", "https://api.atomdrift.com"],
    ["api.atomdrift.org", "https://api.atomdrift.org"],
    ["beamline", "https://api.atomdrift.org"],
  ]) {
    const body = await (await handle(new Request(`https://${host}/`), {}, {})).text();
    const named = new Set(body.match(/https:\/\/api\.atomdrift\.(?:com|org)(?=["/<\s])/g));
    assert.deepEqual([...named], [origin], host);
    assert.match(body, /<code>api\.atomdrift\.com<\/code> for Zero-Day plans, <code>api\.atomdrift\.org<\/code> otherwise/);
    assert.match(body, origin.endsWith(".com") ? /these examples read it from <code>\$ATOMDRIFT_TOKEN<\/code>\./ : /without a token, calls are limited per IP\./);
    assert.doesNotMatch(body, /dash\.isotope13\.io/);
    // A Zero-Day plan's examples send its token; elsewhere they run without one.
    const examples = body.match(/<code>curl [^<]*<\/code>/g);
    const sent = examples.filter((example) => example.includes('-H "Authorization: Bearer $ATOMDRIFT_TOKEN"'));
    assert.equal(sent.length, origin.endsWith(".com") ? examples.length : 1, host);
  }
});

// The console shows the reference inside its own page, from this one source.
test("GET /docs.html is the reference without the page around it", async () => {
  for (const [host, origin] of [
    ["api.atomdrift.com", "https://api.atomdrift.com"],
    ["api.atomdrift.org", "https://api.atomdrift.org"],
  ]) {
    const res = await handle(new Request(`https://${host}/docs.html`), {}, {});
    assert.equal(res.status, 200);
    assert.match(res.headers.get("content-type"), /^text\/html/);
    assert.match(res.headers.get("content-security-policy"), /default-src 'none'/);
    const body = await res.text();
    assert.match(body, /^\s*<aside class="toc"/);
    assert.match(body, /<section id="lookup">/);
    assert.match(body, /<section id="errors">/);
    assert.match(body, /2,048\/day anonymous, 4,096\/day with a free token/);
    // Already chosen there: the host, and a token in every example.
    assert.doesNotMatch(body, /Zero-Day plans|Full API reference|Start here/);
    assert.match(body, /<p>Examples read your token from <code>\$ATOMDRIFT_TOKEN<\/code>\.<\/p>/);
    // Nothing that runs, and nothing that belongs to a page of its own.
    assert.doesNotMatch(body, /<script|<style|<main|<h1|<html|<header|run-button|file-picker|class="response"|eyebrow/);
    // Whoever reads it there has an account, so every example sends a token.
    const examples = body.match(/<code>curl [^<]*<\/code>/g);
    assert.ok(examples.length > 0 && examples.every((example) => example.includes('-H "Authorization: Bearer $ATOMDRIFT_TOKEN"')));
    assert.deepEqual([...new Set(body.match(/https:\/\/api\.atomdrift\.(?:com|org)(?=["/<\s])/g))], [origin]);
  }
  assert.equal((await handle(new Request("https://api.atomdrift.org/docs.html", { method: "POST" }), {}, {})).status, 405);
});

test("GET / describes an open deployment as unauthenticated", async () => {
  const res = await handle(new Request("http://beamline/"), {}, {});
  const body = await res.text();
  assert.match(body, /without a token, calls are limited per IP/);
  assert.match(body, /2,048\/day anonymous, 4,096\/day with a free token/);
  assert.doesNotMatch(body, /Authentication is required/);
});

test("GET / shows curl line continuations only when the full command will not fit", async () => {
  const body = await (await handle(new Request("https://api.atomdrift.org/"), {}, {})).text();
  const script = body.match(/<script>([\s\S]*?)<\/script>/)[1];
  const codes = [...body.matchAll(/<pre><code>([\s\S]*?)<\/code><\/pre>/g)].map(([, raw]) => {
    const text = raw.replaceAll("&amp;", "&").replaceAll("&quot;", '"');
    const pre = { clientWidth: 828 };
    return { textContent: text, parentElement: pre };
  });
  const curlCodes = codes.filter((c) => c.textContent.startsWith("curl "));
  assert.ok(curlCodes.length >= 7);

  let resizeCallback = null;
  const observed = [];
  let probeCode = null;
  const makeEl = (tag) => {
    const el = {
      tag,
      textContent: "",
      style: { cssText: "" },
      setAttribute() {},
      append(child) {
        if (child.tag === "code") probeCode = child;
      },
      // 8px per character for deterministic width checks.
      getBoundingClientRect() {
        return { width: this.textContent.length * 8 };
      },
    };
    return el;
  };
  const document = {
    querySelectorAll(sel) {
      if (sel === "[data-runner]") return [];
      if (sel === "pre > code") return codes;
      return [];
    },
    createElement: makeEl,
    body: { append() {} },
  };
  class ResizeObserver {
    constructor(cb) {
      resizeCallback = cb;
    }
    observe(target) {
      observed.push(target);
    }
  }
  const getComputedStyle = () => ({ paddingLeft: "20px", paddingRight: "8px" });
  const runScript = new Function("document", "window", "getComputedStyle", "ResizeObserver", script);
  runScript(document, { addEventListener() {} }, getComputedStyle, ResizeObserver);

  // At 800px available (100 chars): Lookup PURL (78) and Analyze PURL (88) fit on one line.
  assert.equal(curlCodes[0].textContent, 'curl -sS "https://api.atomdrift.org/v1/lookup?purl=pkg%3Anpm%2Faxios%401.22.0"');
  assert.doesNotMatch(curlCodes[0].textContent, /\\/);
  assert.match(curlCodes[1].textContent, / \\\n {2}/);
  assert.equal(curlCodes[3].textContent, 'curl -sN -X POST "https://api.atomdrift.org/v1/analyze?purl=pkg%3Acargo%2Ftokio%401.54.1"');
  assert.equal(probeCode.textContent, "");

  // Narrowing below 78 chars restores the backslash break.
  for (const pre of observed) pre.clientWidth = 500;
  resizeCallback(observed.map((target) => ({ target })));
  for (const code of curlCodes) assert.match(code.textContent, / \\\n {2}/);

  // Widening enough for every example drops every backslash break.
  for (const pre of observed) pre.clientWidth = 2000;
  resizeCallback(observed.map((target) => ({ target })));
  for (const code of curlCodes) {
    assert.doesNotMatch(code.textContent, /\\|\n/);
    assert.match(code.textContent, /^curl /);
  }
});

test("BEAMLINE_TOKEN accepts a comma-separated list", () => {
  assert.deepEqual(_test.tokenList("alpha, beta,gamma"), ["alpha", "beta", "gamma"]);
  assert.deepEqual(_test.tokenList("solo"), ["solo"]);
  assert.deepEqual(_test.tokenList(""), []);
});

test("/_/health answers alongside /healthz", async () => {
  const res = await handle(new Request("http://beamline/_/health"), {}, {});
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { status: "ok" });
});

const DEAD = "http://127.0.0.1:1";

test("unknown route is 404 and names the routes", async () => {
  const res = await handle(new Request("http://beamline/nope"), {}, {});
  assert.equal(res.status, 404);
  const { error } = await res.json();
  assert.equal(error.code, "no_such_route");
  assert.match(error.message, /\/v1\/lookup, \/v1\/analyze and \/v1\/appeal/);
  // Served, but not offered: callers appeal instead.
  assert.doesNotMatch(error.message, /flush/);
});

// The mistake a first-time caller actually makes. `curl /lookup?purl=...` is
// the right question at the wrong path, and a bare "not found" sends them
// hunting for a misspelling that isn't there.
test("a dropped version prefix says so", async () => {
  for (const path of ["/lookup", "/analyze"]) {
    const res = await handle(new Request(`http://beamline${path}?purl=pkg:npm/x@1`), {}, {});
    assert.equal(res.status, 404);
    const { error } = await res.json();
    assert.equal(error.code, "no_such_route");
    assert.match(error.message, new RegExp(`Did you mean /v1${path}\\?`));
  }
});

test("the documentation page ignores query parameters", async () => {
  const res = await handle(new Request("http://beamline/?purl=pkg:npm/left-pad@1.3.0"), {}, {});
  assert.equal(res.status, 200);
  assert.match(await res.text(), /Find 0-day malware in the software supply chain/);
});

// Every knob is read from the environment at the point of use, so a typo in a
// deploy becomes a silently different timeout rather than a startup failure.
// The rule that keeps that survivable: anything unparseable falls back to the
// built-in default, and only a genuine number wins. Zero is a genuine number —
// it is how a knob gets turned off — while a negative one is a typo.
// A breaker that survives its own cooldown is a worker that never recovers: it
// needs five failures the first time and one thereafter, and the successes that
// would clear the count are exactly what the open breaker prevents.
test("a breaker gives a recovered worker its record back", async () => {
  const b = _test.makeBreaker();
  for (let i = 0; i < _test.BREAKER_FAILS; i++) b.fail();
  assert.equal(b.open(), true, "five failures should trip it");

  // Cool down. BREAKER_COOL_MS is 10s, so drive it through the same door a
  // caller would rather than sleeping: a fresh breaker cooled by construction.
  const c = _test.makeBreaker();
  for (let i = 0; i < _test.BREAKER_FAILS - 1; i++) c.fail();
  assert.equal(c.open(), false, "under the threshold is not tripped");
  c.ok();
  for (let i = 0; i < _test.BREAKER_FAILS - 1; i++) c.fail();
  assert.equal(c.open(), false, "a success cleared the count");
});

// A server's own counters describe the server, not the machine it is on.
//
// Measured on a 64-core node: slots=64, slots_free=64, in_flight=0 — and load1
// at 50, because a 16-worker puller and a batch scan were sharing the box.
// Every field the server reported was true and a router reading only those
// fields would have called it idle.
test("occupancy sees the machine, not just the server", () => {
  const cores = 64;
  const idleLooking = { slots: cores, slots_free: cores, in_flight: 0, load1: 50, physical_cpus: cores };
  assert.ok(
    _test.occupancy(idleLooking) > 0.7,
    `scored ${_test.occupancy(idleLooking)} for a node with 50 of 64 cores busy`,
  );

  // Its own work is measured against its cores: eight analyses on sixty-four
  // cores is an eighth busy, however many slots it advertised. (Whether it can
  // *accept* another is capability()'s question, asked of slots_free.)
  const serving = { slots: 8, slots_free: 0, in_flight: 8, load1: 1, physical_cpus: 64 };
  assert.equal(_test.occupancy(serving), 0.125, "eight running on sixty-four cores");
  // And on four cores, three running is most of the box — the case that let
  // a small server win the fleet on its averages and then fall over.
  assert.equal(_test.occupancy({ slots: 12, slots_free: 9, in_flight: 3, load1: 3, physical_cpus: 4 }), 0.75);

  // Not added: the server's own analyses show up in load1 too, so summing
  // would charge for them twice.
  const both = { slots: 64, slots_free: 32, in_flight: 32, load1: 32, physical_cpus: 64 };
  assert.equal(_test.occupancy(both), 0.5, "the same work was counted twice");

  // A worker too old to report a core count contributes no host term rather
  // than a guess, and is still ranked on what it does report.
  const old = { slots: 16, slots_free: 8, in_flight: 8, load1: 40 };
  assert.equal(_test.occupancy(old), 0.5);
  // And an idle one is idle.
  assert.equal(_test.occupancy({ slots: 16, slots_free: 16, in_flight: 0, load1: 0, physical_cpus: 16 }), 0);
});

// Busy and broken wear the same answer and are not the same claim.
//
// A worker that refuses has told us it has capacity and is using it; a slot
// will free. The old budget gave up after five attempts — about 30 seconds —
// while an analysis runs 8s at p50 and 53s at p90, so a saturated fleet was
// reported as "we could not find out" about work nobody had refused on its
// merits.
test("a fleet that is merely full is waited on, not given up on", async () => {
  let refusals = 0;
  const worker = await mockBackend({
    status: { state: "unknown" },
    analyzeStatus: () => (++refusals <= 8 ? 429 : 200),
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/busy@1.0.0"}'],
  });
  // SCAN_RETRIES is 5, so eight refusals outlast the old budget entirely.
  const env = testEnv(DEAD, { SCAN_URL: worker.url, SCAN_RETRY_BASE_MS: "1", SCAN_TIMEOUT_MS: "600000" });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fbusy%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    const decided = JSON.parse((await res.text()).trim().split("\n").pop());
    assert.equal(decided.status, "analyzed", "gave up on a fleet that was only busy");
    assert.ok(refusals > _test.BREAKER_FAILS, `only ${refusals} refusals; the budget did not stretch`);
  } finally {
    await worker.close();
  }
});

// And a refusal is not a fault: a worker answering "at capacity" promptly and
// correctly is the opposite of what a breaker exists to detect. Counting it
// took healthy workers out of the pool exactly when the fleet could least
// afford to lose them.
test("being at capacity does not trip a worker's breaker", async () => {
  const full = await mockBackend({ status: { state: "unknown" }, analyzeStatus: 429 });
  const env = testEnv(DEAD, { SCAN_URL: full.url, SCAN_RETRY_BASE_MS: "1", SCAN_TIMEOUT_MS: "1" });
  try {
    await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fbusy%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(
      _test.breakerFor(full.url).open(),
      false,
      "a busy worker was recorded as a broken one",
    );
  } finally {
    await full.close();
  }
});

// A worker with two lookups behind it must still be reachable.
//
// Measured in production after a fleet restart: a worker reporting a real 71ms
// lookup average was estimated at 1326ms — its *analysis* average, reached by a
// fallback chain that walked past the guard saying never to do that — and a
// worker with no history at all at a flat 5000ms. Against a 116ms incumbent
// neither could ever win, so neither was ever asked, so neither ever gathered
// the samples that would have corrected it. 400 of 400 lookups went to the
// slower worker.
test("a thin lookup average still beats an analysis average", () => {
  const thin = { lookup_samples: 2, avg_lookup_ms: 71, recent: { samples: 40, p80_ms: 1326 }, avg_job_ms: 1326 };
  const settled = { lookup_samples: 200, avg_lookup_ms: 86, recent_lookup: { samples: 779, p80_ms: 116 } };
  const mix = _test.jobMix([thin, settled]);
  const hint = { lookup: true };

  const thinEst = _test.predictMs(thin, hint, mix);
  assert.ok(thinEst < 200, `predicted ${thinEst}ms for a worker measuring 71ms`);
  assert.ok(
    thinEst < _test.predictMs(settled, hint, mix),
    "the faster worker has to be able to win, or it never gets a sixth sample",
  );

  // Thin, though, is not trusted: it ranks, but it does not earn the jitter
  // that damps herding between workers we actually have evidence for.
  assert.equal(_test.hasHistory(thin, hint, mix), false);
  assert.equal(_test.hasHistory(settled, hint, mix), true);

  // And with nothing measured at all, a lookup still must not be priced from
  // an analysis average.
  const none = { recent: { samples: 40, p80_ms: 9000 }, avg_job_ms: 9000, avg_job_samples: 40 };
  assert.equal(_test.predictMs(none, hint, mix), _test.UNKNOWN_JOB_MS);
});

// The tie band decides when two workers are close enough that picking the
// nominally-faster one is noise-chasing, and jitter should break the tie
// instead. A flat 250ms was a fair description of that for analyses and wider
// than the whole dynamic range of a lookup, so every pair of lookups tied and
// the ranking became a coin toss. Measured live: estimates of 29ms, 57ms and
// 105ms dispatched slowest-but-one first.
test("a tie is proportional to what is being compared", () => {
  // Lookups: tens of milliseconds, and the differences are real.
  assert.equal(_test.tiedEst(29, 57), false, "2x is not a tie");
  assert.equal(_test.tiedEst(57, 105), false);
  assert.equal(_test.tiedEst(95, 100), true, "5% is noise");

  // Analyses: seconds, where 250ms really is a tie and the band stays there.
  assert.equal(_test.tiedEst(8000, 8100), true, "100ms in 8s is a tie");
  assert.equal(_test.tiedEst(3000, 8000), false, "but 5s is not");

  // The band narrows for small estimates and never widens for large ones. A
  // 1000ms gap between two ~18s analyses is the capacity term deciding the
  // route, not noise — widening the band there would discard it.
  assert.equal(_test.tiedEst(18375, 19375), false, "the capacity term must survive");
});

// Never the configured order: that sent 390 of 390 lookups to the slowest
// worker in the fleet while the fastest sat idle.
test("an unranked lookup still moves around the fleet", () => {
  const fleet = ["https://a.test", "https://b.test", "https://c.test"];
  const firsts = new Set();
  for (let i = 0; i < fleet.length; i++) firsts.add(_test.rotate(fleet)[0]);
  assert.equal(firsts.size, fleet.length, "every worker leads once per cycle");
  // And it is a rotation, not a shuffle: the whole fleet stays in the list, so
  // a failed leader still falls through to the others.
  assert.deepEqual([..._test.rotate(fleet)].sort(), [...fleet].sort());
});

// A breaker steers traffic to a healthier worker. When every worker is tripped
// there is no healthier worker and nothing left to steer, so emptying the pool
// stops being caution and becomes an outage we caused ourselves.
//
// Measured: a burst of lookups ran past the timeout, tripped all three workers
// inside the first second, and the next 392 requests were answered
// `unavailable` in 25ms each without one outbound fetch. The fleet was healthy
// the whole time.
test("a fleet of tripped workers is still a fleet", () => {
  const env = { SCAN_URL: "https://a.test,https://b.test,https://c.test" };
  const all = _test.scanWorkers(env);
  assert.equal(all.length, 3);

  // One sick worker is what a breaker is for: the other two take the traffic.
  for (let i = 0; i < _test.BREAKER_FAILS; i++) _test.breakerFor("https://b.test").fail();
  assert.deepEqual(_test.scanWorkers(env), ["https://a.test", "https://c.test"]);

  // All three tripped is not a reason to ask nobody.
  for (const base of ["https://a.test", "https://c.test"]) {
    for (let i = 0; i < _test.BREAKER_FAILS; i++) _test.breakerFor(base).fail();
  }
  assert.equal(
    _test.scanWorkers(env).length,
    3,
    "an empty pool answers unavailable without having asked anyone",
  );
});

// A pin selects, or the header is decoration.
//
// It used to be decoration: `pin` bypassed the caches and nothing filtered the
// pool, so a pinned request was routed like any other. Two benchmarks were
// built on it and both silently measured the router against itself — the
// failure is invisible from outside, because a pinned request still returns a
// perfectly good verdict from the wrong worker.
test("a pin selects one worker and nothing else", () => {
  const env = { SCAN_URL: "https://a.test,https://b.test,https://c.test" };
  assert.deepEqual(_test.scanWorkers(env, "b.test"), ["https://b.test"]);

  // A tripped breaker does not override an explicit choice: timing a worker
  // that is currently failing is a reason to pin, not a reason to refuse.
  for (let i = 0; i < _test.BREAKER_FAILS; i++) _test.breakerFor("https://b.test").fail();
  assert.deepEqual(_test.scanWorkers(env, "b.test"), ["https://b.test"]);

  // A name the fleet does not have selects nobody, so the caller is told it
  // asked for something that does not exist rather than served by a stranger.
  assert.deepEqual(_test.scanWorkers(env, "nope.test"), []);
});

// The budget has to exceed the longest a healthy worker can legitimately take,
// which scan sets, not us: it allows each corpus address 2s before trying the
// next, so a worker with a replica down spends two seconds before it starts
// reading. A tighter budget records that as a broken worker.
test("a worker gets longer to answer than scan gives its corpus", () => {
  const SCAN_CORPUS_READ_TIMEOUT_MS = 2_000;
  assert.ok(
    _test.LOOKUP_TIMEOUT_MS > SCAN_CORPUS_READ_TIMEOUT_MS,
    `${_test.LOOKUP_TIMEOUT_MS}ms does not cover scan's ${SCAN_CORPUS_READ_TIMEOUT_MS}ms corpus read`,
  );
});

test("numEnv keeps a bad knob from becoming a bad default", () => {
  const k = "SCAN_TIMEOUT_MS";
  assert.equal(_test.numEnv({}, k, 1000), 1000);
  assert.equal(_test.numEnv({ [k]: "" }, k, 1000), 1000);
  assert.equal(_test.numEnv({ [k]: "nope" }, k, 1000), 1000);
  assert.equal(_test.numEnv({ [k]: "-1" }, k, 1000), 1000);
  assert.equal(_test.numEnv({ [k]: "0" }, k, 1000), 0);
  assert.equal(_test.numEnv({ [k]: "20" }, k, 1000), 20);
  assert.equal(_test.BREAKER_FAILS, 5);
});

// A caller whose connection drops has not withdrawn the question. Beamline
// hands the analysis to waitUntil precisely so it outlives them, so whoever
// asks next should join the work already running rather than pay for it a
// second time. Scan charges by the analysis and the slow ones run for minutes:
// restarting one because a laptop shut its lid is the difference between a
// reconnect that costs nothing and one that costs the whole job again — and
// the reconnecting caller must never inherit the first caller's cancellation.
// The edge stops waiting on an origin at 125s and answers 524, but scan keeps
// going: it files the verdict and serves the next caller from its index. That
// is the only reason an analysis can outlive the ceiling, and it is measured —
// two direct requests were cut at 125.18s while the worker ran on past 345s.
// A 524 must therefore never reach a caller as a 5xx.
// A 524 says the sample was slow, not that the worker is sick. Counting it
// would open the breaker of whichever worker drew the heaviest samples first,
// and a fleet-wide slow patch would take every worker out at once — the same
// inversion that 429 caused before it was excluded.

// The wait is bounded by the caller's budget, not handed a fresh one at every
// ceiling: a worker that never files a verdict must still give up and say so.

// The reconnect guarantee across isolates. Beamline's own single-flight lives
// in one isolate, and a caller who reconnects usually lands in another — so the
// only thing that knows an analysis is already running is the worker running
// it. Scan attaches a second request for the same key to the run in progress,
// which makes the reconnect free, but only if it arrives at that worker.

// Affinity is a preference, not a pin. A run we cannot reach is not worth
// waiting for, so a worker whose breaker is open must not capture the request.

// A worker whose corpus is unreachable answers 200 `unavailable`. That is an
// outage, not an answer, and the fleet exists so that one of them failing is
// not all of them failing.
test("v1 lookup: an unavailable worker does not end the search", async () => {
  const outage = await mockBackend({
    // `decision`, not `status`: mockBackend reads a `status` field as an HTTP
    // status override. Both spellings mark an outage to the code under test.
    v1: { decision: "unavailable", cause: "corpus_unreachable", purl: "pkg:npm/app@1.0.0", severity: "unknown", fires_at: null, findings: [] },
  });
  const healthy = await mockBackend({
    // Same reason as above: `decision` is the field a worker answers with, and
    // normalizeV1Row turns allow/block into the `status` the caller reads.
    v1: { decision: "allow", purl: "pkg:npm/app@1.0.0", sha256: "a".repeat(64), severity: "benign", fires_at: -1, findings: [], engine_version: "2.8.0", analyzed_at: "2026-09-01T00:00:00Z" },
  });
  const env = testEnv(DEAD, { SCAN_URL: `${outage.url},${healthy.url}` });
  try {
    const res = await handle(new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fapp%401.0.0"), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    const body = JSON.parse(await res.text());
    assert.equal(body.status, "analyzed", "the second worker's answer is the one relayed");
    assert.equal(outage.hits.v1, 1, "the unavailable worker was asked first");
    assert.ok(healthy.hits.v1 >= 1, "and the search carried on past it");
  } finally {
    await outage.close();
    await healthy.close();
  }
});

// A review reaches the caller as its label, beside the analysis's own reason.
// A dual-use ruling is its own severity, whatever budget the level is read at.
test("v1 lookup: a review is relayed as its label", async () => {
  const reviewed = await mockBackend({
    v1: { decision: "allow", purl: "pkg:npm/app@1.0.0", sha256: "a".repeat(64), severity: "dual-use", fires_at: 0, reason: "Proxy with traffic obfuscation", label: "dual-use", findings: [], engine_version: "3.0.0", analyzed_at: "2026-11-30T00:00:00Z" },
  });
  const env = testEnv(DEAD, { SCAN_URL: reviewed.url });
  try {
    const res = await handle(new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fapp%401.0.0"), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    const body = JSON.parse(await res.text());
    assert.equal(body.label, "dual-use");
    assert.equal(body.severity, "dual-use", "not the hostile its level alone would read as");
    assert.equal(body.reason, "Proxy with traffic obfuscation");
  } finally {
    await reviewed.close();
  }
});

// A cached answer in a shape older than the caller reads is asked again, from
// both layers, and the newer answer replaces it. A caller that names no
// minimum is served whatever is held, older or newer.
test("v1 lookup: min_schema skips older cached answers; others are served", async () => {
  const sha = "c".repeat(64);
  const row = (extra) => ({
    decision: "block", sha256: sha, severity: "hostile", fires_at: 0, findings: [],
    engine_version: "3.0.0", analyzed_at: "2026-11-30T00:00:00Z", ...extra,
  });
  const old = row({ reason: "Confirmed malicious by review." });
  const current = row({ reason: "Stealer loader", label: "bad", schema: 2 });
  let answer = old;
  const scan = await mockBackend({ v1: () => answer });
  const stored = new Map();
  const kv = {
    async get(key) { return stored.get(key) || null; },
    async put(key, value) { stored.set(key, value); },
  };
  const layers = () => testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv, cache: _test.memoryCache() });
  const env = layers();
  const ask = async (query, at = env) => {
    const ctx = waitCtx();
    const res = await handle(new Request(`http://beamline/v1/lookup?sha256=${sha}${query}`), at, ctx.ctx);
    await ctx.flush();
    return { status: res.status, source: res.headers.get("x-beamline-source"), body: await res.json() };
  };
  try {
    await ask("");
    assert.equal(scan.hits.v1, 1);
    answer = current;

    const anyShape = await ask("");
    assert.equal(anyShape.source, "cache", "no minimum is served what is held");
    assert.equal(anyShape.body.reason, "Confirmed malicious by review.");

    const fresh = await ask("&min_schema=2");
    assert.equal(scan.hits.v1, 2, "a schema 1 answer was served to a schema 2 caller");
    assert.equal(fresh.body.label, "bad");
    assert.equal(fresh.body.reason, "Stealer loader");
    assert.equal(fresh.body.schema, 2);

    const both = await ask("");
    assert.equal(both.source, "cache", "the newer answer replaced the older one");
    assert.equal(both.body.label, "bad", "and answers callers that name no minimum");
    assert.equal(scan.hits.v1, 2);

    // KV outlives the edge by months, so an older answer there is skipped too.
    stored.clear();
    answer = old;
    await ask("", layers());
    answer = current;
    const fromKv = await ask("&min_schema=2", layers());
    assert.equal(scan.hits.v1, 4, "KV's schema 1 answer was served");
    assert.equal(fromKv.body.label, "bad");

    const refused = await ask("&min_schema=two");
    assert.equal(refused.status, 400);
    assert.equal(refused.body.error.code, "invalid_min_schema");
  } finally {
    await scan.close();
  }
});

// When nobody can find out, scan's own account of the outage is better than
// one invented here: it names the address that failed.
test("v1 lookup: an outage is relayed once the fleet is exhausted", async () => {
  const outage = await mockBackend({
    // `decision`, not `status`: mockBackend reads a `status` field as an HTTP
    // status override. Both spellings mark an outage to the code under test.
    v1: { decision: "unavailable", cause: "corpus_unreachable", purl: "pkg:npm/app@1.0.0", severity: "unknown", fires_at: null, findings: [] },
  });
  const env = testEnv(DEAD, { SCAN_URL: outage.url });
  try {
    const res = await handle(new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fapp%401.0.0"), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    const body = JSON.parse(await res.text());
    assert.equal(body.status, "unavailable");
    assert.equal(body.cause, "corpus_unreachable", "scan's reason, not ours");
  } finally {
    await outage.close();
  }
});
// --- /v1/analyze --------------------------------------------------------

test("v1 analyze: follow is normalized and forwarded", async () => {
  let forwarded;
  const scan = await mockBackend({
    onAnalyzeQuery: (url) => { forwarded = url.searchParams.get("follow"); },
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/app@1.0.0"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request(
        "http://beamline/v1/analyze?purl=pkg%3Anpm%2Fapp%401.0.0&follow=references&follow=ci-actions",
        { method: "POST" },
      ),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    await res.text();
    assert.equal(forwarded, "dependencies,references,ci-actions");
  } finally {
    await scan.close();
  }
});

test("origin: a caller is named by Atomdrift-Origin, else by its User-Agent", () => {
  const { originOf } = _test;
  // The product token, lowercased: everything before the version or a comment.
  assert.equal(originOf(null, "poppy/1 (+https://github.com/atomdrift-project/poppy)"), "poppy");
  assert.equal(originOf(null, "Poppy/0.3.1"), "poppy");
  assert.equal(originOf(null, "postdoc"), "postdoc");
  assert.equal(originOf(null, "atomdrift-scan/3.1.0"), "atomdrift-scan");
  assert.equal(originOf(null, "my-tool (+https://example.test)"), "my-tool");
  // Every browser is the website, whatever it goes on to claim.
  assert.equal(originOf(null, "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15"), "website");
  // A relay's header is believed over the UA of whoever sent it.
  assert.equal(originOf("poppy", "beamline/1"), "poppy");
  assert.equal(originOf("Website", "Mozilla/5.0"), "website");
  // Sanitized to [a-z0-9-] and bounded, never refused outright.
  assert.equal(originOf("Po_ppy!\u00e9", null), "poppy");
  assert.equal(originOf("a".repeat(40), null), "a".repeat(32));
  assert.equal(originOf(null, `${"b".repeat(40)}/1`), "b".repeat(32));
  // A header with nothing usable in it is no header.
  assert.equal(originOf("!!!", "curl/8.4.0"), "curl");
  // Neither names anything: nothing to forward.
  assert.equal(originOf(null, null), null);
  assert.equal(originOf("", ""), null);
  assert.equal(originOf("  ", "/1.0"), null);
  assert.equal(originOf(null, "___/1"), null);
});

test("v1 analyze: only an internal caller's origin reaches scan; anyone else is api", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/app@1.0.0"}'],
  });
  const internal = "i13_argon39_k4n8q2w6x0z3m7b5v9c1j8h6tf";
  const env = {
    ...testEnv(DEAD, { SCAN_URL: scan.url }),
    TOKENS_KV: tokenKV({
      [`tok:${internal}`]: JSON.stringify({ oid: "ours", tier: "internal" }),
      [`tok:${CUSTOMER}`]: JSON.stringify({ oid: "theirs", tier: "business" }),
    }),
  };
  // A fresh version each time, so no answer cached by the last one stands in
  // for the worker.
  let version = 0;
  const analyze = async (headers, token) => {
    version += 1;
    if (token) headers = { ...headers, authorization: `Bearer ${token}` };
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=pkg%3Anpm%2Fapp%40${version}.0.0`, { method: "POST", headers }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    await res.text();
    const sent = scan.auths.filter((a) => a.path === "/v1/analyze");
    assert.equal(sent.length, version, "every analysis reached the worker");
    return sent.pop();
  };
  try {
    // Not ours: api, whatever it says or looks like.
    for (const token of [undefined, CUSTOMER, "i13_neon20_0000000000000000000000000a"]) {
      let sent = await analyze({ "atomdrift-origin": "forager", "user-agent": "poppy/1" }, token);
      assert.equal(sent.origin, "api", `claimed origin, token ${token}`);
      sent = await analyze({ "user-agent": "Mozilla/5.0 (X11; Linux x86_64)" }, token);
      assert.equal(sent.origin, "api", `browser, token ${token}`);
    }
    // Ours: derived from the caller's User-Agent.
    let sent = await analyze({ "user-agent": "poppy/1 (+https://github.com/atomdrift-project/poppy)" }, internal);
    assert.equal(sent.origin, "poppy");
    // Passed through, sanitized, ahead of the User-Agent.
    sent = await analyze({ "atomdrift-origin": "Website", "user-agent": "prism (atomdrift)" }, internal);
    assert.equal(sent.origin, "website");
    // Nobody to name: no header, and beamline names itself as the agent so the
    // worker files the upload as beamline's.
    sent = await analyze({ "user-agent": "" }, internal);
    assert.equal(sent.origin, null);
    assert.equal(sent.ua, "beamline/1");
  } finally {
    await scan.close();
  }
});

// A version 8 body, as scan's `full=1` sends it: the header, the artifact's
// line, one member's, and the artifact's report line.
const FULL_RESULT = [
  `{"v":8,"scan":{"engine":"3.0.0","ruleset":"5298e","level":25,"at":"2026-11-12T00:00:00Z"},"files":2}`,
  `{"sha256":"${HELLO_SHA}","size":5,"type":"npm","verdict":{"outcome":"ok","class":"benign","fires_at":-1,"by":"ml"},`
    + `"ml":{"class":"benign","fires_at":-1,"prob":0.01,"model":"v20"},"report":"r1","contents":{"children":[1],"paths":["package/index.js"]}}`,
  `{"sha256":"${"b".repeat(64)}","size":3,"type":"javascript","verdict":{"outcome":"ok","class":"benign","fires_at":-1,"by":"ml"},`
    + `"ml":{"class":"benign","fires_at":-1,"prob":0.02,"model":"v20"}}`,
  `{"traits":[{"id":"a::root","crit":2}]}`,
];

test("v1 analyze: full=1 relays the version 8 body whole and caches it apart", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const queries = [];
  const compact = {
    decision: "allow",
    fires_at: -1,
    purl,
    sha256: HELLO_SHA,
    engine_version: "3.0.0",
    analyzed_at: "2026-11-12T00:00:00Z",
  };
  const scan = await mockBackend({
    onAnalyzeQuery: (url) => queries.push(url.search),
    analyzeStream: (url) => url.searchParams.get("full") === "1"
      ? [`{"state":"analyzing","elapsed_ms":1002,"phase":"unpack","purl":"${purl}"}`, ...FULL_RESULT]
      : [JSON.stringify(compact)],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ask = (full) => new Request(
    `http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}${full ? "&full=1" : ""}`,
    { method: "POST" },
  );
  const whole = `${FULL_RESULT.join("\n")}\n`;
  try {
    const compactCtx = waitCtx();
    const firstCompact = await handle(ask(false), env, compactCtx.ctx);
    assert.equal(JSON.parse((await firstCompact.text()).trim()).status, "analyzed");
    await compactCtx.flush();

    const fullCtx = waitCtx();
    const firstFull = await handle(ask(true), env, fullCtx.ctx);
    const streamed = await firstFull.text();
    const lines = streamed.trim().split("\n");
    const header = lines.findIndex((line) => JSON.parse(line).v === 8);
    assert.ok(header > 0, "progress came first, then the body");
    assert.deepEqual(lines.slice(header), FULL_RESULT, "every line of the body, untouched, ends the stream");
    await fullCtx.flush();

    const cachedFull = await handle(ask(true), env, noopCtx());
    assert.equal(cachedFull.headers.get("x-beamline-source"), "cache");
    assert.equal(await cachedFull.text(), whole);

    const cachedCompact = await handle(ask(false), env, noopCtx());
    assert.equal(cachedCompact.headers.get("x-beamline-source"), "cache");
    assert.equal(JSON.parse((await cachedCompact.text()).trim()).status, "analyzed");

    assert.equal(scan.hits.analyze, 2, "full and compact responses shared a cache key");
    assert.equal(queries.some((query) => /[?&]full=1(?:&|$)/.test(query)), true, "full=1 was not forwarded");
  } finally {
    await scan.close();
  }
});

test("v1 analyze: an exact FPR and the default share a canonical analysis", async () => {
  const asked = [];
  const scan = await mockBackend({
    analyzeStream: (url) => {
      asked.push(url.searchParams.get("fpr"));
      return url.searchParams.get("full") === "1" ? FULL_RESULT : [JSON.stringify({
        decision: "allow", severity: "suspicious", fires_at: 100, cutoff: 3000,
        engine_version: "3.0.0", purl: "pkg:npm/app@1.0.0", sha256: HELLO_SHA,
      })];
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ask = async (suffix) => {
    const ctx = waitCtx();
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fapp%401.0.0" + suffix, { method: "POST" }),
      env, ctx.ctx,
    );
    const body = await res.text();
    await ctx.flush();
    return [res.headers.get("x-beamline-source"), body];
  };
  try {
    await ask("&full=1&fpr=0");
    const [fullSource, fullBody] = await ask("&full=1");
    assert.equal(fullSource, "cache");
    assert.equal(fullBody, FULL_RESULT.join("\n") + "\n");

    const [, first] = await ask("&fpr=1");
    const [source, second] = await ask("");
    assert.equal(source, "cache");
    assert.equal(JSON.parse(first).severity, "suspicious");
    assert.equal(JSON.parse(first).cutoff, 3000);
    assert.equal(JSON.parse(first).likelihood, 0.99);
    assert.equal(JSON.parse(second).severity, "hostile");
    assert.equal(JSON.parse(second).cutoff, 3000);
    assert.equal(JSON.parse(second).likelihood, 0.99);
    assert.deepEqual(asked, ["0", "1"]);
  } finally {
    await scan.close();
  }
});

test("v1 analyze: a full result cut short is relayed but never cached", async () => {
  const purl = "pkg:npm/cut@1.0.0";
  const scan = await mockBackend({ analyzeStream: () => FULL_RESULT.slice(0, 2) });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ask = () => new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}&full=1`, { method: "POST" });
  try {
    const ctx = waitCtx();
    const first = await handle(ask(), env, ctx.ctx);
    assert.match(await first.text(), /"v":8/);
    await ctx.flush();
    const again = await handle(ask(), env, waitCtx().ctx);
    await again.text();
    assert.equal(scan.hits.analyze, 2, "a body missing its lines was served from the cache");
  } finally {
    await scan.close();
  }
});

test("a full result is checked whole", () => {
  const whole = `${FULL_RESULT.join("\n")}\n`;
  const keys = _test.v1CacheAliasPaths("http://beamline", "/v1/analyze?purl=x&full=1", null, whole, "none", null, true)
    .map((key) => key.url);
  assert.ok(keys.some((url) => url.includes(`sha256=${HELLO_SHA}`) && url.includes("full=1")), `filed under its digest: ${keys}`);
  assert.equal(_test.fullResult(whole)?.artifact.sha256, HELLO_SHA);
  assert.equal(_test.fullResult(FULL_RESULT.slice(0, 3).join("\n")), null, "a report line missing");
  assert.equal(_test.fullResult(`${whole}{"extra":1}\n`), null, "a line too many");
  assert.equal(_test.fullResult(FULL_RESULT[0].replace('"v":8', '"v":7')), null);
  assert.equal(_test.fullResult('{"status":"analyzed","ml":{"eng":"2.9.1"},"raw":{}}'), null, "the old envelope");
});

// The default is a statement about what the caller already knows. A PURL is a
// name for something they resolved themselves, so their dependency graph is
// theirs to walk and only what no manifest declares is followed for them. A URL
// is one artifact out of a set a proxy already handed them in full. Bytes name
// nothing at all, so nothing inside them is discoverable anywhere else.
test("v1 analyze: the follow default is decided by how the artifact was named", async () => {
  const cases = [
    ["purl", "http://beamline/v1/analyze?purl=pkg%3Anpm%2Fapp%401.0.0", null, "references"],
    ["url", `http://beamline/v1/analyze?url=${encodeURIComponent("https://cdn.example.test/app.tgz")}`, null, "none"],
    ["upload", "http://beamline/v1/analyze", "bytes nobody published", "all"],
    // A PURL beside an upload names provenance, not the thing being asked
    // about. The bytes are still the question.
    ["upload with provenance", "http://beamline/v1/analyze?purl=pkg%3Anpm%2Fapp%401.0.0", "bytes nobody published", "all"],
  ];
  for (const [label, target, body, expected] of cases) {
    let forwarded;
    const scan = await mockBackend({
      onAnalyzeQuery: (url) => { forwarded = url.searchParams.get("follow"); },
      analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/app@1.0.0"}'],
    });
    const env = testEnv(DEAD, { SCAN_URL: scan.url });
    try {
      const res = await handle(new Request(target, { method: "POST", body }), env, waitCtx().ctx);
      assert.equal(res.status, 200, label);
      await res.text();
      assert.equal(forwarded, expected, label);
    } finally {
      await scan.close();
    }
  }
});

// A digest sits with the PURL rather than the URL. Whoever holds one holds it
// because something resolved to it — a lockfile pin, a scanner report — which
// puts them in the same position as the caller who named the package, and an
// answer one of them paid for should serve the other.
test("v1: a digest resolves the same policy as the PURL that answered it", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const scan = await mockBackend({
    analyzeStream: [
      `{"decision":"allow","fires_at":-1,"purl":"${purl}","sha256":"${HELLO_SHA}","engine_version":"2.8.0"}`,
    ],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    const analyzed = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      ctx.ctx,
    );
    await analyzed.text();
    await ctx.flush();

    const byDigest = await handle(new Request(`http://beamline/v1/lookup?sha256=${HELLO_SHA}`), env, noopCtx());
    assert.equal(
      byDigest.headers.get("x-beamline-source"),
      "cache",
      "the digest asked a different question than the PURL that answered it",
    );
    assert.equal((await byDigest.json()).sha256, HELLO_SHA);
  } finally {
    await scan.close();
  }
});

test("v1 analyze: exact URL reaches scan and warms its URL alias", async () => {
  const artifactUrl = "https://cdn.example.test/files/app-1.0.0.tgz";
  const purl = "pkg:npm/app@1.0.0";
  let forwarded;
  const scan = await mockBackend({
    onAnalyzeQuery: (url) => { forwarded = url; },
    analyzeStream: () => [
      `{"decision":"allow","purl":"${purl}","url":"${artifactUrl}","sha256":"${HELLO_SHA}","fires_at":-1,"engine_version":"2.8.0"}`,
    ],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const ctx = waitCtx();
    const analyzed = await handle(
      new Request(`http://beamline/v1/analyze?url=${encodeURIComponent(artifactUrl)}`, { method: "POST" }),
      env,
      ctx.ctx,
    );
    const decision = JSON.parse((await analyzed.text()).trim().split("\n").pop());
    assert.equal(decision.url, artifactUrl);
    assert.equal(forwarded.searchParams.get("url"), artifactUrl);
    await ctx.flush();

    // Exact URL analysis answers for those bytes, under follow=none.
    const cached = await handle(
      new Request(`http://beamline/v1/lookup?url=${encodeURIComponent(artifactUrl)}&follow=none`),
      env,
      noopCtx(),
    );
    assert.equal(cached.headers.get("x-beamline-source"), "cache");
    assert.equal((await cached.json()).sha256, HELLO_SHA);
    assert.equal(scan.hits.analyze, 1);
  } finally {
    await scan.close();
  }
});

test("v1 analyze: malformed follow policy is rejected at the edge", async () => {
  for (const follow of ["deps", "none,references", ""]) {
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=pkg%3Anpm%2Fapp%401.0.0&follow=${encodeURIComponent(follow)}`, {
        method: "POST",
      }),
      testEnv(DEAD),
      waitCtx().ctx,
    );
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error.code, "invalid_follow_policy");
  }
});

// `follow` widens monotonically, so the policies are ordered rather than merely
// distinct: an answer produced under a wider policy looked everywhere a
// narrower one would have and further, so it answers the narrower question —
// with its own findings, since that is what it measured. A caller asking
// `follow=none` about an artifact whose dependency is hostile is told hostile,
// and `findings[].pkg` says which component made it so.
//
// The reverse is the direction that would turn this cache into a false
// negative, and it stays refused.
test("v1 analyze: a wider policy's answer serves a narrower question", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const scan = await mockBackend({
    analyzeStream: (url) => url.searchParams.get("follow") === "none"
      ? [`{"decision":"block","fires_at":3,"purl":"${purl}","engine_version":"test"}`]
      : [`{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"test"}`],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const firstCtx = waitCtx();
  try {
    const first = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      firstCtx.ctx,
    );
    await first.text();
    await firstCtx.flush();

    // The default is `references`, which contains `none`, so the narrower
    // question is already answered and costs no second analysis.
    const customCtx = waitCtx();
    const custom = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}&follow=none`, { method: "POST" }),
      env,
      customCtx.ctx,
    );
    const narrow = JSON.parse((await custom.text()).trim());
    await customCtx.flush();
    assert.equal(narrow.status, "analyzed");
    assert.equal(scan.hits.analyze, 1, "a narrower question paid for an analysis a wider entry already answered");
    // Served on the wider policy's evidence, not the narrower policy's. The
    // mock answers `block` for `follow=none` and `allow` for anything else, so
    // the `allow` proves which entry answered.
    assert.equal(narrow.fires_at, -1, "the narrower question was not answered by the wider entry's findings");
    assert.equal(custom.headers.get("X-Beamline-Follow"), "references", "the answering policy was not named");

    // And the reverse never happens: a `follow=none` entry cannot answer the
    // default's question, because it never looked where that question points.
    const noneOnly = testEnv(DEAD, { SCAN_URL: scan.url });
    const seedCtx = waitCtx();
    await (await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}&follow=none`, { method: "POST" }),
      noneOnly,
      seedCtx.ctx,
    )).text();
    await seedCtx.flush();
    const before = scan.hits.analyze;
    const wider = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      noneOnly,
      waitCtx().ctx,
    );
    assert.equal(JSON.parse((await wider.text()).trim()).status, "analyzed");
    assert.equal(scan.hits.analyze, before + 1, "a narrow answer was served for the wider question");
  } finally {
    await scan.close();
  }
});

// The ordering itself, exhaustively, because every cache decision below rests
// on it. A policy is a set of reference kinds; a stored policy answers a
// requested one exactly when its set contains the requested set.
test("follow policies are ordered by containment, widest candidate first", () => {
  const { followCandidates } = _test;

  // Every policy answers itself, and answers it last: `follow` caps what an
  // analysis may walk, so the fullest answer already stored wins and the
  // caller's own entry is the floor rather than the preference.
  for (const policy of ["none", "dependencies", "references", "all"]) {
    assert.equal(followCandidates(policy).at(-1), policy);
  }

  // `none` is answered by everything.
  assert.deepEqual(followCandidates("none"), [
    "dependencies,references,ci-actions",
    "all",
    "dependencies,references",
    "dependencies,ci-actions",
    "references",
    "dependencies",
    "none",
  ]);

  // `all` is answered only by itself and by its long spelling. Two names for
  // one question, and each has to answer the other or a caller's choice of
  // spelling would decide whether they pay for an analysis.
  // Equal sets, so their order relative to each other decides nothing: whichever
  // is read first holds the same answer. Both orderings below are the same list.
  assert.deepEqual(followCandidates("all"), ["dependencies,references,ci-actions", "all"]);
  assert.deepEqual(followCandidates("dependencies,references,ci-actions"), [
    "dependencies,references,ci-actions",
    "all",
  ]);

  // `dependencies` and `references` are incomparable: neither contains the
  // other, so neither may answer the other.
  assert.ok(!followCandidates("dependencies").includes("references"));
  assert.ok(!followCandidates("references").includes("dependencies"));

  // ci-actions implies dependencies, so its canonical spelling contains
  // `dependencies` and answers it — but not `references`.
  assert.ok(followCandidates("dependencies").includes("dependencies,ci-actions"));
  assert.ok(!followCandidates("references").includes("dependencies,ci-actions"));

  // Nothing answers a question wider than itself.
  for (const policy of FOLLOW_SPELLINGS) {
    for (const candidate of followCandidates(policy)) {
      assert.ok(
        kindsOf(policy).every((kind) => kindsOf(candidate).includes(kind)),
        `${candidate} was offered for ${policy} without containing it`,
      );
    }
  }
});

const FOLLOW_SPELLINGS = [
  "none",
  "dependencies",
  "references",
  "dependencies,ci-actions",
  "dependencies,references",
  "all",
  "dependencies,references,ci-actions",
];

function kindsOf(policy) {
  if (policy === "none") return [];
  if (policy === "all") return ["dependencies", "references", "ci-actions"];
  return policy.split(",");
}

// The same ordering on the free route. A lookup is cheap, but it is the route a
// proxy calls on every install, so a miss it did not have to take is the one
// that shows up as fleet load.
test("v1 lookup: a wider policy's answer serves a narrower question, never the reverse", async () => {
  const purl = "pkg:npm/app@1.0.0";
  // No `status` field: mockBackend reads that as an HTTP status override.
  const decided = {
    decision: "block",
    purl,
    sha256: HELLO_SHA,
    severity: "hostile",
    fires_at: 3,
    findings: [{ id: "objectives/c2/backdoor", crit: 5, pkg: "pkg:npm/dep@2.0.0" }],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  const scan = await mockBackend({ v1: () => decided });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    // Warm the wide entry.
    const seed = waitCtx();
    await (await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=all`),
      env,
      seed.ctx,
    )).json();
    await seed.flush();
    const warmed = scan.hits.v1;

    // The narrow question is answered from it, on its findings — including the
    // finding attributed to a dependency, which is the whole point of saying
    // the wider entry answers with its own evidence.
    const narrow = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=none`),
      env,
      waitCtx().ctx,
    );
    const body = await narrow.json();
    assert.equal(scan.hits.v1, warmed, "a narrow lookup reached scan with a wider answer in hand");
    assert.equal(narrow.headers.get("X-Beamline-Source"), "cache");
    assert.equal(narrow.headers.get("X-Beamline-Follow"), "all");
    assert.equal(body.fires_at, 3);
    assert.equal(body.findings[0].pkg, "pkg:npm/dep@2.0.0");

    // An exact hit names no other policy: the header is only ever there to say
    // the answer came from a question the caller did not ask.
    const exact = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=all`),
      env,
      waitCtx().ctx,
    );
    await exact.json();
    assert.equal(exact.headers.get("X-Beamline-Follow"), null);

    // `references` is not contained by `dependencies`, and the entry we hold is
    // `all` — which does contain it — so this must still be served. The sibling
    // check is below.
    const sibling = testEnv(DEAD, { SCAN_URL: scan.url });
    const sibCtx = waitCtx();
    await (await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=dependencies`),
      sibling,
      sibCtx.ctx,
    )).json();
    await sibCtx.flush();
    const afterDeps = scan.hits.v1;
    await (await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=references`),
      sibling,
      waitCtx().ctx,
    )).json();
    assert.equal(
      scan.hits.v1,
      afterDeps + 1,
      "an incomparable sibling policy was served from the other's entry",
    );
  } finally {
    await scan.close();
  }
});

// A miss is cached too, and it is not an answer about a policy — it is a
// statement about the artifact, true only until something analyzes it. This is
// the production failure the ordering above was missing: poppy looks up a
// release nobody holds, which files `unanalyzed` under the default policy, and
// then analyzes it under `follow=all`, which files the verdict under `all`. For
// the 60s the miss stayed cached, every caller asking the default question was
// told the artifact was unanalyzed — a minute after it had been analyzed, and
// with the verdict sitting one candidate further along the same walk. Measured
// against the fleet before this test existed: 60.3s, 60.1s, 22.5s, 13.8s.
test("v1 lookup: a cached miss does not hide a wider policy's verdict", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const decided = {
    decision: "allow",
    purl,
    sha256: HELLO_SHA,
    severity: "benign",
    fires_at: -1,
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  // Nothing is held until the analysis runs, which is what files the miss.
  let analyzed = false;
  const scan = await mockBackend({
    v1: () => (analyzed ? decided : { decision: "unanalyzed", purl, sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
    analyzeStream: () => {
      analyzed = true;
      return [JSON.stringify(decided)];
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    // The miss, filed under the policy poppy's lookups name: none at all.
    const miss = waitCtx();
    const missed = await (await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      miss.ctx,
    )).json();
    await miss.flush();
    assert.equal(missed.status, "unanalyzed");

    // The analysis, under the wider policy the precache pass asks for.
    const run = waitCtx();
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}&follow=all`, { method: "POST" }),
      env,
      run.ctx,
    );
    assert.equal(res.status, 200);
    await res.text();
    await run.flush();

    // The same bare question again. The miss is a minute from expiring and the
    // verdict is two candidates past it; the verdict is the answer.
    const after = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      waitCtx().ctx,
    );
    const body = await after.json();
    assert.equal(body.status, "analyzed", "a cached miss outranked the verdict that answered it");
    assert.equal(after.headers.get("X-Beamline-Source"), "cache");
    assert.equal(after.headers.get("X-Beamline-Follow"), "all");
  } finally {
    await scan.close();
  }
});

// The fallback the rule above must not cost us. An artifact nobody holds is
// still answered from the cached miss rather than from the fleet: that entry is
// why misses are cached at all, and a lookup is the route a proxy calls on
// every install.
test("v1 lookup: a cached miss still answers when nothing wider holds a verdict", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const scan = await mockBackend({
    v1: () => ({ decision: "unanalyzed", purl, sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const seed = waitCtx();
    await (await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      seed.ctx,
    )).json();
    await seed.flush();
    const asked = scan.hits.v1;

    const again = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      waitCtx().ctx,
    );
    const body = await again.json();
    assert.equal(body.status, "unanalyzed");
    assert.equal(again.headers.get("X-Beamline-Source"), "cache");
    // Its own question answered it, so no other policy is named.
    assert.equal(again.headers.get("X-Beamline-Follow"), null);
    assert.equal(scan.hits.v1, asked, "a cached miss stopped being served and the fleet paid for it");
  } finally {
    await scan.close();
  }
});

// The same rule on the expensive route. A miss filed under the narrow policy
// used to end the walk here too, and ending it here does not merely answer
// wrongly — it sends us off to spend the most expensive thing this service
// does on a verdict a wider entry was already holding.
test("v1 analyze: a cached miss does not buy an analysis a wider entry already answers", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const decided = {
    decision: "allow",
    purl,
    sha256: HELLO_SHA,
    severity: "benign",
    fires_at: -1,
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  const scan = await mockBackend({
    v1: () => ({ decision: "unanalyzed", purl, sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
    analyzeStream: [JSON.stringify(decided)],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    // A miss under `none`, then a verdict under `all`.
    const miss = waitCtx();
    await (await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=none`),
      env,
      miss.ctx,
    )).json();
    await miss.flush();

    const run = waitCtx();
    await (await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}&follow=all`, { method: "POST" }),
      env,
      run.ctx,
    )).text();
    await run.flush();
    const ran = scan.hits.analyze;

    // Asking to analyze under the narrow policy is answered from the wider
    // entry, without a second run.
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}&follow=none`, { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    const body = JSON.parse((await res.text()).trim());
    assert.equal(body.severity, "benign");
    assert.equal(res.headers.get("X-Beamline-Source"), "cache");
    assert.equal(res.headers.get("X-Beamline-Follow"), "all");
    assert.equal(scan.hits.analyze, ran, "a cached miss bought an analysis we were already holding");
  } finally {
    await scan.close();
  }
});

// An analysis outlives the request that asked for it. Scan detaches the run
// from the connection that started it, so a caller who gives up at their own
// timeout leaves a verdict that is still coming and that nothing else will
// observe: the cache write fires from the decision line, and the decision line
// is only parsed while somebody is pulling the stream. Left alone, every
// abandoned analysis is bought twice — once by the caller who walked away, and
// again by whoever asks next.
test("v1 analyze: a caller that hangs up still leaves the verdict cached", async () => {
  const purl = "pkg:npm/app@1.0.0";
  let release = () => {};
  const decided = new Promise((resolve) => {
    release = resolve;
  });
  const scan = await mockBackend({
    // A progress frame, then the decision — with the caller's departure in
    // between, which is the whole point of the test.
    analyzeStream: () =>
      (async function* stream() {
        yield `{"state":"analyzing","purl":"${purl}","elapsed_ms":10,"phase":"unpack"}`;
        await decided;
        yield `{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"test"}`;
      })(),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const hungUp = waitCtx();
  try {
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      hungUp.ctx,
    );
    const reader = res.body.getReader();
    const first = await reader.read();
    assert.match(new TextDecoder().decode(first.value), /"state":"analyzing"/);
    // The caller times out. No decision has been sent.
    await reader.cancel();
    // Scan finishes the run it was always going to finish.
    release();
    await hungUp.flush();

    const before = scan.hits.analyze;
    const next = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    const body = JSON.parse((await next.text()).trim());
    assert.equal(body.status, "analyzed");
    assert.equal(body.fires_at, -1);
    assert.equal(
      scan.hits.analyze,
      before,
      "the abandoned analysis was not filed; the next caller paid for it again",
    );
    assert.equal(next.headers.get("X-Beamline-Source"), "cache");
  } finally {
    release();
    await scan.close();
  }
});

// An upload has no locator to file an answer under, so there is nothing to
// salvage and no reason to hold the worker's stream open for a caller who has
// gone. The reader is dropped, as it always was.
test("v1 analyze: an abandoned upload is dropped rather than drained", async () => {
  let released = false;
  let release = () => {};
  const decided = new Promise((resolve) => {
    release = () => {
      released = true;
      resolve();
    };
  });
  const scan = await mockBackend({
    analyzeStream: () =>
      (async function* stream() {
        yield '{"state":"analyzing","sha256":"' + HELLO_SHA + '","elapsed_ms":10,"phase":"unpack"}';
        await decided;
        yield '{"decision":"allow","fires_at":-1,"engine_version":"test"}';
      })(),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze", { method: "POST", body: "hello" }),
      env,
      ctx.ctx,
    );
    const reader = res.body.getReader();
    await reader.read();
    await reader.cancel();
    await ctx.flush();
    assert.equal(released, false, "an upload's stream was drained with nothing to file it under");
  } finally {
    release();
    await scan.close();
  }
});

// Scan applies the requested selection on top of its own configuration, so the
// policy that produced an answer is scan's to report. Filing under what we
// asked for rather than what it ran is how a fleet ends up with two services
// each holding a defensible default, disagreeing by one reference kind, and
// silently keeping nothing.
test("v1 analyze: the verdict is filed under the policy scan reports it applied", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const verdict = {
    decision: "allow",
    purl,
    sha256: HELLO_SHA,
    severity: "benign",
    fires_at: -1,
    findings: [],
    engine_version: "test",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  const scan = await mockBackend({
    analyzeStream: [`{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"test"}`],
    analyzeHeaders: { "x-scan-follow": "all" },
    v1: () => verdict,
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    // Asked at the PURL default, which is `references`.
    await (
      await handle(
        new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
        env,
        ctx.ctx,
      )
    ).text();
    await ctx.flush();

    // Scan said it ran `all`, so `all` is the question this answer answers —
    // and asking it must not reach a worker. Filed under `references` instead,
    // this lookup would miss: `references` does not contain `all`.
    const before = scan.hits.v1;
    const wide = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=all`),
      env,
      waitCtx().ctx,
    );
    await wide.json();
    assert.equal(wide.headers.get("X-Beamline-Source"), "cache");
    assert.equal(
      scan.hits.v1,
      before,
      "an answer scan produced at follow=all was filed under the policy we asked for",
    );
  } finally {
    await scan.close();
  }
});

// A worker too old to report its policy, and one that reports something this
// service cannot spell, are the same case: we know only what we resolved, so
// that is what the answer is filed under. An unparseable name is worse than an
// absent one — filed under it, the answer is unreachable by every later
// question — so it is ignored rather than trusted.
test("v1 analyze: an absent or unspellable reported policy falls back to our own", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const verdict = {
    decision: "allow",
    purl,
    sha256: HELLO_SHA,
    severity: "benign",
    fires_at: -1,
    findings: [],
    engine_version: "test",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  for (const reported of [null, "sideways", "references,nonsense"]) {
    const scan = await mockBackend({
      analyzeStream: [`{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"test"}`],
      analyzeHeaders: reported ? { "x-scan-follow": reported } : undefined,
      v1: () => verdict,
    });
    const env = testEnv(DEAD, { SCAN_URL: scan.url });
    const ctx = waitCtx();
    try {
      await (
        await handle(
          new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
          env,
          ctx.ctx,
        )
      ).text();
      await ctx.flush();

      // Filed under `references`, which we resolved ourselves. It answers the
      // question we asked...
      const narrow = await handle(
        new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
        env,
        waitCtx().ctx,
      );
      await narrow.json();
      assert.equal(
        narrow.headers.get("X-Beamline-Source"),
        "cache",
        `reported=${reported}: the answer was not filed under the policy we resolved`,
      );

      // ...and not the wider one nobody claimed to have run.
      const before = scan.hits.v1;
      await (
        await handle(
          new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=all`),
          env,
          waitCtx().ctx,
        )
      ).json();
      assert.equal(
        scan.hits.v1,
        before + 1,
        `reported=${reported}: an unclaimed wider policy was answered from cache`,
      );
    } finally {
      await scan.close();
    }
  }
});

// Every answer says how deep it had to go, on one scale, so a dashboard can
// average it and mean something by the number. Work is the largest value rather
// than a value outside the scale: the average is only a cost proxy if the most
// expensive outcome is also the deepest.
test("v1: every source reports the layer that served it", async () => {
  const { CACHE_LAYERS, beamlineSource } = _test;
  const cacheLayer = (source) => CACHE_LAYERS.get(source);
  assert.deepEqual(
    ["cache", "kv", "scan:index", "scan:cached", "scan:bloom", "scan:replica", "scan:primary", "scan:analysis"]
      .map(cacheLayer),
    [0, 1, 2, 2, 3, 4, 5, 6],
  );

  // Nothing answered is not a depth. Numbering it would pull the average
  // toward "cheap" exactly when the fleet cannot be reached.
  assert.equal(cacheLayer("none"), undefined);

  // A worker's index hit and a fresh run are the same route and used to be the
  // same value. They are the two ends of the scale.
  assert.notEqual(cacheLayer(beamlineSource("scan:index")), cacheLayer(beamlineSource("scan:analysis")));

  // An unrecognised source from a half-rolled deployment counts as work. It
  // overstates the bill rather than the hit rate, which is the direction that
  // gets looked at.
  assert.equal(cacheLayer(beamlineSource("something-new")), 6);
  // ...and the pre-split spelling of a held verdict still reads as one.
  assert.equal(cacheLayer(beamlineSource("index")), 2);
});

// The two headers are one fact. Four routes report a source — two lookup
// layers, the analyze cache hit, and the streamed answer — and a depth missing
// from any of them is a hole in the metric exactly where the traffic is.
test("v1: the layer travels with the source on every route that reports one", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const verdict = {
    decision: "allow",
    purl,
    sha256: HELLO_SHA,
    severity: "benign",
    fires_at: -1,
    findings: [],
    engine_version: "test",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  const scan = await mockBackend({
    v1: () => verdict,
    v1Headers: { "x-scan-source": "scan:index" },
    analyzeStream: [`{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"test"}`],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    // Straight from a worker: the source scan reported, at its own depth.
    const fromWorker = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      waitCtx().ctx,
    );
    await fromWorker.json();
    assert.equal(fromWorker.headers.get("X-Beamline-Source"), "scan:index");
    assert.equal(fromWorker.headers.get("X-Cache-Layer"), "2");

    // The same answer a moment later, now held at the edge.
    const warm = waitCtx();
    await (
      await handle(
        new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
        env,
        warm.ctx,
      )
    ).json();
    await warm.flush();
    const fromCache = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      waitCtx().ctx,
    );
    await fromCache.json();
    assert.equal(fromCache.headers.get("X-Beamline-Source"), "cache");
    assert.equal(fromCache.headers.get("X-Cache-Layer"), "0");

    // And on analyze, which is the route where a layer is worth real money.
    const analyzed = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    await analyzed.text();
    assert.equal(
      analyzed.headers.get("X-Cache-Layer"),
      String(_test.CACHE_LAYERS.get(analyzed.headers.get("X-Beamline-Source"))),
      "the analyze route reported a source without its depth",
    );
  } finally {
    await scan.close();
  }
});

// A Worker cannot be scraped, so the metric is written rather than exposed.
// What matters is that the point and the reply cannot disagree: the datapoint is
// read back off the response, so a caller told one thing and a dashboard told
// another is not a state this can reach.
test("v1: every request writes one datapoint carrying what the caller was told", async () => {
  const purl = "pkg:npm/app@1.0.0";
  const points = [];
  const scan = await mockBackend({
    v1: () => ({
      decision: "allow",
      purl,
      sha256: HELLO_SHA,
      severity: "benign",
      fires_at: -1,
      findings: [],
      engine_version: "test",
      analyzed_at: "2026-08-01T00:00:00Z",
    }),
    v1Headers: { "x-scan-source": "scan:index" },
  });
  const env = {
    ...testEnv(DEAD, { SCAN_URL: scan.url }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  try {
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      waitCtx().ctx,
    );
    await res.json();

    assert.equal(points.length, 1, "a request wrote no datapoint, or wrote more than one");
    const [route, source, follow, worker, eco, status] = points[0].blobs;
    const [layer, ms] = points[0].doubles;
    assert.equal(route, "lookup");
    // The point says exactly what the reply said. Not what the code that
    // produced the answer believed — what went out.
    assert.equal(source, res.headers.get("X-Beamline-Source"));
    assert.equal(String(layer), res.headers.get("X-Cache-Layer"));
    assert.equal(worker, res.headers.get("X-Beamline-Worker") || "");
    assert.equal(follow, res.headers.get("X-Beamline-Follow") || "");
    assert.equal(eco, "npm");
    assert.equal(status, "200");
    assert.ok(ms >= 0 && Number.isFinite(ms), `ms was ${ms}`);

    // No index: the only high-cardinality field would be the caller's PURL, and
    // an analytics dataset is not where a customer's dependency list belongs.
    assert.equal(points[0].indexes, undefined);
    assert.ok(
      !JSON.stringify(points[0]).includes("app@1.0.0"),
      "the datapoint named the caller's package",
    );
  } finally {
    await scan.close();
  }
});

// Nothing answered is not a cheap answer. Recorded as -1 so an average over the
// layer is not dragged toward the edge exactly when the fleet is unreachable.
test("v1: a request nothing answered records no layer rather than a shallow one", async () => {
  const points = [];
  const env = {
    ...testEnv(DEAD, { SCAN_URL: DEAD }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fapp%401.0.0"),
    env,
    waitCtx().ctx,
  );
  await res.json();
  assert.equal(points.length, 1);
  assert.equal(res.headers.get("X-Beamline-Source"), "none");
  assert.equal(res.headers.get("X-Cache-Layer"), null, "`none` is not a depth");
  assert.equal(points[0].doubles[0], -1);
});

// The binding is absent under `node local.js` and in most tests. A telemetry
// call that throws there would take the request with it.
test("v1: a deployment without the dataset serves requests unchanged", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  assert.equal(env.BEAMLINE_AE, undefined);
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fapp%401.0.0"),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 200);
  // And a binding that is present but not callable is ignored the same way.
  const broken = { ...env, BEAMLINE_AE: {} };
  assert.equal(
    (await handle(new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fapp%401.0.0"), broken, waitCtx().ctx)).status,
    200,
  );
});

// The body is passed through untouched. Buffering it to hand back one tidy
// object would put the silence back on the hop between us and the caller —
// the hop with a proxy we do not control on it, and the one this whole design
// exists to keep talking.
test("v1 analyze: progress reaches the caller, not just the decision", async () => {
  const scan = await mockBackend({
    analyzeStream: [
      '{"state":"analyzing","purl":"pkg:npm/evil@1.0.0","elapsed_ms":1002,"phase":"unpack"}',
      '{"state":"analyzing","purl":"pkg:npm/evil@1.0.0","elapsed_ms":6004,"phase":"features+model"}',
      '{"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0"}',
    ],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-type"), "application/x-ndjson");
    const lines = (await res.text()).trim().split("\n");
    assert.equal(lines.length, 5, "the caller was handed the annotated run and answer");
    const unpackStarted = JSON.parse(lines[0]);
    const unpackCompleted = JSON.parse(lines[1]);
    const modelStarted = JSON.parse(lines[2]);
    const modelCompleted = JSON.parse(lines[3]);
    assert.equal(unpackStarted.phase, "unpack");
    assert.equal(unpackStarted.phase_state, "started");
    assert.equal(unpackStarted.phase_elapsed_ms, 0);
    assert.equal(unpackStarted.total_elapsed_ms, 1002);
    assert.equal(unpackStarted.request_id.length > 0, true);
    assert.equal(unpackCompleted.phase, "unpack");
    assert.equal(unpackCompleted.phase_state, "completed");
    assert.equal(unpackCompleted.phase_elapsed_ms, 5002);
    assert.equal(modelStarted.phase, "features+model");
    assert.equal(modelStarted.phase_state, "started");
    assert.equal(modelCompleted.phase, "features+model");
    assert.equal(modelCompleted.phase_state, "completed");
    assert.equal(JSON.parse(lines[4]).status, "analyzed");
  } finally {
    await scan.close();
  }
});

// The analysis itself may run for minutes. It belongs to the response stream,
// which keeps the invocation alive while the caller is connected; waitUntil's
// short post-response budget is reserved for filing the completed decision.
test("v1 analyze: a caller who hangs up mid-read still leaves the verdict cached", async () => {
  // The same departure as above, but with a read outstanding: the runtime
  // pulls ahead, so a caller usually leaves while beamline is parked on the
  // worker's next frame. That frame is the decision, and must be filed.
  const purl = "pkg:npm/parked@1.0.0";
  let release = () => {};
  const decided = new Promise((resolve) => {
    release = resolve;
  });
  const scan = await mockBackend({
    analyzeStream: () =>
      (async function* stream() {
        yield `{"state":"analyzing","purl":"${purl}","elapsed_ms":10,"phase":"unpack"}`;
        await decided;
        yield `{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"test"}`;
      })(),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const hungUp = waitCtx();
  try {
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      hungUp.ctx,
    );
    const reader = res.body.getReader();
    assert.match(new TextDecoder().decode((await reader.read()).value), /"state":"analyzing"/);
    const parked = reader.read();
    await new Promise((resolve) => setTimeout(resolve, 20));
    await reader.cancel();
    await parked;
    release();
    await hungUp.flush();

    const before = scan.hits.analyze;
    const next = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(JSON.parse((await next.text()).trim()).status, "analyzed");
    assert.equal(scan.hits.analyze, before, "the frame the parked read took was dropped; the next caller paid again");
  } finally {
    release();
    await scan.close();
  }
});

test("v1 analyze: waitUntil starts only after the terminal decision", async () => {
  let releaseDecision;
  const held = new Promise((resolve) => { releaseDecision = resolve; });
  let finishStream;
  const streamHeld = new Promise((resolve) => { finishStream = resolve; });
  const scan = await mockBackend({
    analyzeStream: async function* () {
      yield '{"state":"analyzing","purl":"pkg:npm/slow@1.0.0","elapsed_ms":1002,"phase":"unpack"}';
      await held;
      yield '{"decision":"allow","fires_at":-1,"purl":"pkg:npm/slow@1.0.0","engine_version":"test"}';
      await streamHeld;
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fslow%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    );
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    const first = await reader.read();
    assert.match(decoder.decode(first.value, { stream: true }), /"state":"analyzing"/);
    assert.equal(ctx.pending(), 0, "the in-flight analysis was registered as background work");

    releaseDecision();
    let tail = "";
    while (!tail.includes('"status":"analyzed"')) {
      const { value } = await reader.read();
      tail += decoder.decode(value, { stream: true });
    }
    assert.match(tail, /"status":"analyzed"/);
    assert.equal(ctx.pending(), 1, "the completed decision did not schedule its cache write");
    await reader.cancel();
    await ctx.flush();

    const looked = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fslow%401.0.0"),
      env,
      noopCtx(),
    );
    assert.equal(looked.headers.get("x-beamline-source"), "cache");
    assert.equal((await looked.json()).status, "analyzed");
  } finally {
    releaseDecision();
    finishStream();
    await scan.close();
  }
});

test("v1 analyze: canceling before a decision schedules no cache work", async () => {
  const encoder = new TextEncoder();
  let sourceCanceled = false;
  let completed = 0;
  const source = new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode('{"state":"analyzing","elapsed_ms":1002,"phase":"unpack"}\n'));
    },
    cancel() {
      sourceCanceled = true;
    },
  });
  const reader = _test.annotatedV1Stream(
    source,
    25,
    { requestId: "test", locator: { type: "purl", value: "pkg:npm/slow@1.0.0" }, startedAt: Date.now() },
    () => { completed += 1; },
  ).getReader();

  await reader.read();
  await reader.cancel();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(sourceCanceled, true, "cancel did not propagate to the upstream stream");
  assert.equal(completed, 0, "a canceled stream was treated as complete");
});

test("v1 analyze: an omitted upstream phase is explicit and correlated", async () => {
  const scan = await mockBackend({
    analyzeStream: [
      '{"state":"analyzing","purl":"pkg:npm/slow@1.0.0","elapsed_ms":100,"phase":null}',
      '{"decision":"allow","fires_at":-1,"purl":"pkg:npm/slow@1.0.0"}',
    ],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fslow%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    const lines = (await res.text()).trim().split("\n").map(JSON.parse);
    assert.equal(lines[0].phase, "unknown");
    assert.equal(lines[0].phase_state, "started");
    assert.equal(lines[1].phase_state, "completed");
    assert.equal(lines[2].status, "analyzed");
    assert.equal("phase" in lines[0], true);
    assert.notEqual(lines[0].phase, null);
  } finally {
    await scan.close();
  }
});

test("v1 analyze: semantic scan phases reach the caller", async () => {
  const scan = await mockBackend({
    analyzeStream: [
      '{"state":"analyzing","purl":"pkg:npm/slow@1.0.0","elapsed_ms":100,"phase":"purl:registry"}',
      '{"state":"analyzing","purl":"pkg:npm/slow@1.0.0","elapsed_ms":500,"phase":"purl:payload"}',
      '{"state":"analyzing","purl":"pkg:npm/slow@1.0.0","elapsed_ms":900,"phase":"fetch+graft"}',
      '{"state":"analyzing","purl":"pkg:npm/slow@1.0.0","elapsed_ms":1200,"phase":"features+model"}',
      '{"decision":"allow","fires_at":-1,"purl":"pkg:npm/slow@1.0.0"}',
    ],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fslow%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    const phases = (await res.text())
      .trim()
      .split("\n")
      .map(JSON.parse)
      .filter((row) => row.state === "analyzing" && row.phase_state === "started")
      .map((row) => row.phase);
    assert.deepEqual(phases, ["purl:registry", "purl:payload", "fetch+graft", "features+model"]);
  } finally {
    await scan.close();
  }
});

// Scan refuses before it streams, which is what keeps a refusal something to
// route around: nothing has reached the caller yet, so the work can still go
// somewhere that will take it.
test("v1 analyze: a busy worker is routed around before any byte is sent", async () => {
  const busy = await mockBackend({ analyzeStatus: 429 });
  const free = await mockBackend({
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/fine@1.0.0"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: `${busy.url},${free.url}` });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Ffine%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    assert.equal(JSON.parse((await res.text()).trim()).status, "analyzed");
    assert.ok(busy.hits.analyze > 0, "the busy worker was never asked");
  } finally {
    await Promise.all([busy.close(), free.close()]);
  }
});

// Analyzing warms the cache the cheap route reads: the verdict a run just
// produced is exactly what the next lookup wants, and it should not have to ask
// a worker for it.
test("v1 analyze: the decision lands where /v1/lookup will find it", async () => {
  const scan = await mockBackend({
    analyzeStream: [
      '{"state":"analyzing","purl":"pkg:npm/evil@1.0.0","elapsed_ms":1002,"phase":"unpack"}',
      '{"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0"}',
    ],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/evil@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    const analyzed = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    );
    await analyzed.text();
    await ctx.flush();

    const looked = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(looked.headers.get("x-beamline-source"), "cache", "the fresh verdict was not cached");
    assert.equal((await looked.json()).status, "analyzed", "the lookup did not see what the analysis found");
  } finally {
    await scan.close();
  }
});

// A stream that ends without a decision was cut short. Caching it would turn
// one dropped connection into a wrong answer served from the edge for an hour.
test("v1 analyze: a truncated stream is not cached", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"state":"analyzing","purl":"pkg:npm/half@1.0.0","elapsed_ms":1002,"phase":"unpack"}'],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/half@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    const analyzed = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fhalf%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    );
    await analyzed.text();
    assert.equal(ctx.pending(), 0, "a stream with no decision scheduled cache work");
    await ctx.flush();

    const looked = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fhalf%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.notEqual(looked.headers.get("x-beamline-source"), "cache", "half an answer was cached as a whole one");
  } finally {
    await scan.close();
  }
});

// The warm-write shipped carrying `cache-control: private`, which Cloudflare
// will not store, so the whole cache-warming path did nothing in production
// for as long as it existed. Every test passed: none of them set a token, and
// without one the scope is `public` and the write lands. The token is the
// entire point of this test — measured against the live service, three
// consecutive analyses of pkg:cargo/tokio@1.40.0 each re-derived a verdict
// that was supposed to already be cached.
test("v1 analyze: the decision is cached on a token-protected deployment too", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0"}'],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/evil@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_TOKEN: "s3cret" });
  const auth = { authorization: "Bearer s3cret" };
  const ctx = waitCtx();
  try {
    const analyzed = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST", headers: auth }),
      env,
      ctx.ctx,
    );
    await analyzed.text();
    await ctx.flush();

    const looked = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0", { headers: auth }),
      env,
      waitCtx().ctx,
    );
    assert.equal(looked.headers.get("x-beamline-source"), "cache", "a private answer was never stored");
    assert.match(looked.headers.get("cache-control"), /^private/, "the client copy lost its scope");
    assert.equal((await looked.json()).status, "analyzed");
  } finally {
    await scan.close();
  }
});

// /v1/analyze is the expensive door into the question /v1/lookup asks cheaply.
// Asking it twice for the same package used to cost two full analyses, because
// nothing on the path ever looked at the cache the first one had warmed.
test("v1 analyze: a verdict already cached is answered without a second analysis", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0","engine_version":"2.8.0"}'],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/evil@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ask = () =>
    new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" });
  const ctx = waitCtx();
  try {
    await (await handle(ask(), env, ctx.ctx)).text();
    await ctx.flush();
    assert.equal(scan.hits.analyze, 1, "precondition: the first ask analysed");

    const again = await handle(ask(), env, waitCtx().ctx);
    const body = await again.text();
    assert.equal(scan.hits.analyze, 1, "the cached verdict was re-analysed anyway");
    assert.equal(again.headers.get("x-beamline-source"), "cache");
    assert.equal(again.headers.get("content-type"), "application/x-ndjson");
    assert.equal(JSON.parse(body.trim()).status, "analyzed", "the cached answer was not the verdict");
    assert.equal(body.endsWith("\n"), true, "an NDJSON answer must end its line");
  } finally {
    await scan.close();
  }
});

// `unanalyzed` is cacheable — briefly, and for the lookup's benefit — and it is
// not an analysis. Serving it here would answer "nobody has analyzed this" to
// a caller who just asked us to analyze it.
test("v1 analyze: a cached `unanalyzed` is not an answer to `analyze`", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/fresh@1.0.0"}'],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/fresh@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    await (await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Ffresh%401.0.0"),
      env,
      ctx.ctx,
    )).text();
    await ctx.flush();
    const warm = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Ffresh%401.0.0"),
      env,
      noopCtx(),
    );
    assert.equal(warm.headers.get("x-beamline-source"), "cache", "precondition: the unanalyzed row was cached");

    const analyzed = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Ffresh%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    const body = await analyzed.text();
    assert.equal(scan.hits.analyze, 1, "a cached `unanalyzed` was served instead of analysing");
    assert.equal(JSON.parse(body.trim()).status, "analyzed");
  } finally {
    await scan.close();
  }
});

// The guard is `engine_version`, not the spelling of the decision. Nothing an
// engine of ours did not produce may stand in for an analysis, whatever it
// calls itself — which is what makes the rename survivable in either deploy
// order: a worker still saying `unknown` is rejected on the same test that
// rejects `unanalyzed`, rather than being mistaken for a verdict and filed as
// one for ninety days.
test("v1 analyze: a row no engine produced is never a verdict, whatever it is called", async () => {
  for (const decision of ["unanalyzed", "unknown"]) {
    const purl = "pkg:npm/lagging@1.0.0";
    const scan = await mockBackend({
      analyzeStream: [`{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"2.8.0"}`],
      v1: () => ({ decision, purl, sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
    });
    const env = testEnv(DEAD, { SCAN_URL: scan.url });
    const ctx = waitCtx();
    try {
      await (await handle(new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`), env, ctx.ctx)).text();
      await ctx.flush();
      const warm = await handle(new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`), env, noopCtx());
      assert.equal(warm.headers.get("x-beamline-source"), "cache", `${decision}: precondition: the row was cached`);
      assert.match(warm.headers.get("cache-control"), /max-age=60/, `${decision}: cached on the long clock`);

      const analyzed = await handle(
        new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
        env,
        waitCtx().ctx,
      );
      const body = await analyzed.text();
      assert.equal(scan.hits.analyze, 1, `${decision}: served as a verdict instead of analysing`);
      assert.equal(JSON.parse(body.trim()).status, "analyzed", decision);
    } finally {
      await scan.close();
    }
  }
});

// An upload is a request to analyze *those bytes*. The PURL riding along with
// one names provenance, not the thing being asked about, so a verdict cached
// under it cannot stand in for the artifact in hand.
test("v1 analyze: an upload is analysed even when its PURL has a cached verdict", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0"}'],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/evil@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    await (await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    )).text();
    await ctx.flush();
    assert.equal(scan.hits.analyze, 1, "precondition: the PURL was analysed once");

    const uploaded = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", {
        method: "POST",
        body: "these bytes are not that package",
      }),
      env,
      waitCtx().ctx,
    );
    await uploaded.text();
    assert.equal(scan.hits.analyze, 2, "an upload was answered from a cache keyed by its PURL");
  } finally {
    await scan.close();
  }
});

// A decision names the artifact it resolved to, and a caller may well ask by
// that digest next — a lockfile pins a hash, a scanner reports one. Storing
// only the PURL key left `/v1/lookup?sha256=…` cold for an answer already in
// hand, and paid for a second analysis to learn it again.
test("v1 analyze: the decision is cached under its digest as well as its PURL", async () => {
  const sha = "a1b2c3d4".repeat(8);
  const scan = await mockBackend({
    analyzeStream: [`{"decision":"block","fires_at":3,"purl":"pkg:npm/evil@1.0.0","sha256":"${sha}"}`],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/evil@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    await (await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    )).text();
    await ctx.flush();
    const analyses = scan.hits.analyze;

    const bySha = await handle(
      new Request(`http://beamline/v1/lookup?sha256=${sha}`),
      env,
      waitCtx().ctx,
    );
    assert.equal(bySha.headers.get("x-beamline-source"), "cache", "the digest key was never warmed");
    assert.equal((await bySha.json()).status, "analyzed");

    // The digest key is an addition, not a replacement.
    const byPurl = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(byPurl.headers.get("x-beamline-source"), "cache", "warming the digest key cost the PURL key");
    assert.equal(scan.hits.analyze, analyses, "a lookup spent an analysis");
  } finally {
    await scan.close();
  }
});

// A decision with no digest still warms the key it does have. Nothing about a
// missing `sha256` makes the PURL answer less true.
test("v1 analyze: a decision naming no digest still caches under its PURL", async () => {
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/evil@1.0.0","sha256":null}'],
    v1: () => ({ decision: "unanalyzed", purl: "pkg:npm/evil@1.0.0", sha256: null, severity: null, fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ctx = waitCtx();
  try {
    await (await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    )).text();
    await ctx.flush();
    const looked = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(looked.headers.get("x-beamline-source"), "cache", "a digestless decision was not cached at all");
    assert.equal((await looked.json()).status, "analyzed");
  } finally {
    await scan.close();
  }
});

// The TTL a caller is told is derived from the answer, never read back from
// the cache. Measured on api.atomdrift.org: an entry written `max-age=60` reads
// back `max-age=14400`, because the zone's edge TTL overrides the worker's. Our
// own eviction still honours the 60s, so the effect was purely to tell callers
// to hold a one-minute answer for four hours.
test("v1: a cached answer carries the TTL its own content earns", async () => {
  const scan = await mockBackend({
    v1: () => ({
      decision: "unanalyzed", purl: "pkg:npm/nobody@1.0.0", sha256: null, severity: null,
      fires_at: null, reason: null, findings: [], engine_version: null, analyzed_at: null,
    }),
  });
  // A cache that rewrites cache-control on the way in, the way the zone does.
  const inner = _test.memoryCache();
  const env = testEnv(DEAD, {
    SCAN_URL: scan.url,
    cache: {
      match: (req) => inner.match(req),
      put: (req, res) => {
        const copy = new Response(res.body, res);
        copy.headers.set("cache-control", "public, max-age=14400");
        return inner.put(req, copy);
      },
    },
  });
  const ctx = waitCtx();
  try {
    const fresh = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fnobody%401.0.0"),
      env,
      ctx.ctx,
    );
    assert.match(fresh.headers.get("cache-control"), /max-age=60/, "an unanalyzed row must go out short-lived");
    await fresh.text();
    await ctx.flush();

    const cached = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fnobody%401.0.0"),
      env,
      noopCtx(),
    );
    assert.equal(cached.headers.get("x-beamline-source"), "cache", "precondition: the answer was cached");
    assert.match(
      cached.headers.get("cache-control"),
      /max-age=60/,
      "the caller was handed the cache's TTL instead of the answer's",
    );
  } finally {
    await scan.close();
  }
});

// `unknown` was the old scan spelling of `unanalyzed`. Existing L0 and KV
// entries should survive that rename, but a live worker still using it must
// remain visible so the contract probe catches a partial or bad deployment.
test("v1: legacy unknown is normalized only when read from cache", async () => {
  const purl = "pkg:npm/legacy-unknown@1.0.0";
  const stored = new Map();
  const kv = {
    async get(key) { return stored.get(key) || null; },
    async put(key, value) { stored.set(key, value); },
  };
  const scan = await mockBackend({
    v1: () => ({
      decision: "unknown", purl, sha256: null, severity: null, fires_at: null,
      reason: null, findings: [], engine_version: null, analyzed_at: null,
    }),
  });
  const cache = _test.memoryCache();
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv, cache });
  const ctx = waitCtx();
  try {
    const live = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      ctx.ctx,
    );
    assert.equal((await live.json()).status, "unknown", "a live contract violation was hidden");
    await ctx.flush();

    const l0 = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      noopCtx(),
    );
    assert.equal(l0.headers.get("x-beamline-source"), "cache");
    assert.equal((await l0.json()).status, "unanalyzed");

    assert.ok(
      [...stored.values()].some((value) => JSON.parse(value).status === "unknown"),
      "the migration rewrote stored data instead of normalizing the read",
    );
    const kvEnv = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv, cache: _test.memoryCache() });
    const l1 = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      kvEnv,
      noopCtx(),
    );
    assert.equal(l1.headers.get("x-beamline-source"), "kv");
    assert.equal((await l1.json()).status, "unanalyzed");
  } finally {
    await scan.close();
  }
});

// A lookup that reached a worker has just learned the artifact's identity. The
// next caller who knows only that identity should not have to reach a worker to
// learn the same thing.
test("v1 lookup: an answer from scan is filed under its digest too", async () => {
  const sha = "c3d4e5f6".repeat(8);
  const scan = await mockBackend({
    v1: () => ({
      decision: "block", purl: "pkg:npm/evil@1.0.0", sha256: sha, severity: "malicious",
      fires_at: 3, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const cache = _test.memoryCache();
  const env = testEnv(DEAD, { SCAN_URL: scan.url, cache });
  const ctx = waitCtx();
  try {
    await (await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      env,
      ctx.ctx,
    )).text();
    await ctx.flush();

    const byDigest = await handle(
      new Request(`http://beamline/v1/lookup?sha256=${sha}`),
      env,
      noopCtx(),
    );
    assert.equal(byDigest.headers.get("x-beamline-source"), "cache", "the digest door was left shut");
    assert.equal((await byDigest.json()).status, "analyzed");
    assert.equal(scan.hits.v1, 1, "the digest lookup cost a second trip to a worker");
  } finally {
    await scan.close();
  }
});

// Answering /v1/analyze from cache returns before the warm-write ever runs, so
// a warm PURL key used to leave the digest key cold indefinitely — and
// answering those callers never fixed it either.
test("v1 analyze: answering from cache still opens the digest door", async () => {
  const sha = "d4e5f6a7".repeat(8);
  const decision = JSON.stringify({
    decision: "block", purl: "pkg:npm/evil@1.0.0", sha256: sha, severity: "malicious",
    fires_at: 3, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
  });
  const cache = _test.memoryCache();
  // The state this exists for: the PURL key warm, the digest key cold. Both at
  // `references`, the policy a PURL with no stated one resolves to.
  await cache.put(
    new Request(`http://beamline${_test.v1CachePath(null, [{ type: "purl", value: "pkg:npm/evil@1.0.0" }], "references")}`),
    new Response(decision, {
      status: 200,
      headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" },
    }),
  );
  const scan = await mockBackend({ analyzeStream: [decision] });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, cache });
  const ctx = waitCtx();
  try {
    const analyzed = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    );
    assert.equal(analyzed.headers.get("x-beamline-source"), "cache", "precondition: it was answered from cache");
    await analyzed.text();
    await ctx.flush();
    assert.equal(scan.hits.analyze, 0, "precondition: no analysis was dispatched");

    const filed = await cache.match(new Request(`http://beamline/v1/lookup?sha256=${sha}&follow=references`));
    assert.ok(filed, "the digest key was left cold by an answer that named the digest");
    assert.equal(JSON.parse(await filed.text()).status, "analyzed");
  } finally {
    await scan.close();
  }
});

// The check before the write is the point. Rewriting a key every time it is read
// would refresh its TTL forever, and an entry that never ages is pinned rather
// than cached — a verdict is allowed to go stale on schedule.
test("v1 analyze: the digest back-fill never refreshes an entry already there", async () => {
  const sha = "e5f6a7b8".repeat(8);
  const decision = JSON.stringify({
    decision: "block", purl: "pkg:npm/evil@1.0.0", sha256: sha, severity: "malicious",
    fires_at: 3, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
  });
  const inner = _test.memoryCache();
  let puts = 0;
  const cache = {
    match: (req) => inner.match(req),
    put: (req, res) => {
      puts += 1;
      return inner.put(req, res);
    },
  };
  const key = (q) => new Request(`http://beamline/v1/lookup?${q}`);
  const stored = (body) =>
    new Response(body, {
      status: 200,
      headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" },
    });
  await inner.put(new Request(`http://beamline${_test.v1CachePath(null, [{ type: "purl", value: "pkg:npm/evil@1.0.0" }], "references")}`), stored(decision));
  await inner.put(key(`sha256=${sha}&follow=references`), stored(decision));

  const scan = await mockBackend({ analyzeStream: [decision] });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, cache });
  try {
    for (let i = 0; i < 3; i++) {
      const ctx = waitCtx();
      const res = await handle(
        new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fevil%401.0.0", { method: "POST" }),
        env,
        ctx.ctx,
      );
      assert.equal(res.headers.get("x-beamline-source"), "cache");
      await res.text();
      await ctx.flush();
    }
    assert.equal(puts, 0, `a cache hit rewrote its own keys ${puts} times, which pins them alive`);
  } finally {
    await scan.close();
  }
});

// A worker mid-analysis attaches a second request for the same key to the run
// already going, so a caller who reconnected belongs back on it. Anywhere else
// pays for the whole analysis a second time — which on the samples this matters
// for is twenty minutes of a slot.
test("v1 analyze: a reconnect is sent back to the worker already running it", async () => {
  const idle = await mockBackend({
    status: { state: "unknown" },
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/slow@1.0.0"}'],
  });
  const busy = await mockBackend({
    status: { state: "running", elapsed_ms: 143_000, attached: 0 },
    analyzeStream: ['{"decision":"block","fires_at":3,"purl":"pkg:npm/slow@1.0.0","reason":"x"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: `${idle.url},${busy.url}` });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fslow%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(JSON.parse((await res.text()).trim()).status, "analyzed", "the reconnect started a second analysis");
    assert.equal(idle.hits.analyze, 0, "a duplicate analysis was dispatched to an idle worker");
  } finally {
    await Promise.all([idle.close(), busy.close()]);
  }
});

// A fleet with every slot full is busy, not broken: scan refuses the instant a
// slot is asked for, so nothing has been attempted at length. Answering
// "we could not find out" on the first refusal would report an outage for a
// question we never really put.
test("v1 analyze: a fully busy fleet is asked again rather than given up on", async () => {
  let asked = 0;
  const worker = await mockBackend({
    status: { state: "unknown" },
    analyzeStatus: () => (++asked < 3 ? 429 : 200),
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/busy@1.0.0"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: worker.url, SCAN_RETRY_BASE_MS: "5" });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fbusy%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(JSON.parse((await res.text()).trim()).status, "analyzed", "gave up while the fleet was merely busy");
    assert.ok(asked >= 3, `asked ${asked} times, want a retry after each refusal`);
  } finally {
    await worker.close();
  }
});

test("v1 analyze: every worker down answers unavailable, not an error", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(
    new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fx%401.0.0", { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 200);
  assert.equal(JSON.parse((await res.text()).trim()).status, "unavailable");
});

test("v1 analyze: naming nothing is refused, and the route is POST only", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const bare = await handle(
    new Request("http://beamline/v1/analyze", { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(bare.status, 400);
  assert.equal((await bare.json()).error.code, "missing_package");

  const wrong = await handle(
    new Request("http://beamline/v1/analyze?purl=x"),
    env,
    waitCtx().ctx,
  );
  assert.equal(wrong.status, 405);
});

// --- /v1/lookup ---------------------------------------------------------
//
// Beamline's job on this route is the edge: authenticate, cache, pick a worker.
// It asks no second source and reconciles nothing, because scan answers the
// question completely now — a worker that misses its own index asks the corpus
// itself.

// Every worker down must not be a 5xx. The caller asked what we know about some
// packages, and "we could not find out" is an answer about each of them — one
// their policy may treat differently from "nobody has analyzed this". A 503
// collapses those two, and a client that catches errors and proceeds fails open
// on both.
test("v1: every worker down answers unavailable, not an error", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fleft-pad%401.3.0"),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 200, "an outage was reported as a request failure");
  const body = await res.json();
  assert.equal(body.status, "unavailable");
  assert.notEqual(body.status, "unanalyzed", "an outage was reported as a fact about the package");
  assert.equal(body.fires_at, undefined);
  assert.deepEqual(body.findings, []);
  assert.equal(res.headers.get("cache-control"), "no-store", "an outage was made cacheable");
});

// HEAD is the GET without its body: same status, same headers, nothing to read.
// Every other route keeps refusing it.
test("v1: HEAD on lookup answers like GET with no body", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const path = "http://beamline/v1/lookup?purl=pkg%3Anpm%2Fleft-pad%401.3.0";
  const get = await handle(new Request(path), env, waitCtx().ctx);
  const head = await handle(new Request(path, { method: "HEAD" }), env, waitCtx().ctx);
  assert.equal(head.status, get.status);
  assert.equal(head.headers.get("content-type"), get.headers.get("content-type"));
  assert.equal(head.headers.get("cache-control"), get.headers.get("cache-control"));
  assert.equal(await head.text(), "", "a HEAD response carried a body");

  const flush = await handle(withToken("/v1/flush?purl=x", { method: "HEAD" }), env, waitCtx().ctx);
  assert.equal(flush.status, 405);
  const put = await handle(new Request(path, { method: "PUT" }), env, waitCtx().ctx);
  assert.equal(put.status, 405);
  assert.equal(put.headers.get("allow"), "GET, HEAD");
});

// The answer scan gives is the answer the caller gets: beamline adds delivery
// headers and nothing else. Anything it rewrote here would be a second opinion
// about a verdict, from the one service that did not compute it.
test("v1: a worker's answer is passed through intact", async () => {
  const decided = {
    decision: "block",
    purl: "pkg:npm/evil@1.0.0",
    sha256: HELLO_SHA,
    severity: "hostile",
    fires_at: 3,
    reason: "Postinstall launches a reverse shell.",
    findings: [{ id: "objectives/c2/backdoor", crit: 5 }],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  const scan = await mockBackend({ v1: () => decided });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, "analyzed");
    assert.equal(body.purl, decided.purl);
    assert.equal(body.sha256, decided.sha256);
    assert.equal(body.severity, decided.severity);
    assert.equal(body.fires_at, decided.fires_at);
    assert.equal(body.reason, decided.reason);
    assert.deepEqual(body.findings, decided.findings);
    assert.equal(body.engine_version, decided.engine_version);
    assert.equal(body.analyzed_at, decided.analyzed_at);
    assert.equal(res.headers.get("x-beamline-source"), "scan:analysis");
  } finally {
    await scan.close();
  }
});

test("v1: scan source is exposed as the single Beamline source header", async () => {
  const scan = await mockBackend({
    v1: {
      decision: "allow",
      purl: "pkg:npm/replica@1.0.0",
      sha256: HELLO_SHA,
      severity: "benign",
      fires_at: -1,
      reason: null,
      findings: [],
      engine_version: "2.8.0",
      analyzed_at: "2026-08-01T00:00:00Z",
    },
    v1Headers: { "x-scan-source": "scan:replica" },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Freplica%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.headers.get("x-beamline-source"), "scan:replica");
  } finally {
    await scan.close();
  }
});

test("v1: Bloom source is exposed as a derived Beamline source", async () => {
  const scan = await mockBackend({
    v1: {
      decision: "unanalyzed",
      purl: "pkg:npm/bloom@1.0.0",
      sha256: null,
      severity: null,
      fires_at: null,
      reason: null,
      findings: [],
      engine_version: null,
      analyzed_at: null,
    },
    v1Headers: { "x-scan-source": "scan:bloom" },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fbloom%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.headers.get("x-beamline-source"), "scan:bloom");
  } finally {
    await scan.close();
  }
});

// A verdict is immutable for the engine that produced it, so it caches for an
// hour. Not knowing is not: it stops being true the moment anything analyzes
// the artifact, which on this route is often seconds later.
test("v1: a verdict caches for longer than an absence", async () => {
  const scan = await mockBackend({
    v1: (u) => {
      const analyzed = u.searchParams.get("purl").includes("evil");
      return {
        decision: analyzed ? "block" : "unanalyzed",
        purl: u.searchParams.get("purl"),
        sha256: null,
        severity: null,
        fires_at: null,
        reason: null,
        findings: [],
        // An engine is what makes it a verdict. Absent, this is a record no
        // engine produced — an absence, or a level derived from threat-feed
        // citations — and both age out on the short schedule.
        engine_version: analyzed ? "2.8.0" : null,
        analyzed_at: null,
      };
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const bad = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.match(bad.headers.get("cache-control"), /max-age=259200/);

    const nothing = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fquiet%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.match(nothing.headers.get("cache-control"), /max-age=60/, "an absence was cached as a verdict");

    // The deployment knob, which nothing read until 2026-09-08: wrangler.toml
    // documented VERDICT_MAX_AGE and set it, and the code used a constant
    // instead. Tuning the value did nothing at all, which is worse than having
    // no knob — the comment beside it invited exactly the change that had no
    // effect. An absence is not tunable and must stay on its own short clock.
    const tuned = testEnv(DEAD, { SCAN_URL: scan.url, VERDICT_MAX_AGE: "900" });
    const short = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      tuned,
      waitCtx().ctx,
    );
    assert.match(short.headers.get("cache-control"), /max-age=900/, "VERDICT_MAX_AGE was ignored");
    const stillShort = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fquiet%401.0.0"),
      tuned,
      waitCtx().ctx,
    );
    assert.match(stillShort.headers.get("cache-control"), /max-age=60/, "an absence followed the verdict knob");
  } finally {
    await scan.close();
  }
});

// Severity follows scan's suspicious band, a hundred times the budget, so the
// edge and the worker grade one row alike.
test("v1: the suspicious band scales with the budget", async () => {
  let level = 0;
  const scan = await mockBackend({
    v1: () => ({
      decision: "allow",
      purl: "pkg:npm/band@1.0.0",
      sha256: null,
      severity: null,
      fires_at: level,
      reason: null,
      findings: [],
      engine_version: "2.8.0",
      analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const ask = async (fires, budget) => {
    level = fires;
    // A fresh environment per row, so no cache answers for the last one.
    const ctx = waitCtx();
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=pkg%3Anpm%2Fband%401.0.0&false_positive_budget=${budget}`),
      testEnv(DEAD, { SCAN_URL: scan.url }),
      ctx.ctx,
    );
    await ctx.flush();
    return (await res.json()).severity;
  };
  try {
    // 32 × the budget: the default reviews through L800.
    assert.equal(await ask(800, 25), "suspicious");
    assert.equal(await ask(801, 25), "benign");
    assert.equal(await ask(400, 1), "suspicious", "the band never narrows below L500");
    assert.equal(await ask(801, 30), "suspicious", "a looser budget reviews further");
  } finally {
    await scan.close();
  }
});

// The document is stored once. Beamline applies each caller's budget to its
// measured fires_at value, and scan never has to produce budget-shaped copies.
test("v1: beamline applies the budget and stores one document", async () => {
  let asked = 0;
  let scanReceivedBudget = false;
  const scan = await mockBackend({
    v1: (u) => {
      asked += 1;
      scanReceivedBudget = u.searchParams.has("false_positive_budget");
      return {
        decision: "allow",
        purl: "pkg:npm/borderline@1.0.0",
        sha256: null,
        severity: null,
        fires_at: 500,
        reason: null,
        findings: [],
        engine_version: "2.8.0",
        analyzed_at: "2026-08-01T00:00:00Z",
      };
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ask = async (budget) => {
    const ctx = waitCtx();
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=pkg%3Anpm%2Fborderline%401.0.0&false_positive_budget=${budget}`),
      env,
      ctx.ctx,
    );
    await ctx.flush();
    return (await res.json()).severity;
  };
  try {
    assert.equal(await ask(25), "suspicious");
    assert.equal(await ask(1000), "hostile", "beamline did not apply the caller's budget");
    assert.equal(asked, 1, "different budgets caused duplicate origin work");
    assert.equal(scanReceivedBudget, false, "the budget was delegated to scan");
    // And the same document is served from cache rather than re-asked.
    assert.equal(await ask(25), "suspicious");
    assert.equal(asked, 1, "a cached document was asked again");
  } finally {
    await scan.close();
  }
});

test("v1: a warm lookup resolves its preset from the stored bundle", async () => {
  let asks = 0;
  const scan = await mockBackend({ v1: () => {
    asks += 1;
    return {
      decision: "block", purl: "pkg:npm/policy-example@1.0.0", severity: "hostile",
      cutoff: 3000,
      fires_at: 2500, findings: [],
    };
  } });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  const ask = async (suffix) => {
    const ctx = waitCtx();
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=pkg%3Anpm%2Fpolicy-example%401.0.0${suffix}`),
      env, ctx.ctx,
    );
    await ctx.flush();
    return [res.status, await res.json()];
  };
  try {
    for (const [suffix, severity] of [
      ["", "hostile"], ["&level=4", "suspicious"], ["&fpr=0", "benign"],
      ["&false_positive_budget=32767", "hostile"],
      // A budget written against the old fixed 25 is read against the model's.
      ["&false_positive_budget=25", "hostile"], ["&false_positive_budget=12", "suspicious"],
    ]) {
      const [status, row] = await ask(suffix);
      assert.equal(status, 200);
      assert.equal(row.cutoff, 3000);
      assert.equal(row.likelihood, 0.81);
      assert.equal(row.severity, severity);
    }
    for (const malformed of ["&level=4&fpr=0", "&fpr=0&fpr=0", "&level=10", "&fpr=32768"]) {
      assert.equal((await ask(malformed))[0], 400);
    }
    assert.equal(asks, 1);
  } finally {
    await scan.close();
  }
});

// Workers and cache entries that predate rescorable levels sent a grade as a
// flag. Beamline turns it into the level a client rescores — mid-band at the
// recommendation, 9916 at a cutoff of 3000 — so every budget reads it the way
// it reads a measured level there, and the flag never reaches a client.
for (const [name, old] of [
  ["an assigned grade", { severity: "suspicious", severity_is_fixed: true, fires_at: 100, findings: [] }],
  ["an uncorroborated sighting", {
    severity: "suspicious", uncorroborated_sighting: true, fires_at: -1,
    findings: [{ id: "intel/feed/malicious", crit: 4 }],
  }],
]) {
  test(`v1: ${name} from an older worker becomes a level every budget rescores`, async () => {
    let asks = 0;
    const scan = await mockBackend({ v1: () => {
      asks += 1;
      return { decision: "allow", purl: "pkg:npm/flagged@1.0.0", cutoff: 3000, ...old };
    } });
    const env = testEnv(DEAD, { SCAN_URL: scan.url });
    try {
      for (const [suffix, severity] of [["&fpr=0", "benign"], ["", "suspicious"], ["&fpr=32767", "hostile"]]) {
        const ctx = waitCtx();
        const res = await handle(
          new Request(`http://beamline/v1/lookup?purl=pkg%3Anpm%2Fflagged%401.0.0${suffix}`),
          env, ctx.ctx,
        );
        await ctx.flush();
        assert.equal(res.status, 200);
        const row = await res.json();
        assert.equal(row.fires_at, 9916);
        assert.equal(row.severity, severity, suffix || "default budget");
        assert.equal(row.likelihood, 0.36);
        assert.equal(Object.hasOwn(row, "severity_is_fixed"), false);
        assert.equal(Object.hasOwn(row, "uncorroborated_sighting"), false);
      }
      assert.equal(asks, 1);
    } finally {
      await scan.close();
    }
  });
}

test("v1: KV is L1 behind Cache API and still applies the budget", async () => {
  let reads = 0;
  let writes = 0;
  const document = JSON.stringify({
    decision: "allow",
    purl: "pkg:npm/kv@1.0.0",
    sha256: null,
    severity: "suspicious",
    fires_at: 500,
    reason: null,
    findings: [],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  });
  const kv = {
    async get() {
      reads += 1;
      return document;
    },
    async put() {
      writes += 1;
    },
  };
  const env = testEnv(DEAD, { SCAN_URL: DEAD, BEAMLINE_KV: kv });
  const ask = async (budget) => {
    const ctx = waitCtx();
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=pkg%3Anpm%2Fkv%401.0.0&false_positive_budget=${budget}`),
      env,
      ctx.ctx,
    );
    await ctx.flush();
    return res;
  };

  const strict = await ask(25);
  assert.equal(strict.headers.get("x-beamline-source"), "kv");
  assert.equal((await strict.json()).severity, "suspicious");

  // A cold lookup reads every candidate policy, not just the one asked for.
  // Widest-first has no fast path: which stored answer is the fullest, and on
  // the newest engine, is not known until all of them have been looked at. That
  // is the standing cost of the ordering, so it is asserted rather than left to
  // drift.
  const cold = reads;
  assert.equal(
    cold,
    _test.followCandidates("references").length,
    "a cold lookup should read every candidate policy",
  );

  const loose = await ask(1000);
  assert.equal(loose.headers.get("x-beamline-source"), "cache");
  assert.equal((await loose.json()).severity, "hostile");
  assert.equal(reads, cold, "the L0 cache should shield KV after the first read");
  assert.equal(writes, 0, "a KV read should not refresh the stored value");
});

// Every KV write carries an expiry. Written without one a verdict is stored
// forever, and a key whose spelling stops being read — an engine that moved on,
// a policy nobody asks for — is never reclaimed, because a key nobody reads is
// a key nobody misses.
// A verdict that names no traits revision is held only as long as the edge
// holds it: a client takes it for rules it cannot identify.
test("v1: KV writes expire, a verdict on the long clock and an unanalyzed row on the short one", async () => {
  const purl = "pkg:npm/ttl@1.0.0";
  const verdict = { decision: "allow", severity: "benign", fires_at: -1, engine_version: "2.8.0" };
  const cases = [
    ["verdict", { ...verdict, traits_version: "d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3" }, 90 * 24 * 60 * 60],
    ["unnamed verdict", verdict, 72 * 60 * 60],
    ["unanalyzed", { decision: "unanalyzed", severity: null, fires_at: null, engine_version: null }, 60],
  ];
  for (const [label, row, expected] of cases) {
    const ttls = [];
    const kv = {
      async get() { return null; },
      async put(_key, _body, options) { ttls.push(options && options.expirationTtl); },
    };
    const scan = await mockBackend({
      v1: () => ({ purl, sha256: HELLO_SHA, reason: null, findings: [], analyzed_at: "2026-08-01T00:00:00Z", ...row }),
    });
    const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv });
    const ctx = waitCtx();
    try {
      const res = await handle(
        new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
        env,
        ctx.ctx,
      );
      assert.equal(res.status, 200, label);
      await res.json();
      await ctx.flush();
      assert.ok(ttls.length > 0, `${label}: nothing reached KV`);
      for (const ttl of ttls) assert.equal(ttl, expected, `${label}: stored without the expected expiry`);
    } finally {
      await scan.close();
    }
  }
});

// A lookup names its artifact one way. Each pairing used to be answered by one
// key and labelled with the other: a benign digest under a hostile package's
// name (pentest F-1), a digest's verdict filed under a URL nobody fetched it
// from (F-2), and, once a batch was split across workers with the digest
// riding in every chunk, one digest's verdict for every package (F-3).
test("v1: a lookup naming two kinds of locator conflicts before any worker is asked", async () => {
  const a = await mockBackend({ v1: allowRows });
  const b = await mockBackend({ v1: allowRows });
  const env = testEnv(DEAD, { SCAN_URL: `${a.url},${b.url}` });
  const sha = "a".repeat(64);
  const purl = (name) => `purl=${encodeURIComponent(`pkg:npm/${name}@1.0.0`)}`;
  const url = `url=${encodeURIComponent("https://x.test/x.tgz")}`;
  try {
    for (const query of [
      `sha256=${sha}&${purl("hostile")}`,
      `sha256=${sha}&${url}`,
      `sha256=${sha}&${purl("a")}&${purl("b")}`,
      `${purl("a")}&${url}`,
    ]) {
      const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, noopCtx());
      assert.equal(res.status, 409, query);
      assert.equal((await res.json()).error.code, "multiple_locators", query);
    }
    assert.equal(a.hits.v1 + b.hits.v1, 0, "a conflicting lookup reached a worker");
  } finally {
    await a.close();
    await b.close();
  }
});

// A URL names whatever its server sends today. Scan answers one by the bytes it
// last served for thirty minutes, and nothing here holds the answer longer: not
// the edge, not KV, not the caller. The digest it resolved to keeps the long
// clock (pentest F-9).
test("v1: an answer filed under a URL expires with the bytes it described", async () => {
  const artifactUrl = "https://cdn.example.test/mutable.tgz";
  const ttls = [];
  const kv = {
    async get() { return null; },
    async put(_key, _body, options) { ttls.push(options && options.expirationTtl); },
  };
  const scan = await mockBackend({
    v1: () => ({
      decision: "allow",
      severity: "benign",
      fires_at: -1,
      engine_version: "2.8.0",
      traits_version: "d16ff354d6f1b0e4c5a2f8e7d9c3b1a0f6e5d4c3",
      url: artifactUrl,
      purl: null,
      sha256: HELLO_SHA,
      reason: null,
      findings: [],
      analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv });
  const ctx = waitCtx();
  try {
    const first = await handle(new Request(`http://beamline/v1/lookup?url=${encodeURIComponent(artifactUrl)}`), env, ctx.ctx);
    assert.equal(first.status, 200);
    assert.match(first.headers.get("cache-control"), /max-age=1800\b/, "the caller may hold a URL's answer too long");
    await first.json();
    await ctx.flush();
    assert.deepEqual([...new Set(ttls)].sort((x, y) => x - y), [1800, 90 * 24 * 60 * 60], "KV expiries by key kind");

    for (const [query, maxAge] of [
      [`url=${encodeURIComponent(artifactUrl)}&follow=none`, 1800],
      [`sha256=${HELLO_SHA}&follow=none`, 259200],
    ]) {
      const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, noopCtx());
      assert.equal(res.headers.get("x-beamline-source"), "cache", query);
      assert.match(res.headers.get("cache-control"), new RegExp(`max-age=${maxAge}\\b`), query);
      await res.text();
    }
  } finally {
    await scan.close();
  }
});

test("v1: exact URL aliases URL and SHA keys while the PURL asks about the release", async () => {
  const artifactUrl = "https://registry.example.test/npm/app/-/app-1.0.0.tgz";
  const purl = "pkg:npm/app@1.0.0";
  let forwarded;
  const scan = await mockBackend({
    v1: (url) => {
      forwarded = url;
      return {
        decision: "allow",
        purl,
        sha256: HELLO_SHA,
        severity: "benign",
        fires_at: -1,
        reason: null,
        findings: [],
        engine_version: "2.8.0",
        analyzed_at: "2026-08-01T00:00:00Z",
      };
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const firstCtx = waitCtx();
    const first = await handle(
      new Request(`http://beamline/v1/lookup?url=${encodeURIComponent(artifactUrl)}`),
      env,
      firstCtx.ctx,
    );
    assert.equal(first.headers.get("x-beamline-source"), "scan:analysis");
    assert.equal((await first.json()).url, artifactUrl);
    assert.equal(forwarded.searchParams.get("url"), artifactUrl);
    await firstCtx.flush();

    // The URL and digest both name this artifact, under follow=none.
    for (const query of [
      `url=${encodeURIComponent(artifactUrl)}&follow=none`,
      `sha256=${HELLO_SHA}&follow=none`,
    ]) {
      const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, noopCtx());
      assert.equal(res.status, 200, query);
      assert.equal(res.headers.get("x-beamline-source"), "cache", query);
      const body = await res.json();
      assert.equal(body.sha256, HELLO_SHA, query);
      if (query.startsWith("url=")) assert.equal(body.url, artifactUrl);
      else assert.equal(body.url, undefined);
    }
    assert.equal(scan.hits.v1, 1, "aliases should prevent a second scan lookup");

    const byRelease = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}&follow=none`),
      env,
      noopCtx(),
    );
    assert.equal(byRelease.headers.get("x-beamline-source"), "scan:analysis");
    await byRelease.text();
    assert.equal(scan.hits.v1, 2, "a release lookup must reach the worker independently");

    // Names alias, policies do not. A PURL with no stated policy asks about the
    // dependency graph's install commands; this answer followed nothing, and
    // serving it there would answer a question nobody got an analysis for.
    const byDefault = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`),
      env,
      noopCtx(),
    );
    assert.notEqual(
      byDefault.headers.get("x-beamline-source"),
      "cache",
      "a follow=none answer was served to a caller asking the PURL's own question",
    );
  } finally {
    await scan.close();
  }
});

test("v1: several sha256 values are several artifacts, asked together and answered as a list", async () => {
  const shas = ["1".repeat(64), "2".repeat(64), "3".repeat(64)];
  let asked = null;
  const scan = await mockBackend({
    v1: (url) => {
      asked = url.searchParams.getAll("sha256");
      return asked.map((sha256) => ({ decision: "allow", sha256, severity: "benign", fires_at: -1, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z" }));
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const query = shas.map((sha) => `sha256=${sha.toUpperCase()}`).join("&");
    const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, noopCtx());
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.ok(Array.isArray(body), "a repeated key answers with a list");
    assert.deepEqual(body.map((row) => row.sha256), shas, "in the order asked");
    assert.deepEqual(asked, shas, "one worker request carries every digest, normalized");
    assert.equal(scan.hits.v1, 1);
  } finally {
    await scan.close();
  }
});

// A worker's verdict on one digest, as the batch tests below answer it.
function allowRow(sha256) {
  return { decision: "allow", sha256, severity: "benign", fires_at: -1, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z" };
}

// Answered the way scan answers: one digest is one object, several a list.
function allowRows(url) {
  const asked = url.searchParams.getAll("sha256");
  return asked.length === 1 ? allowRow(asked[0]) : asked.map(allowRow);
}

test("v1 lookup: a batch is split across the fleet and answered in the order asked", async () => {
  const shas = ["4", "5", "6", "7"].map((c) => c.repeat(64));
  const asked = [];
  const answer = (url) => {
    asked.push(url.searchParams.getAll("sha256"));
    return allowRows(url);
  };
  const a = await mockBackend({ v1: answer });
  const b = await mockBackend({ v1: answer });
  const env = testEnv(DEAD, { SCAN_URL: `${a.url},${b.url}` });
  try {
    const query = shas.map((sha) => `sha256=${sha}`).join("&");
    const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    assert.deepEqual((await res.json()).map((row) => row.sha256), shas, "in the order asked");
    assert.equal(a.hits.v1, 1, "each worker answered one share");
    assert.equal(b.hits.v1, 1);
    assert.deepEqual(asked.map((part) => part.length), [2, 2]);
    assert.deepEqual(asked.flat().sort(), shas, "and every digest was asked exactly once");
    assert.deepEqual(res.headers.get("X-Beamline-Worker").split(",").sort(), [hostOf(a.url), hostOf(b.url)].sort());
  } finally {
    await a.close();
    await b.close();
  }
});

// What a worker that reads only the last repeated sha256 says to a batch.
test("v1 lookup: a worker that answers part of a batch is not taken at its word", async () => {
  const shas = ["8", "9", "a", "b"].map((c) => c.repeat(64));
  const partial = await mockBackend({ v1: (url) => allowRow(url.searchParams.getAll("sha256").at(-1)) });
  const whole = await mockBackend({ v1: allowRows });
  const env = testEnv(DEAD, { SCAN_URL: `${partial.url},${whole.url}` });
  try {
    const query = shas.map((sha) => `sha256=${sha}`).join("&");
    const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body.map((row) => row.sha256), shas);
    assert.ok(body.every((row) => row.status === "analyzed"), "every digest answered, none dropped");
    assert.equal(partial.hits.v1, 1, "the short answer was asked once");
    assert.equal(whole.hits.v1, 2, "and its share was asked again elsewhere");
  } finally {
    await partial.close();
    await whole.close();
  }
});

test("v1 lookup: a share nobody can answer is unavailable by digest, and the rest still answer", async () => {
  const shas = ["c", "d", "e", "f"].map((c) => c.repeat(64));
  const answer = (url) => (url.searchParams.getAll("sha256").includes(shas[3]) ? { status: 500 } : allowRows(url));
  const a = await mockBackend({ v1: answer });
  const b = await mockBackend({ v1: answer });
  const env = testEnv(DEAD, { SCAN_URL: `${a.url},${b.url}` });
  try {
    const query = shas.map((sha) => `sha256=${sha}`).join("&");
    const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body.map((row) => row.status), ["analyzed", "analyzed", "unavailable", "unavailable"]);
    assert.deepEqual(body.map((row) => row.sha256), shas, "an unavailable row still names its digest");
    assert.match(res.headers.get("cache-control"), /no-store/, "an outage is not cached");
  } finally {
    await a.close();
    await b.close();
  }
});

test("v1: a sha256 batch is validated as a whole", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const ask = async (query) => {
    const res = await handle(new Request(`http://beamline/v1/lookup?${query}`), env, noopCtx());
    return { status: res.status, code: (await res.json()).error?.code };
  };
  const two = `sha256=${"a".repeat(64)}&sha256=${"b".repeat(64)}`;
  assert.deepEqual(await ask(`${two}&purl=pkg%3Anpm%2Fx%401.0.0`), { status: 409, code: "multiple_locators" });
  assert.deepEqual(await ask(`sha256=${"a".repeat(64)}&sha256=nothex`), { status: 400, code: "invalid_sha256" });
  const many = Array.from({ length: 51 }, (_, i) => `sha256=${i.toString(16).padStart(64, "0")}`).join("&");
  assert.deepEqual(await ask(many), { status: 413, code: "too_many_packages" });
});

test("v1: URL and PURL cannot be combined, and URLs are validated", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const mixed = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0&url=https%3A%2F%2Fx.test%2Fx"),
    env,
    noopCtx(),
  );
  assert.equal(mixed.status, 409);
  assert.equal((await mixed.json()).error.code, "multiple_locators");

  const invalid = await handle(
    new Request("http://beamline/v1/lookup?url=file%3A%2F%2F%2Ftmp%2Fx"),
    env,
    noopCtx(),
  );
  assert.equal(invalid.status, 400);
  assert.equal((await invalid.json()).error.code, "invalid_url");
});

// A malformed budget is refused rather than replaced by the default, for the
// same reason scan refuses it: a caller who meant to loosen theirs and silently
// got the strict one back would see verdicts they never asked for.
test("v1: a malformed budget is refused", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0&false_positive_budget=loose"),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, "invalid_false_positive_budget");
});

test("v1: naming nothing is refused with a stable code", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(new Request("http://beamline/v1/lookup"), env, waitCtx().ctx);
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, "missing_package");
});

test("v1: GET only", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=x", { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 405);
});

// A sick worker must not end the lookup: the next one is asked, and the caller
// never learns there was a first.
test("v1: a failing worker falls through to a healthy one", async () => {
  const sick = await mockBackend({ v1: () => ({ status: 500 }) });
  const well = await mockBackend({
    v1: () => ({
      decision: "allow",
      purl: "pkg:npm/fine@1.0.0",
      sha256: null,
      severity: "benign",
      fires_at: -1,
      reason: null,
      findings: [],
      engine_version: "2.8.0",
      analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: `${sick.url},${well.url}` });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Ffine%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    assert.equal((await res.json()).status, "analyzed");
  } finally {
    await Promise.all([sick.close(), well.close()]);
  }
});

function testEnv(url, extra = {}) {
  return {
    HOPPER_URL: extra.HOPPER_URL ?? url,
    SCAN_URL: extra.SCAN_URL ?? url,
    BEAMLINE_KV: extra.BEAMLINE_KV,
    // Carried through because it decides two things at once: whether a request
    // is authenticated at all, and what cache scope the answer goes out with.
    BEAMLINE_TOKEN: extra.BEAMLINE_TOKEN,
    PURGE_ZONES: extra.PURGE_ZONES,
    CF_PURGE_TOKEN: extra.CF_PURGE_TOKEN,
    HOPPER_POLL_MS: extra.HOPPER_POLL_MS ?? "10",
    SCAN_TIMEOUT_MS: extra.SCAN_TIMEOUT_MS ?? "2000",
    MAX_BYTES: extra.MAX_BYTES,
    BUFFER_BYTES: extra.BUFFER_BYTES,
    VERDICT_MAX_AGE: extra.VERDICT_MAX_AGE,
    HOPPER_HEDGE_MS: extra.HOPPER_HEDGE_MS,
    HOPPER_LOOKUP_MS: extra.HOPPER_LOOKUP_MS,
    // Retries are real behaviour worth exercising, but not at a real clock:
    // 5ms base keeps a full backoff sequence under a fifth of a second.
    SCAN_RETRIES: extra.SCAN_RETRIES,
    SCAN_RETRY_BASE_MS: extra.SCAN_RETRY_BASE_MS ?? "5",
    SCAN_RACE_DELAY_MS: extra.SCAN_RACE_DELAY_MS,
    SCAN_STREAM_IDLE_MS: extra.SCAN_STREAM_IDLE_MS,
    SCAN_STREAM_RESUMES: extra.SCAN_STREAM_RESUMES,
    // Recognizes KNOWN_TOKEN as a customer and nothing else, so an anonymous
    // request is still anonymous and the API is still open.
    TOKENS_KV: tokenKV({ [`tok:${KNOWN_TOKEN}`]: JSON.stringify({ oid: "testorg", tier: "free" }) }),
    cache: extra.cache ?? _test.memoryCache(),
  };
}

// Operational requests — /v1/flush, /_/routes, X-Beamline-Pin — are refused
// without a token the deployment recognizes, open API or not. A customer token
// on an open deployment is how production is reached, so that is what a test
// of an operational route sends.
const KNOWN_TOKEN = "i13_xenon131_q8m2v7c4x1z9n5b3k6j0h2g4fd";

function withToken(path, init = {}) {
  return new Request(`http://beamline${path}`, { ...init, headers: { ...init.headers, authorization: `Bearer ${KNOWN_TOKEN}` } });
}

function noopCtx() {
  return { waitUntil() {} };
}

// Headers a cached answer is allowed to differ on: each describes this
// delivery rather than the verdict being delivered.
const DELIVERY_HEADERS = new Set(["x-beamline-source", "x-cache-layer", "x-beamline-worker", "server-timing", "age", "date"]);

// Runs one request twice and asserts the cached answer is the same answer.
//
// Both cache bugs found in production were divergences between the copy
// beamline stored and the copy a caller gets back — a `public` scope that was
// meant for our cache alone, and before that no stored copy at all. Neither is
// visible to a test that only ever inspects the first response, so this looks
// at the second and compares.
async function assertSameThroughCache(env, make, what) {
  const ctx = waitCtx();
  const fresh = await handle(make(), env, ctx.ctx);
  await ctx.flush();
  const cached = await handle(make(), env, noopCtx());

  assert.equal(cached.headers.get("x-beamline-source"), "cache", `${what}: second request was not a cache hit`);
  assert.equal(cached.status, fresh.status, `${what}: status differs`);
  assert.equal(await cached.clone().text(), await fresh.clone().text(), `${what}: body differs`);
  for (const [k, v] of fresh.headers) {
    if (DELIVERY_HEADERS.has(k.toLowerCase())) continue;
    assert.equal(cached.headers.get(k), v, `${what}: header ${k} differs between a fresh and a cached answer`);
  }
}

function waitCtx() {
  const jobs = [];
  return {
    ctx: {
      waitUntil(p) {
        jobs.push(Promise.resolve(p));
      },
    },
    // Background work registers more background work, so drain until quiet.
    async flush() {
      while (jobs.length) await Promise.all(jobs.splice(0));
    },
    pending() {
      return jobs.length;
    },
  };
}

async function mockBackend(opts) {
  const hits = {
    bloom: 0,
    sample: 0,
    file: 0,
    analyze: 0,
    analyzePurl: 0,
    result: 0,
    upload: 0,
    rescan: 0,
    stats: 0,
    status: 0,
    v1: 0,
  };
  const results = [];
  const auths = [];
  const server = createServer(async (req, res) => {
    try {
      const url = new URL(req.url || "/", "http://127.0.0.1");
      auths.push({
        path: url.pathname,
        authorization: req.headers.authorization || "",
        rid: req.headers["x-request-id"] || "",
        origin: req.headers["atomdrift-origin"] ?? null,
        ua: req.headers["user-agent"] || "",
      });
      const body = await readReq(req);
      if (opts.route) {
        const out = opts.route(url, req.method);
        if (out) {
          res.writeHead(out.status ?? 200, out.headers ?? { "content-type": "application/json" });
          return res.end(out.body == null ? "" : typeof out.body === "string" ? out.body : JSON.stringify(out.body));
        }
      }
      if (url.pathname === "/_/stats") {
        hits.stats += 1;
        if (!opts.stats) return send(res, 404, { error: "not found" });
        return send(res, 200, typeof opts.stats === "function" ? opts.stats() : opts.stats);
      }
      if (url.pathname === "/v1/analyze") {
        hits.analyze += 1;
        if (opts.onAnalyzeBody) opts.onAnalyzeBody(body.toString("utf8"));
        if (opts.onAnalyzeQuery) opts.onAnalyzeQuery(url);
        const forced = typeof opts.analyzeStatus === "function" ? opts.analyzeStatus() : opts.analyzeStatus;
        if (forced && forced !== 200) {
          return send(res, forced, { error: { code: "at_capacity" } });
        }
        res.writeHead(200, { "content-type": "application/x-ndjson", ...opts.analyzeHeaders });
        const lines = typeof opts.analyzeStream === "function" ? opts.analyzeStream(url) : opts.analyzeStream;
        let written = 0;
        for await (const line of lines || []) {
          // A worker that goes away mid-answer: the socket dies with frames
          // still owed, which is what a node being upgraded does to every
          // stream it is holding.
          if (opts.analyzeCut != null && written >= opts.analyzeCut) {
            // Let the 200 and the frames already written reach the client
            // before the socket dies. A worker taken away mid-answer had been
            // answering; without this pause the reset can overtake the headers
            // and the request never gets past dispatch, which is a different
            // failure with a different repair.
            await new Promise((resolve) => setTimeout(resolve, 25));
            return res.destroy();
          }
          res.write(`${line}\n`);
          written += 1;
        }
        return res.end();
      }
      if (url.pathname === "/v1/lookup") {
        hits.v1 += 1;
        const out = typeof opts.v1 === "function" ? opts.v1(url) : opts.v1;
        if (!out) return send(res, 404, { error: { code: "unknown_artifact" } });
        if (out.status && out.status !== 200) return send(res, out.status, { error: { code: "boom" } });
        return send(res, 200, out, opts.v1Headers || {});
      }
      if (url.pathname === "/v1/status") {
        hits.status += 1;
        const out = typeof opts.status === "function" ? opts.status(url) : opts.status;
        return send(res, 200, out || { state: "unknown" });
      }
      if (url.pathname === "/lookup") {
        hits.bloom += 1;
        if (opts.bloomDelayMs) await new Promise((r) => setTimeout(r, opts.bloomDelayMs));
        const decision = typeof opts.bloom === "function" ? opts.bloom(url) : opts.bloom || "unknown";
        const stored = typeof opts.verdict === "function" ? opts.verdict(url) : opts.verdict;
        if (opts.bloomStatus && opts.bloomStatus !== 200 && opts.bloomStatus !== 404) {
          return send(res, opts.bloomStatus, { error: "unavailable" });
        }
        if (stored) {
          return send(res, 200, { ...stored, bloom: decision });
        }
        return send(res, 404, { error: "unknown sample", bloom: decision });
      }
      if (url.pathname.startsWith("/api/sample")) {
        hits.sample += 1;
        const sha = url.pathname.slice("/api/sample/".length) || "";
        const out = await Promise.resolve(opts.sample ? opts.sample(sha, url) : { status: 404 });
        if (out.status === 204) {
          res.writeHead(204, out.sha ? { "x-sha256": out.sha } : {});
          return res.end();
        }
        if (out.status === 200) {
          return send(res, 200, out.body, out.sha ? { "x-sha256": out.sha } : {});
        }
        return send(res, out.status || 404, { error: "not found" });
      }
      if (url.pathname.startsWith("/api/file/")) {
        hits.file += 1;
        if (!opts.file) {
          res.writeHead(404);
          return res.end();
        }
        const sha = url.pathname.slice("/api/file/".length);
        const body = await Promise.resolve(typeof opts.file === "function" ? opts.file(sha) : opts.file);
        if (!body) {
          res.writeHead(404);
          return res.end();
        }
        const buf = Buffer.from(body);
        res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(buf.length) });
        return res.end(buf);
      }
      if (url.pathname === "/api/upload") {
        hits.upload += 1;
        return send(res, opts.uploadStatus || 200, { ok: true, sha256: HELLO_SHA });
      }
      if (url.pathname.startsWith("/api/rescan/")) {
        hits.rescan += 1;
        return send(res, 200, { status: "queued" });
      }
      if (url.pathname === "/api/result") {
        hits.result += 1;
        results.push(JSON.parse(body.toString("utf8") || "{}"));
        return send(res, 200, { ok: true });
      }
      if (url.pathname === "/analyze-purl") {
        hits.analyzePurl += 1;
        const parsed = JSON.parse(body.toString("utf8") || "{}");
        const out = opts.analyzePurl ? await opts.analyzePurl(parsed) : null;
        return sendAnalyze(res, out);
      }
      if (url.pathname === "/analyze") {
        hits.analyze += 1;
        const out = opts.analyze ? await opts.analyze(body) : null;
        return sendAnalyze(res, out);
      }
      send(res, 404, { error: "not found" });
    } catch (err) {
      send(res, 500, { error: String(err) });
    }
  });
  const { url, close } = await listen(server);
  return { url, close, hits, results, auths };
}

function sendAnalyze(res, out) {
  if (!out) return send(res, 503, { error: "unavailable" });
  if (out.status) return send(res, out.status, out.body || { error: "rejected" }, out.headers || {});
  return send(res, 200, out, { "x-total-ms": "17" });
}

function send(res, status, body, headers = {}) {
  const payload = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(payload);
}

function readReq(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

async function listen(server) {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  return {
    url: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise((resolve, reject) => {
        if (typeof server.closeAllConnections === "function") server.closeAllConnections();
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

const ROUTE_CLASS_COUNT = 9; // lookup, four PURL types, four size buckets
function hostOf(u) { return new URL(u).host; }

// --- routing ---------------------------------------------------------------

// Shape of a /_/stats reply, with only the fields routing reads.
function statsFor({ slots = 8, free = 8, inFlight = 0, ms = 1000, bySize = {}, ...rest } = {}) {
  return {
    slots,
    slots_free: free,
    in_flight: inFlight,
    ready: true,
    overloaded: false,
    max_upload_mb: 100,
    avg_job_ms: ms,
    avg_job_ms_by_size: bySize,
    // Enough by default so existing cases stay "informed"; overridden per test.
    avg_job_samples: 50,
    ...rest,
  };
}

test("/_/routes dry-runs the real ranking, per size bucket", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Fast on small inputs, slow on large ones — the split a scalar average
  // hides, and the reason this view is per-bucket.
  const specialist = await mockBackend({
    stats: statsFor({ ms: 9000, bySize: { le_1mb: { jobs: 40, avg_ms: 200 } } }),
  });
  const steady = await mockBackend({ stats: statsFor({ ms: 3000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: `${specialist.url},${steady.url}` });
  try {
    const res = await handle(withToken("/_/routes"), env, waitCtx().ctx);
    assert.equal(res.status, 200);
    const body = await res.json();

    assert.equal(body.routes[0].kind, "lookup", "the index probe is its own cost class");
    assert.equal(body.routes[1].kind, "purl_type", "the PURL path is the common case");
    const small = body.routes.find((r) => r.class === "le_1mb");
    assert.equal(small.dispatch[0].worker, hostOf(specialist.url));
    assert.equal(small.dispatch[0].est_ms, 200);
    // A queue, not a set of arms: the plan is the order workers are tried in.
    assert.ok(small.dispatch.length > 1, "the plan must name the fallbacks too");

    // Same fleet, same instant, opposite order — which is the whole point.
    const large = body.routes.find((r) => r.class === "le_128mb");
    assert.equal(large.dispatch[0].worker, hostOf(steady.url));
    assert.equal(body.routes.length, ROUTE_CLASS_COUNT);
  } finally {
    await Promise.all([hopper.close(), specialist.close(), steady.close()]);
  }
});

test("/_/routes says why a worker was excluded", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const loading = await mockBackend({ stats: statsFor({ ms: 1, ready: false }) });
  const serving = await mockBackend({ stats: statsFor({ ms: 3000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: `${loading.url},${serving.url}` });
  try {
    const res = await handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx);
    const body = await res.json();
    assert.equal(body.routes.length, 1, "?size= answers for one bucket");
    assert.equal(body.routes[0].class, "le_1mb");
    const [route] = body.routes;
    assert.deepEqual(
      route.excluded,
      [{ worker: hostOf(loading.url), reason: "not ready" }],
      "an excluded worker must carry its reason, not just vanish",
    );
    assert.equal(route.dispatch.length, 1);
  } finally {
    await Promise.all([hopper.close(), loading.close(), serving.close()]);
  }
});

test("/_/routes rejects a size it cannot parse", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const scan = await mockBackend({ stats: statsFor({}) });
  const env = testEnv(hopper.url, { SCAN_URL: scan.url });
  try {
    const res = await handle(withToken("/_/routes?size=huge"), env, waitCtx().ctx);
    assert.equal(res.status, 400);
  } finally {
    await Promise.all([hopper.close(), scan.close()]);
  }
});

// Production runs without BEAMLINE_TOKEN. Before operational requests had a
// gate of their own, /_/routes told anyone every worker's hostname, its load
// and the corpus behind it, and /v1/flush dropped verdicts in every data
// center for whoever asked.
test("operational requests need a recognized token, even on an open API", async () => {
  const SHA = "f".repeat(64);
  const QUOTA = quotaNS();
  const env = { ...testEnv(DEAD, { SCAN_URL: DEAD }), QUOTA };
  const stored = new Request(`http://beamline${_test.v1CachePath(SHA, [], "references")}`);
  await env.cache.put(stored, new Response("{}", { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } }));
  const lookup = "http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0";
  const ip = { "cf-connecting-ip": "203.0.113.7" };

  const refused = [
    ["flush", new Request(`http://beamline/v1/flush?sha256=${SHA}`, { method: "POST", headers: ip })],
    ["routes", new Request("http://beamline/_/routes", { headers: ip })],
    ["pin", new Request(lookup, { headers: { ...ip, "x-beamline-pin": "scan-a.example" } })],
    ["unknown customer token", new Request(`http://beamline/v1/flush?sha256=${SHA}`, { method: "POST", headers: { ...ip, authorization: `Bearer i13_xenon131_${"a".repeat(26)}` } })],
    ["not a token", new Request("http://beamline/_/routes", { headers: { ...ip, authorization: "Bearer nonsense" } })],
  ];
  for (const [what, request] of refused) {
    const res = await handle(request, env, noopCtx());
    assert.equal(res.status, 401, what);
    assert.equal((await res.json()).error.code, "unauthorized", what);
  }
  assert.ok(await env.cache.match(stored), "a refused flush dropped the verdict anyway");
  assert.equal(QUOTA.asked.length, 0, "a refused request was counted against the quota");

  // Lookups stay open.
  assert.notEqual((await handle(new Request(lookup, { headers: ip }), env, noopCtx())).status, 401);

  // Any recognized token is enough: a customer's on an open deployment…
  const flushed = await handle(withToken(`/v1/flush?sha256=${SHA}`, { method: "POST" }), env, noopCtx());
  assert.equal(flushed.status, 200);
  assert.equal(await env.cache.match(stored), null);
  const pinned = await handle(withToken("/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", { headers: { "x-beamline-pin": "scan-a.example" } }), env, noopCtx());
  assert.equal((await pinned.json()).error.code, "unknown_pin", "an admitted pin is checked, not refused");

  // …and one of ours on a closed one, which still refuses everyone else.
  const closed = { ...env, BEAMLINE_TOKEN: "ops-secret" };
  assert.equal((await handle(new Request("http://beamline/_/routes"), closed, noopCtx())).status, 401);
  const ours = new Request(`http://beamline/v1/flush?sha256=${SHA}`, { method: "POST", headers: { authorization: "Bearer ops-secret" } });
  assert.equal((await handle(ours, closed, noopCtx())).status, 200);
});

test("occupancy scales the estimate; queue depth is still not added to it", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // 3 of 4 slots busy. scan rejects rather than queues, so the penalty is
  // proportional to how full the worker is — not the queue-drain term a
  // waiting-line model would add, which at this depth would be a whole extra
  // service time or more.
  const busy = await mockBackend({ stats: statsFor({ slots: 4, free: 1, inFlight: 3, ms: 2000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: busy.url });
  try {
    const res = await handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx);
    const body = await res.json();
    // 2000 * (1 + 0.75), not 2000 and not 2000 + ceil(3/4)*2000.
    assert.equal(body.routes[0].dispatch[0].est_ms, 3500);
  } finally {
    await Promise.all([hopper.close(), busy.close()]);
  }
});

test("occupancy counts what this isolate sent since the stats were polled", () => {
  const stats = statsFor({ slots: 12, free: 12, inFlight: 0, physical_cpus: 4 });
  assert.equal(_test.occupancy(stats), 0);
  assert.equal(_test.occupancy(stats, 2), 0.5, "two of four cores are spoken for by our own dispatches");
  assert.equal(_test.pendingSince("http://nowhere", null), 0, "no poll, nothing to count against");
});

test("a dispatch inside the stats window raises the estimate until the next poll", async () => {
  _test.reset();
  const hopper = await mockBackend({ bloom: "unknown" });
  const idle = await mockBackend({ stats: statsFor({ slots: 4, free: 4, inFlight: 0, ms: 2000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: idle.url });
  try {
    const before = await (await handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx)).json();
    assert.equal(before.routes[0].dispatch[0].est_ms, 2000);
    _test.noteDispatch(idle.url);
    const after = await (await handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx)).json();
    // 2000 * (1 + 1/4): one of four slots is ours, whatever the cached stats say.
    assert.equal(after.routes[0].dispatch[0].est_ms, 2500, "the router forgot what it had just sent");
  } finally {
    await Promise.all([hopper.close(), idle.close()]);
  }
});

test("capability keeps a big analysis off a worker with every whale slot taken", () => {
  const full = statsFor({ whale_slots: { in_use: 1, max: 1 } });
  assert.equal(_test.capability(full, 1 << 20), null, "a small analysis needs no whale slot");
  assert.equal(_test.capability(full, _test.BIG_JOB_BYTES + 1), "whale slots full");
  assert.equal(_test.capability(statsFor({ whale_slots: { in_use: 0, max: 1 } }), _test.BIG_JOB_BYTES + 1), null);
  // The upload cap applies to bytes the caller sends, not to a package the
  // worker will fetch for itself.
  const tiny = statsFor({ max_upload_mb: 1 });
  assert.equal(_test.capability(tiny, 2 << 20), null);
  assert.match(_test.capability(tiny, 2 << 20, true), /upload limit/);
});

test("a known whale is ranked by the threads each worker can give it", () => {
  const small = statsFor({ physical_cpus: 4 });
  const big = statsFor({ physical_cpus: 128 });
  assert.equal(_test.whaleSlowdown(small, { bytes: _test.BIG_JOB_BYTES + 1 }), 8, "2 threads against 16");
  assert.equal(_test.whaleSlowdown(big, { bytes: _test.BIG_JOB_BYTES + 1 }), 1);
  assert.equal(_test.whaleSlowdown(small, { bytes: 1 << 20 }), 1, "a small package is not a whale");
  assert.equal(_test.whaleSlowdown(small, { purl: "pkg:npm/x@1" }), 1, "no size, no opinion");
});

test("registry size: pypi from the release document, npm from the tarball itself", async () => {
  const registry = await mockBackend({
    route: (url, method) => {
      if (url.pathname === "/pypi/big-wheel/1.0.0/json") {
        return { body: { urls: [{ size: 1000 }, { size: 20 << 20 }] } };
      }
      if (url.pathname === "/@scope/pkg/2.0.0") return { body: { dist: { tarball: `${registry.url}/pkg-2.0.0.tgz` } } };
      if (url.pathname === "/pkg-2.0.0.tgz" && method === "HEAD") {
        return { headers: { "content-length": "9437184", "content-type": "application/octet-stream" } };
      }
      return null;
    },
  });
  const env = { PYPI_URL: registry.url, NPM_REGISTRY_URL: registry.url };
  try {
    assert.equal(await _test.registrySize(env, waitCtx().ctx, "pkg:pypi/big-wheel@1.0.0", {}), 20 << 20);
    assert.equal(await _test.registrySize(env, waitCtx().ctx, "pkg:npm/%40scope/pkg@2.0.0", {}), 9437184);
    assert.equal(await _test.registrySize(env, waitCtx().ctx, "pkg:cargo/serde@1.0.0", {}), null, "no cheap size for cargo");
    assert.equal(await _test.registrySize(env, waitCtx().ctx, "pkg:pypi/missing@0.1", {}), null, "an unknown release is no hint");
    assert.deepEqual(_test.purlNameVersion("pkg:npm/%40scope/pkg@2.0.0"), { type: "npm", name: "@scope/pkg", version: "2.0.0" });
    assert.equal(_test.purlNameVersion("pkg:npm/unversioned"), null);
  } finally {
    await registry.close();
  }
});

// The name is the caller's and the tarball is the publisher's; neither may
// steer the size probe off the registry path it was meant to read.
test("registry size: npm names cannot walk the path and tarballs cannot leave the registry", async () => {
  const seen = [];
  const elsewhere = await mockBackend({
    route: (url) => {
      seen.push(`elsewhere ${url.pathname}`);
      return { headers: { "content-length": "1", "content-type": "application/octet-stream" } };
    },
  });
  const registry = await mockBackend({
    route: (url) => {
      seen.push(url.pathname);
      if (url.pathname === "/offsite/1.0.0") return { body: { dist: { tarball: `${elsewhere.url}/x.tgz` } } };
      return null;
    },
  });
  const env = { NPM_REGISTRY_URL: registry.url };
  try {
    for (const purl of ["pkg:npm/..%2F..%2Fadmin@1.0.0", "pkg:npm/a%2Fb%2Fc@1.0.0", "pkg:npm/x%3Fq%3D1@1.0.0"]) {
      assert.equal(await _test.registrySize(env, waitCtx().ctx, purl, {}), null, purl);
    }
    assert.ok(!seen.some((p) => p.includes("admin")), `walked: ${seen.join(" ")}`);
    assert.ok(seen.includes("/x%3Fq%3D1/1.0.0"), `a query in a name stays in the path: ${seen.join(" ")}`);
    assert.equal(await _test.registrySize(env, waitCtx().ctx, "pkg:npm/offsite@1.0.0", {}), null);
    assert.ok(!seen.some((p) => p.startsWith("elsewhere")), "an off-registry tarball was fetched");
  } finally {
    await registry.close();
    await elsewhere.close();
  }
});

test("v1 analyze: a big wheel goes to the worker with whale room, not the emptiest small box", async () => {
  _test.reset();
  const registry = await mockBackend({
    route: (url) => (url.pathname === "/pypi/big-wheel/1.0.0/json" ? { body: { urls: [{ size: 80 << 20 }] } } : null),
  });
  const FRAME = '{"state":"analyzing","purl":"pkg:pypi/big-wheel@1.0.0","elapsed_ms":40,"phase":"unpack"}';
  const DECISION = '{"decision":"allow","fires_at":-1,"purl":"pkg:pypi/big-wheel@1.0.0"}';
  // Faster on paper and idle, but 4 cores and its one whale slot busy.
  const small = await mockBackend({
    stats: statsFor({ slots: 12, free: 12, inFlight: 0, ms: 1000, physical_cpus: 4, whale_slots: { in_use: 1, max: 1 } }),
    analyzeStream: [FRAME, DECISION],
  });
  const big = await mockBackend({
    stats: statsFor({ slots: 384, free: 300, inFlight: 84, ms: 3000, physical_cpus: 128, whale_slots: { in_use: 2, max: 8 } }),
    analyzeStream: [FRAME, DECISION],
  });
  const env = testEnv(DEAD, { SCAN_URL: `${small.url},${big.url}`, PYPI_URL: registry.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Apypi%2Fbig-wheel%401.0.0", { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    const frames = (await res.text()).trim().split("\n").map(JSON.parse);
    assert.equal(frames.at(-1).status, "analyzed");
    assert.equal(big.hits.analyze, 1, "the whale was not sent where the whale slots are");
    assert.equal(small.hits.analyze, 0, "a full whale slot was dispatched to anyway");
  } finally {
    await Promise.all([registry.close(), small.close(), big.close()]);
  }
});

test("an idle worker is scored on its latency alone", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const idle = await mockBackend({ stats: statsFor({ slots: 8, free: 8, inFlight: 0, ms: 2000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: idle.url });
  try {
    const res = await handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx);
    const body = await res.json();
    assert.equal(body.routes[0].dispatch[0].est_ms, 2000, "nothing to penalize on an empty worker");
  } finally {
    await Promise.all([hopper.close(), idle.close()]);
  }
});

test("a nearly-full worker loses to a roomier one that is slower on paper", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // The shape observed live: one worker faster but almost out of slots, another
  // slower with most of its capacity free. Latency alone picked the first and
  // then collected its 429s.
  const tight = await mockBackend({ stats: statsFor({ slots: 16, free: 1, inFlight: 15, ms: 10000 }) });
  const roomy = await mockBackend({ stats: statsFor({ slots: 64, free: 44, inFlight: 20, ms: 14000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: `${tight.url},${roomy.url}` });
  try {
    const res = await handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.dispatch[0].worker, hostOf(roomy.url), "sent work to a worker with one slot left");
    // 14000*(1+20/64)=18375 beats 10000*(1+15/16)=19375: the faster worker
    // loses because it has almost nowhere to put the work.
    assert.equal(route.dispatch[0].est_ms, 18375);
    assert.equal(route.dispatch[1].est_ms, 19375);
  } finally {
    await Promise.all([hopper.close(), tight.close(), roomy.close()]);
  }
});

test("/_/routes ages stats against a clock read after they are refreshed", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const scan = await mockBackend({ stats: statsFor({ ms: 1000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: scan.url });
  try {
    const res = await handle(withToken("/_/routes"), env, waitCtx().ctx);
    const body = await res.json();
    // A freshly polled worker is 0ms old, never -11ms.
    assert.ok(body.workers[0].stats_age_ms >= 0, `negative age: ${body.workers[0].stats_age_ms}`);
  } finally {
    await Promise.all([hopper.close(), scan.close()]);
  }
});

test("a worker that answers /_/stats with no history is not evidence", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Reachable and healthy, but has completed nothing: avg_job_ms is null.
  const cold = await mockBackend({ stats: statsFor({ ms: null }) });
  const also = await mockBackend({ stats: statsFor({ ms: null }) });
  const env = testEnv(hopper.url, { SCAN_URL: `${cold.url},${also.url}` });
  try {
    const res = await handle(withToken("/_/routes?size=none"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.informed, false, "a null average is a default, not knowledge");
  } finally {
    await Promise.all([hopper.close(), cold.close(), also.close()]);
  }
});

test("an unsized estimate compares workers on one shared job mix", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Both took the same time per size class. They differ only in what they were
  // fed: `lucky` saw mostly small work, `unlucky` mostly large. A scalar
  // average would call lucky the faster machine; it is the same machine.
  const lucky = await mockBackend({
    stats: statsFor({
      ms: 1200, // scalar, dragged down by an easy mix
      bySize: { le_1mb: { jobs: 90, avg_ms: 1000 }, le_128mb: { jobs: 10, avg_ms: 3000 } },
    }),
  });
  const unlucky = await mockBackend({
    stats: statsFor({
      ms: 2800, // scalar, inflated by a hard mix
      bySize: { le_1mb: { jobs: 10, avg_ms: 1000 }, le_128mb: { jobs: 90, avg_ms: 3000 } },
    }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: `${lucky.url},${unlucky.url}` });
  try {
    const res = await handle(withToken("/_/routes?size=none"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    const [a, b] = route.dispatch;
    assert.equal(a.est_ms, b.est_ms, `identical workers scored differently: ${a.est_ms} vs ${b.est_ms}`);
    // Fleet mix is 100 small / 100 large, so a typical job is 2000ms.
    assert.equal(a.est_ms, 2000);
  } finally {
    await Promise.all([hopper.close(), lucky.close(), unlucky.close()]);
  }
});

test("a class a worker has never handled falls back to its own average", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Only small-file history. Asked about a 128MB artifact it must not be
  // predicted at its small-file speed just because that is all it has done.
  const small = await mockBackend({
    stats: statsFor({ ms: 9000, bySize: { le_1mb: { jobs: 40, avg_ms: 200 } } }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: small.url });
  try {
    const res = await handle(withToken("/_/routes?size=128mb"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.dispatch[0].est_ms, 9000, "predicted a 128MB job at its small-file speed");
  } finally {
    await Promise.all([hopper.close(), small.close()]);
  }
});

test("one unlucky sample does not brand a worker slow", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Exactly the shape seen live after a restart: the fast worker had finished
  // one large archive, the other had a real history at a mediocre speed.
  const thin = await mockBackend({
    stats: statsFor({ ms: 33757, bySize: {}, avg_job_samples: 1, avg_job_ms_by_type: { pypi: { jobs: 1, avg_ms: 33757 } } }),
  });
  const settled = await mockBackend({
    stats: statsFor({ ms: 3038, bySize: {}, avg_job_samples: 6, avg_job_ms_by_type: { pypi: { jobs: 6, avg_ms: 3038 } } }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: `${thin.url},${settled.url}` });
  try {
    const res = await handle(withToken("/_/routes?type=pypi"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    const byWorker = Object.fromEntries(route.dispatch.map((d) => [d.worker, d.est_ms]));
    assert.equal(byWorker[hostOf(thin.url)], 5000, "n=1 was taken as evidence instead of falling back");
    assert.equal(byWorker[hostOf(settled.url)], 3038, "n=6 clears the bar and should be used");
  } finally {
    await Promise.all([hopper.close(), thin.close(), settled.close()]);
  }
});

test("a class average is used once it has enough completions behind it", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const w = await mockBackend({
    stats: statsFor({ ms: 9000, bySize: {}, avg_job_samples: 40, avg_job_ms_by_type: { golang: { jobs: 40, avg_ms: 25000 } } }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: w.url });
  try {
    const golang = await (await handle(withToken("/_/routes?type=golang"), env, waitCtx().ctx)).json();
    assert.equal(golang.routes[0].dispatch[0].est_ms, 25000, "a well-sampled class average must win");
    // npm has no history at all here, so it falls back to the blended average.
    const npm = await (await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx)).json();
    assert.equal(npm.routes[0].dispatch[0].est_ms, 9000);
  } finally {
    await Promise.all([hopper.close(), w.close()]);
  }
});

test("an index probe is not predicted from an analysis average", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Slow to analyze, fast to answer its index — the normal shape, and the two
  // must not be conflated: they differ by three orders of magnitude.
  const w = await mockBackend({
    stats: statsFor({ ms: 40000, avg_lookup_us: 900, lookup_samples: 500 }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: w.url });
  try {
    const lookup = await (await handle(withToken("/_/routes?type=lookup"), env, waitCtx().ctx)).json();
    assert.equal(lookup.routes[0].dispatch[0].est_ms, 1, "900us should read as ~1ms, not the 40s analysis average");
    const npm = await (await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx)).json();
    assert.equal(npm.routes[0].dispatch[0].est_ms, 40000, "the analysis class still uses the analysis average");
  } finally {
    await Promise.all([hopper.close(), w.close()]);
  }
});

test("a worker that cannot be polled never outranks one that can", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // No /_/stats at all: it would score UNKNOWN_JOB_MS (5000) and beat an
  // honest 8000ms — being unreachable used to be a promotion.
  const silent = await mockBackend({});
  const honest = await mockBackend({ stats: statsFor({ ms: 8000 }) });
  const env = testEnv(hopper.url, { SCAN_URL: `${silent.url},${honest.url}` });
  try {
    const res = await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.dispatch[0].worker, hostOf(honest.url), "silence outranked measurement");
    assert.equal(route.dispatch[1].worker, hostOf(silent.url));
  } finally {
    await Promise.all([hopper.close(), silent.close(), honest.close()]);
  }
});

test("the estimate prefers a worker's windowed p80 over its lifetime mean", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Both published. The mean is inflated by an incident the window has already
  // forgotten, which is the whole reason to prefer the window.
  const w = await mockBackend({
    stats: statsFor({
      ms: 200000,
      bySize: {},
      avg_job_ms_by_type: {
        npm: { jobs: 40, avg_ms: 200000, recent: { samples: 40, p80_ms: 9000, mean_ms: 7000 } },
      },
    }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: w.url, SCAN_TIMEOUT_MS: "600000" });
  try {
    const res = await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.dispatch[0].est_ms, 9000, "the lifetime mean should not win over a live window");
  } finally {
    await Promise.all([hopper.close(), w.close()]);
  }
});

test("a window with too few samples falls back to the mean", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const w = await mockBackend({
    stats: statsFor({
      ms: 5000,
      bySize: {},
      avg_job_ms_by_type: {
        npm: { jobs: 40, avg_ms: 4000, recent: { samples: 2, p80_ms: 90000, mean_ms: 90000 } },
      },
    }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: w.url });
  try {
    const res = await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.dispatch[0].est_ms, 4000, "two samples are not a distribution");
  } finally {
    await Promise.all([hopper.close(), w.close()]);
  }
});

// The trap this fallback used to set, measured on the fleet 2026-09-02.
//
// scan-rdu2 published an empty window and a lifetime mean carrying an old
// contended spell. Ranked on that mean it could not outrank a fleet publishing
// 50-57s p80s, so it was asked for nothing, so its window stayed empty, so the
// mean stayed its estimate. Forcing 23 analyses onto it broke the cycle and its
// window came back at 59.7s p80 — an ordinary worker, ruled out for an hour by
// a statistic nobody else was judged by.
test("an empty window is unknown, not slow", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  const idle = await mockBackend({
    stats: statsFor({
      ms: 347000,
      bySize: {},
      // Empty at both levels, the way rdu2 published it: nothing in the last
      // hour per type, and nothing overall either.
      recent: { samples: 0, p80_ms: null, mean_ms: null },
      avg_job_ms_by_type: {
        npm: { jobs: 36, avg_ms: 347000, recent: { samples: 0, p80_ms: null, mean_ms: null } },
      },
    }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: idle.url });
  try {
    const res = await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(
      route.dispatch[0].est_ms,
      _test.UNKNOWN_JOB_MS,
      "a worker with nothing to say ranks as unknown, and is asked, and can then say something",
    );
    assert.equal(route.informed, false, "an estimate resting on nothing is not an informed one");
  } finally {
    await Promise.all([hopper.close(), idle.close()]);
  }
});

test("a worker publishing no window still routes on its mean", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // An older scan build: no `recent` anywhere. It must stay routable.
  const old = await mockBackend({
    stats: statsFor({ ms: 6000, bySize: {}, avg_job_ms_by_type: { npm: { jobs: 40, avg_ms: 6000 } } }),
  });
  const env = testEnv(hopper.url, { SCAN_URL: old.url });
  try {
    const res = await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx);
    const [route] = (await res.json()).routes;
    assert.equal(route.dispatch[0].est_ms, 6000);
    assert.equal(route.informed, true);
  } finally {
    await Promise.all([hopper.close(), old.close()]);
  }
});

test("beamline reads the exact shape scan publishes", async () => {
  const hopper = await mockBackend({ bloom: "unknown" });
  // Verbatim from scan's recent_json(): {samples, p80_ms, mean_ms}. This is the
  // other half of the contract test in scan's job_bucket_recent_tests — a
  // rename on either side demotes routing back to lifetime means and nothing
  // else changes, so both sides pin the names.
  const w = await mockBackend({
    stats: {
      slots: 8,
      slots_free: 8,
      in_flight: 0,
      ready: true,
      overloaded: false,
      max_upload_mb: 100,
      avg_job_ms: 999999,
      avg_job_samples: 50,
      recent: { samples: 40, p80_ms: 4200, mean_ms: 3100 },
      recent_lookup: { samples: 500, p80_ms: 2, mean_ms: 1 },
      avg_job_ms_by_type: {
        npm: { jobs: 40, avg_ms: 999999, recent: { samples: 40, p80_ms: 7700, mean_ms: 5000 } },
      },
      avg_job_ms_by_size: {},
    },
  });
  const env = testEnv(hopper.url, { SCAN_URL: w.url, SCAN_TIMEOUT_MS: "600000" });
  try {
    const npm = await (await handle(withToken("/_/routes?type=npm"), env, waitCtx().ctx)).json();
    assert.equal(npm.routes[0].dispatch[0].est_ms, 7700, "per-type window not read");

    const look = await (await handle(withToken("/_/routes?type=lookup"), env, waitCtx().ctx)).json();
    assert.equal(look.routes[0].dispatch[0].est_ms, 2, "lookup window not read");

    // cargo has no per-type entry, so it falls back to the worker-wide window —
    // not to the 999999ms lifetime mean sitting right beside it.
    const cargo = await (await handle(withToken("/_/routes?type=cargo"), env, waitCtx().ctx)).json();
    assert.equal(cargo.routes[0].dispatch[0].est_ms, 4200, "worker-wide window not read");
  } finally {
    await Promise.all([hopper.close(), w.close()]);
  }
});

// The breaker is shared machinery: it survived the legacy routes but every test
// that exercised it went through them. A worker answering 5xx must be taken out
// of the pool, or the router keeps offering work to something that cannot take
// it and every caller pays the round trip to find out.
test("v1: a worker that keeps failing is taken out of the pool", async () => {
  const sick = await mockBackend({ v1: () => ({ status: 500 }) });
  const well = await mockBackend({
    v1: () => ({
      decision: "allow", purl: "pkg:npm/fine@1.0.0", sha256: null, severity: "benign",
      fires_at: -1, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: `${sick.url},${well.url}` });
  const url = "http://beamline/v1/lookup?purl=pkg%3Anpm%2Ffine%401.0.0";
  try {
    for (let i = 0; i < _test.BREAKER_FAILS + 1; i++) {
      const res = await handle(new Request(url), { ...env, cache: _test.memoryCache() }, waitCtx().ctx);
      assert.equal(res.status, 200, "a failing worker ended the lookup instead of falling through");
    }
    const before = sick.hits.v1;
    await handle(new Request(url), { ...env, cache: _test.memoryCache() }, waitCtx().ctx);
    assert.equal(sick.hits.v1, before, "a tripped worker was asked again");
  } finally {
    await Promise.all([sick.close(), well.close()]);
  }
});

// Both cache bugs found in production were divergences between the copy
// beamline stored and the copy a caller gets back — a `public` scope meant for
// our cache alone, and before that no stored copy at all. Neither is visible to
// a test that only inspects the first response.
test("v1: the cached answer is the same answer", async () => {
  const scan = await mockBackend({
    v1: () => ({
      decision: "block", purl: "pkg:npm/evil@1.0.0", sha256: HELLO_SHA, severity: "hostile",
      fires_at: 3, reason: "Reverse shell in postinstall.",
      findings: [{ id: "objectives/c2/backdoor", crit: 5 }],
      engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    await assertSameThroughCache(
      env,
      () => new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fevil%401.0.0"),
      "v1 lookup",
    );
  } finally {
    await scan.close();
  }
});

// An authenticated deployment must not hand a caller an answer marked cacheable
// by every shared proxy between here and them: the verdict is knowledge about
// their artifact, not public data.
test("v1: an authenticated answer is private to the caller", async () => {
  const scan = await mockBackend({
    v1: () => ({
      decision: "allow", purl: "pkg:npm/fine@1.0.0", sha256: null, severity: "benign",
      fires_at: -1, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_TOKEN: "s3cret" });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Ffine%401.0.0", {
        headers: { authorization: "Bearer s3cret" },
      }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    assert.match(res.headers.get("cache-control"), /^private/, "an authenticated verdict went out public");
  } finally {
    await scan.close();
  }
});

// A partial rollout, which is what production looked like when this was found:
// one worker had the route and the others did not. Beamline ranks
// deterministically, so relaying the first worker's 404 meant every caller was
// told their package did not exist while a worker that could answer sat idle —
// measured at 0 successes in 12 requests.
//
// A 404 is never this request being wrong: the route answers 200 with
// `unanalyzed` for an artifact nobody has analyzed. It means the worker has no
// such route, which is a fact about the worker.
test("v1: a worker without the route is skipped, not relayed", async () => {
  const old = await mockBackend({ v1: () => ({ status: 404 }) });
  const rolled = await mockBackend({
    v1: () => ({
      decision: "allow", purl: "pkg:npm/left-pad@1.3.0", sha256: null, severity: "benign",
      fires_at: -1, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: `${old.url},${rolled.url}` });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fleft-pad%401.3.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200, "a worker's missing route was reported to the caller as a missing package");
    assert.equal((await res.json()).status, "analyzed");
  } finally {
    await Promise.all([old.close(), rolled.close()]);
  }
});

// And it converges: a worker that keeps answering 404 is counted against and
// drops out of the pool, so a partial rollout drains onto the workers that can
// serve rather than paying a wasted round trip on every request.
test("v1: a partial rollout converges on the worker that can serve", async () => {
  const old = await mockBackend({ v1: () => ({ status: 404 }) });
  const rolled = await mockBackend({
    v1: () => ({
      decision: "allow", purl: "pkg:npm/left-pad@1.3.0", sha256: null, severity: "benign",
      fires_at: -1, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
  });
  const env = testEnv(DEAD, { SCAN_URL: `${old.url},${rolled.url}` });
  const url = "http://beamline/v1/lookup?purl=pkg%3Anpm%2Fleft-pad%401.3.0";
  try {
    for (let i = 0; i < _test.BREAKER_FAILS + 1; i++) {
      const res = await handle(new Request(url), { ...env, cache: _test.memoryCache() }, waitCtx().ctx);
      assert.equal(res.status, 200);
    }
    const before = old.hits.v1;
    for (let i = 0; i < 3; i++) {
      await handle(new Request(url), { ...env, cache: _test.memoryCache() }, waitCtx().ctx);
    }
    assert.equal(old.hits.v1, before, "the un-rolled worker was still being asked");
  } finally {
    await Promise.all([old.close(), rolled.close()]);
  }
});

// A 400 is different: the request really is wrong, and the next worker would
// say so too. It reaches the caller with scan's own reason.
test("v1: a genuine client error still reaches the caller", async () => {
  const scan = await mockBackend({ v1: () => ({ status: 400 }) });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 400, "a client error was swallowed as a worker fault");
  } finally {
    await scan.close();
  }
});

// A caller holding bytes nobody has published — a build output, a file off
// disk, something pulled from a mirror — has nothing to locate them by. The
// legacy route took the artifact as the raw body and v1 dropped it, which broke
// `curl -T` against the API with a 400 saying to name a package.
test("v1 analyze: the artifact may be the body", async () => {
  let got = null;
  const scan = await mockBackend({
    status: { state: "unknown" },
    onAnalyzeBody: (body) => {
      got = body;
    },
    analyzeStream: ['{"decision":"allow","fires_at":-1,"sha256":"abc"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze", { method: "POST", body: "hello" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200, "an uploaded artifact was refused");
    assert.equal(JSON.parse((await res.text()).trim()).status, "analyzed");
    assert.equal(got, "hello", "the bytes did not reach the worker intact");
  } finally {
    await scan.close();
  }
});

test("v1 analyze: refresh=1 bypasses Beamline caches and refills the canonical SHA key", async () => {
  const queries = [];
  let generation = 0;
  const scan = await mockBackend({
    status: { state: "unknown" },
    onAnalyzeQuery: (u) => queries.push(u.search),
    analyzeStream: () => {
      generation += 1;
      return [JSON.stringify({
        decision: "allow",
        fires_at: -1,
        sha256: HELLO_SHA,
        engine_version: `test-${generation}`,
        analyzed_at: `2026-09-09T00:00:0${generation}Z`,
      })];
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const firstCtx = waitCtx();
    const first = await handle(
      new Request(`http://beamline/v1/analyze?sha256=${HELLO_SHA}&refresh=1`, { method: "POST" }),
      env,
      firstCtx.ctx,
    );
    await first.text();
    await firstCtx.flush();

    const refreshCtx = waitCtx();
    const refreshed = await handle(
      new Request(`http://beamline/v1/analyze?sha256=${HELLO_SHA}&refresh=1`, { method: "POST" }),
      env,
      refreshCtx.ctx,
    );
    assert.equal(JSON.parse((await refreshed.text()).trim()).engine_version, "test-2");
    await refreshCtx.flush();
    assert.equal(scan.hits.analyze, 2);
    assert.match(queries.at(-1), /[?&]refresh=1(?:&|$)/);

    const refilled = await handle(
      new Request(`http://beamline/v1/lookup?sha256=${HELLO_SHA}`),
      env,
      waitCtx().ctx,
    );
    assert.equal(refilled.headers.get("X-Beamline-Source"), "cache");
    assert.equal(JSON.parse((await refilled.text()).trim()).engine_version, "test-2");
    assert.equal(scan.hits.analyze, 2);
  } finally {
    await scan.close();
  }
});

test("v1 analyze: refresh accepts only a valid SHA-256 locator", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const bad = await handle(
    new Request("http://beamline/v1/analyze?sha256=nope&refresh=1", { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(bad.status, 400);
  assert.equal((await bad.json()).error.code, "invalid_sha256");

  const missing = await handle(
    new Request("http://beamline/v1/analyze?refresh=1", { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(missing.status, 400);
  assert.equal((await missing.json()).error.code, "missing_sha256");

  const unflagged = await handle(
    new Request(`http://beamline/v1/analyze?sha256=${HELLO_SHA}`, { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(unflagged.status, 400);
  assert.equal((await unflagged.json()).error.code, "refresh_required");
});

// The locator still rides along when both are sent: scan grafts the registry
// provenance onto the report and echoes it in each finding's `pkg`.
test("v1 analyze: an upload may still name the package", async () => {
  let gotPurl = null;
  const scan = await mockBackend({
    status: { state: "unknown" },
    onAnalyzeQuery: (u) => {
      gotPurl = u.searchParams.get("purl");
    },
    analyzeStream: ['{"decision":"allow","fires_at":-1}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fx%401.0.0", { method: "POST", body: "bytes" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(gotPurl, "pkg:npm/x@1.0.0", "the locator was dropped from an upload");
  } finally {
    await scan.close();
  }
});

// Naming nothing and sending nothing is the bare `curl -X POST` — answered by
// telling the caller how to name a package, since that is what they are
// missing.
test("v1 analyze: naming nothing is refused with a stable code", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(
    new Request("http://beamline/v1/analyze", { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 400);
  const { error } = await res.json();
  assert.equal(error.code, "missing_package");
  // The message has to name both ways in, or a caller holding bytes is told
  // only about the one they cannot use.
  assert.match(error.message, /purl/);
  assert.match(error.message, /body/);
});

// A plain POST sends `Content-Length: 0`, so every caller who names a package
// and sends nothing still arrives with a body — an empty one. Reading that as
// an upload turned every analysis by PURL into a 400, which is how this was
// found: in production, on the path poppy uses for every release it precaches.
test("v1 analyze: an empty body is no body, not an empty artifact", async () => {
  let asked = null;
  const scan = await mockBackend({
    status: { state: "unknown" },
    onAnalyzeQuery: (u) => {
      asked = u.searchParams.get("purl");
    },
    analyzeStream: ['{"decision":"allow","fires_at":-1,"purl":"pkg:npm/x@1.0.0"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fx%401.0.0", { method: "POST", body: "" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200, "a named package with no bytes was refused");
    assert.equal(JSON.parse((await res.text()).trim()).status, "analyzed");
    assert.equal(asked, "pkg:npm/x@1.0.0", "the package was not analyzed");
  } finally {
    await scan.close();
  }
});

// Held in memory so a refused first worker can be offered the same artifact,
// which makes the cap a memory bound as much as a policy one.
test("v1 analyze: an oversized artifact is refused by name", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD, MAX_BYTES: "8" });
  const res = await handle(
    new Request("http://beamline/v1/analyze", { method: "POST", body: "far too many bytes" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error.code, "artifact_too_large");
});

// A stream with no declared length is the case a buffer-then-measure check
// cannot bound: it is cut off at the chunk that crosses the limit, and the
// rest of it is never pulled.
test("v1 analyze: an undeclared oversized stream is cut off, not buffered", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD, MAX_BYTES: "8" });
  let pulled = 0;
  const body = new ReadableStream({
    pull(controller) {
      pulled += 1;
      controller.enqueue(new TextEncoder().encode("12345"));
    },
  });
  const res = await handle(
    new Request("http://beamline/v1/analyze", { method: "POST", body, duplex: "half" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error.code, "artifact_too_large");
  assert.ok(pulled <= 3, `pulled ${pulled} chunks of an endless body`);
});

// A stream body that counts what was pulled from it, declaring its length the
// way an HTTP client would.
function declaredStream(text) {
  const bytes = new TextEncoder().encode(text);
  const counter = { pulled: 0 };
  const body = new ReadableStream({
    pull(controller) {
      counter.pulled += 1;
      controller.enqueue(bytes);
      controller.close();
    },
  }, { highWaterMark: 0 }); // pulled only when read, so `pulled` counts reads
  const request = new Request("http://beamline/v1/analyze", {
    method: "POST",
    body,
    duplex: "half",
    headers: { "content-length": String(bytes.byteLength) },
  });
  return { request, counter };
}

// Past what an isolate can hold, an upload that declares its length is passed
// through unread to one worker: the bytes arrive intact and the answer streams
// back as any other does.
test("v1 analyze: a declared upload too large to hold streams to one worker", async () => {
  let got = null;
  const scan = await mockBackend({
    onAnalyzeBody: (body) => {
      got = body;
    },
    analyzeStream: ['{"decision":"allow","fires_at":-1,"sha256":"abc"}'],
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BUFFER_BYTES: "8", MAX_BYTES: "64" });
  try {
    const { request } = declaredStream("bytes too many to hold");
    const res = await handle(request, env, waitCtx().ctx);
    assert.equal(res.status, 200);
    assert.equal(JSON.parse((await res.text()).trim()).status, "analyzed");
    assert.equal(got, "bytes too many to hold", "the streamed bytes did not reach the worker intact");
  } finally {
    await scan.close();
  }
});

// A stream is read once. Offering it to a second worker would send that worker
// nothing, so a refusal is answered `unavailable` for the caller to retry.
test("v1 analyze: a refused streamed upload is not offered to another worker", async () => {
  const first = await mockBackend({ analyzeStatus: 429 });
  const second = await mockBackend({ analyzeStatus: 429 });
  const env = testEnv(DEAD, {
    SCAN_URL: `${first.url},${second.url}`,
    BUFFER_BYTES: "8",
    MAX_BYTES: "64",
    SCAN_RETRIES: "3",
  });
  try {
    const { request } = declaredStream("bytes too many to hold");
    const res = await handle(request, env, waitCtx().ctx);
    const row = JSON.parse((await res.text()).trim());
    assert.equal(row.status, "unavailable");
    assert.equal(row.cause, "saturated");
    assert.equal(first.hits.analyze + second.hits.analyze, 1, "a consumed stream was dispatched again");
  } finally {
    await Promise.all([first.close(), second.close()]);
  }
});

test("v1 analyze: a declared upload over the cap is refused unread", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD, BUFFER_BYTES: "8", MAX_BYTES: "16" });
  const { request, counter } = declaredStream("seventeen bytes!!");
  const res = await handle(request, env, waitCtx().ctx);
  assert.equal(res.status, 413);
  assert.equal((await res.json()).error.code, "artifact_too_large");
  assert.equal(counter.pulled, 0, "an oversized body was read before being refused");
});

// Without a length there is nothing to route by, so an undeclared body past
// what can be held is refused, and told what would have worked.
test("v1 analyze: an undeclared upload too large to hold must declare its length", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD, BUFFER_BYTES: "8", MAX_BYTES: "64" });
  const body = new ReadableStream({
    pull(controller) {
      controller.enqueue(new TextEncoder().encode("bytes too many to hold"));
      controller.close();
    },
  });
  const res = await handle(
    new Request("http://beamline/v1/analyze", { method: "POST", body, duplex: "half" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 413);
  const { error } = await res.json();
  assert.equal(error.code, "artifact_too_large");
  assert.match(error.message, /Content-Length/);
});

test("v1 lookup: a sha256 that is not one is refused before it becomes a key", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const res = await handle(new Request("http://beamline/v1/lookup?sha256=..%2F..%2Fadmin"), env, waitCtx().ctx);
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error.code, "invalid_sha256");
});

// A password in a URL would be logged, sent to a worker, and filed as a key in
// a cache every caller shares.
test("v1: a URL carrying credentials is refused on every route", async () => {
  const env = testEnv(DEAD, { SCAN_URL: DEAD });
  const url = encodeURIComponent("https://user:hunter2@example.com/pkg.tgz");
  for (const [method, path] of [["GET", "/v1/lookup"], ["POST", "/v1/analyze"], ["POST", "/v1/flush"]]) {
    const res = await handle(withToken(`${path}?url=${url}`, { method }), env, waitCtx().ctx);
    assert.equal(res.status, 400, path);
    assert.equal((await res.json()).error.code, "invalid_url", path);
  }
});

// A threat-feed-derived level carries a real `decision` but no engine. It is a
// citation, not a measurement, and the two questions that separates it on are
// deliberately asked of the same field.
test("v1 analyze: a feed-derived level is not an answer to `analyze`", async () => {
  const derived = {
    decision: "block",
    purl: "pkg:npm/cited@1.0.0",
    sha256: null,
    severity: "hostile",
    fires_at: 10,
    reason: "Cited as malicious by 2 independent threat intelligence feeds.",
    findings: [{ id: "intel/feed/malicious", crit: 5, file: null, pkg: null, desc: null, off: null, line: null }],
    engine_version: null,
    analyzed_at: null,
  };
  const scan = await mockBackend({
    analyzeStream: ['{"decision":"block","fires_at":2,"purl":"pkg:npm/cited@1.0.0","engine_version":"2.8.0"}'],
    v1: () => derived,
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    // Populate the lookup cache with the derived answer, as a lookup would.
    const look = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fcited%401.0.0"),
      env,
      waitCtx().ctx,
    );
    assert.equal(JSON.parse(await look.text()).status, "analyzed");
    // Derived answers are not verdicts, so they age out on the short schedule.
    assert.match(look.headers.get("cache-control"), /max-age=60/);

    // The gap this level papers over must still close: analyze has to run.
    const ctx = waitCtx();
    const ran = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fcited%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    );
    const body = await ran.text();
    await ctx.flush();
    assert.equal(scan.hits.analyze, 1, "a feed citation stood in for the analysis");
    assert.equal(JSON.parse(body.trim()).fires_at, 2, "the answer was the citation, not the analysis");
  } finally {
    await scan.close();
  }
});

// A scan worker taken away mid-answer.
//
// Everything above this line tests a fleet that fails before it is committed
// to. These test the window after: beamline has sent 200 and is streaming, so
// the status is spent and the only repair left is to find another worker
// without the caller having to know one was lost.

const CUT_FRAME = '{"state":"analyzing","purl":"pkg:npm/cut@1.0.0","elapsed_ms":40,"phase":"unpack"}';
const CUT_DECISION = '{"decision":"allow","fires_at":-1,"purl":"pkg:npm/cut@1.0.0"}';

test("v1 analyze: a streamed infrastructure outage falls back before emitting a terminal answer", async () => {
  for (const failure of [
    { decision: "unavailable", reason: null },
    { decision: "unavailable", reason: "fetch_unavailable" },
    { status: "unavailable", cause: "unreachable" },
  ]) {
    _test.reset();
    const broken = await mockBackend({ analyzeStream: [CUT_FRAME, JSON.stringify(failure)] });
    const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
    try {
      const frames = await analyzeFrames(testEnv(DEAD, { SCAN_URL: `${broken.url},${healthy.url}` }));
      assert.equal(frames.at(-1).status, "analyzed");
      assert.equal(frames.filter((f) => f.status || f.decision).length, 1, "an outage leaked before the verdict");
      assert.ok(frames.some((f) => f.state === "resumed"));
      assert.equal(broken.hits.analyze, 1);
      assert.equal(healthy.hits.analyze, 1);
    } finally {
      await Promise.all([broken.close(), healthy.close()]);
    }
  }
});

test("v1 analyze: package refusals remain terminal and do not eject healthy workers", async () => {
  for (const reason of ["too_large", "invalid_artifact", "unsupported_artifact"]) {
    _test.reset();
    const refused = await mockBackend({ analyzeStream: [CUT_FRAME, JSON.stringify({ decision: "unavailable", reason })] });
    const spare = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
    try {
      const frames = await analyzeFrames(testEnv(DEAD, { SCAN_URL: `${refused.url},${spare.url}` }));
      assert.equal(frames.at(-1).status, "unavailable");
      assert.equal(frames.at(-1).reason, reason);
      assert.equal(spare.hits.analyze, 0);
      assert.equal(_test.breakerFor(refused.url).open(), false);
    } finally {
      await Promise.all([refused.close(), spare.close()]);
    }
  }
});

// rdu2, 2026-10-23: its registry egress broke and it answered `unretrievable`
// for left-pad, itoa and six, while every other worker fetched them.
test("v1 analyze: unretrievable asks one other worker, which answers instead", async () => {
  _test.reset();
  const cutOff = await mockBackend({ analyzeStream: [CUT_FRAME, '{"decision":"unavailable","reason":"unretrievable"}'] });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const points = [];
  const env = { ...testEnv(DEAD, { SCAN_URL: `${cutOff.url},${healthy.url}` }),
    BEAMLINE_AE: { writeDataPoint: (point) => points.push(point) } };
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed");
    assert.equal(frames.filter((f) => f.status || f.decision).length, 1, "the doubted refusal leaked before the verdict");
    assert.equal(cutOff.hits.analyze, 1);
    assert.equal(healthy.hits.analyze, 1);
    assert.equal(_test.breakerFor(cutOff.url).open(), false);
    // The caller never saw the refusal; the fleet view must.
    const answers = points.filter((p) => p.blobs[0] === "analyze:answer").map((p) => [p.blobs[3], p.blobs[5]]);
    assert.deepEqual(answers, [
      [new URL(cutOff.url).host, "unretrievable"],
      [new URL(healthy.url).host, "analyzed"],
    ]);
  } finally {
    await Promise.all([cutOff.close(), healthy.close()]);
  }
});

test("v1 analyze: unretrievable from a second worker stands, and nobody's breaker pays for it", async () => {
  _test.reset();
  const workers = await Promise.all([1, 2, 3].map(() => mockBackend({
    analyzeStream: [CUT_FRAME, '{"decision":"unavailable","reason":"unretrievable"}'],
  })));
  const env = testEnv(DEAD, { SCAN_URL: workers.map((w) => w.url).join(",") });
  try {
    for (let i = 0; i < _test.BREAKER_FAILS; i++) {
      const frames = await analyzeFrames(env);
      assert.equal(frames.at(-1).status, "unavailable");
      assert.equal(frames.at(-1).reason, "unretrievable");
      assert.equal(frames.filter((f) => f.status || f.decision).length, 1);
    }
    const hits = workers.reduce((sum, w) => sum + w.hits.analyze, 0);
    assert.equal(hits, 2 * _test.BREAKER_FAILS, "each request asks exactly one other worker");
    for (const w of workers) assert.equal(_test.breakerFor(w.url).open(), false, "a missing package ejected a worker");
  } finally {
    await Promise.all(workers.map((w) => w.close()));
  }
});

test("v1 analyze: an outage hands over without waiting for EOF and accepts an unterminated verdict", { timeout: 5000 }, async () => {
  _test.reset();
  const encoder = new TextEncoder();
  const outage = new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode('{"decision":"unavailable"}\n'));
      // The faulty worker keeps its connection open after reporting failure.
    },
  });
  let resumes = 0;
  let cached = 0;
  let settled = 0;
  const stream = _test.annotatedV1Stream(outage, 25, {
    requestId: "test", startedAt: Date.now(), ids: {}, settled: () => { settled += 1; },
  }, () => { cached += 1; }, {
    base: DEAD, idleMs: 0, limit: 1,
    resume: async () => {
      resumes += 1;
      return { base: "http://healthy.test", body: new ReadableStream({
        start(controller) {
          controller.enqueue(encoder.encode(CUT_DECISION));
          controller.close();
        },
      }) };
    },
  });
  const frames = (await new Response(stream).text()).trim().split("\n").map(JSON.parse);
  assert.equal(resumes, 1);
  assert.equal(frames.at(-1).status, "analyzed");
  assert.equal(frames.filter((f) => f.status || f.decision).length, 1);
  assert.equal(cached, 1, "only the surviving verdict may be cached");
  assert.equal(settled, 1, "only the surviving verdict may be timed");
});

test("v1 analyze: a fleet of streamed outages returns one unavailable and opens its breakers", async () => {
  _test.reset();
  const workers = await Promise.all([1, 2].map(() => mockBackend({
    analyzeStream: [CUT_FRAME, '{"decision":"unavailable","reason":null}'],
  })));
  const points = [];
  const env = { ...testEnv(DEAD, { SCAN_URL: workers.map((w) => w.url).join(","), SCAN_STREAM_RESUMES: "1" }),
    BEAMLINE_AE: { writeDataPoint: (point) => points.push(point) } };
  try {
    for (let i = 0; i < _test.BREAKER_FAILS; i++) {
      const frames = await analyzeFrames(env);
      assert.equal(frames.at(-1).status, "unavailable");
      assert.equal(frames.filter((f) => f.status || f.decision).length, 1);
    }
    for (const w of workers) assert.equal(_test.breakerFor(w.url).open(), true, "200 acceptance erased failure history");
    assert.ok(!points.some((p) => p.blobs[0] === "analyze:verdict"), "an outage was timed as a verdict");
    // Each worker said it once per request; relaying the held outage is not a
    // second answer.
    const answers = points.filter((p) => p.blobs[0] === "analyze:answer");
    assert.equal(answers.length, 2 * _test.BREAKER_FAILS);
    assert.ok(answers.every((p) => p.blobs[5] === "unavailable"));
  } finally {
    await Promise.all(workers.map((w) => w.close()));
  }
});

test("v1 analyze: a worker that leaves without an answer is filed under why", async () => {
  _test.reset();
  const cut = await mockBackend({ analyzeStream: [CUT_FRAME] });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const points = [];
  const env = { ...testEnv(DEAD, { SCAN_URL: `${cut.url},${healthy.url}` }),
    BEAMLINE_AE: { writeDataPoint: (point) => points.push(point) } };
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed");
    const answers = points.filter((p) => p.blobs[0] === "analyze:answer").map((p) => [p.blobs[3], p.blobs[5]]);
    assert.deepEqual(answers, [
      [new URL(cut.url).host, "eof"],
      [new URL(healthy.url).host, "analyzed"],
    ]);
  } finally {
    await Promise.all([cut.close(), healthy.close()]);
  }
});

// Drives one analyze against `SCAN_URL` and returns the parsed NDJSON frames.
async function analyzeFrames(env, extra = "") {
  const res = await handle(
    new Request(`http://beamline/v1/analyze?purl=pkg%3Anpm%2Fcut%401.0.0${extra}`, { method: "POST" }),
    env,
    waitCtx().ctx,
  );
  assert.equal(res.status, 200);
  return (await res.text()).trim().split("\n").filter(Boolean).map(JSON.parse);
}

test("v1 analyze: a stream cut mid-answer is finished by another worker", async () => {
  _test.reset();
  const levels = [];
  const framesFor = (url) => {
    levels.push(url.searchParams.get("level"));
    return [CUT_FRAME, CUT_DECISION];
  };
  const dying = await mockBackend({ analyzeStream: framesFor, analyzeCut: 1 });
  const healthy = await mockBackend({ analyzeStream: framesFor });
  const env = testEnv(DEAD, { SCAN_URL: `${dying.url},${healthy.url}` });
  try {
    const frames = await analyzeFrames(env, "&level=4");
    assert.equal(frames.at(-1).status, "analyzed", "the caller never got a decision");
    assert.equal(
      frames.some((f) => f.state === "resumed"),
      true,
      "the handover was not announced to the caller",
    );
    assert.equal(healthy.hits.analyze, 1, "the surviving worker was never asked");
    assert.deepEqual(levels, ["4", "4"], "handover changed the requested selector");
  } finally {
    await Promise.all([dying.close(), healthy.close()]);
  }
});

// A worker shut down politely closes its side rather than dropping it, and the
// stream ends with every frame well-formed and no answer among them. Told apart
// by the absence of a decision, not by how the socket died.
test("v1 analyze: a clean close with no decision is a truncation too", async () => {
  _test.reset();
  const quiet = await mockBackend({ analyzeStream: [CUT_FRAME] });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const env = testEnv(DEAD, { SCAN_URL: `${quiet.url},${healthy.url}` });
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed", "an EOF without a decision was taken for an answer");
    assert.equal(healthy.hits.analyze, 1, "the surviving worker was never asked");
  } finally {
    await Promise.all([quiet.close(), healthy.close()]);
  }
});

// A worker that finds every big-analysis slot taken after the stream has begun
// says so and closes without a decision. The caller is finished elsewhere, and
// the refusal is not charged: the worker answered promptly and correctly.
test("v1 analyze: a refusal mid-stream moves the caller on without charging the worker", async () => {
  _test.reset();
  const REFUSED = '{"state":"refused","purl":"pkg:npm/cut@1.0.0","elapsed_ms":900,"error":"whale lane at capacity","lane":"whale"}';
  const full = await mockBackend({ analyzeStream: [CUT_FRAME, REFUSED] });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const env = testEnv(DEAD, { SCAN_URL: `${full.url},${healthy.url}` });
  try {
    for (let i = 0; i < _test.BREAKER_FAILS; i++) {
      const frames = await analyzeFrames({ ...env, cache: _test.memoryCache() });
      assert.equal(frames.at(-1).status, "analyzed", "a refusal was taken for an answer");
      assert.equal(
        frames.some((f) => f.state === "resumed"),
        true,
        "the handover was not announced to the caller",
      );
    }
    assert.equal(healthy.hits.analyze, _test.BREAKER_FAILS, "the worker with room was not asked every time");
    assert.equal(_test.breakerFor(full.url).open(), false, "a prompt refusal was charged as a fault");
  } finally {
    await Promise.all([full.close(), healthy.close()]);
  }
});

// Refusals are not handovers. Three workers with their big-analysis slots busy
// must not use up the budget the fourth worker's long analysis will need, and
// a worker that has refused is not asked again while another is untried.
test("v1 analyze: refusals neither spend the handover budget nor repeat a refuser", async () => {
  _test.reset();
  const REFUSED = '{"state":"refused","purl":"pkg:npm/cut@1.0.0","elapsed_ms":900,"error":"whale lane at capacity","lane":"whale"}';
  const full = await Promise.all([1, 2, 3].map(() => mockBackend({ analyzeStream: [CUT_FRAME, REFUSED] })));
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const env = testEnv(DEAD, {
    SCAN_URL: [...full.map((b) => b.url), healthy.url].join(","),
    SCAN_STREAM_RESUMES: "1",
  });
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed", "three refusals were taken for an exhausted budget");
    assert.equal(healthy.hits.analyze, 1, "the worker with room was not reached");
    for (const b of full) assert.equal(b.hits.analyze, 1, "a refuser was asked again before the untried worker");
  } finally {
    await Promise.all([...full, healthy].map((b) => b.close()));
  }
});

// A stall is a phase that has not changed, on a stream that is still talking.
// With no handover left it is read on, not cut: the worker is alive and the
// decision is still coming.
test("v1 analyze: a long phase on a talking stream is waited out once handovers are spent", async () => {
  _test.reset();
  const slow = await mockBackend({
    analyzeStream: async function* longPhase() {
      for (let i = 0; i < 8; i++) {
        yield CUT_FRAME;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      yield CUT_DECISION;
    },
  });
  const env = testEnv(DEAD, {
    SCAN_URL: slow.url,
    SCAN_STREAM_STALL_MS: "50",
    SCAN_STREAM_IDLE_MS: "1000",
    SCAN_STREAM_RESUMES: "0",
  });
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed", "a talking stream was cut at its first stall");
    assert.equal(slow.hits.analyze, 1, "the stall was handed over instead of waited out");
    assert.equal(_test.breakerFor(slow.url).open(), false, "a stall on a live stream was charged as a fault");
  } finally {
    await slow.close();
  }
});

// A wedged worker is the failure the transport cannot report: the connection is
// open and healthy, and nothing is ever going to arrive on it.
test("v1 analyze: a worker that stops talking is treated as gone", async () => {
  _test.reset();
  let release;
  const held = new Promise((resolve) => {
    release = resolve;
  });
  const stalled = await mockBackend({
    analyzeStream: async function* stall() {
      yield CUT_FRAME;
      await held;
    },
  });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const env = testEnv(DEAD, {
    SCAN_URL: `${stalled.url},${healthy.url}`,
    SCAN_STREAM_IDLE_MS: "50",
  });
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed", "the caller waited out a worker that had stopped talking");
  } finally {
    release();
    await Promise.all([stalled.close(), healthy.close()]);
  }
});

// The 200 only ever proved the worker could be reached and routed to. A node
// being upgraded accepts every request and drops every stream, and crediting
// each of those as a success kept it at the top of the ranking.
test("v1 analyze: dropping a stream is charged to the worker's breaker", async () => {
  _test.reset();
  const dying = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION], analyzeCut: 1 });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const env = testEnv(DEAD, { SCAN_URL: `${dying.url},${healthy.url}` });
  try {
    assert.equal(_test.breakerFor(dying.url).open(), false);
    for (let i = 0; i < _test.BREAKER_FAILS; i++) {
      // A fresh cache each time: a cached verdict answers without dispatching,
      // and the point here is what dispatching costs the worker's record.
      const frames = await analyzeFrames({ ...env, cache: _test.memoryCache() });
      assert.equal(frames.at(-1).status, "analyzed");
    }
    assert.equal(_test.breakerFor(dying.url).open(), true, "a worker that drops every stream still looks healthy");
  } finally {
    await Promise.all([dying.close(), healthy.close()]);
  }
});

// A handover must not let the run appear to travel backwards: the replacement
// worker counts from its own zero, and the caller has already been told a later
// time than that.
test("v1 analyze: elapsed time is monotonic across a handover", async () => {
  _test.reset();
  const dying = await mockBackend({
    analyzeStream: ['{"state":"analyzing","purl":"pkg:npm/cut@1.0.0","elapsed_ms":9000,"phase":"unpack"}'],
  });
  const healthy = await mockBackend({
    analyzeStream: ['{"state":"analyzing","purl":"pkg:npm/cut@1.0.0","elapsed_ms":10,"phase":"fetch"}', CUT_DECISION],
  });
  const env = testEnv(DEAD, { SCAN_URL: `${dying.url},${healthy.url}` });
  try {
    const frames = await analyzeFrames(env);
    const elapsed = frames.map((f) => f.total_elapsed_ms).filter((ms) => typeof ms === "number");
    assert.deepEqual(elapsed, [...elapsed].sort((a, b) => a - b), `elapsed went backwards: ${elapsed}`);
  } finally {
    await Promise.all([dying.close(), healthy.close()]);
  }
});

// One pass over the fleet measures our own bookkeeping, not the fleet: a worker
// restarting refuses the connection instantly, so a whole pass can fail in
// milliseconds and answer `unavailable` having spent nothing.
test("v1 lookup: a fleet that failed fast is asked a second time", async () => {
  _test.reset();
  let asked = 0;
  const flapping = await mockBackend({
    v1: () => {
      asked += 1;
      if (asked === 1) return { status: 503 };
      return {
        decision: "allow", purl: "pkg:npm/flap@1.0.0", sha256: null, severity: "benign",
        fires_at: -1, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
      };
    },
  });
  const env = testEnv(DEAD, { SCAN_URL: flapping.url });
  try {
    const res = await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fflap%401.0.0"),
      env,
      waitCtx().ctx,
    );
    const body = await res.json();
    assert.equal(body.status, "analyzed", "a fleet that failed fast was never asked again");
    assert.equal(asked, 2);
  } finally {
    await flapping.close();
  }
});

// "We could not find out" collapses two failures a retry policy has to tell
// apart: a slot that will free shortly, and an outage.
test("v1: an outage says whether the fleet was full or unreachable", async () => {
  _test.reset();
  const full = await mockBackend({ analyzeStatus: 429 });
  try {
    const busy = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fcut%401.0.0", { method: "POST" }),
      testEnv(DEAD, { SCAN_URL: full.url, SCAN_TIMEOUT_MS: "100", SCAN_RETRIES: "1" }),
      waitCtx().ctx,
    );
    assert.equal(JSON.parse(await busy.text()).cause, "saturated");
  } finally {
    await full.close();
  }

  const gone = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fcut%401.0.0"),
    testEnv(DEAD, { SCAN_URL: DEAD }),
    waitCtx().ctx,
  );
  assert.equal((await gone.json()).cause, "unreachable");
});

// Cancelling the reader settles the read the stream is parked on, which looks
// exactly like an upstream that closed. Telling those apart matters: the second
// deserves another worker, and the first has nobody left to find one for.
test("v1 analyze: a caller hanging up is not a reason to find another worker", async () => {
  _test.reset();
  let resumes = 0;
  const encoder = new TextEncoder();
  const source = new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode(`${CUT_FRAME}\n`));
    },
  });
  const reader = _test.annotatedV1Stream(
    source,
    25,
    { requestId: "test", locator: { type: "purl", value: "pkg:npm/cut@1.0.0" }, startedAt: Date.now(), ids: {} },
    null,
    {
      base: DEAD,
      resume: () => {
        resumes += 1;
        return null;
      },
      idleMs: 0,
      limit: 3,
    },
  ).getReader();

  await reader.read();
  const parked = reader.read();
  await new Promise((resolve) => setImmediate(resolve));
  await reader.cancel();
  await parked;
  assert.equal(resumes, 0, "a caller who hung up was given a fresh analysis on another worker");
});

// The last line of a stream usually has no trailing newline, so at EOF the
// decision can still be sitting in the buffer. Judging the stream truncated
// before flushing it threw away a worker's answer, charged that worker a
// failure for having answered, and paid for the same analysis twice.
test("v1 analyze: a decision without a trailing newline is an answer, not a truncation", async () => {
  _test.reset();
  let resumes = 0;
  const encoder = new TextEncoder();
  const source = new ReadableStream({
    start(controller) {
      controller.enqueue(encoder.encode(CUT_DECISION));
      controller.close();
    },
  });
  const reader = _test.annotatedV1Stream(
    source,
    25,
    { requestId: "test", locator: { type: "purl", value: "pkg:npm/cut@1.0.0" }, startedAt: Date.now(), ids: {} },
    null,
    {
      base: DEAD,
      resume: () => {
        resumes += 1;
        return null;
      },
      idleMs: 0,
      limit: 3,
    },
  ).getReader();

  const frames = [];
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    frames.push(JSON.parse(new TextDecoder().decode(value)));
  }
  assert.equal(resumes, 0, "a worker that answered was treated as having vanished");
  assert.equal(frames.at(-1).status, "analyzed");
  assert.equal(_test.breakerFor(DEAD).open(), false);
});

// The slots describe the server; the load describes the box. A pull worker
// beside the server can have every core busy while the server reports every
// slot free, and a router that only ranks on that sends work to a queue.
// Measured: slots_free=48, in_flight=0, load1=23 on 16 cores — and the
// analysis dispatched there waited five minutes to start.
// The pull worker's own jobs are load the box sheds when asked, so they must
// not make it unroutable — only rank it lower. Measured 2026-09-05: 24 idle
// slots on 16 cores held load1 at 20 with nothing interactive in flight, and
// the server was excluded as saturated for hours while its reserve sat empty.
test("sheddable background work is a penalty, not a refusal", () => {
  const box = { ready: true, slots: 48, slots_free: 4, in_flight: 0, physical_cpus: 16, load1: 20 };
  assert.equal(_test.capability({ ...box, background_in_flight: 12 }, null), null, "idle work discounted");
  assert.equal(_test.capability(box, null), "host saturated", "a server that cannot say is judged on the whole load");
  // Foreground load still refuses: twelve idle jobs do not excuse twenty-eight threads.
  assert.equal(_test.capability({ ...box, load1: 30, background_in_flight: 12 }, null), "host saturated");
  // The ranking reads the load that stays: twenty busy less twelve sheddable
  // on sixteen cores is half a box, not a full one.
  assert.equal(_test.occupancy({ ...box, background_in_flight: 12 }), 0.5, "ranked on foreground load");
  assert.equal(_test.foregroundPressure({ ...box, background_in_flight: 12 }), 0.5);
  assert.equal(_test.foregroundPressure({ ...box, background_in_flight: 40 }), 0, "never negative");
});

// The kernel's CPU counters beat the load average when scan offers them: a
// Linux box mid-download carries its blocked threads in load1 and a FreeBSD box
// does not, so the same work read as saturation on one and calm on the other.
test("measured cores busy outrank load1, and load1 stands in when absent", () => {
  const box = { ready: true, slots: 48, slots_free: 8, in_flight: 0, physical_cpus: 16 };
  // Linux under I/O: load says every core is spoken for, the counters say a quarter are.
  assert.equal(_test.capability({ ...box, load1: 23, cpu_busy_cores: 4 }, null), null);
  assert.equal(_test.occupancy({ ...box, load1: 23, cpu_busy_cores: 4 }), 0.25);
  // The counters can also say what a low load hides.
  assert.equal(_test.capability({ ...box, load1: 3, cpu_busy_cores: 17 }, null), "host saturated");
  // A scan too old to report them, or one on a platform without counters, is judged on load1.
  assert.equal(_test.machineBusy({ ...box, load1: 23 }), 23);
  assert.equal(_test.machineBusy({ ...box, load1: 23, cpu_busy_cores: null }), 23);
  assert.equal(_test.machineBusy({ ...box, cpu_busy_cores: 0, load1: 23 }), 0, "a measured zero is a reading, not an absence");
  // Background discount applies to the measured number too.
  assert.equal(_test.foregroundPressure({ ...box, load1: 30, cpu_busy_cores: 20, background_in_flight: 12 }), 0.5);
});

// The probe is exploration tied to starvation: the favourite is never probed,
// a refused probe is never sent, and a worker used inside the window is not
// starved. A cold isolate probes nobody until it has been alive for the window.
test("a starved worker with room is offered one request", () => {
  const W = _test.STARVE_PROBE_MS;
  const w = (slots_free) => ({ stats: { slots_free } });
  const pool = [w(4), w(16), w(0), w(8)];
  assert.equal(_test.probeIndex(pool, [W * 2, W * 2, W * 2, W * 2]), 1, "the first starved worker with room, never index 0");
  assert.equal(_test.probeIndex(pool, [W * 2, W - 1, W * 2, W * 2]), 3, "recently used is not starved; full is not probed");
  assert.equal(_test.probeIndex(pool, [0, 0, 0, 0]), -1, "a cold isolate probes nobody");
  assert.equal(_test.probeIndex([w(4), { stats: null }], [W * 2, W * 2]), -1, "unpolled is not evidence of room");
  assert.equal(_test.probeIndex([w(4)], [W * 2]), -1, "one worker has nobody to probe");
});

// A starved worker is ranked on the fleet's median rather than the history of
// the period that starved it; a starved worker that is already faster keeps
// its own number, and a fleet of one has no median to offer.
test("a starved worker's estimate is capped at the fleet median", () => {
  assert.equal(_test.starvedEstimate(431000, [12000, 26000, 431000]), 26000, "capped at the median");
  assert.equal(_test.starvedEstimate(9000, [12000, 26000, 9000]), 9000, "a fast worker keeps its own");
  assert.equal(_test.starvedEstimate(431000, [431000]), 431000, "no fleet, no cap");
  assert.equal(_test.starvedEstimate(431000, [12000, 26000, 30000, 431000]), 30000, "upper median of an even fleet");
});

test("capability refuses a saturated host whatever its slots say", () => {
  const cores = 16;
  const free = { ready: true, slots: 48, slots_free: 48, in_flight: 0, physical_cpus: cores };
  assert.equal(_test.capability({ ...free, load1: 23 }, null), "host saturated");
  // Busy is a ranking matter, not a refusal, until every core has a runnable thread.
  assert.equal(_test.capability({ ...free, load1: 15 }, null), null);
  // A worker too old to report its cores is judged on its slots alone.
  assert.equal(_test.capability({ ...free, physical_cpus: undefined, load1: 23 }, null), null);
  assert.equal(_test.capability({ ...free, slots_free: 0, load1: 0 }, null), "at capacity");
});

// A streamed analysis is timed twice, and the two numbers answer different
// questions. The `analyze` point stops when the headers go out — what a proxy's
// idle timeout acts on — and the analysis is still running. What the run cost is
// `analyze:verdict`, and reading the first as the second is what made the
// Cloudflare-side latency wrong: on this route it reports time to first byte.
test("v1 analyze: the run is timed to the verdict, not to the headers", async () => {
  _test.reset();
  const points = [];
  const SCAN_MS = 60;
  const scan = await mockBackend({
    analyzeStream: async function* () {
      yield CUT_FRAME;
      await new Promise((resolve) => setTimeout(resolve, SCAN_MS));
      yield CUT_DECISION;
    },
  });
  const env = {
    ...testEnv(DEAD, { SCAN_URL: scan.url }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed", "the caller never got a decision");

    const byRoute = new Map(points.map((p) => [p.blobs[0], p]));
    assert.deepEqual([...byRoute.keys()].sort(), ["analyze", "analyze:answer", "analyze:verdict"]);
    assert.equal(byRoute.get("analyze:answer").blobs[5], "analyzed");

    const headers = byRoute.get("analyze");
    const verdict = byRoute.get("analyze:verdict");
    // The whole point: the headers went out before the analysis finished, so
    // one time covers the run and the other cannot. An equal pair means the
    // verdict point is being written from the wrong place.
    assert.ok(
      headers.doubles[1] < SCAN_MS,
      `the headers point (${headers.doubles[1]}ms) already contains the ${SCAN_MS}ms run`,
    );
    assert.ok(
      verdict.doubles[1] >= SCAN_MS - 1,
      `the verdict point (${verdict.doubles[1]}ms) is short of the ${SCAN_MS}ms run`,
    );
    // Same dimensions on both, so one query can compare them.
    assert.deepEqual(verdict.blobs.slice(1), headers.blobs.slice(1));
    assert.equal(verdict.blobs[1], "scan:analysis", "work was not filed as work");
    assert.equal(verdict.blobs[4], "npm");
    assert.equal(verdict.blobs[5], "200");
  } finally {
    await scan.close();
  }
});

// Every verdict is in the series, not only the expensive ones. A dashboard that
// held work and nothing else would report the fleet as permanently slow, and
// the cache — the thing most answers come from — would be invisible.
test("v1 analyze: a held verdict is filed in the same series as a run", async () => {
  _test.reset();
  const points = [];
  // Carries an engine: a row no engine produced is never filed as a verdict,
  // so a decision without one would be re-analysed and never reach the cache.
  const CACHEABLE = '{"decision":"allow","fires_at":-1,"purl":"pkg:npm/cut@1.0.0","engine_version":"2.8.0"}';
  const scan = await mockBackend({ analyzeStream: [CUT_FRAME, CACHEABLE] });
  const env = {
    ...testEnv(DEAD, { SCAN_URL: scan.url }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  const ask = () =>
    new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fcut%401.0.0", { method: "POST" });
  const ctx = waitCtx();
  try {
    await (await handle(ask(), env, ctx.ctx)).text();
    // The cache write is handed to waitUntil once the decision arrives, so the
    // second ask has to wait for it or it simply analyses again.
    await ctx.flush();
    points.length = 0;
    // Asked again: the same question, now answered from the cache.
    const body = await (await handle(ask(), env, waitCtx().ctx)).text();
    assert.equal(JSON.parse(body.trim()).status, "analyzed");
    assert.equal(scan.hits.analyze, 1, "the second ask spent an analysis slot");

    const verdict = points.find((p) => p.blobs[0] === "analyze:verdict");
    assert.ok(verdict, "a cached verdict wrote no verdict point");
    assert.equal(verdict.blobs[1], "cache");
    assert.equal(verdict.doubles[0], 0, "the edge is layer 0");
  } finally {
    await scan.close();
  }
});

// The edge cache must work on the deployments that have a token, which is the
// deployments that matter.
//
// caches.default is a shared cache, so a response marked `private` instructs it
// not to store and `cache.put` refuses. The stored copy used to be stamped with
// the caller's scope, so on an authenticated deployment L0 accepted nothing:
// every verdict lived in KV alone, and `x-beamline-source: kv` came back on the
// second ask, the third, and every one after. Both scopes are asserted here
// because they are one bug in two halves — a fix that made the stored copy
// public by making the client's copy public too would leak a caller's
// dependency list to their proxy.
test("v1 lookup: an authenticated deployment still warms the edge cache", async () => {
  const purl = "pkg:npm/scoped@1.0.0";
  const scan = await mockBackend({
    v1: () => ({
      decision: "allow", purl, sha256: HELLO_SHA, severity: "benign", fires_at: -1,
      reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
    }),
    v1Headers: { "x-scan-source": "scan:index" },
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_TOKEN: "s3cret" });
  const ask = () =>
    new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`, {
      headers: { authorization: "Bearer s3cret" },
    });
  const ctx = waitCtx();
  try {
    const first = await handle(ask(), env, ctx.ctx);
    await first.text();
    assert.equal(first.headers.get("x-beamline-source"), "scan:index", "precondition: the worker answered");
    // The client's copy is private: it travels to their proxy, and the question
    // it answers is which package they depend on.
    assert.match(first.headers.get("cache-control"), /^private,/);
    await ctx.flush();

    const again = await handle(ask(), env, waitCtx().ctx);
    await again.text();
    assert.equal(again.headers.get("x-beamline-source"), "cache", "L0 stored nothing, so KV pays for every lookup");
    assert.equal(again.headers.get("x-cache-layer"), "0");
    assert.equal(scan.hits.v1, 1, "the worker was asked twice for one answer");
  } finally {
    await scan.close();
  }
});

// L0 is per-colo; KV is global. So a colo that has not seen a package before
// reads it from KV — and must then hold it, or it reads it from KV forever.
//
// /v1/analyze used to write only the digest key on that path, which answers the
// caller holding a hash and not the one who just asked by PURL. A client that
// only calls /v1/analyze — which is what a precache pipeline is — therefore paid
// the L1 round trip for the same package on every request into a warm colo, and
// L0 looked broken while working perfectly. It was warmed only by accident, when
// a /v1/lookup for the same package happened past.
test("v1 analyze: a KV hit warms the key it was asked for, not only the digest", async () => {
  const purl = "pkg:cargo/tokio@1.40.0";
  const stored = new Map();
  const kv = {
    async get(key) { return stored.get(key) || null; },
    async put(key, value) { stored.set(key, value); },
  };
  const scan = await mockBackend({
    analyzeStream: [`{"decision":"allow","fires_at":-1,"purl":"${purl}","engine_version":"2.8.0"}`],
  });
  const ask = (env, ctx) =>
    handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(purl)}`, { method: "POST" }),
      env,
      ctx,
    );
  try {
    // One colo analyses it, filling both layers.
    const first = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv });
    const warm = waitCtx();
    await (await ask(first, warm.ctx)).text();
    await warm.flush();
    assert.ok(stored.size > 0, "precondition: the analysis reached KV");

    // A second colo: same KV, its own empty edge cache.
    const cold = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv, cache: _test.memoryCache() });
    const miss = waitCtx();
    const l1 = await ask(cold, miss.ctx);
    await l1.text();
    assert.equal(l1.headers.get("x-beamline-source"), "kv", "precondition: the cold colo read KV");
    await miss.flush();

    const again = await ask(cold, waitCtx().ctx);
    await again.text();
    assert.equal(again.headers.get("x-beamline-source"), "cache", "the KV answer never reached L0");
    assert.equal(again.headers.get("x-cache-layer"), "0");
    assert.equal(scan.hits.analyze, 1, "an analysis slot was spent on an answer both layers held");
  } finally {
    await scan.close();
  }
});

// A run that changed workers mid-stream is credited to the one that finished it.
//
// The response headers named the first worker and went out minutes earlier; they
// cannot be corrected. The datapoint is written when the decision arrives, so it
// can be, and it must be — the breaker beside it already charges the finisher,
// and a per-worker latency table that blames the box which rescued a stranded
// run points every investigation at the wrong machine.
test("v1 analyze: the verdict point credits the worker that finished the run", async () => {
  _test.reset();
  const points = [];
  const dying = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION], analyzeCut: 1 });
  const healthy = await mockBackend({ analyzeStream: [CUT_FRAME, CUT_DECISION] });
  const env = {
    ...testEnv(DEAD, { SCAN_URL: `${dying.url},${healthy.url}` }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  try {
    const frames = await analyzeFrames(env);
    assert.equal(frames.at(-1).status, "analyzed", "the caller never got a decision");
    assert.ok(frames.some((f) => f.state === "resumed"), "precondition: no handover happened");

    const verdict = points.find((p) => p.blobs[0] === "analyze:verdict");
    assert.ok(verdict, "a finished analysis wrote no verdict point");
    const finisher = new URL(healthy.url).host;
    const starter = new URL(dying.url).host;
    assert.equal(verdict.blobs[3], finisher, `credited ${verdict.blobs[3]}, not the worker that finished`);
    assert.notEqual(verdict.blobs[3], starter, "credited the worker that dropped the stream");
  } finally {
    await Promise.all([dying.close(), healthy.close()]);
  }
});

// A caller who hangs up is not a caller who waited.
//
// Beamline reads an abandoned stream to the end so the verdict still reaches the
// cache, which is worth doing — but nobody received that answer. Orphans are the
// longest runs there are, by selection: they are the ones whose caller gave up.
// Folding them into the series that answers "how long until the caller had an
// answer" would bias exactly the tail that capacity planning reads.
test("v1 analyze: an abandoned run is filed apart from one somebody waited for", async () => {
  _test.reset();
  const points = [];
  const scan = await mockBackend({
    analyzeStream: async function* () {
      yield CUT_FRAME;
      await new Promise((resolve) => setTimeout(resolve, 40));
      yield CUT_DECISION;
    },
  });
  const env = {
    ...testEnv(DEAD, { SCAN_URL: scan.url }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  const ctx = waitCtx();
  try {
    const res = await handle(
      new Request("http://beamline/v1/analyze?purl=pkg%3Anpm%2Fcut%401.0.0", { method: "POST" }),
      env,
      ctx.ctx,
    );
    // Read the first frame, then leave — the shape of a caller that gave up.
    const reader = res.body.getReader();
    await reader.read();
    await reader.cancel();
    await ctx.flush();

    const routes = points.map((p) => p.blobs[0]);
    assert.ok(routes.includes("analyze:orphan"), `no orphan point was written (routes: ${routes})`);
    assert.ok(
      !routes.includes("analyze:verdict"),
      "an abandoned run was counted as one a caller waited for",
    );
  } finally {
    await scan.close();
  }
});

// --- freshness, spelling, and flush ----------------------------------------

test("a newer engine outranks an older one, numerically", () => {
  const { newerEngine } = _test;

  // The comparison this replaced was lexical, which puts 2.11.0 before 2.8.0
  // and would have served the older verdict forever.
  assert.ok(newerEngine("2.11.0", "2.8.0"));
  assert.ok(!newerEngine("2.8.0", "2.11.0"));
  assert.ok(!newerEngine("2.11.0", "2.11.0"));
  assert.ok(newerEngine("3.0.0", "2.99.99"));
  assert.ok(newerEngine("2.11.1", "2.11.0"));
  // A missing or unparseable engine is the oldest thing there is, never newer.
  assert.ok(!newerEngine(null, "2.8.0"));
  assert.ok(newerEngine("2.8.0", null));
  assert.ok(!newerEngine(undefined, undefined));
});

test("a stale wider answer does not outrank a fresher narrow one", async () => {
  const { v1CachePath, memoryCache } = _test;
  const PURL = "pkg:pypi/stale@1.0.0";
  const locator = { type: "purl", value: PURL };
  const stored = (engine, fires) =>
    JSON.stringify({
      purl: PURL,
      sha256: null,
      severity: fires === -1 ? "benign" : "hostile",
      fires_at: fires,
      findings: [],
      engine_version: engine,
      analyzed_at: "2026-09-01T00:00:00Z",
      status: "analyzed",
    });
  // Seeded directly, because this is a question about two keys that already
  // hold answers. Scan is asked by locator alone and would hand back one
  // document for both policies, which is no test at all.
  const seed = async (cache, policy, document) =>
    cache.put(
      new Request(`http://beamline${v1CachePath(null, [locator], policy)}`),
      new Response(document, { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } }),
    );
  const ask = async (env) => {
    const res = await handle(new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(PURL)}&follow=references`), env, noopCtx());
    assert.equal(res.headers.get("x-beamline-source"), "cache");
    return res.json();
  };

  // The wide entry is what an old precache pass left behind; the narrow one is
  // what the engine running now says. Serving the wider one here is the ddtrace
  // failure exactly: 2.8.0 reported hostile while 2.11.0 had scored it benign.
  const stale = testEnv(DEAD, { cache: memoryCache() });
  await seed(stale.cache, "all", stored("2.8.0", 1));
  await seed(stale.cache, "references", stored("2.11.0", -1));
  const fresher = await ask(stale);
  assert.equal(fresher.engine_version, "2.11.0", "an older engine's wider answer should not win");
  assert.equal(fresher.fires_at, -1);

  // With both on one engine, width decides — the answer that walked further is
  // the fuller one, and it is free.
  const equal = testEnv(DEAD, { cache: memoryCache() });
  await seed(equal.cache, "all", stored("2.11.0", 1));
  await seed(equal.cache, "references", stored("2.11.0", -1));
  const wider = await ask(equal);
  assert.equal(wider.fires_at, 1, "at one engine the fuller answer should win");

  // And a newer wide entry still beats an older narrow one, so freshness is a
  // tie-break on width rather than a replacement for it.
  const newer = testEnv(DEAD, { cache: memoryCache() });
  await seed(newer.cache, "all", stored("2.11.0", 1));
  await seed(newer.cache, "references", stored("2.8.0", -1));
  const widest = await ask(newer);
  assert.equal(widest.engine_version, "2.11.0");
  assert.equal(widest.fires_at, 1);
});

test("one coordinate is one cache key however it is spelled", async () => {
  const { normalizePurl } = _test;

  assert.equal(normalizePurl("pypi/x@1"), "pkg:pypi/x@1");
  assert.equal(normalizePurl("pkg:pypi/x@1"), "pkg:pypi/x@1");
  assert.equal(normalizePurl("pkg:PyPI/x@1"), "pkg:pypi/x@1");
  assert.equal(normalizePurl("PKG:pypi/x@1"), "pkg:pypi/x@1");
  assert.equal(normalizePurl("  pypi/x@1  "), "pkg:pypi/x@1");
  // Namespace, name and version belong to the package manager. Folding their
  // case would merge coordinates that really are different.
  assert.equal(normalizePurl("pkg:npm/@Scope/Name@1.0.0"), "pkg:npm/%40Scope/Name@1.0.0");
  assert.equal(normalizePurl(""), "");
  // Their percent-encoding is canonical, as scan and packageurl-js write it.
  for (const [spelling, canonical] of [
    ["pkg:npm/@s/n@1.0.0", "pkg:npm/%40s/n@1.0.0"],
    ["pkg:npm/%40s/n@1.0.0", "pkg:npm/%40s/n@1.0.0"],
    ["npm/@s/n", "pkg:npm/%40s/n"],
    ["pkg:golang/github.com/a/b@v4.4.0+incompatible", "pkg:golang/github.com/a/b@v4.4.0%2Bincompatible"],
    ["pkg:golang/github.com/a/b@v4.4.0%2bincompatible", "pkg:golang/github.com/a/b@v4.4.0%2Bincompatible"],
    ["pkg:deb/debian/curl@1:7.88.1-10", "pkg:deb/debian/curl@1:7.88.1-10"],
    ["pkg:deb/debian/curl@1%3A7.88.1-10", "pkg:deb/debian/curl@1:7.88.1-10"],
    ["pkg:maven/org.a/b@1.0?type=jar#sub/path", "pkg:maven/org.a/b@1.0?type=jar#sub/path"],
    ["pkg:npm/bad%zz@1", "pkg:npm/bad%25zz@1"],
  ]) {
    assert.equal(normalizePurl(spelling), canonical, spelling);
    assert.equal(normalizePurl(canonical), canonical, `${canonical} is not stable`);
  }

  // And the keying that follows from it: asked one way, then the other, the
  // second spelling must not reach the backend again.
  const backend = await mockBackend({
    v1: () => ({
      decision: "allow",
      purl: "pkg:pypi/spell@1.0.0",
      sha256: null,
      severity: "benign",
      fires_at: -1,
      findings: [],
      engine_version: "2.11.0",
      analyzed_at: "2026-09-01T00:00:00Z",
    }),
  });
  const env = testEnv(backend.url);
  const ask = async (spelling) => {
    const ctx = waitCtx();
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(spelling)}`),
      env,
      ctx.ctx,
    );
    await ctx.flush();
    return res;
  };
  try {
    await ask("pkg:pypi/spell@1.0.0");
    const asked = backend.hits.v1;
    for (const spelling of ["pypi/spell@1.0.0", "pkg:PYPI/spell@1.0.0", "PKG:pypi/spell@1.0.0"]) {
      const res = await ask(spelling);
      assert.equal(res.status, 200, `${spelling} should be a valid coordinate`);
      assert.equal(res.headers.get("x-beamline-source"), "cache", `${spelling} missed the cache`);
    }
    assert.equal(backend.hits.v1, asked, "a respelling should not reach the backend");
  } finally {
    await backend.close();
  }
});

test("a PURL in a raw query string keeps its + and meets scan's encoding", async () => {
  // Sent as people type them, not encodeURIComponent'd: a literal `+` read by
  // form rules became a space, and a decoded `@` scope missed `%40` keys.
  for (const [first, respellings] of [
    ["pkg:golang/github.com/a/b@v4.4.0+incompatible", ["pkg:golang/github.com/a/b@v4.4.0%2Bincompatible", "golang/github.com/a/b@v4.4.0%252Bincompatible"]],
    ["npm/@s/n@1.0.0", ["pkg:npm/%40s/n@1.0.0", "pkg:npm/%2540s/n@1.0.0", "pkg%3Anpm%2F%40s%2Fn%401.0.0"]],
  ]) {
    const canonical = _test.normalizePurl(first);
    const backend = await mockBackend({
      v1: () => ({ decision: "allow", purl: canonical, sha256: null, severity: "benign", fires_at: -1, findings: [], engine_version: "2.11.0", analyzed_at: "2026-09-01T00:00:00Z" }),
    });
    const env = testEnv(backend.url);
    const ask = async (raw) => {
      const ctx = waitCtx();
      const res = await handle(new Request(`http://beamline/v1/lookup?purl=${raw}`), env, ctx.ctx);
      await ctx.flush();
      return res;
    };
    try {
      const res = await ask(first);
      assert.equal(res.status, 200);
      assert.equal(backend.hits.v1, 1);
      for (const raw of respellings) {
        const again = await ask(raw);
        assert.equal(again.headers.get("x-beamline-source"), "cache", `${raw} missed the cache`);
      }
      assert.equal(backend.hits.v1, 1, "a respelling should not reach the backend");
    } finally {
      await backend.close();
    }
  }
});

test("a flush by a decoded npm scope drops a verdict scan filed encoded", async () => {
  const { v1CachePath, memoryCache } = _test;
  const PURL = "pkg:npm/%40s/n@1.0.0";
  const SHA = "e".repeat(64);
  const document = JSON.stringify({ purl: PURL, sha256: SHA, severity: "benign", fires_at: -1, findings: [], status: "analyzed" });
  const env = testEnv(DEAD, { cache: memoryCache() });
  const paths = [v1CachePath(null, [{ type: "purl", value: PURL }], "references"), v1CachePath(SHA, [], "references")];
  for (const path of paths) {
    await env.cache.put(new Request(`http://beamline${path}`), new Response(document, { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } }));
  }
  const res = await handle(withToken("/v1/flush?purl=npm/@s/n@1.0.0", { method: "POST" }), env, noopCtx());
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.keys_dropped, paths.length);
  assert.deepEqual(body.locators.map((l) => l.locator).sort(), [`purl=${PURL}`, `sha256=${SHA}`].sort());
});

test("flush drops every key an artifact is filed under, and its children", async () => {
  const { v1CachePath, memoryCache, followCandidates } = _test;
  const PURL = "pkg:pypi/flushme@1.0.0";
  const SHA = "b".repeat(64);
  const URL_ = "https://example.invalid/flushme-1.0.0.tar.gz";
  // A verdict names the other ways to reach the artifact it describes. Those
  // are the children: separate keys holding the same answer, which a flush of
  // the caller's own spelling alone would leave standing.
  const document = JSON.stringify({
    purl: PURL,
    url: URL_,
    sha256: SHA,
    severity: "hostile",
    fires_at: 1,
    findings: [],
    engine_version: "2.8.0",
    analyzed_at: "2026-09-01T00:00:00Z",
    status: "analyzed",
  });
  const kv = new Map();
  const kvDeletes = [];
  const edge = memoryCache();
  let edgeDeletes = 0;
  const cache = {
    match: (req) => edge.match(req),
    put: (req, res) => edge.put(req, res),
    delete: (req) => {
      edgeDeletes += 1;
      return edge.delete(req);
    },
  };
  const env = testEnv(DEAD, {
    cache,
    BEAMLINE_KV: {
      async get(key) {
        return kv.has(key) ? kv.get(key) : null;
      },
      async put(key, body) {
        kv.set(key, body);
      },
      async delete(key) {
        kvDeletes.push(key);
        kv.delete(key);
      },
    },
  });
  const key = (path) => new Request(`http://beamline${path}`);
  const paths = [
    v1CachePath(null, [{ type: "purl", value: PURL }], "references"),
    v1CachePath(null, [{ type: "purl", value: PURL }], "all"),
    v1CachePath(null, [{ type: "purl", value: PURL }], "all", true),
    v1CachePath(null, [{ type: "url", value: URL_ }], "none"),
    v1CachePath(SHA, [], "references"),
  ];
  for (const path of paths) {
    await env.cache.put(key(path), new Response(document, { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } }));
  }
  // One key lives only in KV, which is where a verdict outlives L0 — a flush
  // that swept L0 alone would leave the 90-day copy behind it untouched.
  const kvOnly = v1CachePath(null, [{ type: "url", value: URL_ }], "all");
  const kvOnlyKey = await _test.kvKey(kvOnly);
  kv.set(kvOnlyKey, document);

  const res = await handle(withToken(`/v1/flush?purl=${encodeURIComponent("pypi/flushme@1.0.0")}`, { method: "POST" }), env, noopCtx());
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.status, "flushed");
  // Per layer: five keys were seeded in L0 and one only in KV. No zone
  // credential in this env, so it is honest about having cleared one colo.
  assert.deepEqual(body.caches, {
    edge: { dropped: paths.length },
    kv: { dropped: 1 },
    zone: { purge: "unconfigured", purged: 0 },
  });

  // Reached from the PURL alone: the digest and the URL were named by the
  // document, not by the caller.
  const reached = body.locators.map((l) => l.locator).sort();
  assert.deepEqual(reached, [`purl=${PURL}`, `sha256=${SHA}`, `url=${URL_}`].sort());
  assert.equal(body.keys_dropped, paths.length + 1, "every seeded key should have been dropped");
  // Both `full` shapes of every policy, for each locator reached, and the
  // package's /v2 answer under every policy.
  assert.equal(body.keys_examined, 3 * FOLLOW_SPELLINGS.length * 2);

  for (const path of paths) {
    assert.equal(await env.cache.match(key(path)), null, `${path} survived the flush`);
  }
  assert.equal(kv.size, 0, "KV should be empty after a flush");
  // Nonexistent keys must not trigger deletes: Cloudflare KV bills delete()
  // even on misses, and most examined policy/full combinations are empty.
  assert.deepEqual(kvDeletes, [kvOnlyKey], "KV delete should run only for keys found in KV");
  assert.equal(edgeDeletes, paths.length, "edge delete should run only for keys found in L0");

  // Flushing again once empty issues no deletes at all.
  kvDeletes.length = 0;
  edgeDeletes = 0;
  const second = await handle(withToken(`/v1/flush?purl=${encodeURIComponent("pypi/flushme@1.0.0")}`, { method: "POST" }), env, noopCtx());
  assert.equal(second.status, 200);
  assert.equal((await second.json()).keys_dropped, 0);
  assert.equal(kvDeletes.length, 0, "empty flush must not call KV delete");
  assert.equal(edgeDeletes, 0, "empty flush must not call edge delete");

  // And the artifact really is forgotten: asking again reaches for a worker
  // rather than answering from a layer.
  const after = await handle(new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(PURL)}`), env, noopCtx());
  assert.notEqual(after.headers.get("x-beamline-source"), "cache");
  assert.equal(followCandidates("references").length > 1, true);
});

test("flush purges every examined key under every hostname, each in its own zone", async () => {
  const { v1CachePath } = _test;
  const SHA = "d".repeat(64);
  const document = JSON.stringify({ sha256: SHA, ml: { lvl: 1, eng: "e" }, fires_at: 0 });
  // Two zones, one holding two hostnames: the shape of a Worker attached to
  // api.isotope13.ai and poc.api.isotope13.ai beside a hostname elsewhere.
  const home = "0123456789abcdef0123456789abcdef";
  const away = "fedcba9876543210fedcba9876543210";
  const PURGE_ZONES = { beamline: home, "api.example": away, "alt.example": away };
  const env = testEnv(DEAD, { cache: _test.memoryCache(), PURGE_ZONES, CF_PURGE_TOKEN: "purge-token" });
  await env.cache.put(
    new Request(`http://beamline${v1CachePath(SHA, [], "references")}`),
    new Response(document, { headers: { "content-type": "application/json", "cache-control": "public, max-age=3600" } }),
  );

  const calls = [];
  let answer = () => new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return answer();
  };
  const flush = (host = "beamline") =>
    handle(new Request(`http://${host}/v1/flush?sha256=${SHA}`, { method: "POST", headers: { authorization: `Bearer ${KNOWN_TOKEN}` } }), env, noopCtx());
  try {
    const res = await flush();
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.deepEqual(body.caches, {
      edge: { dropped: 1 },
      kv: { dropped: 0 },
      zone: { purge: "ok", purged: 3 * body.keys_examined },
    });

    // Every examined path, not only the one this colo held, under every
    // hostname, sent to that hostname's own zone: a zone's purge matches
    // nothing on another zone's hostnames, and still answers success.
    const sent = (zone) =>
      calls.filter((c) => c.url === `https://api.cloudflare.com/client/v4/zones/${zone}/purge_cache`).flatMap((c) => JSON.parse(c.init.body).files);
    const key = v1CachePath(SHA, [], "references");
    assert.equal(sent(home).length, body.keys_examined);
    assert.ok(sent(home).every((f) => f.startsWith("https://beamline/")));
    assert.ok(sent(home).includes(`https://beamline${key}`));
    assert.equal(sent(away).length, 2 * body.keys_examined);
    assert.ok(sent(away).includes(`https://api.example${key}`) && sent(away).includes(`https://alt.example${key}`));
    assert.ok(!sent(away).some((f) => f.startsWith("https://beamline/")), "a hostname was purged in a zone it is not in");
    for (const c of calls) {
      assert.equal(c.init.method, "POST");
      assert.equal(c.init.headers.authorization, "Bearer purge-token");
      assert.ok(JSON.parse(c.init.body).files.length <= 30, "the purge API takes at most 30 URLs per call");
    }

    // A flush through a hostname the list does not name still purges every
    // listed one, and is reported failed: its own copies elsewhere survive.
    calls.length = 0;
    const unlisted = await flush("other.example");
    assert.equal(unlisted.status, 502);
    assert.equal((await unlisted.json()).error.code, "purge_failed");
    assert.equal(sent(away).length, 2 * body.keys_examined);

    // A refusal from any one zone is the caller's to see, because half a
    // flush is not a flush.
    answer = (url) => url.includes(away)
      ? new Response(JSON.stringify({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }), { status: 403 })
      : new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), init });
      return answer(String(url));
    };
    const denied = await flush();
    assert.equal(denied.status, 502);
    assert.equal((await denied.json()).error.code, "purge_failed");

    // So is a network that never answered.
    globalThis.fetch = async () => {
      throw new TypeError("fetch failed");
    };
    assert.equal((await flush()).status, 502);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("PURGE_ZONES: absent is unconfigured, malformed fails the flush rather than purging part of it", async () => {
  const { purgeZoneHosts } = _test;
  assert.deepEqual([...purgeZoneHosts(undefined)], []);
  assert.deepEqual([...purgeZoneHosts("")], []);
  const zone = "0123456789abcdef0123456789abcdef";
  assert.deepEqual([...purgeZoneHosts(JSON.stringify({ "a.example": zone, "b.example": zone }))], [[zone, ["a.example", "b.example"]]]);
  for (const bad of [{ "a.example": "not-a-zone" }, { "A.example": zone }, { "a.example/x": zone }, ["a.example"], "{", { "a.example": zone, "b.example": 7 }]) {
    assert.equal(purgeZoneHosts(bad), null, JSON.stringify(bad));
  }

  const SHA = "d".repeat(64);
  const realFetch = globalThis.fetch;
  let calls = 0;
  globalThis.fetch = async () => {
    calls += 1;
    return new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
  };
  try {
    const flush = async (extra) =>
      (await handle(withToken(`/v1/flush?sha256=${SHA}`, { method: "POST" }), testEnv(DEAD, { cache: _test.memoryCache(), ...extra }), noopCtx()));
    const quiet = await flush({ CF_PURGE_TOKEN: "purge-token" });
    assert.equal(quiet.status, 200);
    assert.deepEqual((await quiet.json()).caches.zone, { purge: "unconfigured", purged: 0 });
    const tokenless = await flush({ PURGE_ZONES: { beamline: zone } });
    assert.deepEqual((await tokenless.json()).caches.zone, { purge: "unconfigured", purged: 0 });
    const broken = await flush({ PURGE_ZONES: { beamline: "nope" }, CF_PURGE_TOKEN: "purge-token" });
    assert.equal(broken.status, 502);
    assert.equal(calls, 0, "a malformed list purged something");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("flush validates its locator and refuses a GET", async () => {
  const env = testEnv(DEAD, { cache: _test.memoryCache() });
  const flush = (query, method = "POST") =>
    handle(withToken(`/v1/flush${query}`, { method }), env, noopCtx());

  assert.equal((await flush("", "GET")).status, 405);
  assert.equal((await flush("")).status, 400);
  assert.equal((await (await flush("")).json()).error.code, "missing_package");
  assert.equal((await (await flush("?purl=pkg%3Apypi%2Fa%401&url=https%3A%2F%2Fe.invalid%2Fa")).json()).error.code, "multiple_locators");
  assert.equal((await (await flush("?sha256=nothex")).json()).error.code, "invalid_sha256");
  assert.equal((await (await flush("?url=notaurl")).json()).error.code, "invalid_url");
  // Nothing cached is not an error: a flush is about the state afterwards, and
  // asking twice should not start failing.
  const empty = await flush(`?sha256=${"c".repeat(64)}`);
  assert.equal(empty.status, 200);
  assert.equal((await empty.json()).keys_dropped, 0);
});

// ─── Customer tokens, per-org telemetry, and the rules channel ───────────
//
// Beamline learns who is calling from the namespace dash writes. These assert
// the two halves of that separately: admission (who gets served) and
// attribution (whose graph the request lands in), because a token that works
// but is filed under nobody is a customer with an empty dashboard.

function tokenKV(rows = {}) {
  return {
    reads: 0,
    async get(key) {
      this.reads += 1;
      return rows[key] ?? null;
    },
  };
}

const CUSTOMER = "i13_krypton85_h7q3mx2p9wkd4rz8bn5tvcyfd0";

test("a customer token is admitted where a bare request is not", async () => {
  const kv = tokenKV({ [`tok:${CUSTOMER}`]: JSON.stringify({ oid: "7k3mq9x2wd4prz8bn5tvcyfl0e", tier: "business" }) });
  const env = { ...testEnv("http://unused"), BEAMLINE_TOKEN: "ops-secret", TOKENS_KV: kv };

  const anon = await handle(new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0"), env, {});
  assert.equal(anon.status, 401);

  // Not a 401 is the assertion. What it answers depends on the dead backend.
  const customer = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
      headers: { authorization: `Bearer ${CUSTOMER}` },
    }),
    env,
    {},
  );
  assert.notEqual(customer.status, 401);

  // And a token shaped like ours but not in the namespace is still nobody.
  const forged = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
      headers: { authorization: "Bearer i13_cobalt60_00000000000000000000000000" },
    }),
    env,
    {},
  );
  assert.equal(forged.status, 401);
});

test("a token that cannot be one of dash's is never spent as a KV read", async () => {
  const kv = tokenKV();
  const env = { ...testEnv("http://unused"), BEAMLINE_TOKEN: "ops-secret", TOKENS_KV: kv };
  for (const bogus of ["hunter2", "Bearer", "i13_x", "../../etc/passwd", "i13_krypton85_SHOUTING0000000000000000"]) {
    await handle(
      new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
        headers: { authorization: `Bearer ${bogus}` },
      }),
      env,
      {},
    );
  }
  assert.equal(kv.reads, 0, "an open API would pay for a KV read on every scan otherwise");
});

test("our own token is admitted and deliberately not filed under any org", async () => {
  const points = [];
  const kv = tokenKV();
  const env = {
    ...testEnv("http://unused"),
    BEAMLINE_TOKEN: "ops-secret",
    TOKENS_KV: kv,
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
      headers: { authorization: "Bearer ops-secret" },
    }),
    env,
    {},
  );
  assert.notEqual(res.status, 401);
  assert.equal(kv.reads, 0, "one of ours is recognized before the namespace is consulted");
  // No index means no org: our own load must not appear in a customer's graph.
  assert.equal(points[0].indexes, undefined);
  assert.equal(points[0].blobs.length, 6, "an operational request writes the dataset's original shape");
});

test("a customer's request is filed under their org, and indexed by it", async () => {
  const points = [];
  const oid = "7k3mq9x2wd4prz8bn5tvcyfl0e";
  const env = {
    ...testEnv("http://unused"),
    TOKENS_KV: tokenKV({ [`tok:${CUSTOMER}`]: JSON.stringify({ oid, tier: "oem" }) }),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
      headers: { authorization: `Bearer ${CUSTOMER}` },
    }),
    env,
    {},
  );
  assert.equal(points.length, 1);
  // The org is an index and nothing else — it is only ever read back as
  // `WHERE index1 =`, and without it one busy customer samples a quiet one out
  // of the data entirely.
  assert.deepEqual(points[0].indexes, [oid]);
  // The original six blobs keep their places, and a seventh names the token
  // by fingerprint — never the token itself — so dash can show when each key
  // was last used.
  assert.equal(points[0].blobs.length, 7);
  assert.equal(points[0].blobs[0], "lookup");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(CUSTOMER));
  const expected = Buffer.from(digest).subarray(0, 8).toString("hex");
  assert.equal(points[0].blobs[6], expected);
  assert.ok(!points[0].blobs.includes(CUSTOMER), "the token itself never lands in the dataset");
});

test("a namespace that cannot be read does not take the API down", async () => {
  const broken = {
    async get() {
      throw new Error("kv is having a day");
    },
  };
  // Open deployment: the customer falls back to anonymous and is still served.
  const open = { ...testEnv("http://unused"), TOKENS_KV: broken };
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
      headers: { authorization: `Bearer ${CUSTOMER}` },
    }),
    open,
    {},
  );
  assert.notEqual(res.status, 500);

  // Gated deployment: the same failure is a 401, not a 500. The customer is
  // told to check their key rather than shown an outage that is ours.
  const gated = { ...open, BEAMLINE_TOKEN: "ops-secret" };
  const refused = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", {
      headers: { authorization: `Bearer ${CUSTOMER}` },
    }),
    gated,
    {},
  );
  assert.equal(refused.status, 401);
});


// ─── Reliability: retries, breakers, and layers that fail on their own ────

test("a zone purge that hits a transient 5xx is retried, not reported failed", async () => {
  const SHA = "e".repeat(64);
  const env = testEnv(DEAD, { cache: _test.memoryCache(), PURGE_ZONES: { beamline: "0123456789abcdef0123456789abcdef" }, CF_PURGE_TOKEN: "purge-token" });
  let calls = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async () => {
    calls += 1;
    return calls === 1
      ? new Response(JSON.stringify({ success: false, errors: [{ code: 1, message: "busy" }] }), { status: 503 })
      : new Response(JSON.stringify({ success: true, errors: [], result: {} }), { status: 200 });
  };
  try {
    const res = await handle(withToken(`/v1/flush?sha256=${SHA}`, { method: "POST" }), env, noopCtx());
    assert.equal(res.status, 200);
    assert.equal((await res.json()).caches.zone.purge, "ok");
    assert.equal(calls, 2, "the 503 was retried once and the retry went through");
  } finally {
    globalThis.fetch = realFetch;
  }
});

test("a customer is admitted through a token namespace that fails once", async () => {
  let reads = 0;
  const kv = {
    async get(key) {
      reads += 1;
      if (reads === 1) throw new Error("kv blinked");
      return key === `tok:${CUSTOMER}` ? JSON.stringify({ oid: "org1", tier: "free" }) : null;
    },
  };
  const env = { ...testEnv("http://unused"), BEAMLINE_TOKEN: "ops-secret", TOKENS_KV: kv };
  const res = await handle(
    new Request("http://beamline/v1/lookup?purl=pkg%3Anpm%2Fx%401.0.0", { headers: { authorization: `Bearer ${CUSTOMER}` } }),
    env,
    {},
  );
  assert.notEqual(res.status, 401, "one failed read became a 401 for a paying customer");
  assert.equal(reads, 2);
});

// A caller hanging up aborts the lookup's fetch. That is not the worker
// failing, and charging it for one let impatient clients open a healthy
// worker's breaker.
test("v1 lookup: a caller hanging up is not held against the worker", async () => {
  _test.reset();
  const server = createServer(() => {});
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const base = `http://127.0.0.1:${server.address().port}`;
  const env = testEnv(base, { SCAN_URL: base });
  try {
    for (let attempt = 0; attempt < _test.BREAKER_FAILS; attempt++) {
      const controller = new AbortController();
      const pending = handle(
        new Request(`http://beamline/v1/lookup?purl=pkg%3Anpm%2Fhangup${attempt}%401.0.0`),
        env,
        { signal: controller.signal, waitUntil() {} },
      );
      setTimeout(() => controller.abort(), 20);
      assert.equal((await pending).status, 499);
    }
    assert.equal(_test.breakerFor(base).open(), false);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test("concurrent requests on a cold isolate share one stats poll per worker", async () => {
  _test.reset();
  const scan = await mockBackend({ stats: statsFor() });
  const env = testEnv(DEAD, { SCAN_URL: scan.url });
  try {
    await Promise.all([1, 2, 3].map(() => handle(withToken("/_/routes?size=1mb"), env, waitCtx().ctx)));
    assert.equal(scan.hits.stats, 1);
  } finally {
    await scan.close();
  }
});

// KV outlives the edge by months and serves every other data center, so an
// edge write the Cache API refuses must not take the KV copy with it.
test("v1 lookup: a refused edge write still files the answer in KV", async () => {
  _test.reset();
  const purl = "pkg:npm/edge-refused@1.0.0";
  const stored = new Map();
  const kv = {
    async get(key) { return stored.get(key) || null; },
    async put(key, value) { stored.set(key, value); },
  };
  const cache = {
    async match() { return null; },
    async put() { throw new Error("cache refused"); },
  };
  const scan = await mockBackend({
    v1: () => ({ decision: "allow", purl, sha256: "f".repeat(64), fires_at: -1, findings: [], engine_version: "2.11.0", analyzed_at: "2026-09-30T00:00:00Z" }),
  });
  const env = testEnv(DEAD, { SCAN_URL: scan.url, BEAMLINE_KV: kv, cache });
  const ctx = waitCtx();
  try {
    const res = await handle(new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`), env, ctx.ctx);
    assert.equal(res.status, 200);
    await ctx.flush();
    assert.ok(stored.size > 0, "nothing reached KV once the edge refused");
  } finally {
    await scan.close();
  }
});

// Quotas. The object is tested against storage it cannot tell from the real
// thing; the request path against a namespace that answers whatever the test
// says, because what it decides is who is counted, against what, and what they
// are told.

function quotaStorage() {
  const rows = new Map();
  return {
    rows,
    alarm: null,
    async get(key) {
      return rows.get(key);
    },
    async put(key, value) {
      rows.set(key, structuredClone(value));
    },
    async setAlarm(at) {
      this.alarm = at;
    },
    async deleteAll() {
      rows.clear();
    },
  };
}

const takeQuota = async (quota, limit) => (await quota.fetch(new Request(`https://quota/?limit=${limit}`))).json();

test("quota: a day serves exactly its limit, and refusals are not counted", async () => {
  const storage = quotaStorage();
  const quota = new Quota({ storage });
  for (let i = 0; i < 3; i++) assert.equal((await takeQuota(quota, 3)).allowed, true);
  for (let i = 0; i < 2; i++) assert.equal((await takeQuota(quota, 3)).allowed, false);
  assert.equal(storage.rows.get("day").count, 3);
  const { reset } = await takeQuota(quota, 3);
  assert.equal(reset % 86_400_000, 0, "the reset is UTC midnight");
  assert.ok(reset > Date.now() && reset - Date.now() <= 86_400_000);
  assert.equal(storage.alarm, reset, "the row is collected when its day ends");
});

test("quota: a new day starts from zero, and the alarm clears only a finished one", async () => {
  const storage = quotaStorage();
  const quota = new Quota({ storage });
  const day = Math.floor(Date.now() / 86_400_000);
  storage.rows.set("day", { day: day - 1, count: 99 });
  assert.equal((await takeQuota(quota, 1)).allowed, true, "yesterday's spend carried over");
  await quota.alarm();
  assert.equal(storage.rows.get("day").count, 1, "the alarm deleted the day in progress");
  storage.rows.set("day", { day: day - 1, count: 1 });
  await quota.alarm();
  assert.equal(storage.rows.size, 0);
});

test("quota: the alarm of an object last counted hourly clears it", async () => {
  const storage = quotaStorage();
  const quota = new Quota({ storage });
  storage.rows.set("hour", { hour: Math.floor(Date.now() / 3_600_000) - 1, count: 7 });
  await quota.alarm();
  assert.equal(storage.rows.size, 0);
});

test("quota: an IPv6 caller is counted by its /64, an IPv4 caller by its address", () => {
  const same = ["2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:0db8:0001:0002:0:0:0:9"];
  for (const ip of same) assert.equal(_test.addressSubject(ip), "2001:db8:1:2::/64", ip);
  assert.equal(_test.addressSubject("2001:db8::1"), "2001:db8:0:0::/64");
  assert.equal(_test.addressSubject("::1"), "0:0:0:0::/64");
  assert.notEqual(_test.addressSubject("2001:db8:1:3::1"), _test.addressSubject("2001:db8:1:2::1"));
  assert.equal(_test.addressSubject("203.0.113.9"), "203.0.113.9");
  // Mapped IPv4 would otherwise put every such caller in one shared /64.
  assert.equal(_test.addressSubject("::ffff:203.0.113.9"), "203.0.113.9");
  assert.equal(_test.addressSubject(""), "");
});

function quotaNS(answer = () => ({ allowed: true, reset: Date.now() + 60_000 })) {
  const asked = [];
  return {
    asked,
    idFromName: (name) => name,
    get: (name) => ({
      async fetch(url) {
        const limit = Number(new URL(url).searchParams.get("limit"));
        asked.push({ name, limit });
        const verdict = await answer(name, limit);
        return verdict instanceof Response ? verdict : Response.json(verdict);
      },
    }),
  };
}

const refuseAll = () => ({ allowed: false, reset: Date.now() + 90_000 });

// A route that answers instantly once admitted, so a test times the quota and
// nothing behind it.
function quotaRequest(headers = {}) {
  return new Request("http://beamline/v1/nope", { headers });
}

test("quota: each tier is counted per org at its own limit, and told how to upgrade", async () => {
  for (const [tier, want] of Object.entries(_test.TIER_QUOTAS)) {
    const QUOTA = quotaNS(refuseAll);
    const env = {
      ...testEnv("http://unused"),
      TOKENS_KV: tokenKV({ [`tok:${CUSTOMER}`]: JSON.stringify({ oid: "org1", tier }) }),
      QUOTA,
    };
    const res = await handle(quotaRequest({ authorization: `Bearer ${CUSTOMER}`, "cf-connecting-ip": "203.0.113.9" }), env, {});
    assert.equal(res.status, 429);
    assert.deepEqual(QUOTA.asked, [{ name: "org:org1", limit: want.limit }], "a customer is counted by org, not address");
    const { error } = await res.json();
    assert.equal(error.code, "quota_exceeded");
    assert.equal(
      error.message,
      tier === "oem" || tier === "internal"
        ? `${want.name}-tier quota exceeded, contact support@isotope13.io`
        : `${want.name}-tier quota exceeded, visit https://console.atomdrift.com/ to upgrade`,
    );
    const retry = Number(res.headers.get("retry-after"));
    assert.ok(retry >= 89 && retry <= 90, `retry-after ${retry}`);
  }
  assert.deepEqual(
    Object.fromEntries(Object.entries(_test.TIER_QUOTAS).map(([k, v]) => [k, v.limit])),
    {
      free: 4_096,
      supporter: 8_192,
      superfan: 8_192,
      business: 20_000,
      poc: 20_000,
      enhanced: 100_000,
      oem: 1_000_000,
      internal: 1_000_000,
    },
  );
});

test("quota: anonymous callers are counted by address and told to get a token", async () => {
  const QUOTA = quotaNS(refuseAll);
  const env = { ...testEnv("http://unused"), QUOTA };
  const res = await handle(quotaRequest({ "cf-connecting-ip": "2001:db8:1:2::7" }), env, {});
  assert.equal(res.status, 429);
  assert.deepEqual(QUOTA.asked, [{ name: "ip:2001:db8:1:2::/64", limit: _test.ANONYMOUS_QUOTA }]);
  assert.equal(_test.ANONYMOUS_QUOTA, 2_048);
  assert.equal(
    (await res.json()).error.message,
    "anonymous quota exceeded, visit https://console.atomdrift.com/ for a token",
  );
});

test("quota: a token that is nobody's is counted as the address it came from", async () => {
  const QUOTA = quotaNS(refuseAll);
  const env = { ...testEnv("http://unused"), TOKENS_KV: tokenKV(), QUOTA };
  const res = await handle(
    quotaRequest({ authorization: "Bearer i13_cobalt60_00000000000000000000000000", "cf-connecting-ip": "203.0.113.9" }),
    env,
    {},
  );
  assert.equal(res.status, 429);
  assert.deepEqual(QUOTA.asked, [{ name: "ip:203.0.113.9", limit: _test.ANONYMOUS_QUOTA }]);
});

test("quota: an unknown tier is held to the community quota, not refused", async () => {
  const QUOTA = quotaNS();
  const env = {
    ...testEnv("http://unused"),
    TOKENS_KV: tokenKV({ [`tok:${CUSTOMER}`]: JSON.stringify({ oid: "org1", tier: "enterprise" }) }),
    QUOTA,
  };
  const res = await handle(quotaRequest({ authorization: `Bearer ${CUSTOMER}` }), env, {});
  assert.equal(res.status, 404);
  assert.deepEqual(QUOTA.asked, [{ name: "org:org1", limit: _test.TIER_QUOTAS.free.limit }]);
});

test("quota: our own tokens, health checks and the docs are never counted", async () => {
  const QUOTA = quotaNS(refuseAll);
  const env = { ...testEnv("http://unused"), BEAMLINE_TOKEN: "ops-secret", QUOTA };
  const ip = { "cf-connecting-ip": "203.0.113.9" };
  assert.equal((await handle(quotaRequest({ ...ip, authorization: "Bearer ops-secret" }), env, {})).status, 404);
  assert.equal((await handle(new Request("http://beamline/healthz", { headers: ip }), env, {})).status, 200);
  assert.equal((await handle(new Request("http://beamline/", { headers: ip }), env, {})).status, 200);
  assert.equal((await handle(new Request("http://beamline/docs.html", { headers: ip }), env, {})).status, 200);
  // A gated deployment refuses an anonymous caller as unauthorized, not as over quota.
  assert.equal((await handle(quotaRequest(ip), env, {})).status, 401);
  assert.deepEqual(QUOTA.asked, []);
});

test("quota: a limiter that fails or stalls serves the request", { timeout: 5000 }, async () => {
  const failures = [
    () => { throw new Error("Durable Object is overloaded"); },
    () => new Response("internal error", { status: 500 }),
    () => ({ unexpected: true }),
    () => new Promise(() => {}),
  ];
  for (const answer of failures) {
    const env = { ...testEnv("http://unused"), QUOTA: quotaNS(answer) };
    const started = Date.now();
    const res = await handle(quotaRequest({ "cf-connecting-ip": "203.0.113.9" }), env, {});
    assert.equal(res.status, 404, String(answer));
    assert.ok(Date.now() - started < 2_000, "a stalled limiter held the request");
  }
});

test("quota: a caller is served first and counted after, and a refusal is remembered", async () => {
  const QUOTA = quotaNS(refuseAll);
  const env = { ...testEnv("http://unused"), QUOTA };
  const ip = { "cf-connecting-ip": "203.0.113.9" };
  const first = waitCtx();
  assert.equal((await handle(quotaRequest(ip), env, first.ctx)).status, 404, "the request waited on the count");
  await first.flush();
  assert.equal(QUOTA.asked.length, 1);

  const second = waitCtx();
  const res = await handle(quotaRequest(ip), env, second.ctx);
  assert.equal(res.status, 429);
  const retry = Number(res.headers.get("retry-after"));
  assert.ok(retry >= 89 && retry <= 90, `retry-after ${retry}`);
  await second.flush();
  assert.equal(QUOTA.asked.length, 1, "a remembered refusal asked the object again");

  // Another address is its own subject.
  assert.equal((await handle(quotaRequest({ "cf-connecting-ip": "203.0.113.10" }), env, waitCtx().ctx)).status, 404);
});

test("quota: a remembered refusal ends at its reset", async () => {
  let reset = Date.now() + 30;
  const QUOTA = quotaNS(() => ({ allowed: false, reset }));
  const env = { ...testEnv("http://unused"), QUOTA };
  const ip = { "cf-connecting-ip": "203.0.113.9" };
  const first = waitCtx();
  await handle(quotaRequest(ip), env, first.ctx);
  await first.flush();
  assert.equal((await handle(quotaRequest(ip), env, waitCtx().ctx)).status, 429);
  await new Promise((resolve) => setTimeout(resolve, 40));
  reset = Date.now() + 60_000;
  const after = waitCtx();
  assert.equal((await handle(quotaRequest(ip), env, after.ctx)).status, 404, "refused past its reset");
  await after.flush();
  assert.equal(QUOTA.asked.length, 2);
});

test("quota: a customer's refusal is remembered per token, not per address", async () => {
  const other = "i13_cobalt60_abcdefghijklmnopqrstuvwxyz";
  const QUOTA = quotaNS((name) => (name === "org:org1" ? refuseAll() : { allowed: true, reset: Date.now() + 60_000 }));
  const env = {
    ...testEnv("http://unused"),
    TOKENS_KV: tokenKV({
      [`tok:${CUSTOMER}`]: JSON.stringify({ oid: "org1", tier: "free" }),
      [`tok:${other}`]: JSON.stringify({ oid: "org2", tier: "free" }),
    }),
    QUOTA,
  };
  const ip = "203.0.113.9";
  const as = (token) => quotaRequest({ authorization: `Bearer ${token}`, "cf-connecting-ip": ip });
  const first = waitCtx();
  assert.equal((await handle(as(CUSTOMER), env, first.ctx)).status, 404);
  await first.flush();
  assert.equal((await handle(as(CUSTOMER), env, waitCtx().ctx)).status, 429);
  assert.equal((await handle(as(other), env, waitCtx().ctx)).status, 404, "another org at the same address was refused");
  assert.equal((await handle(quotaRequest({ "cf-connecting-ip": ip }), env, waitCtx().ctx)).status, 404);
});

test("quota: the object counts in memory and does not hold its answer for durability", async () => {
  const storage = quotaStorage();
  const reads = { n: 0 };
  const get = storage.get.bind(storage);
  storage.get = async (key) => {
    reads.n++;
    return get(key);
  };
  const opts = [];
  const put = storage.put.bind(storage);
  storage.put = async (key, value, o) => {
    opts.push(o);
    return put(key, value);
  };
  const quota = new Quota({ storage });
  for (let i = 0; i < 5; i++) assert.equal((await takeQuota(quota, 10)).allowed, true);
  assert.equal(reads.n, 1, "storage was read on every request");
  assert.equal(storage.rows.get("day").count, 5, "storage fell behind memory");
  assert.ok(opts.every((o) => o?.allowUnconfirmed === true), "a write held the answer");
  // A new instance starts from what storage holds.
  const again = new Quota({ storage });
  await takeQuota(again, 10);
  assert.equal(storage.rows.get("day").count, 6);
});

test("a lookup does not wait for its token to be read, and is still filed under the org", async () => {
  const purl = "pkg:npm/unwaited@1.0.0";
  const points = [];
  let release = () => {};
  const read = new Promise((resolve) => {
    release = resolve;
  });
  const kv = {
    async get(key) {
      await read;
      return key === `tok:${CUSTOMER}` ? JSON.stringify({ oid: "org1", tier: "free" }) : null;
    },
  };
  const scan = await mockBackend({
    v1: () => ({ decision: "allow", purl, sha256: HELLO_SHA, fires_at: -1, findings: [], engine_version: "test", analyzed_at: "2026-08-01T00:00:00Z" }),
  });
  const env = {
    ...testEnv(DEAD, { SCAN_URL: scan.url }),
    TOKENS_KV: kv,
    QUOTA: quotaNS(),
    BEAMLINE_AE: { writeDataPoint: (p) => points.push(p) },
  };
  const ctx = waitCtx();
  try {
    const res = await handle(
      new Request(`http://beamline/v1/lookup?purl=${encodeURIComponent(purl)}`, {
        headers: { authorization: `Bearer ${CUSTOMER}`, "cf-connecting-ip": "203.0.113.9" },
      }),
      env,
      ctx.ctx,
    );
    assert.equal(res.status, 200, "the lookup waited on the token read");
    assert.equal((await res.json()).status, "analyzed");
    assert.equal(points.length, 0, "filed before anyone knew whose request it was");
    release();
    await ctx.flush();
    assert.equal(points.length, 1);
    assert.deepEqual(points[0].indexes, ["org1"], "the lookup was not filed under its org");
    assert.deepEqual(env.QUOTA.asked, [{ name: "org:org1", limit: _test.TIER_QUOTAS.free.limit }]);
  } finally {
    release();
    await scan.close();
  }
});

test("a legacy token is a customer until its cutoff, and nobody after it", async (t) => {
  const legacy = "x-example-2026-01";
  const kv = tokenKV({ [`tok:${legacy}`]: JSON.stringify({ oid: "legacyorg", tier: "free" }) });
  const QUOTA = quotaNS();
  const env = { ...testEnv("http://unused"), TOKENS_KV: kv, QUOTA };
  const request = () => quotaRequest({ authorization: `Bearer ${legacy}`, "cf-connecting-ip": "203.0.113.9" });

  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 11, 15, 23, 59) });
  await handle(request(), env, {});
  assert.deepEqual(QUOTA.asked.at(-1), { name: "org:legacyorg", limit: _test.TIER_QUOTAS.free.limit });

  // Whatever the namespace still holds: an expiration left off the row must
  // not keep the token alive.
  t.mock.timers.setTime(Date.UTC(2026, 11, 16));
  const reads = kv.reads;
  await handle(request(), env, {});
  assert.equal(kv.reads, reads, "a legacy token was looked up past its cutoff");
  assert.deepEqual(QUOTA.asked.at(-1), { name: "ip:203.0.113.9", limit: _test.ANONYMOUS_QUOTA });
});

test("only the legacy shape is looked up, not anything that starts like it", async (t) => {
  // Before the legacy cutoff, when a token of that shape is still looked up.
  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2026, 10, 30) });
  const kv = tokenKV();
  const env = { ...testEnv("http://unused"), TOKENS_KV: kv };
  const bogus = ["x-example", "x-Example-2026-01", "x--2026-01", "x-example-2026-01-", "y-example-2026-01", `x-${"ab-".repeat(21)}c`];
  for (const token of bogus) await handle(quotaRequest({ authorization: `Bearer ${token}` }), env, {});
  assert.equal(kv.reads, 0);
  // Both shapes that were actually handed out.
  for (const token of ["x-example-2026-01", "x-example-poc-api-2026-01-02-xyz"]) {
    await handle(quotaRequest({ authorization: `Bearer ${token}` }), env, {});
  }
  assert.equal(kv.reads, 2);
});

test("v1 analyze: upload accepts provenance ?url= (http/scp/tcp) without caching under it", async () => {
  const sha = "a1b2c3d4".repeat(8);
  const decision = JSON.stringify({
    decision: "block", sha256: sha, severity: "hostile",
    fires_at: 3, reason: null, findings: [], engine_version: "2.8.0", analyzed_at: "2026-08-01T00:00:00Z",
  });
  for (const srcUrl of ["http://113.94.58.151:7431/i", "scp://182.44.4.202/tmp/dropper", "tcp://185.221.64.112:4545"]) {
    let forwardedUrl = null;
    let forwardedFollow = null;
    const scan = await mockBackend({
      onAnalyzeQuery: (u) => {
        forwardedUrl = u.searchParams.get("url");
        forwardedFollow = u.searchParams.get("follow");
      },
      analyzeStream: [decision],
    });
    const cache = _test.memoryCache();
    const env = testEnv(DEAD, { SCAN_URL: scan.url, cache });
    const ctx = waitCtx();
    try {
      const res = await handle(
        new Request(`http://beamline/v1/analyze?url=${encodeURIComponent(srcUrl)}`, {
          method: "POST",
          body: "uploaded honeypot bytes",
          headers: { "content-type": "application/octet-stream", "x-filename": "dropper" },
        }),
        env,
        ctx.ctx,
      );
      assert.equal(res.status, 200, `upload with ${srcUrl} should succeed`);
      await res.text();
      await ctx.flush();
      assert.equal(forwardedUrl, srcUrl, "beamline must forward provenance ?url= to scan");
      assert.equal(forwardedFollow, "all", "upload with ?url= keeps bytes follow default");
      const cached = await cache.match(new Request(`http://beamline/v1/lookup?url=${encodeURIComponent(srcUrl)}&follow=all`));
      assert.equal(cached, null, "uploaded bytes must never warm the ?url= cache key");
    } finally {
      await scan.close();
    }
  }

  // Without a body, non-http(s) URLs are still rejected.
  const noBody = await handle(
    new Request(`http://beamline/v1/analyze?url=${encodeURIComponent("scp://182.44.4.202/tmp/dropper")}`, { method: "POST" }),
    testEnv(DEAD, { SCAN_URL: "http://unused" }),
    noopCtx(),
  );
  assert.equal(noBody.status, 400);
  assert.equal((await noBody.json()).error.code, "invalid_url");

  // Credentials in a provenance URL are rejected even with a body.
  const withCreds = await handle(
    new Request(`http://beamline/v1/analyze?url=${encodeURIComponent("scp://root:pw@182.44.4.202/tmp/dropper")}`, {
      method: "POST",
      body: "uploaded bytes",
    }),
    testEnv(DEAD, { SCAN_URL: "http://unused" }),
    noopCtx(),
  );
  assert.equal(withCreds.status, 400);
  assert.equal((await withCreds.json()).error.code, "invalid_url");
});

// A release of two files, as a worker answers a package: the worst file at
// the top, every file in `files`, each in scan's wire shape.
const RELEASE_PURL = "pkg:pypi/twofile@1.0.0";
const RELEASE_WHEEL = "b".repeat(64);
const RELEASE_SDIST = "c".repeat(64);
function twoFileRelease() {
  const file = (file_name, sha256, decision, fires_at) => ({
    file_name, decision, purl: `${RELEASE_PURL}?file_name=${file_name}`, sha256, fires_at, cutoff: 50,
    findings: [], engine_version: "3.0.0", analyzed_at: "2026-12-01T00:00:00Z",
  });
  return {
    decision: "block", purl: RELEASE_PURL, sha256: RELEASE_WHEEL, fires_at: 3, cutoff: 50, findings: [],
    engine_version: "3.0.0", analyzed_at: "2026-12-01T00:00:00Z",
    files: [
      file("twofile-1.0.0-py3-none-any.whl", RELEASE_WHEEL, "block", 3),
      file("twofile-1.0.0.tar.gz", RELEASE_SDIST, "allow", -1),
    ],
  };
}

test("release files: each is read under the caller's budget, as the top level is", () => {
  const row = _test.normalizeV1Row(twoFileRelease(), { level: 5 });
  assert.equal(row.status, "analyzed");
  assert.equal(row.severity, "hostile");
  assert.deepEqual(row.files.map((f) => [f.status, f.severity, f.decision]), [
    ["analyzed", "hostile", undefined],
    ["analyzed", "benign", undefined],
  ]);
});

test("release files: one nobody has analyzed keeps the answer short-lived; an outage in one is not cached", () => {
  // Read as it is stored: normalized, so `status` rather than scan's `decision`.
  const stored = (release) => JSON.stringify(_test.normalizeV1Row(release));
  const release = twoFileRelease();
  assert.ok(_test.v1MaxAge({}, stored(release)) > 60, "every file settled is a verdict");
  release.files[1] = { ...release.files[1], decision: "unanalyzed", engine_version: null };
  assert.equal(_test.v1MaxAge({}, stored(release)), 60);
  release.files[1] = { ...release.files[1], decision: "unavailable" };
  assert.equal(_test.v1MaxAge({}, stored(release)), 0);
});

test("release files: flushing a release reaches each file's digest", () => {
  const reached = new Set(
    _test.locatorsIn(JSON.stringify(twoFileRelease())).filter((l) => l.type === "sha256").map((l) => l.value),
  );
  assert.deepEqual([...reached].sort(), [RELEASE_WHEEL, RELEASE_SDIST].sort());
});

test("release files: a package lookup lists them; the worst file's digest, answered from the cache, does not", async () => {
  const worker = await mockBackend({ v1: () => twoFileRelease() });
  const env = testEnv(DEAD, { SCAN_URL: worker.url });
  const lookup = (path) => new Request(`http://beamline${path}`);
  try {
    const first = waitCtx();
    const res = await handle(lookup(`/v1/lookup?purl=${encodeURIComponent(RELEASE_PURL)}`), env, first.ctx);
    const body = await res.json();
    await first.flush();
    assert.equal(body.severity, "hostile");
    assert.deepEqual(body.files.map((f) => [f.sha256, f.severity]), [
      [RELEASE_WHEEL, "hostile"],
      [RELEASE_SDIST, "benign"],
    ]);

    const bySha = await (await handle(lookup(`/v1/lookup?sha256=${RELEASE_WHEEL}`), env, waitCtx().ctx)).json();
    assert.equal(worker.hits.v1, 1, "the digest was answered from the release's alias");
    assert.equal(bySha.sha256, RELEASE_WHEEL);
    assert.equal(bySha.severity, "hostile");
    assert.equal(bySha.files, undefined, "an answer about one artifact lists no files");
  } finally {
    await worker.close();
  }
});

test("release files: an analyzed package's files reach the caller", async () => {
  const worker = await mockBackend({ analyzeStream: [JSON.stringify(twoFileRelease())] });
  const env = testEnv(DEAD, { SCAN_URL: worker.url });
  try {
    const res = await handle(
      new Request(`http://beamline/v1/analyze?purl=${encodeURIComponent(RELEASE_PURL)}`, { method: "POST" }),
      env,
      waitCtx().ctx,
    );
    assert.equal(res.status, 200);
    const last = (await res.text()).trim().split("\n").map(JSON.parse).at(-1);
    assert.equal(last.status, "analyzed");
    assert.deepEqual(last.files.map((f) => f.severity), ["hostile", "benign"]);
  } finally {
    await worker.close();
  }
});

test("release files: a cached release does not answer /v1/analyze while a file with a digest is unanalyzed", () => {
  const stored = (release) => JSON.stringify(_test.normalizeV1Row(release));
  const release = twoFileRelease();
  assert.ok(_test.v1CachedVerdict(stored(release)), "every file judged: the cached answer stands");
  release.files[1] = { ...release.files[1], decision: "unanalyzed", engine_version: null };
  assert.equal(_test.v1CachedVerdict(stored(release)), null, "one file cached is not the release answered");
  release.files[1] = { ...release.files[1], sha256: null };
  assert.ok(_test.v1CachedVerdict(stored(release)), "a file with no digest to look up holds nothing back");
});

test("release files: after a lookup caches one file judged, /v1/analyze still asks the fleet", async () => {
  const partial = () => {
    const release = twoFileRelease();
    release.files[1] = { ...release.files[1], decision: "unanalyzed", engine_version: null, analyzed_at: null };
    return release;
  };
  const worker = await mockBackend({ v1: () => partial(), analyzeStream: [JSON.stringify(twoFileRelease())] });
  const env = testEnv(DEAD, { SCAN_URL: worker.url });
  const purl = encodeURIComponent(RELEASE_PURL);
  try {
    const looked = waitCtx();
    const lookup = await (await handle(new Request(`http://beamline/v1/lookup?purl=${purl}`), env, looked.ctx)).json();
    await looked.flush();
    assert.equal(lookup.files[1].status, "unanalyzed");

    const res = await handle(new Request(`http://beamline/v1/analyze?purl=${purl}`, { method: "POST" }), env, waitCtx().ctx);
    const last = (await res.text()).trim().split("\n").map(JSON.parse).at(-1);
    assert.equal(worker.hits.analyze, 1, "the cached lookup did not stand in for the analysis");
    assert.deepEqual(last.files.map((f) => f.status), ["analyzed", "analyzed"]);
  } finally {
    await worker.close();
  }
});

// ─── Appeals ──────────────────────────────────────────────────────────────
//
// Beamline files an appeal through a worker, which holds the hopper
// credential beamline does not. These stand in for workers.

async function appealWorker(answer) {
  const seen = [];
  const server = createServer(async (req, res) => {
    await readReq(req);
    const url = new URL(req.url || "/", "http://127.0.0.1");
    seen.push({
      method: req.method,
      path: url.pathname,
      sha256: url.searchParams.get("sha256"),
      oid: url.searchParams.get("oid"),
      token: url.searchParams.get("token"),
      ip: url.searchParams.get("ip"),
      authorization: req.headers.authorization || "",
    });
    const { status = 200, body } = answer(url);
    res.writeHead(status, { "content-type": "application/json" });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  });
  return { ...(await listen(server)), seen };
}

const APPEAL_SHA = "a".repeat(64);

function appeal(env, query = `?sha256=${APPEAL_SHA}`, init = { method: "POST" }) {
  return handle(withToken(`/v1/appeal${query}`, init), env, noopCtx());
}

test("appeal: refuses a GET, a missing token and a bad digest without asking a worker", async () => {
  const worker = await appealWorker(() => ({ body: { status: "queued" } }));
  const env = testEnv(DEAD, { SCAN_URL: worker.url });
  try {
    assert.equal((await appeal(env, `?sha256=${APPEAL_SHA}`, { method: "GET" })).status, 405);
    const anon = await handle(new Request(`http://beamline/v1/appeal?sha256=${APPEAL_SHA}`, { method: "POST" }), env, noopCtx());
    assert.equal(anon.status, 401);
    assert.equal((await (await appeal(env, "")).json()).error.code, "missing_sha256");
    assert.equal((await (await appeal(env, "?purl=pkg%3Anpm%2Fx%401")).json()).error.code, "missing_sha256");
    assert.equal((await (await appeal(env, "?sha256=nothex")).json()).error.code, "invalid_sha256");
    assert.equal(worker.seen.length, 0);
  } finally {
    await worker.close();
  }
});

test("appeal: files the digest and the caller's org with a worker, and relays hopper's answer", async () => {
  for (const status of ["queued", "upheld", "cleared", "unanalyzed"]) {
    const worker = await appealWorker(() => ({ body: { status, sha256: APPEAL_SHA } }));
    const env = { ...testEnv(DEAD, { SCAN_URL: worker.url }), SCAN_TOKEN: "scan-secret" };
    try {
      const res = await appeal(env, `?sha256=${APPEAL_SHA.toUpperCase()}`);
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("cache-control"), "no-store");
      // What the analytics point files the outcome under.
      assert.equal(res.headers.get("x-beamline-source"), `appeal:${status}`);
      assert.deepEqual(await res.json(), { status, sha256: APPEAL_SHA });
      // The org, and the token by the fingerprint analytics knows it by.
      const tid = createHash("sha256").update(KNOWN_TOKEN).digest("hex").slice(0, 16);
      assert.deepEqual(worker.seen, [
        { method: "POST", path: "/v1/appeal", sha256: APPEAL_SHA, oid: "testorg", token: tid, ip: null, authorization: "Bearer scan-secret" },
      ]);
    } finally {
      await worker.close();
    }
  }
});

test("appeal: our own token appeals as one org, and never forwards the caller's token", async () => {
  const worker = await appealWorker(() => ({ body: { status: "queued" } }));
  const env = testEnv(DEAD, { SCAN_URL: worker.url, BEAMLINE_TOKEN: "ops-secret" });
  try {
    const res = await handle(new Request(`http://beamline/v1/appeal?sha256=${APPEAL_SHA}`, { method: "POST", headers: { authorization: "Bearer ops-secret" } }), env, noopCtx());
    assert.equal((await res.json()).status, "queued");
    assert.equal(worker.seen[0].oid, "atomdrift");
    assert.equal(worker.seen[0].token, null);
    assert.equal(worker.seen[0].ip, null);
    assert.doesNotMatch(worker.seen[0].authorization, /ops-secret/);
  } finally {
    await worker.close();
  }
});

test("appeal: our own site names the visitor's address, which a customer may not", async () => {
  const worker = await appealWorker(() => ({ body: { status: "queued" } }));
  const env = testEnv(DEAD, { SCAN_URL: worker.url, BEAMLINE_TOKEN: "ops-secret" });
  const own = (ip) =>
    handle(
      new Request(`http://beamline/v1/appeal?sha256=${APPEAL_SHA}&ip=${encodeURIComponent(ip)}`, { method: "POST", headers: { authorization: "Bearer ops-secret" } }),
      env,
      noopCtx(),
    );
  try {
    assert.equal((await (await own("2001:db8::7")).json()).status, "queued");
    assert.deepEqual([worker.seen[0].oid, worker.seen[0].ip, worker.seen[0].token], ["atomdrift", "2001:db8::7", null]);
    for (const bad of ["", "203.0.113.9&oid=evil", "<script>", "1".repeat(46)]) {
      assert.equal((await (await own(bad)).json()).error.code, "invalid_ip", bad);
    }
    const customer = await appeal({ ...env, BEAMLINE_TOKEN: "" }, `?sha256=${APPEAL_SHA}&ip=203.0.113.9`);
    assert.equal(customer.status, 400);
    assert.equal((await customer.json()).error.code, "invalid_ip");
    assert.equal(worker.seen.length, 1);
  } finally {
    await worker.close();
  }
});

test("appeal: an internal team's token is ours, so it may name the visitor and appeals as atomdrift", async () => {
  const worker = await appealWorker(() => ({ body: { status: "queued" } }));
  const internal = "i13_argon39_k4n8q2w6x0z3m7b5v9c1j8h6tf";
  const env = {
    ...testEnv(DEAD, { SCAN_URL: worker.url }),
    TOKENS_KV: tokenKV({
      [`tok:${internal}`]: JSON.stringify({ oid: "ours", tier: "internal" }),
      [`tok:${CUSTOMER}`]: JSON.stringify({ oid: "theirs", tier: "business" }),
    }),
  };
  const post = (token, query) =>
    handle(new Request(`http://beamline/v1/appeal?sha256=${APPEAL_SHA}${query}`, { method: "POST", headers: { authorization: `Bearer ${token}` } }), env, noopCtx());
  try {
    assert.equal((await (await post(internal, "&ip=2001%3Adb8%3A%3A7")).json()).status, "queued");
    assert.deepEqual([worker.seen[0].oid, worker.seen[0].ip, worker.seen[0].token], ["atomdrift", "2001:db8::7", null]);
    const customer = await post(CUSTOMER, "&ip=203.0.113.9");
    assert.equal(customer.status, 400);
    assert.equal((await customer.json()).error.code, "invalid_ip");
    assert.equal(worker.seen.length, 1);
  } finally {
    await worker.close();
  }
});

test("appeal: passes over a worker without the route or with a nonsense answer", async () => {
  const old = await appealWorker(() => ({ status: 404, body: { error: { code: "not_found" } } }));
  const odd = await appealWorker(() => ({ body: { status: "flushed" } }));
  const good = await appealWorker(() => ({ body: { status: "queued" } }));
  const env = testEnv(DEAD, { SCAN_URL: `${old.url},${odd.url},${good.url}` });
  try {
    assert.equal((await (await appeal(env)).json()).status, "queued");
    assert.deepEqual([old.seen.length, odd.seen.length, good.seen.length], [1, 1, 1]);
  } finally {
    await Promise.all([old.close(), odd.close(), good.close()]);
  }
});

test("appeal: a worker's outage is relayed at once, since every worker files to one hopper", async () => {
  const first = await appealWorker(() => ({ body: { status: "unavailable", cause: "unreachable" } }));
  const second = await appealWorker(() => ({ body: { status: "queued" } }));
  const env = testEnv(DEAD, { SCAN_URL: `${first.url},${second.url}` });
  try {
    assert.deepEqual(await (await appeal(env)).json(), { status: "unavailable", sha256: APPEAL_SHA, cause: "unreachable" });
    assert.equal(second.seen.length, 0);
  } finally {
    await Promise.all([first.close(), second.close()]);
  }
});

test("appeal: a worker's refusal is the caller's answer, and no worker at all is unavailable", async () => {
  const refusing = await appealWorker(() => ({ status: 400, body: { error: { code: "invalid_oid", message: "Invalid oid." } } }));
  try {
    const res = await appeal(testEnv(DEAD, { SCAN_URL: refusing.url }));
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error.code, "invalid_oid");
  } finally {
    await refusing.close();
  }
  const deadRes = await appeal(testEnv(DEAD));
  assert.equal(deadRes.headers.get("x-beamline-source"), "appeal:unavailable");
  const dead = await deadRes.json();
  assert.deepEqual(dead, { status: "unavailable", sha256: APPEAL_SHA, cause: "unreachable" });
  const none = await (await appeal(testEnv(DEAD, { SCAN_URL: "" }))).json();
  assert.equal(none.cause, "no_workers");
});

test("appeal: the rate limit refuses past it, keyed by org, and admits when it cannot count", async () => {
  const worker = await appealWorker(() => ({ body: { status: "queued" } }));
  const keys = [];
  const limited = { limit: async ({ key }) => (keys.push(key), { success: false }) };
  const broken = { limit: async () => { throw new Error("binding down"); } };
  try {
    const res = await appeal({ ...testEnv(DEAD, { SCAN_URL: worker.url }), APPEAL_LIMIT: limited });
    assert.equal(res.status, 429);
    assert.equal(res.headers.get("retry-after"), "10");
    assert.equal((await res.json()).error.code, "rate_limited");
    assert.deepEqual(keys, ["testorg"]);
    assert.equal(worker.seen.length, 0);

    const admitted = await appeal({ ...testEnv(DEAD, { SCAN_URL: worker.url }), APPEAL_LIMIT: broken });
    assert.equal((await admitted.json()).status, "queued");
  } finally {
    await worker.close();
  }
});
