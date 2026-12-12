import assert from "node:assert/strict";
import { test } from "node:test";
import { _test } from "./stress.js";
import { cleartextRemote } from "./tok.js";

// Clients read a bearer token from ~/.tok unasked, so where it may be sent is
// decided before it is: https anywhere, plain http only to loopback.
test("a bearer token never crosses a network in the clear", () => {
  for (const url of ["http://api.example.com", "http://10.0.0.5:8080", "http://127.example.com"]) {
    assert.equal(cleartextRemote(url), true, url);
  }
  for (const url of ["https://api.atomdrift.org", "http://127.0.0.1:8080", "http://localhost:8080", "http://[::1]:8080", "", "not a url"]) {
    assert.equal(cleartextRemote(url), false, url);
  }
});

test("npm PURL encodes a scoped name the way scan expects", () => {
  assert.equal(_test.npmPurl("left-pad", "1.3.0"), "pkg:npm/left-pad@1.3.0");
  assert.equal(_test.npmPurl("@babel/core", "7.24.0"), "pkg:npm/%40babel/core@7.24.0");
});

test("pypi cargo golang PURLs", () => {
  assert.equal(_test.pypiPurl("requests", "2.32.0"), "pkg:pypi/requests@2.32.0");
  assert.equal(_test.cargoPurl("serde", "1.0.203"), "pkg:cargo/serde@1.0.203");
  assert.equal(_test.golangPurl("github.com/BurntSushi/toml", "v1.4.0"), "pkg:golang/github.com/BurntSushi/toml@v1.4.0");
});

test("npm _changes skips design docs and duplicates", () => {
  assert.deepEqual(
    _test.parseNpmChanges({
      results: [{ id: "_design/app" }, { id: "left-pad" }, { id: "left-pad" }, { id: "@scope/pkg" }, { id: "" }],
    }),
    ["left-pad", "@scope/pkg"],
  );
});

test("pypi updates RSS title is name then version", () => {
  const xml = `<?xml version="1.0"?>
    <rss><channel>
      <item><title>requests 2.32.3</title></item>
      <item><title><![CDATA[numpy 2.1.0]]></title></item>
      <item><title>not-a-package</title></item>
    </channel></rss>`;
  assert.deepEqual(_test.parsePypiRss(xml), [
    { name: "requests", version: "2.32.3" },
    { name: "numpy", version: "2.1.0" },
  ]);
});

test("go index is NDJSON Path/Version", () => {
  const text = [
    '{"Path":"github.com/foo/bar","Version":"v1.0.0"}',
    "not json",
    '{"Path":"golang.org/x/sync","Version":"v0.8.0"}',
    "",
  ].join("\n");
  assert.deepEqual(_test.parseGoIndex(text), [
    { name: "github.com/foo/bar", version: "v1.0.0" },
    { name: "golang.org/x/sync", version: "v0.8.0" },
  ]);
});

test("go index skips module paths a PURL cannot express", () => {
  const text = [
    '{"Path":"github.com/foo/bar","Version":"v1.0.0"}',
    // No namespace segment: pkg:golang/ requires one, so scan rejects these
    // with 400 invalid_purl. Asking about them measures our own bad input.
    '{"Path":"monks.co","Version":"v0.0.0-20260901164343-bb69f3e524b7"}',
    '{"Path":"allwright.dev","Version":"v0.1.0"}',
  ].join("\n");
  assert.deepEqual(_test.parseGoIndex(text), [
    { name: "github.com/foo/bar", version: "v1.0.0" },
  ]);
});

test("crates index commit subjects match forager", () => {
  const cases = [
    ["Update crate `serde`", "serde", true],
    ["Create crate `oceanfic`", "oceanfic", true],
    ["Delete crate `freak`", "freak", false],
    ["Update crate `some-crate_1.0`", "some-crate_1.0", true],
    ["Reformatting", "", false],
    ["Update crate ``", "", false],
    ["Updating crate `legacy`", "legacy", false],
  ];
  for (const [subject, name, changed] of cases) {
    assert.deepEqual(_test.parseCratesIndexCommit(subject), { name, changed }, subject);
  }
});

test("crates sparse path layout", () => {
  assert.equal(_test.cratesSparsePath("a"), "1/a");
  assert.equal(_test.cratesSparsePath("ab"), "2/ab");
  assert.equal(_test.cratesSparsePath("abc"), "3/a/abc");
  assert.equal(_test.cratesSparsePath("serde"), "se/rd/serde");
  assert.equal(_test.cratesSparsePath("Tokio"), "to/ki/tokio");
});

test("percentile is nearest-rank", () => {
  assert.equal(_test.percentile([], 50), null);
  assert.equal(_test.percentile([10], 95), 10);
  assert.equal(_test.percentile([1, 2, 3, 4], 50), 2);
});

test("route metrics count expected misses as successful requests", () => {
  const metrics = _test.routeMetrics([
    { eco: "npm", kind: "ok", ms: 10 },
    { eco: "npm", kind: "miss", ms: 20 },
    { eco: "pypi", kind: "note", ms: 30 },
    { eco: "pypi", kind: "bug", ms: 40 },
  ]);
  assert.equal(metrics.success, 2);
  assert.equal(metrics.successRate, 0.5);
  assert.equal(metrics.p90, 40);
  assert.deepEqual(metrics.byEco.npm, { n: 2, success: 2, successRate: 1, p90: 20 });
  assert.deepEqual(metrics.byEco.pypi, { n: 2, success: 0, successRate: 0, p90: 40 });
});

test("classify treats a missing envelope as a bug, saturation as a note", () => {
  assert.equal(_test.classify({ status: 200 }), "ok");
  assert.equal(_test.classify({ status: 200, issues: ["sha"] }), "bug");
  assert.equal(_test.classify({ status: 400 }), "bug");
  assert.equal(_test.classify({ status: 500 }), "bug");
  assert.equal(_test.classify({ status: 503 }), "note");
  assert.equal(_test.classify({ status: 504 }), "note");
  assert.equal(_test.classify({ status: 429 }), "note");
  assert.equal(_test.classify({ status: 202 }), "note");
  assert.equal(_test.classify({ status: 415 }), "note");
  assert.equal(_test.classify({ status: 0 }), "bug");
});

test("stream failures retain backend provenance", () => {
  const failure = {
    status: 200,
    source: "scan:analysis",
    worker: "scan-rdu.isotope13.ai",
    issues: ["stream ended with no decision"],
  };
  assert.equal(_test.classify(failure), "bug");
  assert.equal(failure.source, "scan:analysis");
  assert.equal(failure.worker, "scan-rdu.isotope13.ai");
});

test("mixJobs round-robins ecosystems up to the cap", () => {
  const got = _test.mixJobs(
    [[{ purl: "a" }, { purl: "a2" }], [{ purl: "b" }], [{ purl: "c" }]],
    4,
  );
  assert.deepEqual(
    got.map((j) => j.purl),
    ["a", "b", "c", "a2"],
  );
});

test("the popular list is five pinned PURLs per ecosystem", () => {
  const byEco = new Map();
  for (const [eco, purl] of _test.POPULAR) {
    assert.ok(purl.startsWith(`pkg:${eco === "cargo" ? "cargo" : eco}/`), purl);
    // Pinned, not floating: an unversioned PURL would make two runs
    // incomparable, which is the whole point of this list.
    assert.ok(purl.includes("@"), `${purl} has no version`);
    byEco.set(eco, (byEco.get(eco) || 0) + 1);
  }
  assert.deepEqual([...byEco.keys()].sort(), ["cargo", "golang", "npm", "pypi"]);
  for (const [eco, count] of byEco) assert.equal(count, 5, eco);
  assert.equal(new Set(_test.POPULAR.map(([, p]) => p)).size, _test.POPULAR.length, "no duplicates");
});

test("popular jobs interleave ecosystems", () => {
  const mixed = _test.mixJobs(_test.popularJobs(), Infinity);
  assert.equal(mixed.length, _test.POPULAR.length);
  // Round-robin, so a run spreads load across registries rather than doing all
  // of npm and then all of pypi.
  assert.deepEqual(mixed.slice(0, 4).map((j) => j.eco), ["npm", "pypi", "cargo", "golang"]);
});

test("popular jobs can be repeated to a request count", () => {
  const base = [{ eco: "npm", purl: "a" }, { eco: "pypi", purl: "b" }];
  assert.deepEqual(_test.repeatJobs(base, 2), [...base, ...base]);
});

// The v1 contract as a client has to read it. The shape never moving is the
// whole promise — a caller writes one code path against nine keys — so a field
// that vanishes is a defect the harness must report rather than tolerate.
test("v1 check: a well-formed decision passes", () => {
  const ok = {
    status: "analyzed",
    purl: "pkg:npm/evil@1.0.0",
    sha256: "a".repeat(64),
    severity: "hostile",
    fires_at: 3,
    likelihood: 0.99,
    cutoff: 3000,
    reason: "Reverse shell in postinstall.",
    findings: [{ id: "objectives/c2/backdoor", crit: 5 }],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
    ingested_at: "2026-07-29T18:20:00Z",
  };
  assert.deepEqual(_test.checkV1(200, ok, "pkg:npm/evil@1.0.0"), []);
  const fixed = { ...ok };
  delete fixed.likelihood;
  assert.deepEqual(_test.checkV1(200, fixed, "pkg:npm/evil@1.0.0"), []);
});

test("v1 check: model policy fields are type- and range-checked", () => {
  const base = {
    status: "analyzed",
    purl: "pkg:npm/fine@1.0.0",
    severity: "benign",
    fires_at: -1,
    findings: [],
  };
  assert.deepEqual(_test.checkV1(200, { ...base, likelihood: 0 }, "pkg:npm/fine@1.0.0"), []);
  assert.deepEqual(_test.checkV1(200, { ...base, likelihood: 1.5 }, "pkg:npm/fine@1.0.0"), ["v1 likelihood 1.5"]);
  assert.deepEqual(_test.checkV1(200, { ...base, cutoff: -1 }, "pkg:npm/fine@1.0.0"), ["v1 cutoff -1"]);
  // A grade travels as a level a client rescores, never as a flag.
  assert.deepEqual(_test.checkV1(200, { ...base, severity_is_fixed: true }, "pkg:npm/fine@1.0.0"), [
    "v1 unexpected severity_is_fixed",
  ]);
  assert.deepEqual(_test.checkV1(200, { ...base, uncorroborated_sighting: true }, "pkg:npm/fine@1.0.0"), [
    "v1 unexpected uncorroborated_sighting",
  ]);
  const sighting = {
    ...base,
    severity: "suspicious",
    findings: [{ id: "intel/feed/malicious", crit: 4, desc: "Cited as malicious by one threat intelligence feed." }],
  };
  assert.deepEqual(_test.checkV1(200, sighting, "pkg:npm/fine@1.0.0"), []);
});

test("v1 check: a package answer may list its release's files", () => {
  const base = {
    status: "analyzed",
    purl: "pkg:pypi/fine@1.0.0",
    severity: "benign",
    fires_at: -1,
    findings: [],
  };
  const file = { ...base, file_name: "fine-1.0.0-py3-none-any.whl" };
  assert.deepEqual(_test.checkV1(200, { ...base, files: [file] }, "pkg:pypi/fine@1.0.0"), []);
  assert.deepEqual(_test.checkV1(200, { ...base, files: {} }, "pkg:pypi/fine@1.0.0"), ["v1 files is not a list"]);
});

// The shape measured live: a golang bundle at cutoff 6000 rescores L26437 as
// suspicious, and scan's LLM gate never ran on it, so no reason came back.
test("v1 check: a suspicious assessment may arrive without a reason", () => {
  const unread = {
    status: "analyzed",
    purl: "pkg:golang/github.com/x/y@v0.0.1",
    sha256: null,
    severity: "suspicious",
    fires_at: 26437,
    cutoff: 6000,
    findings: [],
    engine_version: "3.0.0-rc.4",
    analyzed_at: "2026-12-10T17:36:09Z",
  };
  assert.deepEqual(_test.checkV1(200, unread, "pkg:golang/github.com/x/y@v0.0.1"), []);
});

test("v1 check: the canonical spelling of the asked PURL is the same package", () => {
  const body = {
    status: "analyzed",
    purl: "pkg:golang/github.com/kubestellar/hive@v6.134.0%2Bincompatible",
    sha256: null,
    severity: "benign",
    fires_at: -1,
    findings: [],
    engine_version: "3.0.0-rc.4",
    analyzed_at: "2026-12-10T17:36:09Z",
  };
  assert.deepEqual(_test.checkV1(200, body, "pkg:golang/github.com/kubestellar/hive@v6.134.0+incompatible"), []);
  assert.deepEqual(_test.checkV1(200, { ...body, purl: "pkg:npm/%40s/n@1" }, "PKG:NPM/@s/n@1"), []);
  // A rewrite of the name is still a different answer.
  const folded = { ...body, purl: "pkg:pypi/zope-interface@6.1" };
  assert.match(_test.checkV1(200, folded, "pkg:pypi/zope.interface@6.1")[0], /answered about/);
});

test("v1 check: a clean assessment may omit its nullable reason", () => {
  const clean = {
    status: "analyzed",
    purl: "pkg:npm/fine@1.0.0",
    sha256: null,
    severity: "benign",
    fires_at: -1,
    findings: [],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  assert.deepEqual(_test.checkV1(200, clean, "pkg:npm/fine@1.0.0"), []);
});

// An outage must carry nothing about the artifact. A caller that can read a
// severity or a level out of one would eventually branch on it, and would then
// be treating our own failure as evidence about somebody's package.
test("v1 check: an outage may not carry evidence", () => {
  const leaky = {
    status: "unavailable",
    purl: "pkg:npm/x@1.0.0",
    sha256: null,
    severity: "benign",
    fires_at: -1,
    likelihood: 0,
    reason: null,
    findings: [{ id: "x", crit: 4 }],
    engine_version: null,
    analyzed_at: null,
  };
  const issues = _test.checkV1(200, leaky, "pkg:npm/x@1.0.0");
  assert.ok(issues.some((i) => i.includes("fires_at")), issues.join("; "));
  assert.ok(issues.some((i) => i.includes("likelihood")), issues.join("; "));
  assert.ok(issues.some((i) => i.includes("severity")), issues.join("; "));
  assert.ok(issues.some((i) => i.includes("findings")), issues.join("; "));
});

// A block stops somebody's build. If it cannot say why, the developer it
// stopped has nothing to act on.
test("v1 check: a hostile assessment must carry a reason", () => {
  const mute = {
    status: "analyzed",
    purl: "pkg:npm/evil@1.0.0",
    sha256: null,
    severity: "hostile",
    fires_at: 3,
    reason: null,
    findings: [],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  assert.deepEqual(_test.checkV1(200, mute, "pkg:npm/evil@1.0.0"), [
    "hostile missing reason",
  ]);
  // A review's label is the reason: a person ruled on it.
  const reviewed = { ...mute, fires_at: 0, label: "bad" };
  assert.deepEqual(_test.checkV1(200, reviewed, "pkg:npm/evil@1.0.0"), []);
});

test("v1 check: an answer about a different package is a defect", () => {
  const wrong = {
    status: "analyzed",
    purl: "pkg:npm/other@2.0.0",
    sha256: null,
    severity: "benign",
    fires_at: -1,
    reason: null,
    findings: [],
    engine_version: "2.8.0",
    analyzed_at: "2026-08-01T00:00:00Z",
  };
  const issues = _test.checkV1(200, wrong, "pkg:npm/asked@1.0.0");
  assert.equal(issues.length, 1);
  assert.match(issues[0], /answered about/);
});

// A miss is a status now, not a transport error: v1 answers 200 for a package
// nobody has analyzed. Classifying on the HTTP status alone would count every
// miss as a success and report a hit rate of 100%.
test("v1: a miss and an outage are told apart inside a 200", () => {
  assert.equal(_test.classify({ status: 200, artifactStatus: "unanalyzed" }), "miss");
  assert.equal(_test.classify({ status: 200, artifactStatus: "unavailable" }), "note");
  assert.equal(_test.classify({ status: 200, artifactStatus: "analyzed" }), "ok");
});

test("summarize counts verdicts that carried an interpretation, by source", () => {
  const s = _test.summarize([
    { eco: "npm", kind: "ok", ms: 10, status: 200, source: "cache", lvl: 3, why: true },
    { eco: "npm", kind: "ok", ms: 12, status: 200, source: "cache", lvl: -1, why: false },
    { eco: "pypi", kind: "ok", ms: 40, status: 200, source: "scan:analysis", lvl: 2, why: true },
    // v1 `unanalyzed`: answered, but no verdict, so nothing to explain.
    { eco: "pypi", kind: "ok", ms: 5, status: 200, source: "cache", artifactStatus: "unanalyzed", why: false },
    { eco: "cargo", kind: "miss", ms: 7, status: 404 },
  ]);
  assert.equal(s.why.n, 3);
  assert.equal(s.why.with, 2);
  assert.deepEqual(s.why.bySource, {
    cache: { n: 2, with: 1 },
    "scan:analysis": { n: 1, with: 1 },
  });
});
