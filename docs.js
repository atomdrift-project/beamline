// The API is served under two names: the company's for Zero-Day plans, the
// project's for everyone else. The page's examples use whichever it is read
// on, and any other name, such as a test's or a preview's, reads as the
// project's.
const COMMERCIAL = "https://api.atomdrift.com";
const PROJECT = "https://api.atomdrift.org";
// Where tokens, plans and quotas are managed.
const CONSOLE = "https://console.atomdrift.com/";

// The line an example adds to send a token from the environment.
const AUTH = ' \\\n  -H "Authorization: Bearer $ATOMDRIFT_TOKEN"';

/**
 * The reference itself, contents and sections, without the page around it.
 *
 * @param {boolean} authRequired
 * @param {string} origin The API's origin, as the examples name it.
 * @param {string} auth What each example adds to send a token, if anything.
 * @param {{anonymous: number, community: number}} quotas Daily quotas to state.
 * @returns {string}
 */
function docsContent(authRequired, origin, auth, { anonymous, community }) {
  return String.raw`
    <aside class="toc" aria-label="Contents">
      <div class="toc-label">On this page</div>
      <a href="#start">Start here</a><a href="#lookup">Lookup</a><a href="#analyze">Analyze</a><a href="#appeal">Appeal</a><a href="#false-positive-budget">False-positive budget</a><a href="#follow">Following references</a><a href="#response">Response</a><a href="#errors">Errors</a>
    </aside>
    <main class="content">
      <section id="start">
        <div class="eyebrow">Supply-chain malware detection API</div>
        <h1><a class="heading-link" href="#start">Find 0-day malware in the software supply chain.</a></h1>
        <p class="lead">Send a package name, download URL, SHA-256, or file. Get back a verdict judged against your false-positive budget.</p>
        <table class="endpoint-table" aria-label="Endpoint summary"><thead><tr><th>Method</th><th>Route</th><th>Use it for</th></tr></thead><tbody>
          <tr><td>GET</td><td>/v1/lookup</td><td>Ask whether an artifact is already known.</td></tr>
          <tr><td>POST</td><td>/v1/analyze</td><td>Analyze a PURL, exact URL, or uploaded bytes.</td></tr>
          <tr><td>POST</td><td>/v1/appeal</td><td>Ask for a second look at a verdict you believe is a false positive. Token required.</td></tr>
        </tbody></table>
        <p class="auth-note">Send <code>Authorization: Bearer …</code> to use your plan&rsquo;s quota (<code>api.atomdrift.com</code> for Zero-Day plans, <code>api.atomdrift.org</code> otherwise); ${auth ? "these examples read it from <code>$ATOMDRIFT_TOKEN</code>" : "without a token, calls are limited per IP"}.</p>
        ${authRequired ? '<div class="note"><strong>Authentication is required.</strong> Send your key as <code>Authorization: Bearer …</code>.</div>' : ""}
      </section>

      <section id="lookup"><h2><a class="heading-link" href="#lookup">Lookup</a></h2>
        <p><code>GET /v1/lookup</code> returns what is already known. It never starts an analysis.</p>
        <h3 id="lookup-purl"><a class="heading-link" href="#lookup-purl">PURL</a></h3>
        <div class="runner" data-runner data-method="GET" data-path="/v1/lookup?purl=pkg%3Anpm%2Faxios%401.22.0">
          <div class="request"><button class="run-button" type="button" aria-label="Run PURL lookup example">Run</button><pre><code>curl -sS${auth} \
  "${origin}/v1/lookup?purl=pkg%3Anpm%2Faxios%401.22.0"</code></pre></div>
          <div class="response"><div class="response-head"><span>Response</span><span class="response-state">Ready</span></div><pre class="run-output" aria-live="polite"></pre></div>
        </div>
        <p class="muted">Repeat <code>purl</code> or <code>sha256</code> for up to 50 artifacts (returns a list).</p>
        <h3 id="lookup-url"><a class="heading-link" href="#lookup-url">Exact URL</a></h3>
        <div class="runner" data-runner data-method="GET" data-path="/v1/lookup?url=https%3A%2F%2Fregistry.npmjs.org%2Faxios%2F-%2Faxios-1.22.0.tgz">
          <div class="request"><button class="run-button" type="button" aria-label="Run exact URL lookup example">Run</button><pre><code>curl -sS --get${auth} \
  --data-urlencode "url=https://registry.npmjs.org/axios/-/axios-1.22.0.tgz" \
  "${origin}/v1/lookup"</code></pre></div>
          <div class="response"><div class="response-head"><span>Response</span><span class="response-state">Ready</span></div><pre class="run-output" aria-live="polite"></pre></div>
        </div>
        <h3 id="lookup-sha256"><a class="heading-link" href="#lookup-sha256">SHA-256</a></h3>
        <div class="runner" data-runner data-method="GET" data-path="/v1/lookup?sha256=dd46efaa38534ef67370ac3ebc6151e4cf475fdb4bb68f8e2003b432d11d92c2">
          <div class="request"><button class="run-button" type="button" aria-label="Run SHA-256 lookup example">Run</button><pre><code>curl -sS --get${auth} \
  -d sha256=dd46efaa38534ef67370ac3ebc6151e4cf475fdb4bb68f8e2003b432d11d92c2 \
  "${origin}/v1/lookup"</code></pre></div>
          <div class="response"><div class="response-head"><span>Response</span><span class="response-state">Ready</span></div><pre class="run-output" aria-live="polite"></pre></div>
        </div>
        <p class="muted">Shortcut without query parameters: <a href="https://sha256.is/api"><code>GET https://sha256.is/{sha256}</code></a></p>
      </section>

      <section id="analyze"><h2><a class="heading-link" href="#analyze">Analyze</a></h2>
        <p><code>POST /v1/analyze</code> streams newline-delimited JSON progress frames, ending with the verdict line (carrying <code>status</code>). Retry if the stream ends early; retrying an in-flight PURL or URL rejoins it. A <code>{"state":"resumed"}</code> line means the analysis moved to another worker.</p>
        <h3 id="analyze-purl"><a class="heading-link" href="#analyze-purl">PURL</a></h3>
        <div class="runner" data-runner data-method="POST" data-stream data-path="/v1/analyze?purl=pkg%3Acargo%2Ftokio%401.54.1">
          <div class="request"><button class="run-button" type="button" aria-label="Run PURL analysis example">Run</button><pre><code>curl -sN -X POST${auth} \
  "${origin}/v1/analyze?purl=pkg%3Acargo%2Ftokio%401.54.1"</code></pre></div>
          <div class="response"><div class="response-head"><span>Response</span><span class="response-state">Ready</span></div><pre class="run-output" aria-live="polite"></pre></div>
        </div>
        <h3 id="analyze-url"><a class="heading-link" href="#analyze-url">Exact URL</a></h3>
        <div class="runner" data-runner data-method="POST" data-stream data-path="/v1/analyze?url=https%3A%2F%2Fregistry.npmjs.org%2Faxios%2F-%2Faxios-1.22.0.tgz">
          <div class="request"><button class="run-button" type="button" aria-label="Run exact URL analysis example">Run</button><pre><code>curl -sN -X POST --get${auth} \
  --data-urlencode "url=https://registry.npmjs.org/axios/-/axios-1.22.0.tgz" \
  "${origin}/v1/analyze"</code></pre></div>
          <div class="response"><div class="response-head"><span>Response</span><span class="response-state">Ready</span></div><pre class="run-output" aria-live="polite"></pre></div>
        </div>
        <h3 id="refresh-sample"><a class="heading-link" href="#refresh-sample">Refresh a stored sample</a></h3>
        <div class="route-example"><code>POST /v1/analyze?sha256=…&amp;refresh=1</code></div>
        <p>Re-analyzes a stored sample if its verdict predates current rules, updating the cache. Skips the cache either way, so the answer also carries any <code>label</code> added since it was cached. <code>/v1/lookup</code> has no <code>refresh</code>.</p>
        <h3 id="content-upload"><a class="heading-link" href="#content-upload">Upload bytes</a></h3>
        <div class="runner" data-runner data-method="POST" data-stream data-upload data-path="/v1/analyze">
          <div class="request"><button class="run-button" type="button" aria-label="Run content upload example">Run</button><pre><code>curl -sN -X POST${auth} \
  --data-binary @sample.tgz \
  -H "Content-Type: application/octet-stream" \
  "${origin}/v1/analyze"</code></pre>
          <div class="file-picker"><label for="sample-file">Choose a local sample</label><input id="sample-file" type="file"></div></div>
          <div class="response"><div class="response-head"><span>Response</span><span class="response-state">Ready</span></div><pre class="run-output" aria-live="polite"></pre></div>
        </div>
        <p>Archives, binaries, and source, up to 100 MiB.</p>
      </section>

      <section id="appeal"><h2><a class="heading-link" href="#appeal">Appeal</a></h2>
        <p><code>POST /v1/appeal?sha256=…</code> asks for a priority review of a verdict you believe is a false positive. Use the <code>sha256</code> from the lookup or analyze answer. Token required; limited to two a second.</p>
        <div class="runner">
          <pre><code>curl -X POST \
  -H "Authorization: Bearer $ATOMDRIFT_TOKEN" \
  "${origin}/v1/appeal?sha256=4997e59e134f01f8b7fbd7ff94e71fe61ee46d6646f404a3344f758c4a5a31f8"</code></pre></div>
        <ul class="meanings">
          <li><code>status: "queued"</code> — the appeal is open. A ruling that changes the verdict replaces cached answers itself.</li>
          <li><code>status: "upheld"</code> — your earlier appeal of these bytes was reviewed and the verdict stands. Each organization gets one review per artifact.</li>
          <li><code>status: "cleared"</code> — these bytes are already ruled benign; <a href="#refresh-sample">refresh</a> to see it now.</li>
          <li><code>status: "unanalyzed"</code> — these bytes have not been analyzed; analyze them first.</li>
          <li><code>status: "unavailable"</code> — the appeal could not be filed; retry later.</li>
        </ul>
      </section>

      <section id="false-positive-budget"><h2><a class="heading-link" href="#false-positive-budget">False-positive budget</a></h2>
        <p><code>level=0</code> through <code>level=9</code> sets your false-positive budget relative to the model's recommendation, halving or doubling per step. Omit it, or use <code>level=5</code>, for the recommendation.</p>
        <pre><code>GET /v1/lookup?purl=…&amp;level=4
POST /v1/analyze?url=…&amp;level=7</code></pre>
        <p>When model policy is available, <code>cutoff</code> gives the bundle's recommended hostile cutoff and <code>likelihood</code> gives the estimated hostile probability (<code>0.0</code>–<code>1.0</code> at a 1-in-1,000 base rate). A legacy record defaults to 25. <code>fires_at</code> is the existing verdict marker, where <code>-1</code> means it never fires.</p>
      </section>

      <section id="follow"><h2><a class="heading-link" href="#follow">Following references</a></h2>
        <p><code>?follow=</code> controls which nested references are fetched and analyzed alongside the artifact.</p>
        <table class="endpoint-table" aria-label="Follow policy values and defaults"><thead><tr><th>Value</th><th>Retrieves</th><th>Default for</th></tr></thead><tbody>
          <tr><td>none</td><td>Nothing else.</td><td>URL</td></tr><tr><td>dependencies</td><td>Dependencies in manifests and lockfiles.</td><td>—</td></tr><tr><td>references</td><td>Packages and URLs in install or download commands.</td><td>PURL, SHA-256</td></tr><tr><td>ci-actions</td><td>Third-party CI actions and their dependencies.</td><td>—</td></tr><tr><td>all</td><td>Everything above.</td><td>Upload</td></tr>
        </tbody></table>
        <pre><code>POST /v1/analyze?purl=pkg%3Anpm%2Faxios%401.22.0&amp;follow=all</code></pre>
      </section>

      <section id="response"><h2><a class="heading-link" href="#response">Response</a></h2>
        <pre><code>{
  "status": "analyzed",
  "purl": "pkg:npm/axios@1.22.0",
  "sha256": "4997e59e134f01f8b7fbd7ff94e71fe61ee46d6646f404a3344f758c4a5a31f8",
  "severity": "benign",
  "fires_at": -1,
  "likelihood": 0,
  "findings": [],
  "engine_version": "2.8.0",
  "analyzed_at": "2026-12-02T23:22:36Z",
  "schema": 3
}</code></pre>
        <p>Empty fields are omitted.</p>
        <ul class="meanings">
          <li><code>status: "analyzed"</code> — verdict is available; <code>severity</code> is <code>fires_at</code> read at your budget, so you can rescore it at any other.</li>
          <li><code>status: "unanalyzed"</code> — not analyzed yet; <code>severity</code> is <code>unknown</code>.</li>
          <li><code>status: "unavailable"</code> — API could not answer; <code>cause</code> is retryable for <code>saturated</code> or <code>mixed</code>, not for <code>unreachable</code> or <code>no_workers</code>.</li>
        </ul>
        <table class="endpoint-table" aria-label="Optional response fields"><thead><tr><th>Field</th><th>Meaning</th></tr></thead><tbody>
          <tr><td>reason</td><td>One-sentence summary of the analysis.</td></tr>
          <tr><td>label</td><td>Human ruling on these exact bytes: <code>good</code>, <code>bad</code>, or <code>dual-use</code>. <code>good</code> makes <code>fires_at</code> <code>-1</code>, <code>bad</code> makes it <code>0</code>, <code>dual-use</code> makes <code>severity</code> <code>dual-use</code>. A cached lookup shows a new ruling within minutes, or when it expires (up to 3 days); <a href="#refresh-sample">refresh</a> to see it now.</td></tr>
          <tr><td>findings</td><td>Up to three findings explaining <code>fires_at</code> (<code>intel/</code> ids cite threat feeds or hostile dependencies).</td></tr>
          <tr><td>schema</td><td>Response shape version (currently <code>3</code>); pass <code>?min_schema=</code> to skip older cached answers.</td></tr>
        </tbody></table>
      </section>

      <section id="errors"><h2><a class="heading-link" href="#errors">Errors</a></h2>
        <p>Errors return JSON with a stable <code>error.code</code> and message. Single-artifact outages return <code>200</code> with <code>status: "unavailable"</code>.</p>
        <pre><code>{
  "error": {
    "code": "invalid_url",
    "message": "url must be an absolute http or https URL with no credentials in it."
  }
}</code></pre>
        <table class="endpoint-table" aria-label="Error status codes"><thead><tr><th>Status</th><th>Meaning</th></tr></thead><tbody>
          <tr><td>400</td><td>Invalid request parameters or body.</td></tr>
          <tr><td>401</td><td>Bearer token missing or invalid.</td></tr>
          <tr><td>413</td><td>Over 50 artifacts in one lookup, or upload over 100 MiB.</td></tr>
          <tr><td>429</td><td><code>quota_exceeded</code>: daily quota spent (${anonymous.toLocaleString("en-US")}/day anonymous, ${community.toLocaleString("en-US")}/day with a free token; <a href="${CONSOLE}plans">see plans</a>) — wait out <code>Retry-After</code>. <code>rate_limited</code>: over two appeals a second — wait out <code>Retry-After</code>.</td></tr>
        </tbody></table>
      </section>

      <section id="support" class="footer"><p>Questions: <a href="mailto:support@isotope13.io">support@isotope13.io</a> · <a href="https://atomdrift.org/">Atomdrift</a> · <a href="https://github.com/atomdrift-project/beamline">Source</a> · <a href="https://github.com/atomdrift-project/beamline/blob/main/API.md">Full API reference</a> · <a href="https://sha256.is/">Sample data</a></p></section>
    </main>`;
}

/**
 * The reference as the console shows it, inside its own page: no headline or
 * pitch, since the reader already has an account; examples that send their
 * token; and no Run buttons, which call the API from its own page.
 *
 * @param {string} origin The API's origin, as the examples name it.
 * @param {{anonymous: number, community: number}} quotas Daily quotas to state.
 * @returns {string}
 */
function docsFragment(origin, quotas) {
  return docsContent(false, origin, AUTH, quotas)
    .replace(/<div class="eyebrow">[\s\S]*?<p class="lead">[\s\S]*?<\/p>\s*/, "")
    .replace(/<button class="run-button"[^>]*>Run<\/button>/g, "")
    .replace(/<div class="file-picker">[\s\S]*?<\/div>/g, "")
    .replace(/<div class="response">[\s\S]*?<\/pre><\/div>/g, "")
    .replace(/<p class="auth-note">[\s\S]*?<\/p>/, "<p>Examples read your token from <code>$ATOMDRIFT_TOKEN</code>.</p>")
    .replace('<a href="#start">Start here</a>', '<a href="#start">Routes</a>')
    .replace(/ · <a href="[^"]*API\.md">Full API reference<\/a>/, "")
    // The console's page has its own <main>.
    .replace('<main class="content">', '<div class="content">')
    .replace("</main>", "</div>");
}

/**
 * @param {boolean} authRequired
 * @param {string} origin The API's origin, as the examples name it.
 * @param {{anonymous: number, community: number}} quotas Daily quotas to state.
 * @returns {string}
 */
function docsHtml(authRequired, origin, quotas) {
  // A Zero-Day plan's examples send its token, or they would be counted
  // against the anonymous quota.
  const auth = origin === COMMERCIAL ? AUTH : "";
  return String.raw`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="description" content="The Atomdrift API finds 0-day malware in the software supply chain, with a false-positive policy you control.">
  <title>Atomdrift API · software supply-chain malware detection · atomdrift</title>
  <style>
    @font-face { font-family: Oxanium; src: url("https://atomdrift.org/assets/fonts/Oxanium-Bold.ttf") format("truetype"); font-display: swap; font-weight: 700; }
    :root { --ink:#0a0a0a; --mid:#404040; --light:#6b7280; --paper:#fff; --mist:#f5f5f5; --line:#e8e8e8; --blue:#2563eb; --toxic:#d0ff00; --toxic-muted:#9abe25; --toxic-dark:#4a6b0f; --toxic-dim:rgba(208,255,0,.14); --code:#fafaf9; --code-line:#e8e8e8; --code-ink:#0a0a0a; --code-muted:#52525b; --max:1180px; }
    * { box-sizing:border-box; }
    html { scroll-behavior:smooth; }
    body { margin:0; background:var(--paper); color:var(--ink); font:16px/1.65 Inter,ui-sans-serif,system-ui,-apple-system,sans-serif; -webkit-font-smoothing:antialiased; }
    a { color:var(--blue); text-decoration-thickness:1px; text-underline-offset:2px; }
    a:hover { text-decoration-thickness:2px; }
    a:focus-visible { outline:2px solid var(--blue); outline-offset:2px; border-radius:2px; }
    .topbar { align-items:center; display:flex; justify-content:space-between; margin:0 auto; max-width:var(--max); padding:22px 40px; }
    .topbar .brand, .topbar .brand:hover { align-items:center; color:var(--ink); display:flex; font-family:Oxanium,ui-sans-serif,sans-serif; font-size:22px; gap:10px; letter-spacing:-.5px; line-height:1; text-decoration:none; }
    .topbar .brand svg { flex-shrink:0; height:34px; width:34px; }
    .brand-accent { color:var(--toxic-muted); }
    .brand-product { color:var(--light); }
    .toxic-stripe { background:linear-gradient(90deg,var(--toxic) 0%,var(--toxic-muted) 50%,transparent 100%); height:4px; }
    .topbar a { color:var(--mid); font-size:14px; text-decoration:none; }
    .topbar a:hover { color:var(--blue); }
    .topnav { align-items:center; display:flex; gap:8px 20px; flex-wrap:wrap; justify-content:flex-end; }
    .topnav a, .topbar .brand > span { white-space:nowrap; }
    .topbar .token-link { background:var(--toxic); border-radius:6px; color:var(--ink); font-weight:600; padding:8px 14px; }
    .topbar .token-link:hover { background:var(--toxic-muted); color:var(--ink); }
    .shell { display:grid; gap:clamp(36px,4vw,52px); grid-template-columns:136px minmax(0,1fr); margin:0 auto; max-width:var(--max); padding:70px 40px 110px; }
    .toc { position:sticky; top:28px; align-self:start; }
    .toc-label,.eyebrow { color:var(--toxic-dark); font-size:12px; font-weight:700; letter-spacing:1.2px; text-transform:uppercase; }
    .toc-label { margin-bottom:15px; }
    .toc a { border-left:1px solid var(--line); color:var(--mid); display:block; font-size:14px; padding:5px 0 5px 14px; text-decoration:none; }
    .toc a:hover { border-color:var(--toxic-muted); color:var(--ink); }
    .content { min-width:0; }
    h1,h2,h3 { font-family:Oxanium,ui-sans-serif,sans-serif; font-weight:700; letter-spacing:-1.5px; line-height:1.1; }
    h1 { font-size:clamp(38px,6vw,62px); margin:14px 0 18px; }
    h2 { border-top:1px solid var(--line); font-size:29px; margin:78px 0 20px; padding-top:22px; }
    h3 { font-size:19px; letter-spacing:-.7px; margin:36px 0 10px; }
    section[id],h3[id] { scroll-margin-top:24px; }
    .heading-link { color:inherit; display:inline-block; text-decoration:none; }
    .heading-link::after { color:var(--toxic-dark); content:"#"; font:600 .55em/1 ui-monospace,SFMono-Regular,Menlo,monospace; margin-left:.45em; opacity:0; }
    .heading-link:hover::after,.heading-link:focus-visible::after { opacity:1; }
    p { color:var(--mid); margin:0 0 18px; max-width:none; }
    .lead { font-size:19px; line-height:1.6; max-width:820px; }
    .eyebrow { margin-bottom:8px; }
    .endpoint-table { border-collapse:collapse; margin:22px 0 0; width:100%; }
    .endpoint-table th,.endpoint-table td { border-bottom:1px solid var(--line); padding:12px 8px 12px 0; text-align:left; vertical-align:top; }
    .endpoint-table th { color:var(--light); font-size:12px; letter-spacing:1px; text-transform:uppercase; }
    .endpoint-table td:first-child { color:var(--toxic-dark); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:14px; white-space:nowrap; }
    .endpoint-table td:last-child { color:var(--mid); font-size:14px; }
    .endpoint-table + p { margin-top:18px; }
    .route-example { color:var(--code-muted); font-size:13px; margin:-2px 0 10px; overflow-wrap:anywhere; }
    .route-example code { background:none; color:var(--code-ink); font-size:inherit; padding:0; white-space:normal; }
    code,pre { font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace; }
    code { color:var(--ink); font-size:.92em; }
    :not(pre) > code { background:var(--mist); border-radius:3px; padding:1px 5px; }
    pre { background:var(--code); border:1px solid var(--code-line); border-left:3px solid var(--toxic-muted); border-radius:7px; color:var(--code-ink); font-size:13px; line-height:1.6; margin:18px 0 24px; overflow-x:auto; padding:18px 20px; tab-size:2; }
    pre code { color:inherit; font-size:inherit; }
    .runner { margin:18px 0 26px; }
    .request { align-items:start; background:var(--code); border:1px solid var(--code-line); border-left:3px solid var(--toxic-muted); border-radius:8px; display:grid; grid-template-columns:minmax(0,1fr) auto; overflow:hidden; }
    .request pre { align-self:center; border:0; border-radius:0; grid-column:1; grid-row:1; margin:0; min-width:0; padding:18px 8px 18px 20px; }
    .run-button { background:var(--toxic); border:1px solid var(--toxic-dark); border-radius:6px; color:var(--ink); cursor:pointer; font:600 15px/1.2 Inter,ui-sans-serif,system-ui,sans-serif; grid-column:2; grid-row:1; margin:9px; min-height:44px; min-width:64px; padding:10px 16px; }
    .run-button:hover { background:var(--toxic-muted); }
    .run-button:disabled { cursor:wait; opacity:.55; }
    .run-button:focus-visible { outline:2px solid var(--blue); outline-offset:2px; }
    .response { background:#fff; border:1px solid var(--code-line); border-radius:8px; display:none; margin-top:10px; overflow:hidden; }
    .runner.has-response .response { display:block; }
    .response-head { align-items:center; color:var(--code-muted); display:flex; font-size:12px; font-weight:600; justify-content:space-between; letter-spacing:.8px; padding:10px 16px 0; text-transform:uppercase; }
    .response-state { color:var(--toxic-dark); font-weight:500; letter-spacing:0; text-transform:none; }
    .run-output { background:#fff; border:0; color:var(--code-ink); display:block; font-size:13px; margin:0; max-height:300px; overflow:auto; padding:12px 16px 16px; white-space:pre-wrap; }
    .run-output[data-state="error"] { border-left:3px solid #b00020; }
    .file-picker { align-items:center; display:flex; flex-wrap:wrap; gap:10px; grid-column:1 / -1; padding:12px 16px; }
    .file-picker input { color:var(--code-ink); font-size:14px; max-width:100%; }
    .file-picker label { color:var(--code-muted); font-size:13px; }
    .note { background:var(--toxic-dim); border-left:3px solid var(--toxic-muted); color:var(--mid); margin:20px 0; padding:14px 17px; }
    .note strong { color:var(--ink); }
    .meanings { margin:0 0 18px; padding-left:22px; }
    .meanings li { color:var(--mid); margin:8px 0; }
    .meanings li::marker { color:var(--toxic-dark); }
    .muted { color:var(--light); font-size:14px; }
    .footer { border-top:1px solid var(--line); margin-top:78px; padding-top:24px; }
    @media (max-width:1080px) {
      .topbar { padding:18px 20px; }
      .shell { display:block; padding:42px 20px 72px; }
      .toc { margin-bottom:48px; position:static; }
      .toc a { align-items:center; display:inline-flex; margin:0 16px 0 0; min-height:44px; padding:0 0 0 10px; }
    }
    @media (max-width:800px) {
      .topbar { align-items:flex-start; gap:12px; }
      .topbar a { align-items:center; display:inline-flex; min-height:44px; text-align:right; }
      .request { grid-template-columns:minmax(0,1fr); }
      .request pre { overflow-wrap:anywhere; white-space:pre-wrap; }
      .run-button { grid-column:1; grid-row:3; justify-self:start; margin:0 15px 15px; }
      h1 { font-size:clamp(36px,11vw,52px); }
      h2 { font-size:26px; margin-top:58px; }
      .lead { font-size:18px; }
      .endpoint-table { display:block; overflow-x:auto; }
      .endpoint-table th,.endpoint-table td { min-width:120px; }
      .route-example { margin-bottom:9px; }
      pre { padding:15px; }
      .request pre { padding:15px 6px 15px 15px; }
      .file-picker { align-items:flex-start; flex-direction:column; }
    }
  </style>
</head>
<body>
  <header class="topbar">
    <a class="brand" href="https://atomdrift.org/">
      <svg viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg" aria-hidden="true" focusable="false">
        <circle cx="50" cy="50" r="6" fill="#3b82f6"/>
        <ellipse cx="50" cy="50" rx="38" ry="14" fill="none" stroke="#0a0a0a" stroke-width="1.5" transform="rotate(-30 50 50)"/>
        <ellipse cx="50" cy="50" rx="38" ry="14" fill="none" stroke="#0a0a0a" stroke-width="1.5" transform="rotate(30 50 50)"/>
        <ellipse cx="50" cy="50" rx="38" ry="14" fill="none" stroke="#0a0a0a" stroke-width="1.5" transform="rotate(90 50 50)"/>
        <circle cx="18" cy="28" r="3.5" fill="#d0ff00"/>
        <circle cx="82" cy="28" r="3.5" fill="#d0ff00"/>
        <circle cx="50" cy="88" r="3.5" fill="#d0ff00"/>
      </svg>
      <span>atom<span class="brand-accent">drift</span> <span class="brand-product">/ API</span></span>
    </a>
    <nav class="topnav" aria-label="Elsewhere"><a href="https://sha256.is/">Sample data</a><a href="${CONSOLE}plans">Plans</a><a class="token-link" href="${CONSOLE}">Get a token</a></nav>
  </header>
  <div class="toxic-stripe"></div>
  <div class="shell">
${docsContent(authRequired, origin, auth, quotas)}
  </div>
  <script>
  (() => {
    const runners = document.querySelectorAll("[data-runner]");

    function show(output, text, state) {
      const runner = output.closest("[data-runner]");
      const status = runner && runner.querySelector(".response-state");
      output.textContent = text;
      output.dataset.state = state || "";
      if (runner) runner.classList.add("has-response");
      if (status) status.textContent = state === "error" ? "Error" : state === "running" ? "Running" : "Complete";
      output.scrollTop = runner && runner.hasAttribute("data-stream") ? output.scrollHeight : 0;
    }

    function prettyJson(text) {
      try {
        return JSON.stringify(JSON.parse(text), null, 2);
      } catch {
        return text;
      }
    }

    async function run(runner, button) {
      const output = runner.querySelector(".run-output");
      const upload = runner.hasAttribute("data-upload");
      const stream = runner.hasAttribute("data-stream");
      const headers = { accept: stream ? "application/x-ndjson" : "application/json" };
      let body;

      if (upload) {
        const input = runner.querySelector("input[type=file]");
        const file = input && input.files[0];
        if (!file) {
          show(output, "Choose a file first.", "error");
          return;
        }
        body = file;
        headers["content-type"] = file.type || "application/octet-stream";
      }

      button.disabled = true;
      button.textContent = "Running…";
      show(output, "Connecting…", "running");

      try {
        const response = await fetch(runner.dataset.path, {
          method: runner.dataset.method || "GET",
          headers,
          body,
        });
        const text = await readResponse(response, stream, output);
        if (!response.ok) {
          show(output, "HTTP " + response.status + "\n" + text, "error");
        }
      } catch (error) {
        show(output, error && error.message ? error.message : String(error), "error");
      } finally {
        button.disabled = false;
        button.textContent = "Run";
      }
    }

    async function readResponse(response, stream, output) {
      if (!stream || !response.body) {
        const text = await response.text();
        const formatted = prettyJson(text);
        show(output, formatted, response.ok ? "done" : "error");
        return formatted;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let pending = "";
      const received = [];
      while (true) {
        const next = await reader.read();
        if (next.done) break;
        pending += decoder.decode(next.value, { stream: true });
        const lines = pending.split("\n");
        pending = lines.pop() || "";
        for (const line of lines) {
          if (line.trim()) received.push(prettyJson(line));
        }
        if (received.length) {
          show(output, received.join("\n\n"), response.ok ? "running" : "error");
        }
      }
      pending += decoder.decode();
      if (pending.trim()) received.push(prettyJson(pending));
      const formatted = received.join("\n\n") || "The stream ended without a response.";
      show(output, formatted, response.ok ? "done" : "error");
      return formatted;
    }

    for (const runner of runners) {
      const button = runner.querySelector(".run-button");
      button.addEventListener("click", () => run(runner, button));
    }

    const curlExamples = [];
    for (const code of document.querySelectorAll("pre > code")) {
      const wrapped = code.textContent;
      if (!/^curl /.test(wrapped) || !wrapped.includes(" \\\n")) continue;
      curlExamples.push({
        pre: code.parentElement,
        code,
        wrapped,
        flat: wrapped.replace(/ \\\n[ \t]+/g, " "),
      });
    }

    if (curlExamples.length) {
      const probe = document.createElement("pre");
      const probeCode = document.createElement("code");
      probe.append(probeCode);
      probe.setAttribute("aria-hidden", "true");
      probe.style.cssText = "position:fixed;top:-9999px;left:0;width:0;overflow:hidden;visibility:hidden;pointer-events:none;white-space:pre;padding:0;margin:0;border:0;";
      document.body.append(probe);

      const fitCurl = (example) => {
        const style = getComputedStyle(example.pre);
        const available = example.pre.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
        if (available <= 0) return;
        probeCode.textContent = example.flat;
        const fits = probeCode.getBoundingClientRect().width <= available - 1;
        probeCode.textContent = "";
        const next = fits ? example.flat : example.wrapped;
        if (example.code.textContent !== next) example.code.textContent = next;
      };

      const fitAll = () => {
        for (const example of curlExamples) fitCurl(example);
      };

      fitAll();
      if (typeof ResizeObserver === "function") {
        const byPre = new Map(curlExamples.map((example) => [example.pre, example]));
        const ro = new ResizeObserver((entries) => {
          for (const entry of entries) {
            const example = byPre.get(entry.target);
            if (example) fitCurl(example);
          }
        });
        for (const example of curlExamples) ro.observe(example.pre);
      } else {
        window.addEventListener("resize", fitAll);
      }
      if (document.fonts && document.fonts.ready) {
        document.fonts.ready.then(fitAll);
      }
    }
  })();
  </script>
</body>
</html>`;
}

const DEFAULT_QUOTAS = { anonymous: 2_048, community: 4_096 };

/**
 * GET /docs.html: the reference for the console to show in its own page.
 *
 * @param {string} [host] - the hostname the fragment was asked for
 * @param {{anonymous: number, community: number}} [quotas] - daily quotas to state
 * @returns {Response}
 */
export function docsFragmentResponse(host = "", quotas = DEFAULT_QUOTAS) {
  return new Response(docsFragment(host === new URL(COMMERCIAL).hostname ? COMMERCIAL : PROJECT, quotas), {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "public, max-age=300",
      // A part of a page, not one to open: nothing in it may run here.
      "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
    },
  });
}

/**
 * @param {boolean} [authRequired=false] - whether the deployment gates its API,
 *   which decides what the page tells a reader about sending a key
 * @param {string} [host] - the hostname the page was asked for
 * @param {{anonymous: number, community: number}} [quotas] - daily quotas to state
 * @returns {Response}
 */
export function docsResponse(authRequired = false, host = "", quotas = DEFAULT_QUOTAS) {
  return new Response(docsHtml(authRequired, host === new URL(COMMERCIAL).hostname ? COMMERCIAL : PROJECT, quotas), {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "public, max-age=300",
      "content-security-policy": "default-src 'self' https://atomdrift.org; style-src 'unsafe-inline' https://atomdrift.org; script-src 'unsafe-inline'; connect-src 'self'; font-src https://atomdrift.org; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
    },
  });
}
