// connectors/ga4/map.js
function validatePurchase(params) {
  const isNonEmptyString = (v2) => typeof v2 === "string" && v2.length > 0;
  if (!isNonEmptyString(params.transaction_id)) {
    throw new Error("purchase event missing or invalid transaction_id");
  }
  if (!isNonEmptyString(params.currency)) {
    throw new Error("purchase event missing or invalid currency");
  }
  if (typeof params.value !== "number" || !Number.isFinite(params.value) || params.value < 0) {
    throw new Error("purchase event missing or invalid value (non-negative number required)");
  }
  if (!Array.isArray(params.items) || params.items.length === 0) {
    throw new Error("purchase event missing or invalid items");
  }
}
function mapToMp(event, ctx) {
  if (event.type === "purchase") validatePurchase(event.params || {});
  const params = {
    ...event.params || {},
    // session_id + engagement_time_msec are required for the event to attribute
    // to a session and appear in standard reports (contracts/ga4-mp.md §4).
    session_id: String(ctx.sessionId),
    engagement_time_msec: typeof ctx.engagementTimeMsec === "number" ? ctx.engagementTimeMsec : 100
  };
  const body = {
    client_id: ctx.clientId,
    events: [{ name: event.type, params }]
  };
  if (ctx.userId) body.user_id = ctx.userId;
  if (ctx.consent) body.consent = ctx.consent;
  return body;
}

// core/endpoint-ceiling.js
function originPath(url) {
  try {
    const u2 = new URL(url, "https://airlock.local");
    return u2.origin + u2.pathname;
  } catch {
    return null;
  }
}
var HINT_SEGMENT = "{hint}";
var HINT_PATTERN = "[a-z][a-z0-9]{1,9}";
function hintMatcher(endpoint) {
  if (typeof endpoint !== "string" || !endpoint.includes(HINT_SEGMENT)) return null;
  const reduced = originPath(endpoint.split(HINT_SEGMENT).join("__hint__"));
  if (!reduced) return null;
  const escaped = reduced.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`^${escaped.replace("__hint__", HINT_PATTERN)}$`);
}
var ID_SEGMENT = "{id}";
var ID_PATTERN = "[A-Za-z0-9_-]{1,64}";
var ID_TAINT = /\{id|%7Bid/i;
function idMatcher(endpoint) {
  if (typeof endpoint !== "string" || !ID_TAINT.test(endpoint)) return null;
  const bad = { matcher: null, malformed: true };
  const prefix = endpoint.slice(0, -ID_SEGMENT.length);
  if (!endpoint.endsWith(ID_SEGMENT) || ID_TAINT.test(prefix) || /[?#;]/.test(endpoint) || endpoint.includes(HINT_SEGMENT) || prefix.includes("__id__")) return bad;
  try {
    const base = new URL(prefix);
    const probe = new URL(`${prefix}__id__`);
    if (probe.origin !== base.origin || !probe.pathname.endsWith("__id__") || probe.pathname === "/__id__" && !prefix.endsWith("/")) return bad;
    const escaped = (probe.origin + probe.pathname.slice(0, -"__id__".length)).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return { matcher: new RegExp(`^${escaped}${ID_PATTERN}$`), malformed: false };
  } catch {
    return bad;
  }
}
function checkEndpointCeiling(url, declaredEndpoints) {
  const destination = originPath(url);
  const exact = /* @__PURE__ */ new Set();
  const prefixes = [];
  const hints = [];
  const ids = [];
  for (const endpoint of declaredEndpoints || []) {
    const idm = idMatcher(endpoint);
    if (idm) {
      if (idm.matcher) ids.push(idm.matcher);
      continue;
    }
    const matcher = hintMatcher(endpoint);
    if (matcher) {
      hints.push(matcher);
      continue;
    }
    const reduced = originPath(endpoint);
    if (!reduced) continue;
    if (reduced.includes(";")) prefixes.push(reduced);
    else exact.add(reduced);
  }
  if (exact.size === 0 && prefixes.length === 0 && hints.length === 0 && ids.length === 0) {
    return { verdict: "hold", destination, reason: "endpoint-ceiling: no declared endpoints \u2014 fail closed (hold)" };
  }
  if (destination === null) {
    return { verdict: "hold", destination, reason: "endpoint-ceiling: unparseable outbound url \u2014 fail closed (hold)" };
  }
  if (exact.has(destination)) {
    return { verdict: "allow", destination, reason: "ok" };
  }
  if (hints.some((re) => re.test(destination)) || ids.some((re) => re.test(destination))) {
    return { verdict: "allow", destination, reason: "ok" };
  }
  for (const prefix of prefixes) {
    if (destination === prefix || destination.startsWith(`${prefix};`)) {
      return { verdict: "allow", destination, reason: "ok" };
    }
  }
  return {
    verdict: "hold",
    destination,
    reason: `endpoint-ceiling: outbound ${destination} not in declared endpoints \u2014 held at the seal`
  };
}
function coveredByStock(entry, stock) {
  if (typeof entry !== "string") return false;
  if (ID_TAINT.test(entry)) return !idMatcher(entry).malformed && stock.includes(entry);
  const reduced = originPath(entry);
  if (!reduced) return false;
  return checkEndpointCeiling(reduced, stock).verdict === "allow";
}
function resolveEndpointCeiling({ stock, narrowing, declared } = {}) {
  if (stock !== void 0 && stock !== null) {
    if (!Array.isArray(stock) || !stock.length || stock.some((e2) => typeof e2 !== "string" || !originPath(e2) || idMatcher(e2)?.malformed)) {
      throw new TypeError("stockEndpoints must be a non-empty array of parseable endpoint URLs");
    }
  }
  const base = Array.isArray(stock) ? stock : null;
  if (narrowing === void 0) {
    return { endpoints: base || declared || [], narrowed: false, fromStock: Boolean(base) };
  }
  if (!Array.isArray(narrowing) || !narrowing.length || narrowing.some((n2) => typeof n2 !== "string")) {
    throw new TypeError("endpointNarrowing must be a non-empty array of endpoint URLs");
  }
  if (!base) {
    throw new TypeError("endpointNarrowing requires the connector to declare a stock endpoint set (narrowing can't widen)");
  }
  const outside = narrowing.find((n2) => !coveredByStock(n2, base));
  if (outside !== void 0) {
    throw new TypeError(`endpointNarrowing entry "${outside}" is outside the connector's stock endpoint set (narrowing can't widen)`);
  }
  return { endpoints: [...narrowing], narrowed: true, fromStock: true };
}

// core/egress.js
var KEEPALIVE_BUDGET_BYTES = 64 * 1024;
function createKeepaliveTracker(limit = KEEPALIVE_BUDGET_BYTES) {
  let inFlight = 0;
  return {
    inFlight: () => inFlight,
    reserve(bytes) {
      const keepalive = inFlight + bytes <= limit;
      if (keepalive) inFlight += bytes;
      let released = false;
      return {
        keepalive,
        release() {
          if (keepalive && !released) {
            released = true;
            inFlight -= bytes;
          }
        }
      };
    }
  };
}
function fetchInit(method, body) {
  return method === "GET" ? { method: "GET", keepalive: true } : { method: "POST", body, keepalive: true };
}
var INIT_CACHE = ["default", "no-store", "reload", "no-cache", "force-cache"];
var INIT_CREDENTIALS = ["omit", "same-origin", "include"];
var INIT_REFERRER_POLICY = [
  "",
  "no-referrer",
  "no-referrer-when-downgrade",
  "same-origin",
  "origin",
  "strict-origin",
  "origin-when-cross-origin",
  "strict-origin-when-cross-origin",
  "unsafe-url"
];
function sanitizeFetchInit(init) {
  const out = {};
  if (!init || typeof init !== "object") return out;
  if (INIT_CACHE.includes(init.cache)) out.cache = init.cache;
  if (INIT_CREDENTIALS.includes(init.credentials)) out.credentials = init.credentials;
  if (INIT_REFERRER_POLICY.includes(init.referrerPolicy)) out.referrerPolicy = init.referrerPolicy;
  if (typeof init.keepalive === "boolean") out.keepalive = init.keepalive;
  return out;
}
function createCriticalDispatcher({
  ctx,
  endpoints,
  trackers,
  // 030-01: the main-thread unload mapper is connector-generic. Default = GA4's
  // `mapToMp` (byte-unchanged for every existing caller); a worker-mapped connector
  // whose map lives in the chamber (e.g. helix-rum) passes a closure binding its own
  // main-thread mapper — `(event, ctx) => mapToRum(event, ctx, sampling)` — so its
  // unload-critical events (RUM's INP/late-CLS at page-hide) egress correctly instead
  // of being GA4-mis-mapped or dropped.
  mapper = mapToMp,
  budgetBytes,
  onBudgetDrop,
  fetchImpl = typeof fetch !== "undefined" ? fetch : null,
  encode = (s2) => new TextEncoder().encode(s2).length,
  requestMapper,
  // 067-04: when set, an unload send to a destination outside this ceiling is
  // dropped (never sent), so stock/narrowed ceilings also bind teardown.
  ceilingEndpoints,
  // 067-06: shared in-flight keepalive tracker (airlock passes the one its
  // steady-state dispatch uses); absent -> a private one.
  keepaliveTracker = createKeepaliveTracker()
}) {
  const offCeiling = (url) => Array.isArray(ceilingEndpoints) && checkEndpointCeiling(url, ceilingEndpoints).verdict !== "allow";
  let total = 0;
  let dispatched = 0;
  let dropped = 0;
  let overBrowserLimit = 0;
  const optInBudget = typeof budgetBytes === "number" ? budgetBytes : null;
  const n2 = typeof trackers === "number" ? trackers : endpoints ? endpoints.length : 0;
  function dispatch(event) {
    if (typeof requestMapper === "function") {
      const requests = requestMapper(event) || [];
      for (const req of requests) {
        if (offCeiling(req.url)) {
          dropped++;
          continue;
        }
        try {
          const p2 = fetchImpl(req.url, fetchInit(req.method, req.body));
          if (p2 && typeof p2.then === "function") p2.then(() => {
          }, () => {
          });
          dispatched++;
        } catch {
          dropped++;
        }
      }
      return;
    }
    for (let t2 = 0; t2 < n2; t2++) {
      const body = JSON.stringify(mapper(event, ctx));
      const bytes = encode(body);
      if (offCeiling(endpoints[t2])) {
        dropped++;
        continue;
      }
      if (optInBudget !== null && total + bytes > optInBudget) {
        dropped++;
        if (typeof onBudgetDrop === "function") onBudgetDrop({ bytes, used: total, budgetBytes: optInBudget, url: endpoints[t2] });
        continue;
      }
      total += bytes;
      const slot = keepaliveTracker.reserve(bytes);
      const keepalive = slot.keepalive;
      if (!keepalive) overBrowserLimit++;
      try {
        const p2 = fetchImpl(endpoints[t2], keepalive ? { method: "POST", body, keepalive: true } : { method: "POST", body });
        if (p2 && typeof p2.then === "function") {
          p2.then(slot.release, slot.release);
        }
        dispatched++;
      } catch {
        slot.release();
        dropped++;
      }
    }
  }
  return {
    dispatch,
    bytesUsed: () => keepaliveTracker.inFlight(),
    stats: () => ({
      fastDispatched: dispatched,
      fastDropped: dropped,
      fastOverKeepaliveLimit: overBrowserLimit,
      keepaliveBytesUsed: keepaliveTracker.inFlight()
    })
  };
}

// connectors/helix-rum/map.js
var RATE_WEIGHTS = { on: 1, off: 0, high: 10, medium: 100, low: 1e3 };
function resolveWeight({ rate, weight } = {}) {
  if (typeof weight === "number") return weight;
  if (typeof rate === "string" && Object.prototype.hasOwnProperty.call(RATE_WEIGHTS, rate)) {
    return RATE_WEIGHTS[rate];
  }
  return RATE_WEIGHTS.medium;
}
function rumUrl(collectBaseURL, weight) {
  return new URL(`.rum/${weight}`, collectBaseURL).href;
}
function errorFields(event) {
  const data = event && (event.params || event.payload) || {};
  return { source: data.source, target: data.target };
}
var CWV_ATTRIBUTION_FIELDS = [
  // LCPAttribution (lcp.d.ts:14-67) — excludes navigationEntry/
  // lcpResourceEntry/lcpEntry (each PerformanceEntry-shaped).
  "target",
  "url",
  "timeToFirstByte",
  "resourceLoadDelay",
  "resourceLoadDuration",
  "elementRenderDelay",
  // CLSAttribution (cls.d.ts:14-51) — excludes largestShiftEntry (a
  // LayoutShift entry) and largestShiftSource (carries a live DOM Node ref).
  "largestShiftTarget",
  "largestShiftTime",
  "largestShiftValue",
  "loadState",
  // INPAttribution (inp.d.ts:36-155) — excludes processedEventEntries /
  // longAnimationFrameEntries (entry arrays) and longestScript (nests a
  // PerformanceScriptTiming `.entry`; its two safe sub-scalars, `subpart`/
  // `intersectingDuration`, are dropped WHOLESALE along with it by
  // `projectCwv`'s shallow filter rather than partially unwrapped — see that
  // function's doc). `loadState` is shared with CLSAttribution, listed once.
  "interactionTarget",
  "interactionTime",
  "interactionType",
  "nextPaintTime",
  "inputDelay",
  "processingDuration",
  "presentationDelay",
  "totalScriptDuration",
  "totalStyleAndLayoutDuration",
  "totalPaintDuration",
  "totalUnattributedDuration"
];
function cwvFields(event) {
  const data = event && (event.params || event.payload) || {};
  const fields = { name: data.name, value: data.value };
  for (const key of CWV_ATTRIBUTION_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(data, key)) fields[key] = data[key];
  }
  return fields;
}
function mapToRum(event, ctx, sampling) {
  const body = {
    weight: sampling.weight,
    id: sampling.id,
    referer: ctx && ctx.referer || "",
    checkpoint: event.type,
    t: typeof event.ts === "number" ? event.ts : 0
  };
  if (event.type === "error") return { ...body, ...errorFields(event) };
  if (event.type === "cwv") return { ...body, ...cwvFields(event) };
  return body;
}

// core/query-params.js
function appendParam(query, key, value) {
  if (value === void 0 || value === null) return;
  query.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
}

// core/consent.js
var CONSENT_PURPOSES = [
  "analytics_storage",
  "ad_storage",
  "ad_user_data",
  "ad_personalization",
  "functional",
  "personalization",
  "measurement"
];
var DEFAULT_GRANTED_PURPOSES = Object.freeze(["measurement"]);
function resolveConsent(vector, purpose) {
  if (!CONSENT_PURPOSES.includes(purpose)) return "pending";
  const raw = vector == null ? void 0 : vector[purpose];
  if (typeof raw !== "string") return DEFAULT_GRANTED_PURPOSES.includes(purpose) ? "granted" : "pending";
  const normalized = raw.toLowerCase();
  if (normalized === "granted") return "granted";
  if (normalized === "denied") return "denied";
  return "pending";
}
function egressVerdict(vector, purposes, { strict = false, holdOnDenied = false } = {}) {
  let verdict = "send";
  for (const p2 of purposes || []) {
    const state = resolveConsent(vector, p2);
    if (strict && state !== "granted") return "drop";
    if (state === "pending" && verdict === "send") verdict = "hold";
    if (holdOnDenied && state === "denied" && verdict === "send") verdict = "hold";
  }
  return verdict;
}

// connectors/consent-mode.js
var GCS_PURPOSES = ["ad_storage", "analytics_storage"];
var GCS_DIGIT = { granted: "1", denied: "0" };
function encodeGcs(vector) {
  const states = GCS_PURPOSES.map((purpose) => resolveConsent(vector, purpose));
  if (states.some((state) => state === "pending")) return void 0;
  return `G1${states.map((state) => GCS_DIGIT[state]).join("")}`;
}
var GCD_PURPOSES = ["ad_storage", "analytics_storage", "ad_user_data", "ad_personalization"];
var GCD_LETTER = { granted: "r", denied: "q" };
function isDeniedAllDefault(consentDefault) {
  if (consentDefault === void 0 || consentDefault === null) return true;
  return GCD_PURPOSES.every((purpose) => resolveConsent(consentDefault, purpose) === "denied");
}
function encodeGcd(vector, consentDefault) {
  if (!isDeniedAllDefault(consentDefault)) return void 0;
  const states = GCD_PURPOSES.map((purpose) => resolveConsent(vector, purpose));
  if (states.some((state) => state === "pending")) return void 0;
  const [adStorage, analyticsStorage, adUserData, adPersonalization] = states.map((state) => GCD_LETTER[state]);
  return `13${adStorage}3${analyticsStorage}3${adUserData}3${adPersonalization}5l1`;
}
var NPA_PURPOSES = ["ad_user_data", "ad_personalization"];
function encodeNpa(vector) {
  const granted = NPA_PURPOSES.every((purpose) => resolveConsent(vector, purpose) === "granted");
  return granted ? "0" : "1";
}

// connectors/ga4/gtag.js
var GA4_GTAG_COLLECT_ENDPOINT = "https://www.google-analytics.com/g/collect";
var GA4_GTAG_EVENTS = Object.freeze(["*"]);
var GA4_GTAG_EGRESS_PURPOSES = Object.freeze(["analytics_storage"]);
var PROTOCOL_VERSION = "2";
var CORE_PAYLOAD_KEYS = /* @__PURE__ */ new Set(["page_location", "page_referrer", "page_title"]);
function appendSessionState(query, sessionState) {
  if (!sessionState) return;
  appendParam(query, "sct", sessionState.sct);
  appendParam(query, "seg", sessionState.seg);
  appendParam(query, "_fv", sessionState._fv);
  appendParam(query, "_ss", sessionState._ss);
  appendParam(query, "_nsi", sessionState._nsi);
}
function mapToGtagCollect(event, { measurementId, ctx, endpoint }) {
  const source = event && (event.params || event.payload) || {};
  const query = [];
  appendParam(query, "v", PROTOCOL_VERSION);
  appendParam(query, "tid", measurementId);
  appendParam(query, "cid", ctx && ctx.clientId);
  appendParam(query, "sid", ctx && ctx.sessionId);
  appendSessionState(query, ctx && ctx.sessionState);
  appendParam(query, "en", event && event.type);
  appendParam(query, "dl", source.page_location);
  appendParam(query, "dr", source.page_referrer);
  appendParam(query, "dt", source.page_title);
  for (const [key, value] of Object.entries(source)) {
    if (CORE_PAYLOAD_KEYS.has(key)) continue;
    if (typeof value === "number" && Number.isFinite(value)) {
      appendParam(query, `epn.${key}`, value);
    } else {
      appendParam(query, `ep.${key}`, value);
    }
  }
  appendParam(query, "gcs", encodeGcs(ctx && ctx.consent));
  appendParam(query, "gcd", encodeGcd(ctx && ctx.consent, ctx && ctx.consentDefault));
  const engagementTimeMsec = ctx && typeof ctx.engagementTimeMsec === "number" ? ctx.engagementTimeMsec : 100;
  appendParam(query, "_et", engagementTimeMsec);
  const url = query.length ? `${endpoint}?${query.join("&")}` : String(endpoint);
  return { url, method: "GET" };
}
function createGa4GtagConnector(config = {}) {
  const { measurementId, ctx = {}, endpoint = GA4_GTAG_COLLECT_ENDPOINT } = config;
  const manifest = {
    name: "airlock/ga4-gtag",
    // Catch-all, mirroring connectors/ga4/connector.js's own `events`
    // annotation: gtag maps every event type to /g/collect and accepts
    // arbitrary custom event names by design — enumeration is impossible.
    events: GA4_GTAG_EVENTS,
    // reads = PROJECTION snapshot fields (ADR-0003 default-deny). handle()
    // reads the event PAYLOAD (event.params/event.payload) + host-sourced
    // ctx, never event.snapshot -> EMPTY, same as the MP connector's manifest.
    reads: [],
    capabilities: {
      // Same client_id (_ga) / session_id (_ga_<stream>) identity model as
      // the MP connector (connectors/ga4/connector.js's own declaration) —
      // sourced host-side via connectors/ga4/cookies.js's sourceGa4Ctx,
      // unwired here (config.ctx arrives already-sourced).
      cookies: ["_ga", "_ga_"],
      // it emits one /g/collect GET per event (the ready EgressRequest[] below).
      egress: true
    },
    // ADVISORY endpoint (ADR-0006 — host allow-list wins): the resolved
    // /g/collect endpoint this instance was configured with.
    endpoints: [endpoint],
    // ADR-0007 consent-purpose annotation — gtag's OWN rationale, NOT
    // inherited from createGa4Connector's "no ads/personalization signal it
    // emits" wording (that wording does not hold for gtag, frame-critique
    // note): the beacon DOES carry `gcs`/`gcd` (Consent-Mode STATE/DEFAULTS,
    // 039-02/039-05) — but those fields COMMUNICATE the container's consent
    // DECISION (state carriage); they do not PERFORM ad egress themselves.
    // The beacon's own egress is a single analytics hit to /g/collect, so
    // `analytics_storage` is the sole governing purpose — `gcs`/`gcd` are
    // carried STATE, not a second egress purpose.
    purposes: {
      egress: GA4_GTAG_EGRESS_PURPOSES,
      endpoints: { [endpoint]: ["analytics_storage"] },
      cookies: {
        _ga: ["analytics_storage"],
        _ga_: ["analytics_storage"]
      }
    }
  };
  function init(_caps) {
  }
  function handle(event) {
    return [mapToGtagCollect(event, { measurementId, ctx, endpoint })];
  }
  return { manifest, init, handle };
}

// core/cookie-parse.js
function getCookieValue(cookieString, name) {
  if (typeof cookieString !== "string" || cookieString.length === 0) return void 0;
  for (const pair of cookieString.split(";")) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    if (pair.slice(0, eq).trim() !== name) continue;
    const raw = pair.slice(eq + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return void 0;
}

// connectors/google-ads/cookies.js
var DIGITS = /^\d+$/;
function parseGclAuId(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  const parts = value.split(".");
  if (parts.length < 2) return null;
  const random = parts[parts.length - 2];
  const seconds = parts[parts.length - 1];
  if (!DIGITS.test(random) || !DIGITS.test(seconds)) return null;
  return `${random}.${seconds}`;
}
var CLICK_ID_PARAMS = ["gclid", "wbraid", "gbraid"];
function readClickIds(landingUrl) {
  const out = {};
  if (typeof landingUrl !== "string" || landingUrl.length === 0) return out;
  let searchParams;
  try {
    searchParams = new URL(landingUrl).searchParams;
  } catch {
    return out;
  }
  for (const param of CLICK_ID_PARAMS) {
    const value = searchParams.get(param);
    if (value !== null && value !== "") out[param] = value;
  }
  return out;
}
function sourceGoogleAdsCtx({ cookieString = "", landingUrl = "", adStorageGranted = true } = {}) {
  const ctx = {};
  if (adStorageGranted) {
    const auid = parseGclAuId(getCookieValue(cookieString, "_gcl_au"));
    if (auid !== null) ctx.auid = auid;
  }
  Object.assign(ctx, readClickIds(landingUrl));
  return ctx;
}

// connectors/google-ads/connector.js
var GOOGLE_ADS_CCM_COLLECT_ENDPOINT = "https://www.google.com/ccm/collect";
var PAGE_LOAD_EVENT = "page_view";
var GOOGLE_ADS_EVENTS = Object.freeze([PAGE_LOAD_EVENT]);
var GOOGLE_ADS_EGRESS_PURPOSES = Object.freeze(["ad_storage"]);
function mapToAwCollect(event, { conversionId, ctx, endpoint }) {
  const source = event && (event.params || event.payload) || {};
  const query = [];
  appendParam(query, "tid", conversionId);
  appendParam(query, "en", event && event.type);
  appendParam(query, "dl", source.page_location);
  appendParam(query, "dt", source.page_title);
  appendParam(query, "auid", ctx && ctx.auid);
  appendParam(query, "gclid", ctx && ctx.gclid);
  appendParam(query, "wbraid", ctx && ctx.wbraid);
  appendParam(query, "gbraid", ctx && ctx.gbraid);
  appendParam(query, "gcs", encodeGcs(ctx && ctx.consent));
  appendParam(query, "gcd", encodeGcd(ctx && ctx.consent, ctx && ctx.consentDefault));
  appendParam(query, "npa", encodeNpa(ctx && ctx.consent));
  const url = query.length ? `${endpoint}?${query.join("&")}` : String(endpoint);
  return { url, method: "GET" };
}
function createGoogleAdsConnector(config = {}) {
  const { conversionId, ctx = {}, endpoint = GOOGLE_ADS_CCM_COLLECT_ENDPOINT } = config;
  const manifest = {
    name: "airlock/google-ads",
    // The page-load remarketing beacon fires on page_view (contrast GA4-gtag's `["*"]` catch-all):
    // a captured event of any other type maps to [] — the conversion ping is MVP9 (§A3).
    events: GOOGLE_ADS_EVENTS,
    // `reads` = PROJECTION snapshot fields (ADR-0003 default-deny). handle() reads the event PAYLOAD
    // + host-sourced ctx, never event.snapshot -> EMPTY (same as the GA4/pixel connectors).
    reads: [],
    capabilities: {
      // The first-party conversion-linker cookie airlock READS host-side for `auid` (never writes —
      // §A5). Declared for MVP3 disclosure; sourceGoogleAdsCtx is the (host-side) source.
      cookies: ["_gcl_au"],
      egress: true
    },
    // ADVISORY endpoint (ADR-0006 — host allow-list wins): the resolved ccm/collect endpoint.
    endpoints: [endpoint],
    // ADR-0007 consent-purpose annotation: Google Ads remarketing/conversion egress is governed by
    // `ad_storage` — declaring it here is what lets THE SEAL hold the beacon under `ad_storage`-denial
    // (slice 044-02). `gcs`/`gcd`/`npa` COMMUNICATE the consent decision (carried state), they are
    // not a second egress purpose. The `_gcl_au` read is `ad_storage`-purposed too (AC3's gate).
    purposes: {
      egress: GOOGLE_ADS_EGRESS_PURPOSES,
      endpoints: { [endpoint]: ["ad_storage"] },
      cookies: { _gcl_au: ["ad_storage"] }
    }
  };
  function init(_caps) {
  }
  function handle(event) {
    if (!event || event.type !== PAGE_LOAD_EVENT) return [];
    return [{ ...mapToAwCollect(event, { conversionId, ctx, endpoint }), event }];
  }
  return { manifest, init, handle };
}
function createGoogleAdsRemap({
  conversionId,
  endpoint = GOOGLE_ADS_CCM_COLLECT_ENDPOINT,
  consentDefault,
  readCookieString,
  landingUrl
}) {
  return (event, consent) => {
    const adStorageGranted = resolveConsent(consent, "ad_storage") === "granted";
    const sourced = sourceGoogleAdsCtx({ cookieString: readCookieString(), landingUrl, adStorageGranted });
    return mapToAwCollect(event, { conversionId, ctx: { ...sourced, consent, consentDefault }, endpoint });
  };
}

// core/path-matrix.js
function appendMatrixParam(segments, key, value) {
  if (value === void 0 || value === null) return;
  segments.push(`${encodeURIComponent(key)}=${encodeURIComponent(String(value))}`);
}
function joinMatrixUrl(base, segments) {
  return segments.length ? `${base};${segments.join(";")}` : String(base);
}

// connectors/floodlight/connector.js
var FLOODLIGHT_CCM_COLLECT_ENDPOINT = "https://www.google.com/ccm/collect";
var FLOODLIGHT_ACTIVITY_ENDPOINT = "https://ad.doubleclick.net/activity";
function deriveActivityCeilingEndpoint({ src, activityEndpoint = FLOODLIGHT_ACTIVITY_ENDPOINT } = {}) {
  const segments = [];
  appendMatrixParam(segments, "src", src);
  return joinMatrixUrl(activityEndpoint, segments);
}
var PAGE_LOAD_EVENT2 = "page_view";
var FLOODLIGHT_EVENTS = Object.freeze([PAGE_LOAD_EVENT2]);
var FLOODLIGHT_EGRESS_PURPOSES = Object.freeze(["ad_storage"]);
function mapToDcCollect(event, { conversionId, ctx, endpoint }) {
  const source = event && (event.params || event.payload) || {};
  const query = [];
  appendParam(query, "tid", conversionId);
  appendParam(query, "en", event && event.type);
  appendParam(query, "dl", source.page_location);
  appendParam(query, "dt", source.page_title);
  appendParam(query, "auid", ctx && ctx.auid);
  appendParam(query, "gcs", encodeGcs(ctx && ctx.consent));
  appendParam(query, "gcd", encodeGcd(ctx && ctx.consent, ctx && ctx.consentDefault));
  appendParam(query, "npa", encodeNpa(ctx && ctx.consent));
  const url = query.length ? `${endpoint}?${query.join("&")}` : String(endpoint);
  return { url, method: "GET" };
}
function mapToDcActivity(_event, { src, type, cat, ctx, endpoint }) {
  const segments = [];
  appendMatrixParam(segments, "src", src);
  appendMatrixParam(segments, "type", type);
  appendMatrixParam(segments, "cat", cat);
  appendMatrixParam(segments, "npa", encodeNpa(ctx && ctx.consent));
  appendMatrixParam(segments, "gcs", encodeGcs(ctx && ctx.consent));
  appendMatrixParam(segments, "gcd", encodeGcd(ctx && ctx.consent, ctx && ctx.consentDefault));
  appendMatrixParam(segments, "auiddc", ctx && ctx.auid);
  const url = joinMatrixUrl(endpoint, segments);
  return { url, method: "GET" };
}
function createFloodlightConnector(config = {}) {
  const {
    conversionId,
    // The Floodlight-native activity identity (046-02) — src/type/cat, config-provided exactly like
    // conversionId. `src` also anchors the activity endpoint's declared ceiling prefix, and its mere
    // PRESENCE (below) gates whether the activity beacon/endpoint exist at all.
    src,
    type,
    cat,
    ctx = {},
    endpoint = FLOODLIGHT_CCM_COLLECT_ENDPOINT,
    activityEndpoint = FLOODLIGHT_ACTIVITY_ENDPOINT
  } = config;
  const hasActivityIdentity = src !== void 0 && src !== null;
  const activityCeilingEndpoint = deriveActivityCeilingEndpoint({ src, activityEndpoint });
  const manifest = {
    name: "airlock/floodlight",
    // The page-load beacon fires on page_view (contrast GA4-gtag's `["*"]` catch-all): a captured
    // event of any other type maps to [] — the true conversion activity ping is MVP9 (§A5).
    events: FLOODLIGHT_EVENTS,
    // `reads` = PROJECTION snapshot fields (ADR-0003 default-deny). handle() reads the event PAYLOAD
    // + host-sourced ctx, never event.snapshot -> EMPTY (same as the AW/GA4/pixel connectors).
    reads: [],
    capabilities: {
      // The first-party conversion-linker cookie airlock READS host-side for `auid` (never writes —
      // §A5, via the REUSED sourceGoogleAdsCtx). Declared for MVP3 disclosure.
      cookies: ["_gcl_au"],
      egress: true
    },
    // ADVISORY endpoints (ADR-0006 — host allow-list wins): the fixed `ccm/collect` (046-01, exact
    // origin+path) endpoint ALWAYS; the `;`-matrix `activity` prefix (046-02, segment-anchored prefix
    // match) ONLY when the activity identity is configured (`hasActivityIdentity`) — a `src`-less
    // connector declares a single endpoint, exactly like 046-01 (AC5).
    endpoints: hasActivityIdentity ? [endpoint, activityCeilingEndpoint] : [endpoint],
    // ADR-0007 consent-purpose annotation: each DECLARED page-load beacon's egress is governed by
    // `ad_storage` — declaring it here is what lets THE SEAL hold them under `ad_storage`-denial
    // (046-03). `gcs`/`gcd`/`npa` COMMUNICATE the consent decision (carried state), they are not a
    // second egress purpose. The `_gcl_au` read is `ad_storage`-purposed too (AC3's gate).
    purposes: {
      egress: FLOODLIGHT_EGRESS_PURPOSES,
      endpoints: hasActivityIdentity ? { [endpoint]: ["ad_storage"], [activityCeilingEndpoint]: ["ad_storage"] } : { [endpoint]: ["ad_storage"] },
      cookies: { _gcl_au: ["ad_storage"] }
    }
  };
  function init(_caps) {
  }
  function handle(event) {
    if (!event || event.type !== PAGE_LOAD_EVENT2) return [];
    const requests = [{ ...mapToDcCollect(event, { conversionId, ctx, endpoint }), event, remapKey: "ccm" }];
    if (hasActivityIdentity) {
      requests.push({
        ...mapToDcActivity(event, { src, type, cat, ctx, endpoint: activityEndpoint }),
        event,
        remapKey: "activity"
      });
    }
    return requests;
  }
  return { manifest, init, handle };
}
function createFloodlightRemap({
  conversionId,
  src,
  type,
  cat,
  endpoint = FLOODLIGHT_CCM_COLLECT_ENDPOINT,
  activityEndpoint = FLOODLIGHT_ACTIVITY_ENDPOINT,
  consentDefault,
  readCookieString,
  landingUrl
}) {
  return (event, consent, remapKey) => {
    try {
      const adStorageGranted = resolveConsent(consent, "ad_storage") === "granted";
      const sourced = sourceGoogleAdsCtx({ cookieString: readCookieString(), landingUrl, adStorageGranted });
      const ctx = { ...sourced, consent, consentDefault };
      if (remapKey === "activity") {
        return mapToDcActivity(event, { src, type, cat, ctx, endpoint: activityEndpoint });
      }
      return mapToDcCollect(event, { conversionId, ctx, endpoint });
    } catch {
      return void 0;
    }
  };
}

// connectors/pixel/connector.js
function createPixelConnector(config = {}) {
  const {
    name = "airlock/pixel",
    endpoint,
    eventMap = {},
    paramMap = {},
    egressPurposes = [],
    endpoints,
    capabilities = {}
  } = config;
  const declaredEndpoints = Array.isArray(endpoints) && endpoints.length ? [...new Set(endpoints)] : typeof endpoint === "string" && endpoint.length ? [endpoint] : [];
  const manifest = {
    name,
    events: Object.keys(eventMap),
    reads: [],
    capabilities: { egress: true, ...capabilities },
    endpoints: declaredEndpoints,
    purposes: {
      egress: [...egressPurposes],
      endpoints: Object.fromEntries(declaredEndpoints.map((e2) => [e2, [...egressPurposes]]))
    }
  };
  function init(_caps) {
  }
  function handle(event) {
    const type = event && event.type;
    if (!Object.prototype.hasOwnProperty.call(eventMap, type)) return [];
    const vendorEvent = eventMap[type];
    const source = event && (event.params || event.payload) || {};
    const query = [];
    for (const [queryKey, spec] of Object.entries(paramMap)) {
      if (!spec || typeof spec !== "object") continue;
      let value;
      if (spec.from === "static") value = spec.value;
      else if (spec.from === "event") value = vendorEvent;
      else if (spec.from === "params") value = source[spec.key];
      if (value === void 0 || value === null) continue;
      query.push(`${encodeURIComponent(queryKey)}=${encodeURIComponent(String(value))}`);
    }
    const url = query.length ? `${endpoint}?${query.join("&")}` : String(endpoint);
    return [{ url, method: "GET" }];
  }
  return { manifest, init, handle };
}

// connectors/pixel/advanced-matching.js
var collapse = (v2) => String(v2).trim().toLowerCase().replace(/[\s\p{P}]/gu, "");
var NORMALIZERS = {
  em: (v2) => String(v2).trim().toLowerCase(),
  ph: (v2) => String(v2).replace(/[^0-9]/g, "").replace(/^0+/, ""),
  fn: collapse,
  ln: collapse,
  db: (v2) => String(v2).replace(/[^0-9]/g, ""),
  ge: (v2) => String(v2).trim().toLowerCase().slice(0, 1),
  ct: collapse,
  st: collapse,
  zp: (v2) => collapse(v2).slice(0, 5),
  country: collapse,
  external_id: (v2) => String(v2)
};
var ADVANCED_MATCHING_FIELDS = Object.freeze(Object.keys(NORMALIZERS));
function mergeAdvancedMatching(requests, udHashes) {
  if (!requests || !requests.length || !udHashes) return requests;
  const params = [];
  for (const field of Object.keys(udHashes)) {
    const hex = udHashes[field];
    if (hex === void 0 || hex === null || hex === "") continue;
    params.push(`${encodeURIComponent(`ud[${field}]`)}=${encodeURIComponent(String(hex))}`);
  }
  if (!params.length) return requests;
  const suffix = params.join("&");
  return requests.map((req) => {
    if (!req || typeof req.url !== "string") return req;
    const sep = req.url.includes("?") ? "&" : "?";
    return { ...req, url: `${req.url}${sep}${suffix}` };
  });
}

// core/payload-governance.js
var DEFAULT_DENYLIST = [
  "password",
  "passwd",
  "pwd",
  "cvv",
  "cvv2",
  "cvc",
  "ssn",
  "social_security_number",
  "card_number",
  "cardnumber",
  "credit_card",
  "creditcard",
  "cc_number"
];
function resolveDenylist(override, extension) {
  if (override !== void 0 && override !== false && !(Array.isArray(override) && override.every((k2) => typeof k2 === "string"))) {
    throw new TypeError("payloadDenylistOverride must be false or an array of strings");
  }
  const overridden = override !== void 0;
  const base = overridden ? override || [] : DEFAULT_DENYLIST;
  const out = { list: [...base, ...extension || []], overridden };
  if (overridden) out.reason = override === false ? "built-in-off" : "built-in-replaced";
  return out;
}
function findKeyCaseInsensitive(obj2, name) {
  if (obj2 == null || typeof obj2 !== "object") return void 0;
  const lower = name.toLowerCase();
  for (const key of Object.keys(obj2)) {
    if (key.toLowerCase() === lower) return key;
  }
  return void 0;
}
function matchingKeysCaseInsensitive(obj2, name) {
  if (obj2 == null || typeof obj2 !== "object") return [];
  const lower = name.toLowerCase();
  return Object.keys(obj2).filter((key) => key.toLowerCase() === lower);
}
function stripDottedPath(governed, segments) {
  let cur = governed;
  const actualKeys = [];
  for (let i2 = 0; i2 < segments.length - 1; i2++) {
    const key = findKeyCaseInsensitive(cur, segments[i2]);
    if (key === void 0) return false;
    actualKeys.push(key);
    cur = cur[key];
  }
  const leafKeys = matchingKeysCaseInsensitive(cur, segments[segments.length - 1]);
  if (leafKeys.length === 0) return false;
  let node = governed;
  for (const key of actualKeys) {
    node[key] = { ...node[key] };
    node = node[key];
  }
  for (const leafKey of leafKeys) delete node[leafKey];
  return true;
}
function governPayload(params, denylist) {
  const entries = Array.isArray(denylist) ? denylist.filter((e2) => typeof e2 === "string" && e2.length > 0) : [];
  if (entries.length === 0) return { governed: params, stripped: [] };
  try {
    const governed = { ...params };
    const stripped = [];
    for (const entry of entries) {
      if (entry.includes(".")) continue;
      const keys = matchingKeysCaseInsensitive(governed, entry);
      if (keys.length) {
        for (const key of keys) delete governed[key];
        stripped.push(entry);
      }
    }
    for (const entry of entries) {
      if (!entry.includes(".")) continue;
      const segments = entry.split(".").filter(Boolean);
      if (segments.length < 2) continue;
      if (stripDottedPath(governed, segments)) stripped.push(entry);
    }
    return { governed: stripped.length ? governed : params, stripped };
  } catch {
    try {
      return { governed: { ...params }, stripped: [], error: true };
    } catch {
      return { governed: params, stripped: [], error: true };
    }
  }
}

// core/stock-context.js
var STOCK_CONTEXT_MESSAGE = "stock-context";
var STOCK_CONTEXT_GROUPS = Object.freeze(["web", "device", "environment", "placeContext"]);
var pick = (out, key, value) => {
  if (value !== void 0 && value !== null && value !== "") out[key] = value;
};
function webGroup(win) {
  const out = {};
  const loc = win.location;
  if (loc) {
    pick(out, "url", loc.href);
    pick(out, "origin", loc.origin);
    pick(out, "protocol", loc.protocol);
    pick(out, "host", loc.host);
    pick(out, "hostname", loc.hostname);
    pick(out, "pathname", loc.pathname);
    pick(out, "search", loc.search);
    pick(out, "hash", loc.hash);
  }
  const doc = win.document;
  if (doc) {
    if (typeof doc.referrer === "string") out.referrer = doc.referrer;
    pick(out, "title", doc.title);
  }
  return out;
}
var ORIENTATIONS = ["portrait", "landscape"];
function screenOrientation(win, screen) {
  const type = screen.orientation && screen.orientation.type;
  if (typeof type === "string" && ORIENTATIONS.includes(type.split("-")[0])) return type;
  try {
    const matchMedia = win.matchMedia;
    if (typeof matchMedia !== "function") return void 0;
    for (const name of ORIENTATIONS) {
      const result = matchMedia.call(win, `(orientation: ${name})`);
      const matches = result && typeof result === "object" ? result.matches : void 0;
      if (typeof matches !== "boolean") throw new TypeError("malformed");
      if (matches) return name;
    }
  } catch {
    console.warn("airlock: stock-context orientation fallback unavailable; screenOrientation omitted");
  }
  return void 0;
}
function deviceGroup(win) {
  const out = {};
  const s2 = win.screen;
  if (s2) {
    pick(out, "screenWidth", s2.width);
    pick(out, "screenHeight", s2.height);
    pick(out, "screenOrientation", screenOrientation(win, s2));
    pick(out, "colorDepth", s2.colorDepth);
  }
  pick(out, "pixelRatio", win.devicePixelRatio);
  return out;
}
function environmentGroup(win) {
  const out = {};
  const root = win.document && win.document.documentElement;
  const rootWidth = root && root.clientWidth;
  const rootHeight = root && root.clientHeight;
  pick(out, "viewportWidth", rootWidth === 0 || rootWidth ? rootWidth : win.innerWidth);
  pick(out, "viewportHeight", rootHeight === 0 || rootHeight ? rootHeight : win.innerHeight);
  pick(out, "visibilityState", win.document && win.document.visibilityState);
  const n2 = win.navigator;
  if (n2) {
    pick(out, "userAgent", n2.userAgent);
    pick(out, "language", n2.language);
    if (Array.isArray(n2.languages) || n2.languages && typeof n2.languages.length === "number") {
      out.languages = Array.from(n2.languages);
    }
    if (typeof n2.cookieEnabled === "boolean") out.cookieEnabled = n2.cookieEnabled;
    pick(out, "doNotTrack", n2.doNotTrack);
    const uad = n2.userAgentData;
    if (uad) {
      pick(out, "platform", uad.platform);
      if (typeof uad.mobile === "boolean") out.mobile = uad.mobile;
      if (Array.isArray(uad.brands)) out.brands = uad.brands.map((b2) => `${b2.brand}/${b2.version}`);
    }
  }
  return out;
}
var pad = (n2, w2 = 2) => String(Math.abs(n2)).padStart(w2, "0");
function placeContextGroup(now) {
  const d2 = now();
  const off = d2.getTimezoneOffset();
  const sign = off > 0 ? "-" : "+";
  const local = `${d2.getFullYear()}-${pad(d2.getMonth() + 1)}-${pad(d2.getDate())}T${pad(d2.getHours())}:${pad(d2.getMinutes())}:${pad(d2.getSeconds())}.${pad(d2.getMilliseconds(), 3)}${sign}${pad(Math.trunc(off / 60))}:${pad(off % 60)}`;
  const out = { localTime: local, timezoneOffset: off };
  try {
    pick(out, "timeZone", Intl.DateTimeFormat().resolvedOptions().timeZone);
  } catch {
  }
  return out;
}
var COLLECTORS = {
  web: (win) => webGroup(win),
  device: (win) => deviceGroup(win),
  environment: (win) => environmentGroup(win),
  placeContext: (_win, now) => placeContextGroup(now)
};
function collectStockContext({ groups = STOCK_CONTEXT_GROUPS, denylist = [], win = globalThis, now = () => /* @__PURE__ */ new Date(), builtin = DEFAULT_DENYLIST } = {}) {
  const wanted = Array.isArray(groups) ? groups.filter((g2) => Object.hasOwn(COLLECTORS, g2)) : [];
  const context = {};
  for (const group of new Set(wanted)) {
    let record;
    try {
      record = COLLECTORS[group](win, now);
    } catch {
      record = {};
    }
    context[group] = record;
  }
  return governStockContext(context, denylist, builtin);
}
function governStockContext(context, denylist = [], builtin = DEFAULT_DENYLIST) {
  const entries = [...builtin, ...Array.isArray(denylist) ? denylist : []];
  const out = {};
  for (const [group, record] of Object.entries(context)) out[group] = governPayload(record, entries).governed;
  return governPayload(out, entries).governed;
}
function stockContextFingerprint(context) {
  const copy = { ...context };
  if (copy.placeContext) {
    const { localTime: _t, ...rest } = copy.placeContext;
    copy.placeContext = rest;
  }
  return JSON.stringify(copy);
}
var EMPTY_STOCK_CONTEXT = Object.freeze({});

// core/airlock.js
function consoleDiagnostic(record) {
  const fn = record.level === "error" ? console.error : console.warn;
  fn("airlock:", record);
}
var EGRESS_TEXT_ENCODER = new TextEncoder();
var MAX_HELD_BEACONS = 200;
function createAirlock({
  trackers,
  workFactor,
  endpoints,
  // 067-04 (ADR-0062 point 7): the connector's declared STOCK destination set
  // (its default ceiling) and the site's optional opt-in `endpointNarrowing`
  // (a non-empty subset, never wider). Both absent -> `endpoints` stays the
  // ceiling, exactly as before.
  stockEndpoints,
  endpointNarrowing,
  ctx,
  unloadCritical,
  onDiagnostic,
  consent = null,
  egressPurposes: declaredEgressPurposes = [],
  consentStrict = false,
  // 067-02 (ADR-0062 exception a, owner decision D2): a per-connector switch.
  // Only the exact value `false` turns the default hold off; with it off and no
  // `consent` wired, the seal is skipped and the connector sends as stock does.
  consentHold,
  // 045-01 (ADR-0023 Option E): the per-connector `holdOnDenied` opt-in,
  // mirroring `consentStrict` above. When true, a DENIED governing egress
  // purpose HOLDS (buffer + flush-on-grant) instead of the default send —
  // grounded per vendor by the consumer (g-ads 044-02), never blanket-by-
  // purpose. Default false -> the seal behaves exactly as today (denied ->
  // send). Threaded to all three `egressVerdict` sites below.
  holdOnDenied = false,
  // 045-01: the per-connector main-thread RE-MAPPER a `holdOnDenied` consumer
  // supplies — `(event, consentVector, remapKey?) => EgressRequest`. On a
  // grant-flush, a beacon HELD under denial is REBUILT from its source event
  // under the now-current consent/ctx (fresh `auid`, granted `gcs`/`npa`)
  // instead of re-sending the stale under-denial `{url,body}` (which would
  // fire an unattributable "user-declined" beacon — ADR-0023's load-bearing
  // correction). Absent -> a held beacon falls back to the 017-03 verbatim
  // re-send. This slice wires NO real connector; 044-02 supplies g-ads' `remap`.
  // 045-03 (ADR-0024): the optional third `remapKey` arg lets a single
  // key-aware `remap` disambiguate WHICH of a fan-out connector's N held
  // beacons is being rebuilt (`EgressRequest.remapKey`, connector.d.ts) — a
  // 1:1 remap that ignores the third arg is byte-unchanged.
  remap,
  payloadDenylist = [],
  // 067-09 (ADR-0062 exception b, owner decision D3): the ONLY way to turn the
  // built-in credentials denylist off (`false`) or replace it (an array of field
  // names). Absent -> the built-in default stays on. A host `payloadDenylist`
  // never disables it; it still extends whatever base this selects.
  payloadDenylistOverride,
  // Connector-selection seam (spec 026-01 AC3, resolving the "GA4-hardcoded
  // connector factory + worker URL" gap; spec 025-03 AC6 adds a THIRD
  // branch): `connector: "pixel"` hosts `connectors/pixel/connector.js`'s
  // createPixelConnector via `core/pixel-chamber.worker.js`; `connector:
  // "dom"` hosts airlock's own worker-side DOM mirror
  // (`core/worker-dom/mirror.js`) via `core/dom-chamber.worker.js` — instead
  // of the default GA4 chamber. Both non-GA4 branches generalize the
  // `worker.postMessage({type:"init", …})` payload below to carry
  // `connectorConfig` VERBATIM (a free-form bag the specific chamber
  // interprets — the pixel chamber reads its declarative config fields, the
  // dom chamber reads `{authorSource, elements, workUs}`) instead of the
  // GA4-shaped `{trackers, workFactor, endpoints, ctx}` fields. Omitted (or
  // any value other than "pixel"/"dom") -> the GA4 default path,
  // BYTE-UNCHANGED (a regression test pins the worker URL + the exact init
  // message shape for both GA4 AND pixel).
  connector,
  connectorConfig,
  // 040-02 (ADR-0021 Option C): the OPTIONAL core-egress coalescing hook —
  // `(requests: EgressRequest[]) => EgressRequest[]` — a connector-agnostic
  // main-thread seam a caller may inject to merge same-endpoint (origin+path)
  // `ready` requests within ONE lock-through cycle, AFTER the per-request
  // egress verdict + endpoint-ceiling gates and BEFORE dispatch (never across
  // cycles, never on inputs those gates already dropped/held). Absent, or not
  // a function -> NO-COALESCE (the default): every survivor dispatches as its
  // own `fetch`, byte-identical to pre-040-02 behavior. This slice wires ONLY
  // the seam; the GA4-specific batching strategy is a later connector-level
  // concern (040-03), not this parameter. Distinct from — and NOT wired to —
  // `core/coalescing-broker.js` (Alloy's identity-mint deduper on a different,
  // round-trip path; ADR-0021 Amendment 2026-09-09).
  coalesce,
  // 067-07 (ADR-0062 point 2): the host-collected stock-context channel. Off
  // (undefined/false) -> nothing collected or posted, byte-unchanged. `true`
  // -> every group (the stock default); `{ groups, denylist }` narrows it.
  // Posted as its own `stock-context` message, never inside an event batch.
  stockContext,
  // 067-06 (ADR-0062 point 6): OPT-IN tighter keepalive budget for the unload
  // fast path. Absent -> nothing is dropped for the browser's 64 KiB limit.
  keepaliveBudgetBytes
}) {
  const diagnose = typeof onDiagnostic === "function" ? onDiagnostic : consoleDiagnostic;
  const inspectorTag = (Math.random().toString(36).slice(2) + "000000").slice(0, 6);
  let beaconSeq = 0;
  const resolved = resolveDenylist(payloadDenylistOverride, payloadDenylist);
  const effectiveDenylist = resolved.list;
  if (resolved.overridden) {
    diagnose({ level: "warn", kind: "payload-governance", disposition: "denylist-overridden", reason: resolved.reason });
  }
  function governParams(params) {
    if (!effectiveDenylist.length) return params;
    const { governed, stripped, error } = governPayload(params, effectiveDenylist);
    if (error) {
      diagnose({ level: "error", kind: "payload-governance", disposition: "skipped", reason: "govern-failed" });
    }
    for (const field of stripped) {
      diagnose({ level: "warn", kind: "payload-governance", disposition: "stripped", field });
    }
    return governed;
  }
  const ceilingEndpoints = resolveEndpointCeiling({ stock: stockEndpoints, narrowing: endpointNarrowing, declared: endpoints }).endpoints;
  const ceiling = ceilingEndpoints.map(originPath).filter(Boolean);
  let consentVector = consent || {};
  const heldBeacons = [];
  const consentHoldOff = consentHold === false;
  const egressPurposes = consentHoldOff && !consent ? [] : declaredEgressPurposes;
  let consentInputWired = Boolean(consent);
  let noInputWarned = false;
  if (consentHoldOff && !consent && declaredEgressPurposes.length) {
    diagnose({
      level: "warn",
      kind: "consent",
      disposition: "hold-off",
      reason: "consentHold: false \u2014 the consent hold is off for this connector; it sends without waiting for consent"
    });
  }
  const holdBeacon = (item) => {
    heldBeacons.push(item);
    while (heldBeacons.length > MAX_HELD_BEACONS) {
      const dropped = heldBeacons.shift();
      diagnose({
        level: "warn",
        kind: "consent",
        disposition: "dropped",
        purpose: egressPurposes.join(","),
        reason: `consent hold ring full (cap ${MAX_HELD_BEACONS}) \u2014 oldest held beacon dropped`,
        beaconId: dropped.beaconId
      });
    }
  };
  const identityCache = /* @__PURE__ */ Object.create(null);
  const log = [];
  const projection = /* @__PURE__ */ Object.create(null);
  const ring = [];
  let seq = 0;
  let dispatched = 0;
  let scheduled = false;
  const criticalTypes = new Set(unloadCritical || []);
  if (connector === "helix-rum" && !(connectorConfig && connectorConfig.sampling)) {
    console.error(
      "airlock: helix-rum instance constructed without connectorConfig.sampling \u2014 its unload CWV would fall back to GA4 mapping; bootHelixRum must pass { sampling: { weight, id } }."
    );
  }
  const pixelUnloadConnector = connector === "pixel" ? createPixelConnector((({ advancedMatching, ...rest }) => rest)(connectorConfig || {})) : null;
  const keepaliveTracker = createKeepaliveTracker();
  const sendTracked = (req) => {
    const bytes = req.method === "GET" || req.body == null ? 0 : EGRESS_TEXT_ENCODER.encode(req.body).length;
    const slot = keepaliveTracker.reserve(bytes);
    const init = fetchInit(req.method, req.body);
    if (!slot.keepalive) delete init.keepalive;
    let p2;
    try {
      p2 = fetch(req.url, init);
    } catch (err) {
      slot.release();
      throw err;
    }
    if (p2 && typeof p2.then === "function") p2.then(slot.release, slot.release);
    return p2;
  };
  const critical = createCriticalDispatcher({
    keepaliveTracker,
    ctx,
    endpoints,
    trackers,
    // 067-04: the unload path honors a stock/narrowed ceiling too. Passed only
    // when a stock set is declared, so other callers' unload path is unchanged.
    ...stockEndpoints ? { ceilingEndpoints } : {},
    ...typeof keepaliveBudgetBytes === "number" ? {
      budgetBytes: keepaliveBudgetBytes,
      onBudgetDrop: ({ bytes, budgetBytes, url }) => diagnose({
        level: "warn",
        kind: "keepalive-budget",
        disposition: "dropped",
        destination: url,
        reason: `opt-in keepalive budget ${budgetBytes} B exceeded (${bytes} B send) \u2014 unload send dropped`
      })
    } : {},
    ...connector === "helix-rum" && connectorConfig && connectorConfig.sampling ? { mapper: (event, mapCtx) => mapToRum(event, mapCtx, connectorConfig.sampling) } : {},
    // 042-01: ga4-gtag's map lives entirely in its own pure `handle` (no
    // main-thread `mapper` reshape needed, unlike helix-rum above) — the
    // SAME `EgressRequest[]`-returning function `core/ga4-gtag-chamber.worker.js`
    // hosts via `createConnectorHost`. Constructed ONCE here (not per dispatch),
    // mirroring the helix-rum branch's own single construction. `handle` is a
    // closure over `measurementId`/`ctx`/`endpoint` (no `this`), so passing it
    // directly as `requestMapper` is safe.
    ...connector === "ga4-gtag" ? { requestMapper: createGa4GtagConnector(connectorConfig || {}).handle } : {},
    // 048-01: google-ads is the SAME worker-mapped, GET-egress class as ga4-gtag — its
    // `handle` is a closure over `conversionId`/`ctx`/`endpoint` (no `this`), so passing
    // it directly as `requestMapper` is safe, mirroring the ga4-gtag branch above
    // verbatim (the unload/pushCritical GET tail for the AW ccm/collect beacon).
    ...connector === "google-ads" ? { requestMapper: createGoogleAdsConnector(connectorConfig || {}).handle } : {},
    // 048-02: floodlight is the SAME worker-mapped, GET-egress class as google-ads/ga4-gtag — its
    // `handle` is a closure over `conversionId`/`src`/`type`/`cat`/`ctx`/`endpoint`/`activityEndpoint`
    // (no `this`), so passing it directly as `requestMapper` is safe, mirroring the google-ads branch
    // above verbatim (the unload/pushCritical GET tail for BOTH DC beacon forms — ccm/collect always,
    // plus the `;`-matrix activity beacon when `src` is configured — `handle` fans out to both).
    ...connector === "floodlight" ? { requestMapper: createFloodlightConnector(connectorConfig || {}).handle } : {},
    // 042-02: generalizes the SAME mechanism to pixel. pixel's `handle` reads
    // NO `ctx` at all (only the declarative `{endpoint, eventMap, paramMap}`
    // config, unlike gtag's `ctx`-reading `handle` above) — the SIMPLER case,
    // still a pure closure over `config` (no `this`), so passing it directly
    // as `requestMapper` is safe. Constructed ONCE here, mirroring both
    // branches above. An unmapped `event.type` -> `handle` returns `[]`,
    // which `critical.dispatch` already tolerates as a clean no-op (042-01
    // AC2).
    //
    // 026-04 (ADR-0022): the pixel unload `requestMapper` merges the cached
    // advanced-matching hashes into the closing `/tr` GET — SYNCHRONOUSLY (read
    // the `identityCache`, no await; the eager hashing already warmed it). The
    // connector's own `handle` stays identity-agnostic (it built the base
    // `/tr`); `mergeAdvancedMatching` appends `ud[...]` per-field (a still-cold
    // field is omitted, never blanked, never raw). `pixelUnloadConnector` is
    // built ONCE from an advancedMatching-stripped config (defense: the connector
    // never even receives the raw boot identity).
    ...connector === "pixel" ? {
      requestMapper: (event) => mergeAdvancedMatching(pixelUnloadConnector.handle(event), identityCache)
    } : {}
  });
  const criticalDispatchGated = (d2) => {
    if (egressPurposes.length) {
      const v2 = egressVerdict(consentVector, egressPurposes, { strict: consentStrict, holdOnDenied });
      if (v2 !== "send") {
        diagnose({
          level: "warn",
          kind: "consent",
          disposition: "dropped",
          purpose: egressPurposes.join(","),
          reason: "sync/unload path \u2014 un-granted purpose dropped (no hold at teardown)"
        });
        return;
      }
    }
    critical.dispatch({ ...d2, params: governParams(d2.params) });
  };
  const worker = connector === "pixel" ? new Worker(new URL("./pixel-chamber.worker.js", import.meta.url), { type: "module" }) : connector === "dom" ? new Worker(new URL("./dom-chamber.worker.js", import.meta.url), { type: "module" }) : connector === "helix-rum" ? new Worker(new URL("./helix-rum-chamber.worker.js", import.meta.url), { type: "module" }) : connector === "ga4-gtag" ? new Worker(new URL("./ga4-gtag-chamber.worker.js", import.meta.url), { type: "module" }) : connector === "google-ads" ? new Worker(new URL("./google-ads-chamber.worker.js", import.meta.url), { type: "module" }) : connector === "floodlight" ? new Worker(new URL("./floodlight-chamber.worker.js", import.meta.url), { type: "module" }) : new Worker(new URL("./chamber.worker.js", import.meta.url), { type: "module" });
  worker.postMessage(
    connector === "floodlight" ? { type: "init", connectorConfig: connectorConfig || {} } : connector === "pixel" || connector === "dom" || connector === "helix-rum" || connector === "ga4-gtag" || connector === "google-ads" ? { type: "init", ...connectorConfig || {} } : { type: "init", trackers, workFactor, endpoints, ctx }
  );
  const stockOpts = stockContext === true ? {} : stockContext && typeof stockContext === "object" ? stockContext : null;
  let disposed = false;
  let stockFingerprint = null;
  let stockTimer = null;
  const STOCK_EVENTS = ["popstate", "hashchange", "resize", "orientationchange", "visibilitychange"];
  function refreshStockContext() {
    if (!stockOpts || disposed) return;
    const context = collectStockContext({ ...stockOpts, builtin: resolved.overridden ? resolveDenylist(payloadDenylistOverride).list : DEFAULT_DENYLIST });
    if (!Object.keys(context).length) return;
    const fp = stockContextFingerprint(context);
    if (fp === stockFingerprint) return;
    stockFingerprint = fp;
    worker.postMessage({ type: STOCK_CONTEXT_MESSAGE, context });
  }
  function onStockChange() {
    if (stockTimer !== null) return;
    stockTimer = setTimeout(() => {
      stockTimer = null;
      refreshStockContext();
    }, 150);
  }
  if (stockOpts) {
    refreshStockContext();
    if (typeof addEventListener === "function") {
      for (const t2 of STOCK_EVENTS) addEventListener(t2, onStockChange, { passive: true });
    }
  }
  worker.onmessage = (e2) => {
    const data = e2.data;
    if (data && data.type === "identity" && data.ud && typeof data.ud === "object") {
      for (const field of Object.keys(data.ud)) {
        const hex = data.ud[field];
        if (hex != null) identityCache[field] = hex;
      }
      return;
    }
    const ready = data && data.ready;
    if (ready) {
      const holdIfOffCeiling = (url) => {
        if (!ceiling.length) return false;
        const c2 = checkEndpointCeiling(url, ceilingEndpoints);
        if (c2.verdict === "hold") {
          diagnose({ level: "error", kind: "endpoint-ceiling", disposition: "held", destination: c2.destination, reason: c2.reason });
          return true;
        }
        return false;
      };
      const dispatch = (req) => {
        sendTracked(req).then(
          () => {
            dispatched++;
          },
          () => {
            dispatched++;
            const isPost = req.method !== "GET";
            diagnose({
              level: "warn",
              kind: "egress-failure",
              destination: originPath(req.url),
              method: isPost ? "POST" : "GET",
              ...isPost && req.body != null ? { bytes: EGRESS_TEXT_ENCODER.encode(req.body).length } : {}
            });
          }
        );
      };
      const survivors = [];
      for (const r2 of ready) {
        if (egressPurposes.length) {
          const v2 = egressVerdict(consentVector, egressPurposes, { strict: consentStrict, holdOnDenied });
          if (v2 === "drop") {
            diagnose({
              level: "warn",
              kind: "consent",
              disposition: "dropped",
              purpose: egressPurposes.join(","),
              reason: "strict regime \u2014 un-granted purpose dropped"
            });
            continue;
          }
          if (v2 === "hold") {
            const beaconId = `${inspectorTag}#${beaconSeq += 1}`;
            const canRemap = holdOnDenied && typeof remap === "function" && r2.event != null;
            if (canRemap) {
              holdBeacon({ event: r2.event, remap: true, beaconId, remapKey: r2.remapKey });
            } else {
              holdBeacon({ url: r2.url, method: r2.method, body: r2.body, beaconId });
            }
            const deniedCause = holdOnDenied && egressPurposes.some((p2) => resolveConsent(consentVector, p2) === "denied");
            const stateWord = deniedCause ? "denied" : "pending";
            let heldReason;
            if (canRemap) {
              heldReason = `purpose ${stateWord} under holdOnDenied \u2014 held at the seal; re-maps on grant`;
            } else if (holdOnDenied) {
              heldReason = `purpose ${stateWord} under holdOnDenied \u2014 held at the seal; NO re-map wired (source event or remap fn missing) \u2014 flush will RE-SEND the under-consent payload verbatim`;
            } else {
              heldReason = "purpose pending \u2014 held at the seal";
            }
            if (!consentInputWired && !noInputWarned) {
              noInputWarned = true;
              diagnose({
                level: "warn",
                kind: "consent",
                disposition: "held",
                purpose: egressPurposes.join(","),
                reason: "no consent input wired \u2014 events are held until consent is granted; pass `consent` or call setConsent (consentHold: false turns the hold off)"
              });
            }
            diagnose({
              level: "warn",
              kind: "consent",
              disposition: "held",
              purpose: egressPurposes.join(","),
              reason: heldReason,
              beaconId,
              destination: r2.url
            });
            continue;
          }
        }
        if (holdIfOffCeiling(r2.url)) continue;
        survivors.push(r2);
      }
      if (typeof coalesce !== "function") {
        for (const r2 of survivors) {
          dispatch(r2);
        }
      } else {
        const groups = /* @__PURE__ */ new Map();
        for (const r2 of survivors) {
          const key = originPath(r2.url);
          if (!groups.has(key)) groups.set(key, []);
          groups.get(key).push(r2);
        }
        for (const groupRequests of groups.values()) {
          const outputs = coalesce(groupRequests) || [];
          for (const out of outputs) {
            if (holdIfOffCeiling(out.url)) continue;
            dispatch(out);
          }
        }
      }
    }
    const dropped = data && data.dropped;
    if (dropped && dropped.length) {
      for (const d2 of dropped) {
        diagnose({ level: "warn", kind: "dropped", type: d2.type, reason: d2.reason, index: d2.index });
      }
    }
  };
  worker.onerror = (err) => {
    diagnose({
      level: "error",
      kind: "chamber-error",
      message: err && err.message != null ? err.message : String(err),
      ...err && err.filename != null ? { filename: err.filename } : {},
      ...err && err.lineno != null ? { lineno: err.lineno } : {}
    });
  };
  const sendBatch = (batch) => {
    if (!effectiveDenylist.length) {
      worker.postMessage({ type: "events", batch });
      return;
    }
    const governedBatch = batch.map((d2) => ({ ...d2, params: governParams(d2.params) }));
    worker.postMessage({ type: "events", batch: governedBatch });
  };
  const drain = () => {
    scheduled = false;
    if (!ring.length) return;
    const batch = ring.splice(0, 50);
    sendBatch(batch);
    if (ring.length) schedule();
  };
  function schedule() {
    if (!scheduled) {
      scheduled = true;
      requestIdleCallback(drain, { timeout: 50 });
    }
  }
  const unloadFlush = () => {
    if (!ring.length) return;
    const remaining = ring.splice(0, ring.length);
    remaining.sort(
      (a2, b2) => (criticalTypes.has(b2.type) ? 1 : 0) - (criticalTypes.has(a2.type) ? 1 : 0)
    );
    for (const d2 of remaining) criticalDispatchGated({ type: d2.type, params: d2.params, ts: d2.ts });
  };
  function onVisibilityChange() {
    if (typeof document !== "undefined" && document.visibilityState === "hidden") unloadFlush();
  }
  if (typeof addEventListener === "function") {
    addEventListener("visibilitychange", onVisibilityChange);
    addEventListener("pagehide", unloadFlush);
  }
  function dispose() {
    if (disposed) return;
    disposed = true;
    if (typeof removeEventListener === "function") {
      removeEventListener("visibilitychange", onVisibilityChange);
      removeEventListener("pagehide", unloadFlush);
      if (stockOpts) for (const t2 of STOCK_EVENTS) removeEventListener(t2, onStockChange);
    }
    if (stockTimer !== null) {
      clearTimeout(stockTimer);
      stockTimer = null;
    }
    if (worker && typeof worker.terminate === "function") worker.terminate();
  }
  return {
    /**
     * Interaction-path entry: append + fold + enqueue. O(1), no mapping.
     *
     * Accepts the PINNED contract shape `push({ event: "name", ...params })`
     * (contracts/push-api.md): the reserved `event` key is the GA4 event name,
     * every other key is a param. We normalize to the internal `{ type, params }`
     * descriptor here — the log/projection/ring/worker and the golden `mapToMp` all
     * stay on `{ type, params }`, so reconciling the surface is a one-line unpack.
     */
    push(evt) {
      const { event: type, ...params } = evt || {};
      if (typeof type !== "string" || type.length === 0) {
        console.warn("airlock: push() dropped \u2014 missing/empty `event` name", evt);
        return;
      }
      const descriptor = { seq: seq++, type, ts: performance.now(), params };
      log.push(descriptor);
      projection[type] = descriptor;
      ring.push(descriptor);
      schedule();
    },
    /**
     * Unload-critical entry (OQ10 fast path): map + send SYNCHRONOUSLY on the main
     * thread, right now, bypassing the worker. Call from an outbound-link click or
     * a `pagehide`/`beforeunload` handler for the canonical last beacon — the event
     * generated inside the unload window that the async worker path would lose.
     * Steady-state events MUST use `push()`; this path is INP-unsafe by design and
     * only justified when the page is going away.
     */
    pushCritical(evt) {
      const { event: type, ...params } = evt || {};
      if (typeof type !== "string" || type.length === 0) {
        console.warn("airlock: pushCritical() dropped \u2014 missing/empty `event` name", evt);
        return;
      }
      criticalDispatchGated({ type, params, ts: performance.now() });
    },
    /**
     * 017-03 AC2 (ADR-0007 point ③ — THIS slice's own main-thread
     * consent-update path; NOT 017-01's deferred worker `ctx` re-send, which
     * governs only the mapper reshape ① and stays deferred). Merges `vector`
     * into the mutable main-thread consent state. On a hold→send edge for a
     * HELD egress purpose (now granted), the buffered beacons are FLUSHED:
     *   - a 017-03 RE-SEND item re-`fetch`es its already-mapped `{ url, body }`
     *     verbatim (no worker, no re-map) — so it still carries its BOOT-TIME
     *     mapper reshape (a named residual — docs/refinement-todo.md);
     *   - a 045-01 RE-MAP item (a `holdOnDenied` hold with `remap` wired) is
     *     REBUILT from its source event under the NOW-CURRENT consent/ctx
     *     (fresh `auid`, granted `gcs`/`npa`) via the connector's `remap`, then
     *     fired — resolving the stale-payload residual for the seal path
     *     (ADR-0023's load-bearing correction: a re-sent under-denial beacon
     *     would be an unattributable "user-declined" ping, the exact non-parity
     *     hold-until-granted exists to prevent).
     * A re-mapped URL is re-checked against the host-owned endpoint ceiling
     * before egress (a connector cannot widen its declared ceiling via the flush
     * path); a re-map that declines (produces no beacon) emits a terminal
     * `dropped` record so the held→flushed chain is never silently broken.
     * A still-un-granted purpose's beacons stay held.
     * @param {Record<string, string>} vector a partial consent-vector update
     *   (core/consent.js's shape), merged over the existing state.
     */
    setConsent(vector) {
      consentInputWired = true;
      consentVector = { ...consentVector, ...vector || {} };
      if (egressPurposes.length && heldBeacons.length && egressVerdict(consentVector, egressPurposes, { strict: consentStrict, holdOnDenied }) === "send") {
        const flushing = heldBeacons.splice(0, heldBeacons.length);
        for (const b2 of flushing) {
          const req = b2.remap ? b2.remapKey !== void 0 ? remap(b2.event, consentVector, b2.remapKey) : remap(b2.event, consentVector) : { url: b2.url, method: b2.method, body: b2.body };
          if (!req || req.url == null) {
            diagnose({
              level: "warn",
              kind: "consent",
              disposition: "dropped",
              purpose: egressPurposes.join(","),
              reason: "purpose granted \u2014 re-map declined (produced no beacon); held beacon discarded",
              beaconId: b2.beaconId
            });
            continue;
          }
          if (b2.remap && ceiling.length) {
            const c2 = checkEndpointCeiling(req.url, ceilingEndpoints);
            if (c2.verdict === "hold") {
              diagnose({
                level: "error",
                kind: "endpoint-ceiling",
                disposition: "held",
                destination: c2.destination,
                reason: c2.reason,
                beaconId: b2.beaconId
              });
              continue;
            }
          }
          sendTracked(req).then(() => {
            dispatched++;
          }, () => {
            dispatched++;
          });
          diagnose({
            level: "warn",
            kind: "consent",
            disposition: "flushed",
            purpose: egressPurposes.join(","),
            // A verbatim RE-SEND on an OPTED-IN instance (no re-map wired) flags
            // the footgun (arch review): the flushed payload was mapped under
            // denial and may be stale/non-parity for a consent-dependent beacon.
            reason: b2.remap ? "purpose granted \u2014 held beacon re-mapped + flushed" : holdOnDenied ? "purpose granted \u2014 held beacon flushed VERBATIM (no re-map wired \u2014 a consent-dependent payload may be stale/non-parity)" : "purpose granted \u2014 held beacon flushed",
            beaconId: b2.beaconId,
            // 028-02: same id as this beacon's `held` record → the held→flushed chain
            destination: req.url
          });
        }
      }
    },
    /**
     * 026-04 (ADR-0022): feed raw advanced-matching identity to the pixel
     * chamber on the DEDICATED `identity` channel — `{ em, ph, fn, … }` set once
     * the visitor is identified (`external_id` rides the boot `init` message
     * instead). This posts the raw values straight to the worker, BYPASSING the
     * input `governParams`/`payloadDenylist` (which would strip email/phone
     * before they could be hashed) — safe because the worker is egress-confined
     * (A5): it eager-normalizes + SHA-256-hashes each field and posts back ONLY
     * the hash (cached above for the unload merge). The raw value is not retained
     * on the main thread. A no-op for a non-pixel worker (its chamber ignores the
     * `identity` message type).
     * @param {Record<string, string>} raw the raw PII fields to hash (em/ph/…).
     */
    setIdentity(raw) {
      worker.postMessage({ type: "identity", raw });
    },
    /**
     * Synchronous read (AD-3): no argument → the whole projection; a dotted path
     * (`getState("a.b.c")`, contracts/push-api.md) → the value at that path in the
     * projection, `undefined` if any hop is absent. Never throws on a missing path.
     */
    getState(path) {
      if (path == null) return projection;
      let cur = projection;
      for (const key of String(path).split(".")) {
        if (cur == null) return void 0;
        cur = cur[key];
      }
      return cur;
    },
    flushNow() {
      while (ring.length) sendBatch(ring.splice(0, 50));
    },
    stats() {
      return { dispatched, logged: log.length, ...critical.stats() };
    },
    /**
     * 021-01 AC1 (OQ12 item 4): tear this instance down — removes the
     * visibilitychange/pagehide listeners and terminates the Worker. Idempotent
     * (a second call is a no-op) and null-safe (no addEventListener/Worker.terminate
     * -> skipped, never throws). See the `dispose` closure above for the guard.
     */
    dispose,
    /**
     * 067-07: re-collect the stock-context channel now (e.g. after an SPA
     * `pushState` navigation, which fires no event). Posts only when the
     * context changed; a no-op when the channel is off.
     */
    refreshStockContext,
    // spec 025-03 AC6: expose the raw `worker` ONLY for connector:"dom" —
    // GA4/pixel stay byte-unchanged (no `worker` key at all — this handle's
    // shape for those two connectors is unaffected). A dom-chamber tag's
    // protocol (main->worker event-forward, worker->main mutation-flush,
    // `core/worker-dom/protocol.js`) is architecturally DIFFERENT from GA4/
    // pixel's ready/dropped egress protocol this handle's `push`/
    // `pushCritical`/`worker.onmessage` machinery is built for — a dom-tag
    // adapter (a `bootWorkerDomTag`-style boot, or a rig) drives that
    // DIFFERENT protocol directly against the SAME underlying worker this
    // seam already constructed + initialized, rather than this module
    // growing a second, unrelated dispatch shape it would otherwise need to
    // understand. Freely reassigning `worker.onmessage` is expected (this
    // module's OWN ready/dropped handler is a harmless no-op for the
    // `{type:"mutations"}` shape the dom chamber posts).
    ...connector === "dom" ? { worker } : {}
  };
}

// core/config-integrity.js
function outboundTenants(url, tenantKey) {
  try {
    return new URL(url, "https://airlock.local").searchParams.getAll(tenantKey);
  } catch {
    return [];
  }
}
function hostOf(url) {
  try {
    return new URL(url, "https://airlock.local").host;
  } catch {
    return null;
  }
}
function schemeOf(url) {
  try {
    return new URL(url, "https://airlock.local").protocol;
  } catch {
    return null;
  }
}
var DEFAULT_PINNED_SCHEME = "https:";
function normalizeScheme(scheme) {
  if (!scheme) return null;
  const s2 = String(scheme).toLowerCase();
  return s2.endsWith(":") ? s2 : `${s2}:`;
}
function checkConfigIntegrity(url, pin) {
  const { pinnedHost, tenantKey, pinnedTenant, pinnedScheme } = pin || {};
  if (!pinnedHost || !tenantKey || !pinnedTenant) {
    return {
      verdict: "hold",
      host: hostOf(url),
      outboundTenants: outboundTenants(url, tenantKey),
      reason: "config-integrity: incomplete pin (misconfiguration)"
    };
  }
  const host = hostOf(url);
  if (host !== pinnedHost) {
    return {
      verdict: "hold",
      host,
      outboundTenants: outboundTenants(url, tenantKey),
      reason: "config-integrity: outbound host != pinned host (foreign-host egress)"
    };
  }
  const expectedScheme = normalizeScheme(pinnedScheme) || DEFAULT_PINNED_SCHEME;
  if (schemeOf(url) !== expectedScheme) {
    return {
      verdict: "hold",
      host,
      outboundTenants: outboundTenants(url, tenantKey),
      reason: "config-integrity: outbound scheme != pinned scheme (transport downgrade)"
    };
  }
  const tenants = outboundTenants(url, tenantKey);
  if (tenants.length === 0) {
    return { verdict: "hold", host, outboundTenants: tenants, reason: `config-integrity: no ${tenantKey} on the interact` };
  }
  if (tenants.length > 1) {
    return { verdict: "hold", host, outboundTenants: tenants, reason: `config-integrity: multiple ${tenantKey} params (parameter pollution)` };
  }
  if (tenants[0] !== pinnedTenant) {
    return { verdict: "hold", host, outboundTenants: tenants, reason: `config-integrity: outbound ${tenantKey} != host-pinned tenant (same-host tenant re-route)` };
  }
  return { verdict: "allow", host, outboundTenants: tenants, reason: "ok" };
}
function pinnedDispatchUrl(url, pin) {
  const u2 = new URL(url, "https://airlock.local");
  u2.protocol = normalizeScheme(pin.pinnedScheme) || DEFAULT_PINNED_SCHEME;
  u2.host = pin.pinnedHost;
  u2.searchParams.delete(pin.tenantKey);
  u2.searchParams.set(pin.tenantKey, pin.pinnedTenant);
  return u2.toString();
}

// core/cookie-scope.js
var COOKIE_NAME_TOKEN = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
function isValidCookieName(name) {
  return typeof name === "string" && COOKIE_NAME_TOKEN.test(name);
}
function matchesGrantedName(name, grantedNames) {
  if (typeof name !== "string" || !Array.isArray(grantedNames)) return false;
  return grantedNames.some((entry) => typeof entry === "string" && (entry.endsWith("_") ? name.startsWith(entry) : name === entry));
}
function scopeSeedCookies(jar, grantedNames) {
  if (typeof jar !== "string" || !jar.trim()) return "";
  return jar.split(";").map((pair) => pair.trim()).filter((pair) => pair.includes("=")).filter((pair) => matchesGrantedName(pair.slice(0, pair.indexOf("=")).trim(), grantedNames)).join("; ");
}
function coveredByStock2(entry, stock) {
  if (typeof entry !== "string" || !entry) return false;
  if (!entry.endsWith("_")) return matchesGrantedName(entry, stock);
  return stock.some((s2) => typeof s2 === "string" && s2.endsWith("_") && entry.startsWith(s2));
}
function resolveCookieGrant(stock, narrowing) {
  const base = Array.isArray(stock) ? stock : null;
  if (narrowing === void 0) return { names: base, narrowed: false };
  if (!Array.isArray(narrowing) || narrowing.some((n2) => typeof n2 !== "string")) {
    throw new TypeError("cookieGrantNarrowing must be an array of cookie names");
  }
  if (base) {
    const outside = narrowing.find((n2) => !coveredByStock2(n2, base));
    if (outside !== void 0) throw new TypeError(`cookieGrantNarrowing entry "${outside}" is outside the connector's stock cookie set (narrowing can't widen)`);
  }
  return { names: [...narrowing], narrowed: true };
}

// core/storage-scope.js
var STORAGE_AREAS = Object.freeze(["localStorage", "sessionStorage"]);
function resolveStorageGrant(stock, narrowing) {
  const declared = stock && typeof stock === "object" ? stock : null;
  if (narrowing !== void 0 && (!narrowing || typeof narrowing !== "object" || Array.isArray(narrowing) || Object.keys(narrowing).some((k2) => !STORAGE_AREAS.includes(k2)))) {
    throw new TypeError("storageGrantNarrowing must be an object keyed by localStorage and/or sessionStorage");
  }
  const areas = {};
  let narrowed = false;
  for (const area of STORAGE_AREAS) {
    const stockNames = declared ? Array.isArray(declared[area]) ? declared[area] : [] : [];
    const narrow = narrowing ? narrowing[area] : void 0;
    try {
      const r2 = resolveCookieGrant(stockNames, narrow);
      areas[area] = declared ? r2.names : null;
      narrowed = narrowed || r2.narrowed;
    } catch (e2) {
      throw new TypeError(`storageGrantNarrowing.${area} is invalid or outside the connector's stock ${area} set (narrowing can't widen): ${e2.message}`, { cause: e2 });
    }
  }
  return { areas, narrowed, active: STORAGE_AREAS.some((a2) => areas[a2] !== null) };
}
function storageKeyGranted(areas, area, key) {
  if (!STORAGE_AREAS.includes(area) || typeof key !== "string") return false;
  const names = areas[area];
  return names ? matchesGrantedName(key, names) : false;
}
function scopeSeedStorage(storages, areas) {
  const seed = { localStorage: {}, sessionStorage: {} };
  for (const area of STORAGE_AREAS) {
    const names = areas[area];
    const store = storages && storages[area];
    if (!names || !store) continue;
    try {
      for (let i2 = 0; i2 < store.length; i2++) {
        const key = store.key(i2);
        if (!matchesGrantedName(key, names)) continue;
        const value = store.getItem(key);
        if (typeof value === "string") seed[area][key] = value;
      }
    } catch (e2) {
    }
  }
  return seed;
}

// core/wrapped-sdk-host.js
function consoleDiagnostic2(record) {
  const fn = record.level === "error" ? console.error : console.warn;
  fn("airlock:", record);
}
function createWrappedSdkHost({
  chamber,
  caps,
  timeoutMs = 5e3,
  configIntegrity = null,
  endpointCeiling: declaredCeiling = null,
  // 067-04: the stock destination set (default ceiling) and the site's opt-in
  // narrowing; absent both, `endpointCeiling` is used as before.
  stockEndpoints,
  endpointNarrowing,
  consent = null,
  egressPurposes: declaredEgressPurposes = [],
  consentHold,
  consentOptOut = null,
  consentEdge = null,
  flushOnGrant = false,
  payloadDenylist = null,
  payloadDenylistOverride,
  // 064-18: the in-flight keepalive tracker (067-06) shared by every keepalive request the chamber
  // makes (beacons and `init.keepalive`). Default: one per host.
  keepaliveTracker = createKeepaliveTracker(),
  grantedCookieNames: stockCookieNames = null,
  cookieGrantNarrowing,
  cookiePurposes = null,
  grantedStorage: stockStorage = null,
  storageGrantNarrowing,
  storagePurposes = null,
  // 064-18 (spec 064 s6 point-11 analogue): the response `handle[].type` values the connector
  // knows. A type outside this list raises a visible `unknown-handle` diagnostic. Absent ->
  // no check (every other connector is unchanged).
  knownHandleTypes = null,
  onDiagnostic
}) {
  const endpointCeiling = stockEndpoints != null || endpointNarrowing !== void 0 ? resolveEndpointCeiling({ stock: stockEndpoints, narrowing: endpointNarrowing, declared: declaredCeiling }).endpoints : declaredCeiling;
  const grantedCookieNames = resolveCookieGrant(stockCookieNames, cookieGrantNarrowing).names;
  function cookieWriteDenied(name) {
    if (!cookiePurposes || !consent) return false;
    for (const [entry, purposes] of Object.entries(cookiePurposes)) {
      if (!matchesGrantedName(name, [entry])) continue;
      if ((purposes || []).some((p2) => p2.endsWith("_storage") && resolveConsent(consent, p2) === "denied")) return true;
    }
    return false;
  }
  const storageAreas = resolveStorageGrant(stockStorage, storageGrantNarrowing).areas;
  function storageWriteDenied(area, key) {
    const table = storagePurposes && storagePurposes[area];
    if (!table || !consent) return false;
    for (const [entry, purposes] of Object.entries(table)) {
      if (!matchesGrantedName(key, [entry])) continue;
      if ((purposes || []).some((p2) => p2.endsWith("_storage") && resolveConsent(consent, p2) === "denied")) return true;
    }
    return false;
  }
  const diagnose = typeof onDiagnostic === "function" ? onDiagnostic : consoleDiagnostic2;
  const pinnedHosts = new Set(configIntegrity ? [configIntegrity.pinnedHost, ...configIntegrity.extraHosts || []] : []);
  const pinFor = (url) => {
    const host = hostOf(url);
    return host && host !== configIntegrity.pinnedHost && pinnedHosts.has(host) ? { ...configIntegrity, pinnedHost: host } : configIntegrity;
  };
  const knownHandles = Array.isArray(knownHandleTypes) ? new Set(knownHandleTypes) : null;
  function checkHandleTypes(m2, res) {
    if (!knownHandles || !res || typeof res.body !== "string" || !(res.status >= 200 && res.status < 300)) return;
    let parsed;
    try {
      parsed = JSON.parse(res.body);
    } catch {
      return;
    }
    const handles = parsed && Array.isArray(parsed.handle) ? parsed.handle : [];
    const unknown = [...new Set(handles.map((h2) => h2 && typeof h2.type === "string" ? h2.type : "<untyped>").filter((t2) => !knownHandles.has(t2)))];
    if (!unknown.length) return;
    try {
      diagnose({
        level: "error",
        kind: "unknown-handle",
        disposition: "ignored",
        handleTypes: unknown,
        reason: `response carried handle type(s) outside the known list: ${unknown.join(", ")} \u2014 the connector does not act on them`,
        beaconId: `${inspectorTag}#${m2.id}`,
        destination: hostOf(m2.url)
      });
    } catch {
      consoleDiagnostic2({ level: "error", kind: "diagnostic-sink", disposition: "ignored", reason: "unknown-handle diagnostic callback threw" });
    }
  }
  const resolvedDenylist = resolveDenylist(payloadDenylistOverride, payloadDenylist);
  const effectiveDenylist = resolvedDenylist.list;
  if (resolvedDenylist.overridden) {
    diagnose({ level: "warn", kind: "payload-governance", disposition: "denylist-overridden", reason: resolvedDenylist.reason });
  }
  const inspectorTag = (Math.random().toString(36).slice(2) + "000000").slice(0, 6);
  const emptyPurposes = Boolean(consent) && !declaredEgressPurposes.length;
  const egressPurposes = emptyPurposes && consentHold !== false ? ["analytics_storage"] : declaredEgressPurposes;
  if (emptyPurposes) {
    diagnose({
      level: "warn",
      kind: "consent",
      disposition: consentHold === false ? "hold-off" : "empty-purposes",
      reason: consentHold === false ? "consent vector wired without egressPurposes and consentHold: false \u2014 the TRUSTED seam-side drop is OFF; only the in-chamber setConsent delegate is active" : "consent vector wired with empty egressPurposes \u2014 holding on analytics_storage until it is granted; declare egressPurposes to govern the connector's purposes"
    });
  }
  const pinnedHostList = configIntegrity ? [configIntegrity.pinnedHost, ...configIntegrity.extraHosts || []] : [];
  const controlsSnapshot = Object.freeze(structuredClone({
    egressPurposes: [...egressPurposes],
    denylist: { list: [...effectiveDenylist], overridden: resolvedDenylist.overridden, reason: resolvedDenylist.reason ?? null },
    endpointCeiling: endpointCeiling ? [...endpointCeiling] : null,
    configIntegrity: configIntegrity ? {
      pinnedHosts: pinnedHostList,
      disposition: configIntegrity.disposition ?? "hold",
      pinComplete: !!(configIntegrity.pinnedHost && configIntegrity.tenantKey && configIntegrity.pinnedTenant),
      pinnedTenant: configIntegrity.pinnedTenant ?? null
    } : null,
    consentGateWired: egressPurposes.length > 0,
    consentHold: consentHold !== false,
    flushOnGrant: Boolean(flushOnGrant),
    consentAtBoot: consent ? { ...consent } : null
  }));
  const state = {
    phases: [],
    writeBacks: [],
    mainDispatch: { count: 0, requests: [] },
    summary: null,
    ready: [],
    fatal: null,
    held: 0,
    overridden: 0,
    ceilingHeld: 0,
    consentHeld: 0,
    cookieScopeHeld: 0,
    cookieConsentHeld: 0,
    storageScopeHeld: 0,
    storageConsentHeld: 0
  };
  let parked = [];
  let disposed = false;
  let optOutExpected = [];
  let optOutCompanions = [];
  let edgeExpected = [];
  function rerunParked() {
    if (disposed || !parked.length) return;
    const batch = parked;
    parked = [];
    for (const req of batch) dispatchInterceptedFetch(req);
  }
  function rejectHeld(req, statusText) {
    chamber.postMessage({ type: "intercepted-fetch-response", id: req.id, status: 0, statusText, body: "" });
  }
  const heldSeen = /* @__PURE__ */ new WeakSet();
  function park(req) {
    parked.push(req);
    while (parked.length > MAX_HELD_BEACONS) {
      const dropped = parked.shift();
      rejectHeld(dropped, "held at the seal: consent (hold ring full)");
      diagnose({
        level: "warn",
        kind: "consent",
        disposition: "dropped",
        reason: `consent hold ring full (cap ${MAX_HELD_BEACONS}) \u2014 oldest held request dropped`,
        beaconId: `${inspectorTag}#${dropped.id}`
      });
    }
  }
  let queuedEvent = null;
  let onResult = null;
  let configured = false;
  let settleConfig = null;
  const configSettled = new Promise((resolve, reject) => {
    settleConfig = { resolve, reject };
  });
  configSettled.catch(() => {
  });
  function dispatchInterceptedFetch(m2) {
    const original = m2;
    if (endpointCeiling) {
      const c2 = checkEndpointCeiling(m2.url, endpointCeiling);
      if (c2.verdict === "hold") {
        state.ceilingHeld += 1;
        diagnose({ level: "error", kind: "endpoint-ceiling", disposition: "held", destination: c2.destination, reason: c2.reason, beaconId: `${inspectorTag}#${m2.id}` });
        chamber.postMessage({ type: "intercepted-fetch-response", id: m2.id, status: 0, statusText: "held at the seal: endpoint-ceiling", body: "" });
        return;
      }
    }
    const runConfigIntegrity = configIntegrity && (!endpointCeiling || pinnedHosts.has(hostOf(m2.url)));
    if (runConfigIntegrity) {
      const check = checkConfigIntegrity(m2.url, pinFor(m2.url));
      if (check.verdict === "hold") {
        const pinComplete = !!(configIntegrity.pinnedHost && configIntegrity.tenantKey && configIntegrity.pinnedTenant);
        if (configIntegrity.disposition === "override" && pinComplete) {
          state.overridden += 1;
          diagnose({ level: "error", kind: "config-integrity", disposition: "overridden", reason: check.reason, beaconId: `${inspectorTag}#${m2.id}`, destination: hostOf(m2.url) });
          m2 = { ...m2, url: pinnedDispatchUrl(m2.url, pinFor(m2.url)) };
        } else {
          state.held += 1;
          diagnose({ level: "error", kind: "config-integrity", disposition: "held", reason: check.reason, beaconId: `${inspectorTag}#${m2.id}`, destination: hostOf(m2.url) });
          chamber.postMessage({ type: "intercepted-fetch-response", id: m2.id, status: 0, statusText: "held at the seal: config-integrity", body: "" });
          return;
        }
      }
    } else if (endpointCeiling && configIntegrity && !pinnedHosts.has(hostOf(m2.url))) {
      diagnose({
        level: "warn",
        kind: "config-integrity",
        disposition: "unpinned-declared-origin",
        reason: "config-integrity: declared origin is not the tenant-pinned host \u2014 tenant NOT checked here (multi-tenant-pin follow-up)"
      });
    }
    let edgeSent = false;
    function applyConsent(onHold) {
      if (!egressPurposes.length) return true;
      const splitPersonalization = egressPurposes.includes("personalization") && resolveConsent(consent, "personalization") !== "granted" && egressPurposes.some((p2) => p2 !== "personalization");
      const effectivePurposes = splitPersonalization ? egressPurposes.filter((p2) => p2 !== "personalization") : egressPurposes;
      function hold() {
        const denied = effectivePurposes.some((p2) => resolveConsent(consent, p2) === "denied");
        if (denied && consentOptOut) {
          const forwarded = optOutForward(m2, consentOptOut, optOutExpected, optOutCompanions);
          if (forwarded) {
            m2 = forwarded;
            if (!heldSeen.has(original)) diagnose({
              level: "warn",
              kind: "consent",
              disposition: "opt-out-forwarded",
              purpose: egressPurposes.join(","),
              reason: "explicit refusal \u2014 the declared opt-out signal is forwarded alone, everything else stays held",
              beaconId: `${inspectorTag}#${m2.id}`,
              destination: hostOf(m2.url)
            });
            heldSeen.add(original);
            return true;
          }
        }
        if (!denied && consentEdge) {
          const forwarded = edgeForward(m2, consentEdge, edgeExpected);
          if (forwarded) {
            m2 = forwarded;
            edgeSent = true;
            if (!heldSeen.has(original)) diagnose({
              level: "warn",
              kind: "consent",
              disposition: "edge-consent-forwarded",
              purpose: egressPurposes.join(","),
              reason: "pending \u2014 the registered Edge consent request is forwarded stripped of identity so the Edge verdict can decide",
              beaconId: `${inspectorTag}#${m2.id}`,
              destination: hostOf(m2.url)
            });
            heldSeen.add(original);
            return true;
          }
        }
        const firstHold = !heldSeen.has(original);
        heldSeen.add(original);
        if (firstHold) state.consentHeld += 1;
        if (firstHold) diagnose({
          level: "warn",
          kind: "consent",
          disposition: "held",
          purpose: egressPurposes.join(","),
          reason: denied ? "un-granted governing purpose \u2014 alloy interact held at the seal" : consentOptOut && optOutParse(original, consentOptOut) ? "pending governing purpose \u2014 opt-out request held at the seal and dropped, never sent after a later grant" : "pending governing purpose \u2014 alloy interact held at the seal until consent is decided",
          beaconId: `${inspectorTag}#${m2.id}`,
          destination: hostOf(m2.url)
        });
        onHold(denied);
        return false;
      }
      if (egressVerdict(consent, effectivePurposes, { strict: true }) !== "send") return hold();
      if (splitPersonalization && m2.body) {
        const strippedBody = stripInterceptedPersonalizationQuery(
          m2.body,
          () => diagnose({
            level: "warn",
            kind: "consent",
            disposition: "personalization-stripped",
            purpose: "personalization",
            reason: "personalization un-granted \u2014 per-event query stripped; analytics-only interact dispatched",
            beaconId: `${inspectorTag}#${m2.id}`,
            destination: hostOf(m2.url)
          })
        );
        if (strippedBody !== m2.body) m2 = { ...m2, body: strippedBody };
      }
      if (egressVerdict(consent, effectivePurposes, { strict: true }) !== "send") return hold();
      return true;
    }
    if (!applyConsent((denied) => {
      if (denied || disposed || !flushOnGrant || consentOptOut && optOutParse(original, consentOptOut)) rejectHeld(m2, "held at the seal: consent");
      else park(original);
    })) return;
    if (effectiveDenylist.length && m2.body) {
      const strippedBody = stripInterceptedXdmBody(
        m2.body,
        effectiveDenylist,
        (field) => diagnose({ level: "warn", kind: "payload-governance", disposition: "stripped", field }),
        (reason) => diagnose({ level: "error", kind: "payload-governance", disposition: "skipped", reason })
      );
      if (strippedBody !== m2.body) m2 = { ...m2, body: strippedBody };
    }
    let settled = false;
    let dispatched = null;
    const respond = (payload) => {
      if (settled) return;
      settled = true;
      chamber.postMessage({ type: "intercepted-fetch-response", id: m2.id, ...payload });
    };
    const timer = setTimeout(() => {
      if (dispatched && !settled && typeof caps.egress.onTimeout === "function") {
        try {
          caps.egress.onTimeout(dispatched);
        } catch {
        }
      }
      if (m2.beacon && dispatched) {
        settled = true;
        return;
      }
      respond({
        status: 0,
        statusText: `intercepted-fetch timed out after ${timeoutMs}ms (no main-thread response)`,
        body: ""
      });
    }, timeoutMs);
    Promise.resolve().then(() => {
      if (!applyConsent((denied) => {
        if (denied || disposed || !flushOnGrant || consentOptOut && optOutParse(original, consentOptOut)) {
          respond({ status: 0, statusText: "held at the seal: consent", body: "" });
        } else {
          settled = true;
          park(original);
        }
      })) {
        clearTimeout(timer);
        return;
      }
      state.mainDispatch.count += 1;
      const init = sanitizeFetchInit(m2.init);
      let slot = null;
      if (m2.beacon || init.keepalive === true) {
        const bytes = m2.method === "GET" || m2.body == null ? 0 : new TextEncoder().encode(String(m2.body)).length;
        slot = keepaliveTracker.reserve(bytes);
        init.keepalive = slot.keepalive;
      }
      state.mainDispatch.requests.push({ url: m2.url, method: m2.method, body: m2.body, ...Object.keys(init).length ? { init } : {}, ...m2.beacon ? { beacon: true } : {} });
      let sent;
      try {
        dispatched = { url: m2.url, method: m2.method, headers: m2.headers, body: m2.body, ...Object.keys(init).length ? { init } : {}, ...edgeSent ? { edgeConsent: true } : {} };
        sent = caps.egress.dispatch(dispatched);
      } catch (err) {
        slot?.release();
        throw err;
      }
      return slot ? Promise.resolve(sent).finally(slot.release) : sent;
    }).then((res) => {
      clearTimeout(timer);
      if (settled) return;
      if (m2.beacon) {
        settled = true;
        return;
      }
      checkHandleTypes(m2, res);
      respond({
        status: res && res.status || 0,
        statusText: res && res.statusText || "",
        headers: res && res.headers || { "content-type": "application/json" },
        body: res && res.body != null ? res.body : ""
      });
    }).catch((err) => {
      clearTimeout(timer);
      if (m2.beacon && !settled) {
        settled = true;
        return;
      }
      respond({ status: 0, statusText: String(err && err.message || err), body: "", networkError: true });
    });
  }
  function handleMessage(raw) {
    const m2 = raw || {};
    if (m2.type === "phase") {
      state.phases.push(m2.name);
      if (m2.name === "loaded" || m2.name === "configured") settleConfig.resolve();
      if (m2.name === "configured") {
        configured = true;
        if (queuedEvent) {
          const event = queuedEvent;
          queuedEvent = null;
          chamber.postMessage({ type: "event", event });
        }
      }
    } else if (m2.type === "intercepted-fetch") {
      dispatchInterceptedFetch(m2);
    } else if (m2.type === "unbridged-load") {
      diagnose({ level: "warn", kind: "unbridged-load", disposition: "not-bridged", tag: m2.tag, destination: hostOf(m2.url), reason: m2.reason, beaconId: `${inspectorTag}#load` });
    } else if (m2.type === "decisions") {
      if (caps.decisions && typeof caps.decisions.deliver === "function") {
        try {
          caps.decisions.deliver(m2.decisions);
        } catch (e2) {
        }
      }
    } else if (m2.type === "cookie-writeback") {
      state.writeBacks.push(m2.value);
      const cookieName = String(m2.value).split("=")[0].trim();
      const invalidName = grantedCookieNames && !isValidCookieName(cookieName);
      const ungranted = grantedCookieNames && !invalidName && !matchesGrantedName(cookieName, grantedCookieNames);
      if (invalidName || ungranted) {
        state.cookieScopeHeld += 1;
        diagnose({
          level: "error",
          kind: "cookie-scope",
          disposition: "dropped",
          reason: invalidName ? "invalid cookie-name token \u2014 write-back dropped at the seal" : "un-granted cookie name \u2014 write-back dropped at the seal",
          name: cookieName
        });
      } else if (cookieWriteDenied(cookieName)) {
        state.cookieConsentHeld += 1;
        diagnose({ level: "warn", kind: "cookie-consent", disposition: "dropped", reason: "storage purpose denied \u2014 cookie write-back dropped at the seal", name: cookieName });
      } else {
        const reconciled = reconcileForBrokerJar(m2.value);
        const attrs = serverAttrForm(m2.value);
        if (attrs.rejected !== void 0) {
          diagnose({ level: "warn", kind: "cookie-attr", disposition: "dropped", reason: "SameSite value outside Lax/Strict/None \u2014 safe form written", name: cookieName });
        }
        if (caps.cookies && typeof caps.cookies.reconcile === "function") {
          try {
            caps.cookies.reconcile(reconciled, attrs.form);
          } catch (e2) {
          }
        }
      }
    } else if (m2.type === "storage-writeback") {
      const { area, key, value } = m2;
      const badShape = typeof key !== "string" || !(typeof value === "string" || value === null);
      if (badShape || !storageKeyGranted(storageAreas, area, key)) {
        state.storageScopeHeld += 1;
        diagnose({ level: "error", kind: "storage-scope", disposition: "dropped", reason: "un-granted or malformed storage key \u2014 write-back dropped at the seal", area: String(area), name: typeof key === "string" ? key : "" });
      } else if (storageWriteDenied(area, key)) {
        state.storageConsentHeld += 1;
        diagnose({ level: "warn", kind: "storage-consent", disposition: "dropped", reason: "storage purpose denied \u2014 storage write-back dropped at the seal", area, name: key });
      } else if (caps.storage && typeof caps.storage.reconcile === "function") {
        try {
          caps.storage.reconcile(area, key, value);
        } catch (e2) {
        }
      }
    } else if (m2.type === "result") {
      state.summary = m2.summary;
      state.ready = m2.ready || [];
      if (onResult) {
        const { resolve } = onResult;
        onResult = null;
        resolve({ summary: m2.summary, ready: m2.ready || [] });
      }
    } else if (m2.type === "diagnostic" && m2.kind === "chamber-config-callback-threw") {
      diagnose({ level: "warn", kind: "chamber-config-callback-threw", disposition: "not-bridged", reason: `a callback in chamber config threw: ${String(m2.key)}`, beaconId: `${inspectorTag}#config` });
    } else if (m2.type === "fatal") {
      state.fatal = m2;
      if (m2.phase === "config") settleConfig.reject(Object.assign(new Error(m2.message || "chamber config failed"), { detail: m2.detail || { name: "Error", message: m2.message } }));
      else settleConfig.resolve();
      if (onResult) {
        const { reject } = onResult;
        onResult = null;
        reject(Object.assign(new Error(m2.message || "chamber fatal"), { detail: m2 }));
      }
    }
  }
  chamber.onMessage(handleMessage);
  return {
    /** ADR-0074: resolves once the chamber took its config file; rejects with `.detail` {name, message, code?} on a config failure. */
    configSettled,
    /** Boot the chamber: posts `{ type: "init", ...initMsg }`. */
    init(initMsg) {
      chamber.postMessage({ type: "init", ...initMsg || {} });
    },
    /**
     * Drive one page event through the chamber, and settle when the chamber
     * reports back — resolves `{ summary, ready }` on `result`, rejects on
     * `fatal`. Single-slot: exactly one event may be in flight at a time
     * (re-entry is rejected), but — unlike 014-01 — the host may be driven
     * REPEATEDLY once configured (033-02 AC2). Before the chamber reports
     * `phase:"configured"`, the event is QUEUED and sent on that message (the
     * unchanged 014-01 boot flow); AFTER configured, the chamber is already
     * live, so the event is posted IMMEDIATELY. The adapter (bootAlloy)
     * serializes its `push`/`pushCritical` through this call so the re-entry
     * guard is never tripped — one page event per host round-trip, N in
     * sequence.
     */
    driveEvent(event) {
      return new Promise((resolve, reject) => {
        if (onResult) {
          reject(new Error("driveEvent already in flight \u2014 call once, after init()"));
          return;
        }
        onResult = { resolve, reject };
        if (configured) {
          chamber.postMessage({ type: "event", event });
        } else {
          queuedEvent = event;
        }
      });
    },
    /**
     * Post a mid-session consent update to the chamber (spec 045-02, ADR-0023).
     * ADDITIVE — the chamber's alloy-boot glue drives alloy's OWN `setConsent`
     * on this message, which natively FLUSHES alloy's `defaultConsent:"pending"`
     * queue (grounded: rig/alloy-consent-pending.mjs). This does NOT touch the
     * TRUSTED seam enforcement (the strict `egressVerdict` + the 034-01 strip in
     * `dispatchInterceptedFetch`), which reads the caller's LIVE `consent` ref
     * and stays the byte-unchanged backstop — the adapter (bootAlloy) mutates
     * that ref separately, so a flushed interact is still gated by the seam.
     * @param {Record<string, string>|null} vector the ADR-0007 consent vector.
     */
    setConsent(vector) {
      chamber.postMessage({ type: "setConsent", consent: vector });
      rerunParked();
    },
    /**
     * ADR-0070 — a seal-only consent update: the adapter already mutated the live ref; re-run the parked
     * requests against it. Posts nothing to the chamber, so Alloy's own setConsent is not driven.
     */
    reconsider() {
      rerunParked();
    },
    /**
     * ADR-0070 — register the `consent` arrays the adapter expects on the pending Edge-verdict request
     * (oldest first, opaque to core). Each call replaces the list; empty clears it.
     * @param {readonly unknown[]|null} [values]
     */
    expectEdgeConsent(values) {
      try {
        edgeExpected = Array.isArray(values) ? structuredClone(values) : [];
      } catch {
        edgeExpected = [];
      }
    },
    /**
     * 068-03 — register the `consent` value(s) the adapter expects on a forwarded opt-out request.
     * Opaque to core. Each call replaces the previous registration; `null`, `undefined` or `[]`
     * clears it, and with nothing registered the opt-out is held. Values are deep-copied (JSON data).
     * 071-52 (ADR-0062 amendment): `companions[i]` is `null` or `{ [key]: [map, …] }` (oldest first), the
     * page-validated maps registered beside `values[i]` for a connector-declared `forwardChecked` key.
     * @param {readonly unknown[]|null} [values]
     * @param {readonly ({ [key: string]: readonly unknown[] } | null)[]|null} [companions]
     */
    expectOptOutConsent(values, companions) {
      try {
        optOutExpected = Array.isArray(values) ? structuredClone(values) : [];
        optOutCompanions = Array.isArray(values) && Array.isArray(companions) ? structuredClone(companions) : [];
      } catch {
        optOutExpected = [];
        optOutCompanions = [];
      }
    },
    /** Teardown: parked requests have no later consent decision to flush to, so they are dropped. */
    dispose() {
      if (disposed) return;
      disposed = true;
      const batch = parked;
      parked = [];
      for (const req of batch) rejectHeld(req, "held at the seal: consent (teardown)");
    },
    /** A snapshot of everything observed so far (for rig/test assertions). */
    getState() {
      return {
        phases: state.phases.slice(),
        writeBacks: state.writeBacks.slice(),
        mainDispatch: { count: state.mainDispatch.count, requests: state.mainDispatch.requests.slice() },
        summary: state.summary,
        ready: state.ready.slice(),
        fatal: state.fatal,
        held: state.held,
        overridden: state.overridden,
        ceilingHeld: state.ceilingHeld,
        consentHeld: state.consentHeld,
        cookieScopeHeld: state.cookieScopeHeld,
        cookieConsentHeld: state.cookieConsentHeld,
        storageScopeHeld: state.storageScopeHeld,
        storageConsentHeld: state.storageConsentHeld,
        controls: structuredClone(controlsSnapshot)
      };
    }
  };
}
function reconcileForBrokerJar(raw) {
  return String(raw).split(";").map((s2) => s2.trim()).filter((seg) => {
    const s2 = seg.toLowerCase();
    return !s2.startsWith("domain=") && s2 !== "secure" && !s2.startsWith("samesite=");
  }).join("; ");
}
function serverAttrForm(raw) {
  const safe = reconcileForBrokerJar(raw);
  let sameSite;
  let secure = false;
  for (const seg of String(raw).split(";").map((x2) => x2.trim())) {
    const low = seg.toLowerCase();
    if (low === "secure") secure = true;
    else if (low.startsWith("samesite=")) {
      const v2 = low.slice("samesite=".length);
      if (v2 !== "lax" && v2 !== "strict" && v2 !== "none") return { form: void 0, rejected: seg.slice("samesite=".length) };
      sameSite = v2[0].toUpperCase() + v2.slice(1);
    }
  }
  if (sameSite === "None") secure = true;
  if (sameSite === void 0 && !secure) return { form: void 0 };
  return { form: `${safe}${sameSite ? `; SameSite=${sameSite}` : ""}${secure ? "; Secure" : ""}` };
}
function optOutParse(m2, optOut) {
  let pathname;
  try {
    pathname = new URL(m2.url).pathname;
  } catch (e2) {
    return null;
  }
  if (!pathname.endsWith(optOut.path) || typeof m2.body !== "string") return null;
  let parsed;
  try {
    parsed = JSON.parse(m2.body);
  } catch (e2) {
    return null;
  }
  const find = (node, steps) => {
    if (!steps.length) return node === optOut.match.equals;
    if (node == null || typeof node !== "object") return false;
    const [key, ...rest] = steps;
    if (key === "*") return Array.isArray(node) && node.some((x2) => find(x2, rest));
    return find(node[key], rest);
  };
  return find(parsed, optOut.match.path) ? parsed : null;
}
function edgeForward(m2, edge, expected) {
  let parsed;
  try {
    if (!new URL(m2.url).pathname.endsWith(edge.path) || typeof m2.body !== "string") return null;
    parsed = JSON.parse(m2.body);
  } catch (e2) {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || !Object.hasOwn(parsed, "consent")) return null;
  if (!expected.some((v2) => jsonEqual(v2, parsed.consent))) return null;
  for (const path of edge.dropPaths) {
    let node = parsed;
    for (const key of path.slice(0, -1)) node = node && typeof node === "object" ? node[key] : void 0;
    if (node && typeof node === "object") delete node[path[path.length - 1]];
  }
  const body = edgeAllowBody(parsed, edge);
  const headers = {};
  for (const [k2, v2] of Object.entries(m2.headers || {})) if (k2.toLowerCase() !== "cookie") headers[k2] = v2;
  return { ...m2, headers, body: JSON.stringify(body), init: { ...m2.init || {}, credentials: "omit" } };
}
var filterStateEntries = (entries, pattern) => {
  const re = new RegExp(pattern);
  return entries.filter((e2) => e2 && typeof e2.key === "string" && re.test(e2.key));
};
var isPlainJson = (v2) => v2 !== null && typeof v2 === "object" && !Array.isArray(v2);
var jsonLeaf = (v2, depth) => {
  if (v2 === null || ["string", "number", "boolean"].includes(typeof v2)) return typeof v2 !== "number" || Number.isFinite(v2);
  if (depth <= 0) return false;
  if (Array.isArray(v2)) return v2.every((x2) => jsonLeaf(x2, depth - 1));
  return isPlainJson(v2) && Object.values(v2).every((x2) => jsonLeaf(x2, depth - 1));
};
function edgeAllowBody(parsed, edge) {
  const meta = {};
  const src = isPlainJson(parsed.meta) ? parsed.meta : {};
  const st = isPlainJson(src.state) ? src.state : {};
  const state = {};
  if (typeof st.domain === "string") state.domain = st.domain;
  if (typeof st.cookiesEnabled === "boolean") state.cookiesEnabled = st.cookiesEnabled;
  if (Array.isArray(st.entries)) state.entries = filterStateEntries(st.entries, edge.filterEntries.keyPattern);
  if (Object.keys(state).length) meta.state = state;
  const co = src.configOverrides;
  if (isPlainJson(co) && jsonLeaf(co, 4) && JSON.stringify(co).length <= 4096) meta.configOverrides = co;
  const orig = isPlainJson(src.sdkConfig) && isPlainJson(src.sdkConfig.datastream) ? src.sdkConfig.datastream.original : void 0;
  if (typeof orig === "string") meta.sdkConfig = { datastream: { original: orig } };
  if (typeof src.queueTimeMillis === "number" && Number.isFinite(src.queueTimeMillis)) meta.queueTimeMillis = src.queueTimeMillis;
  return { consent: parsed.consent, query: {}, meta };
}
function jsonEqual(a2, b2) {
  if (Object.is(a2, b2)) return true;
  if (a2 == null || b2 == null || typeof a2 !== "object" || typeof b2 !== "object") return false;
  if (Array.isArray(a2) !== Array.isArray(b2)) return false;
  if (Array.isArray(a2)) return a2.length === b2.length && a2.every((v2, i2) => jsonEqual(v2, b2[i2]));
  const ka = Object.keys(a2);
  return ka.length === Object.keys(b2).length && ka.every((k2) => Object.hasOwn(b2, k2) && jsonEqual(a2[k2], b2[k2]));
}
function optOutForward(m2, optOut, expected, companions = []) {
  const parsed = optOutParse(m2, optOut);
  if (!parsed || !Object.hasOwn(parsed, "consent")) return null;
  if (!expected.some((v2) => jsonEqual(v2, parsed.consent))) return null;
  const kept = {};
  for (const key of optOut.forward) if (Object.hasOwn(parsed, key)) kept[key] = parsed[key];
  for (const key of optOut.forwardChecked || []) {
    if (!Object.hasOwn(parsed, key)) continue;
    const candidates = [];
    expected.forEach((v2, i2) => {
      if (!jsonEqual(v2, parsed.consent)) return;
      const list = companions[i2] && companions[i2][key];
      if (Array.isArray(list)) candidates.push(...list);
    });
    const chosen = pickContained(candidates, parsed[key]);
    if (chosen !== void 0) kept[key] = chosen;
  }
  const fe = optOut.filterEntries;
  const st = kept.meta && isPlainJson(kept.meta) && isPlainJson(kept.meta.state) ? kept.meta.state : null;
  if (fe && st && Array.isArray(st.entries)) kept.meta = { ...kept.meta, state: { ...st, entries: filterStateEntries(st.entries, fe.keyPattern) } };
  return { ...m2, body: JSON.stringify(kept) };
}
var isPlainObject = (v2) => v2 !== null && typeof v2 === "object" && !Array.isArray(v2);
function mapContainedIn(a2, b2) {
  if (!isPlainObject(a2) || !isPlainObject(b2)) return false;
  return Object.keys(a2).every((k2) => {
    if (!Array.isArray(a2[k2]) || !Array.isArray(b2[k2])) return false;
    const pool = [...b2[k2]];
    return a2[k2].every((item) => {
      const at = pool.findIndex((x2) => jsonEqual(x2, item));
      if (at < 0) return false;
      pool.splice(at, 1);
      return true;
    });
  });
}
function pickContained(registered, wire) {
  const contained = registered.filter((r2) => mapContainedIn(r2, wire));
  const maximal = contained.filter((r2) => !contained.some((o2) => mapContainedIn(r2, o2) && !mapContainedIn(o2, r2)));
  return maximal.length ? maximal[maximal.length - 1] : void 0;
}
function stripInterceptedXdmBody(rawBody, denylist, onStripped, onError) {
  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch (e2) {
    if (typeof onError === "function") onError("unparseable-body");
    return rawBody;
  }
  if (!parsed || typeof parsed !== "object") {
    if (typeof onError === "function") onError("unparseable-body");
    return rawBody;
  }
  let changed = false;
  const govern = (obj2) => {
    if (obj2 == null || typeof obj2 !== "object" || Array.isArray(obj2)) return obj2;
    const { governed, stripped, error } = governPayload(obj2, denylist);
    if (error && typeof onError === "function") onError("govern-failed");
    if (!stripped.length) return obj2;
    changed = true;
    for (const field of stripped) {
      if (typeof onStripped === "function") onStripped(field);
    }
    return governed;
  };
  const governKeys = (obj2, keys) => {
    let out = obj2;
    for (const k2 of keys) {
      if (!(k2 in obj2)) continue;
      const g2 = govern(obj2[k2]);
      if (g2 !== obj2[k2]) out = out === obj2 ? { ...obj2, [k2]: g2 } : { ...out, [k2]: g2 };
    }
    return out;
  };
  const events = Array.isArray(parsed.events) ? parsed.events.map((evt) => evt && typeof evt === "object" ? governKeys(evt, ["xdm", "data", "query"]) : evt) : parsed.events;
  const top = governKeys(parsed, ["query", "meta"]);
  return changed ? JSON.stringify(Array.isArray(parsed.events) ? { ...top, events } : top) : rawBody;
}
function stripInterceptedPersonalizationQuery(rawBody, onStripped) {
  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch (e2) {
    return rawBody;
  }
  if (!parsed || !Array.isArray(parsed.events)) return rawBody;
  let changed = false;
  const events = parsed.events.map((evt) => {
    if (!evt || typeof evt !== "object" || evt.query == null || typeof evt.query !== "object") return evt;
    if (!Object.prototype.hasOwnProperty.call(evt.query, "personalization")) return evt;
    changed = true;
    if (typeof onStripped === "function") onStripped();
    const nextQuery = { ...evt.query };
    delete nextQuery.personalization;
    if (Object.keys(nextQuery).length === 0) {
      const nextEvt = { ...evt };
      delete nextEvt.query;
      return nextEvt;
    }
    return { ...evt, query: nextQuery };
  });
  return changed ? JSON.stringify({ ...parsed, events }) : rawBody;
}

// connectors/alloy/decisions.js
var VIEW_SCOPE = "__view__";
var HTML_CONTENT_ITEM_SCHEMA = "https://ns.adobe.com/personalization/html-content-item";
function contentOf(x2) {
  return x2 && x2.content && typeof x2.content === "object" ? x2.content : x2;
}
function htmlOfDecision(decision) {
  const proposition = contentOf(decision);
  const items = proposition && Array.isArray(proposition.items) ? proposition.items : [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const data = item.data;
    const isHtml = item.schema === HTML_CONTENT_ITEM_SCHEMA || data && typeof data.content === "string" && /^text\/html/.test(String(data.format || ""));
    if (isHtml && data && typeof data.content === "string") return data.content;
  }
  return null;
}

// connectors/alloy/connector.js
var ALLOY_DEFAULT_CONTEXT = Object.freeze(["web", "device", "environment", "placeContext"]);
var ALLOY_INTERACT_ENDPOINT = "https://adobedc.demdex.net/ee/v1/interact";
var ALLOY_STOCK_ENDPOINTS = Object.freeze([
  ALLOY_INTERACT_ENDPOINT,
  "https://adobedc.demdex.net/ee/v1/identity/acquire",
  "https://adobedc.demdex.net/ee/v1/privacy/set-consent",
  "https://edge.adobedc.net/ee/v1/interact",
  "https://edge.adobedc.net/ee/v1/collect",
  "https://edge.adobedc.net/ee/v1/privacy/set-consent",
  // 071-117 (SR-29.2): the t34 hint from the Target migration cookie rides the Adobe domain; interact only.
  "https://adobedc.demdex.net/ee/{hint}/v1/interact",
  "https://edge.adobedc.net/ee/{hint}/v1/interact",
  "https://edge.adobedc.net/ee/{hint}/v1/collect",
  "https://edge.adobedc.net/ee/{hint}/v1/identity/acquire",
  "https://edge.adobedc.net/ee/{hint}/v1/privacy/set-consent",
  // The recorded ID-sync GET (s9-05, ADR-0062 point 7): exact origin+path, the query is dropped by the matcher.
  "https://cm.everesttech.net/cm/dd",
  // The recorded dpm ID-sync GET (s9-05, ADR-0068): literal origin+prefix pinned, one typed `{id}` tail token.
  "https://dpm.demdex.net/ibs:dpid=411&dpuuid={id}"
]);
function stockEndpointsForBasePath(edgeBasePath = "ee") {
  return ALLOY_STOCK_ENDPOINTS.map((e2) => e2.replace(/^(https:\/\/[^/]+)\/ee\//, `$1/${edgeBasePath}/`));
}
function allowlistForEdgeDomain(edgeDomain, edgeBasePath = "ee") {
  const host = String(edgeDomain || "").trim().toLowerCase();
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host)) {
    throw new TypeError("edgeDomain must be a bare host name (no scheme, path or port)");
  }
  return [
    `https://${host}/${edgeBasePath}/v1/interact`,
    `https://${host}/${edgeBasePath}/v1/identity/acquire`,
    `https://${host}/${edgeBasePath}/v1/collect`,
    `https://${host}/${edgeBasePath}/v1/privacy/set-consent`,
    `https://${host}/${edgeBasePath}/{hint}/v1/interact`,
    `https://${host}/${edgeBasePath}/{hint}/v1/collect`,
    `https://${host}/${edgeBasePath}/{hint}/v1/identity/acquire`,
    `https://${host}/${edgeBasePath}/{hint}/v1/privacy/set-consent`
  ];
}
var ALLOY_CONSUMED_HANDLE_TYPES = Object.freeze([
  "state:store",
  "identity:result",
  "identity:exchange",
  "personalization:decisions",
  "activation:push",
  "activation:pull",
  "media-analytics:new-session",
  "brand-concierge:conversation"
]);
var ALLOY_IGNORED_HANDLE_TYPES = Object.freeze(["locationHint:result", "consent:preferences"]);
var ALLOY_KNOWN_HANDLE_TYPES = Object.freeze([...ALLOY_CONSUMED_HANDLE_TYPES, ...ALLOY_IGNORED_HANDLE_TYPES]);
var ALLOY_COOKIE_NAMES = ["com.adobe.alloy.getTld", "kndctr_", "AMCV_", "demdex", "s_ecid"];
var ALLOY_COOKIE_PURPOSES = Object.freeze({
  // apex-domain probe cookie — functional infrastructure, no data use.
  "com.adobe.alloy.getTld": ["functional"],
  // Adobe Edge consent/identity + Visitor ECID — a SHARED identity serving
  // BOTH analytics and personalization (ADR-0007: one I/O, several purposes).
  "kndctr_": ["analytics_storage", "personalization"],
  "AMCV_": ["analytics_storage", "personalization"],
  // third-party Audience Manager sync — ad/identity (server-directed; MVP3).
  "demdex": ["ad_storage"],
  // Analytics ECID mirror.
  "s_ecid": ["analytics_storage"]
});
var ALLOY_TARGET_MIGRATION_COOKIE_NAMES = Object.freeze(["mbox", "mboxEdgeCluster"]);
var ALLOY_TARGET_MIGRATION_COOKIE_PURPOSES = Object.freeze({ mbox: ["personalization"], mboxEdgeCluster: ["personalization"] });
var MIGRATION_NAMES = Object.freeze([...ALLOY_COOKIE_NAMES, ...ALLOY_TARGET_MIGRATION_COOKIE_NAMES]);
var MIGRATION_PURPOSES = Object.freeze({ ...ALLOY_COOKIE_PURPOSES, ...ALLOY_TARGET_MIGRATION_COOKIE_PURPOSES });
var alloyCookieNames = (targetMigrationEnabled) => targetMigrationEnabled === true ? MIGRATION_NAMES : ALLOY_COOKIE_NAMES;
var alloyCookiePurposes = (targetMigrationEnabled) => targetMigrationEnabled === true ? MIGRATION_PURPOSES : ALLOY_COOKIE_PURPOSES;
var ALLOY_STORAGE_NAMESPACE = "com.adobe.alloy.";
var FUNCTIONAL = Object.freeze(["functional"]);
var DECISIONING_PURPOSES = Object.freeze(["personalization"]);
var ALLOY_STORAGE_NAMES = Object.freeze({
  localStorage: Object.freeze([`${ALLOY_STORAGE_NAMESPACE}validation.clientId`]),
  sessionStorage: Object.freeze([`${ALLOY_STORAGE_NAMESPACE}instance.alloy.debug`])
});
var ALLOY_STORAGE_PURPOSES = Object.freeze({
  localStorage: Object.freeze({ [`${ALLOY_STORAGE_NAMESPACE}validation.clientId`]: FUNCTIONAL }),
  sessionStorage: Object.freeze({ [`${ALLOY_STORAGE_NAMESPACE}instance.alloy.debug`]: FUNCTIONAL })
});
function alloyStorageGrant(orgId, { personalizationStorageEnabled } = {}) {
  if (typeof orgId !== "string" || !orgId) return { names: ALLOY_STORAGE_NAMES, purposes: ALLOY_STORAGE_PURPOSES };
  const local = [...ALLOY_STORAGE_NAMES.localStorage, `${ALLOY_STORAGE_NAMESPACE}${orgId.replace("@", "_")}.consentHashes.Adobe.2.0`, `${ALLOY_STORAGE_NAMESPACE}${orgId.replace("@", "_")}.consentHashes.Adobe.1.0`];
  const decisioningKey = `${ALLOY_STORAGE_NAMESPACE}${orgId.replace("@", "_")}.decisioning.events`;
  if (personalizationStorageEnabled === true) local.push(decisioningKey);
  return {
    names: Object.freeze({ localStorage: Object.freeze(local), sessionStorage: ALLOY_STORAGE_NAMES.sessionStorage }),
    purposes: Object.freeze({
      localStorage: Object.freeze(Object.fromEntries(local.map((k2) => [k2, k2 === decisioningKey ? DECISIONING_PURPOSES : ALLOY_STORAGE_PURPOSES.localStorage[k2] || FUNCTIONAL]))),
      sessionStorage: ALLOY_STORAGE_PURPOSES.sessionStorage
    })
  };
}
var alloyClickDataKey = (orgId) => `${ALLOY_STORAGE_NAMESPACE}${typeof orgId === "string" ? orgId : ""}clickData`;
var ALLOY_CLICKDATA_PURPOSES = Object.freeze(["analytics_storage"]);
var ALLOY_EVENTS = Object.freeze(["page_view"]);
var ALLOY_EGRESS_PURPOSES = Object.freeze(["analytics_storage", "personalization"]);
var ALLOY_CONSENT_OPT_OUT = Object.freeze({
  path: "/privacy/set-consent",
  // ADR-0070: "*" matches any array element, so a refusal beside a TCF entry is found at any position.
  match: Object.freeze({ path: Object.freeze(["consent", "*", "value", "collect", "val"]), equals: "n" }),
  forward: Object.freeze(["consent", "meta"]),
  // 071-52 (ADR-0062 amendment, owner decision H7): a top-level `identityMap` leaves only as the map the adapter registered from
  // the page's own validated `setConsent` call (the wire map must contain it; anything Alloy added beside it is dropped).
  forwardChecked: Object.freeze(["identityMap"]),
  // 071-53 (ADR-0062 amendment): stored `meta.state.entries` leave filtered to the consent cookie entry, as on the ADR-0070 request.
  filterEntries: Object.freeze({ path: Object.freeze(["meta", "state", "entries"]), keyPattern: "^kndctr_.+_consent$" })
});
var ALLOY_CONSENT_EDGE = Object.freeze({
  path: "/privacy/set-consent",
  dropPaths: Object.freeze([Object.freeze(["query", "identity", "fetch"]), Object.freeze(["identityMap"])]),
  filterEntries: Object.freeze({ path: Object.freeze(["meta", "state", "entries"]), keyPattern: "^kndctr_.+_consent$" })
});
function carriesPersonalizationQuery(params) {
  const p2 = params && typeof params === "object" ? params : {};
  const pzn = p2.personalization && typeof p2.personalization === "object" && !Array.isArray(p2.personalization) ? p2.personalization : {};
  const given = (v2) => v2 !== void 0 && v2 !== null && !(Array.isArray(v2) && v2.length === 0);
  return given(p2.decisionScopes) || given(pzn.decisionScopes) || given(pzn.surfaces) || pzn.defaultPersonalizationEnabled === true;
}

// connectors/alloy/consent.js
var PRIMARY_COLLECT_PURPOSE = "analytics_storage";
function shapeAlloyConsent(vector) {
  if (vector == null) return void 0;
  const granted = resolveConsent(vector, PRIMARY_COLLECT_PURPOSE) === "granted";
  return {
    consent: [
      {
        standard: "Adobe",
        version: "2.0",
        value: { collect: { val: granted ? "y" : "n" } }
      }
    ]
  };
}
function storedAlloyConsentIn(cookieString, orgId) {
  if (typeof cookieString !== "string" || typeof orgId !== "string" || !orgId) return false;
  const name = `kndctr_${orgId.replace(/@/g, "_")}_consent`;
  for (const part of cookieString.split(";")) {
    const i2 = part.indexOf("=");
    if (i2 < 0 || part.slice(0, i2).trim() !== name) continue;
    let value = part.slice(i2 + 1).trim();
    try {
      value = decodeURIComponent(value);
    } catch {
      return false;
    }
    return /^general=in$/.test(value);
  }
  return false;
}

// drivers/consent/onetrust.js
var CONSENT_MODE_V2_PURPOSES = ["analytics_storage", "ad_storage", "ad_user_data", "ad_personalization"];
var ERP_INTUIT_GROUP_PURPOSE_MAP = Object.freeze({
  4: ["ad_storage", "analytics_storage", "ad_user_data", "ad_personalization"]
});
function parseActiveGroups(activeGroups) {
  if (typeof activeGroups !== "string" || !activeGroups.includes(",")) {
    return { resolved: false, granted: /* @__PURE__ */ new Set() };
  }
  const granted = /* @__PURE__ */ new Set();
  for (const part of activeGroups.split(",")) {
    const id = part.trim();
    if (id) granted.add(id);
  }
  return { resolved: granted.size > 0, granted };
}
function coverageByPurpose(groupPurposeMap) {
  const coverage = /* @__PURE__ */ new Map();
  if (!groupPurposeMap || typeof groupPurposeMap !== "object") return coverage;
  for (const [groupId, purposes] of Object.entries(groupPurposeMap)) {
    if (!Array.isArray(purposes)) continue;
    for (const raw of purposes) {
      if (typeof raw !== "string") continue;
      const purpose = raw.toLowerCase();
      if (!CONSENT_MODE_V2_PURPOSES.includes(purpose)) continue;
      const groups = coverage.get(purpose) ?? [];
      groups.push(String(groupId));
      coverage.set(purpose, groups);
    }
  }
  return coverage;
}
function mapOnetrustConsent(activeGroups, groupPurposeMap) {
  const { resolved, granted } = parseActiveGroups(activeGroups);
  const vector = {};
  if (!resolved) return vector;
  const coverage = coverageByPurpose(groupPurposeMap);
  for (const purpose of CONSENT_MODE_V2_PURPOSES) {
    const groups = coverage.get(purpose);
    if (!groups || groups.length === 0) continue;
    vector[purpose] = groups.some((groupId) => granted.has(groupId)) ? "granted" : "denied";
  }
  return vector;
}
function readOnetrustActiveGroups(win) {
  if (!win || typeof win !== "object") return null;
  const value = win.OnetrustActiveGroups;
  return typeof value === "string" ? value : null;
}
function resolveOnetrustBootConsent({ groupPurposeMap, activeGroups, read = readOnetrustActiveGroups, win } = {}) {
  const source = activeGroups !== void 0 ? activeGroups : read(win);
  return mapOnetrustConsent(source, groupPurposeMap);
}
function subscribeOnetrustConsentChanges({
  onetrust,
  win,
  groupPurposeMap,
  read = readOnetrustActiveGroups,
  onChange
} = {}) {
  if (typeof onChange !== "function") return () => {
  };
  const handleChange = () => onChange(mapOnetrustConsent(read(win), groupPurposeMap));
  const teardowns = [];
  if (onetrust && typeof onetrust === "object" && typeof onetrust.OnConsentChanged === "function") {
    if (!onetrust.__onetrustConsentChangeWired) {
      onetrust.__onetrustConsentChangeWired = true;
      onetrust.OnConsentChanged(() => {
        const active = onetrust.__onetrustActiveHandler;
        if (active) active();
      });
    }
    onetrust.__onetrustActiveHandler = handleChange;
    teardowns.push(() => {
      if (onetrust.__onetrustActiveHandler === handleChange) onetrust.__onetrustActiveHandler = null;
    });
  }
  if (win && typeof win === "object") {
    if (!win.__onetrustOptanonWrapperWired) {
      win.__onetrustOptanonWrapperWired = true;
      const priorWrapper = typeof win.OptanonWrapper === "function" ? win.OptanonWrapper : null;
      win.OptanonWrapper = function onetrustConsentChangeWrapper(...args) {
        if (priorWrapper) priorWrapper.apply(this, args);
        const active = win.__onetrustActiveHandler;
        if (active) active();
      };
    }
    win.__onetrustActiveHandler = handleChange;
    teardowns.push(() => {
      if (win.__onetrustActiveHandler === handleChange) win.__onetrustActiveHandler = null;
    });
  }
  return () => {
    for (const teardown of teardowns) teardown();
  };
}

// connectors/ga4/connector.js
var GA4_EVENTS = Object.freeze(["*"]);
var GA4_EGRESS_PURPOSES = Object.freeze(["analytics_storage"]);

// adapters/eds/decisions-exposure.js
var PROPOSITION_EXPOSURE_EVENT = "proposition_display";
function propositionOf(x2) {
  if (x2 && typeof x2 === "object" && x2.content && typeof x2.content === "object" && ("scope" in x2.content || "id" in x2.content)) {
    return contentOf(x2);
  }
  return x2;
}
function mapPropositionToExposure(decisionOrProposition) {
  const p2 = propositionOf(decisionOrProposition);
  if (!p2 || typeof p2 !== "object") return null;
  const scope = p2.scope;
  const propositionId = p2.id;
  if (!scope || !propositionId) return null;
  const sd = p2.scopeDetails || {};
  const activityId = sd.activity && sd.activity.id;
  const experienceId = sd.experience && sd.experience.id;
  return {
    event: PROPOSITION_EXPOSURE_EVENT,
    proposition_id: propositionId,
    scope,
    ...activityId ? { activity_id: activityId } : {},
    ...experienceId ? { experience_id: experienceId } : {}
  };
}
function createPropositionExposureReporter(handle, { seen = /* @__PURE__ */ new Set() } = {}) {
  const report = (decisionOrProposition) => {
    const evt = mapPropositionToExposure(decisionOrProposition);
    if (!evt) return;
    const key = evt.scope + ":" + evt.proposition_id;
    if (seen.has(key)) return;
    seen.add(key);
    handle.push(evt);
  };
  return {
    report,
    reportAll(decisions) {
      for (const d2 of decisions || []) report(d2);
    }
  };
}

// adapters/eds/placements.js
function firstDuplicateScope(items) {
  const seen = /* @__PURE__ */ new Set();
  for (const it of Array.isArray(items) ? items : []) {
    const scope = it && typeof it.scope === "string" ? it.scope : null;
    if (scope == null) continue;
    if (seen.has(scope)) return scope;
    seen.add(scope);
  }
  return null;
}

// connectors/alloy/host-commands.js
var ALLOY_HOST_COMMANDS = Object.freeze(["getIdentity", "appendIdentityToUrl", "applyResponse", "getLibraryInfo", "createEventMergeId", "setDebug"]);
var COMMAND_MESSAGE = "command";
var COMMAND_RESULT_MESSAGE = "command-result";
var POINTERS = Object.freeze({
  sendEvent: "use handle.push",
  setConsent: "use handle.setConsent",
  configure: "set it through the bootAlloy options",
  applyPropositions: "use handle.applyPropositions",
  subscribeRulesetItems: "use handle.subscribeRulesetItems"
});
var isAllowedCommand = (name) => typeof name === "string" && ALLOY_HOST_COMMANDS.includes(name);
function refusalMessage(name) {
  if (typeof name !== "string" || !name) return "airlock command: the command name must be a non-empty string";
  const hint = POINTERS[name] ? `; ${POINTERS[name]}` : "";
  return `airlock command: "${name}" is not a host command (allowed: ${ALLOY_HOST_COMMANDS.join(", ")})${hint}`;
}
function plainDataProblem(value, path = "options", seen = /* @__PURE__ */ new Set()) {
  if (value === null || value === void 0 || ["string", "boolean", "number"].includes(typeof value)) return null;
  if (typeof value !== "object") return `${path} is a ${typeof value}, which cannot cross the airlock`;
  if (seen.has(value)) return `${path} is a circular reference`;
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      for (let i2 = 0; i2 < value.length; i2 += 1) {
        const p2 = plainDataProblem(value[i2], `${path}[${i2}]`, seen);
        if (p2) return p2;
      }
      return null;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return `${path} is not a plain object`;
    for (const key of Object.keys(value)) {
      const p2 = plainDataProblem(value[key], `${path}.${key}`, seen);
      if (p2) return p2;
    }
    return null;
  } finally {
    seen.delete(value);
  }
}
function errorFromEnvelope(envelope) {
  const e2 = envelope || {};
  const out = new Error(String(e2.message || "command failed"));
  if (e2.name && e2.name !== "Error") {
    out.alloyName = e2.name;
    if (e2.name !== "TypeError") out.name = e2.name;
  }
  if (e2.code !== void 0) out.code = e2.code;
  return out;
}

// adapters/eds/host-command.js
function createHostCommandEntry({ worker, renderer, onApplyResponse, diagnose }) {
  let state = "booting";
  let failure = null;
  let seq = 0;
  const pending = /* @__PURE__ */ new Map();
  const waiting = [];
  const settleAll = (error) => {
    for (const { reject } of pending.values()) reject(error);
    pending.clear();
    for (const { reject } of waiting.splice(0)) reject(error);
  };
  const fail2 = (message) => {
    if (state === "failed") return;
    state = "failed";
    failure = new Error(message);
    settleAll(failure);
  };
  const post = (call) => {
    pending.set(call.id, call);
    worker.postMessage({ type: COMMAND_MESSAGE, id: call.id, command: call.name, options: call.options });
  };
  worker.addEventListener("message", (e2) => {
    const m2 = e2 && e2.data || {};
    if (m2.type === "phase" && m2.name === "configured") {
      if (typeof m2.configureSettled === "string" && m2.configureSettled.startsWith("rejected")) return void fail2(`airlock command: the Alloy chamber failed to configure (${m2.configureSettled})`);
      if (state !== "booting") return;
      state = "ready";
      for (const call of waiting.splice(0)) post(call);
    } else if (m2.type === "fatal" && (m2.phase === "load" || m2.phase === "post-load" || m2.phase === "config")) {
      fail2(`airlock command: the Alloy chamber was lost (${m2.message || m2.phase})`);
    } else if (m2.type === COMMAND_RESULT_MESSAGE) {
      const call = pending.get(m2.id);
      if (!call) return;
      pending.delete(m2.id);
      if (m2.error) call.reject(errorFromEnvelope(m2.error));
      else call.resolve(m2.result);
    }
  });
  worker.addEventListener("error", () => fail2("airlock command: the Alloy chamber was lost (worker error)"));
  const finish = async (name, wantsRender, result) => {
    if (name !== "applyResponse" || !wantsRender || !result || !Array.isArray(result.propositions)) return result;
    if (state === "failed") throw failure;
    let out;
    try {
      out = await renderer.render(result.propositions);
    } catch (error) {
      throw new Error(`airlock command: rendering the applyResponse propositions failed (${error && error.message})`, { cause: error });
    }
    if (state === "failed") throw failure;
    return { ...result, propositions: out.propositions };
  };
  return {
    command(name, options, hooks) {
      try {
        if (state === "failed") throw failure;
        if (!isAllowedCommand(name)) throw new Error(refusalMessage(name));
        const problem = options === void 0 ? null : plainDataProblem(options);
        if (problem) throw new Error(`airlock command: ${problem}`);
        if (options !== void 0 && options !== null && (typeof options !== "object" || Array.isArray(options))) throw new Error("airlock command: options must be a plain object");
      } catch (error) {
        return Promise.reject(error instanceof Error && error.name !== "TypeError" ? error : new Error(String(error && error.message || error)));
      }
      const wantsRender = Boolean(options && options.renderDecisions === true);
      if (hooks && typeof hooks.accepted === "function") hooks.accepted();
      return new Promise((resolve, reject) => {
        const call = { id: ++seq, name, options: options || {}, resolve, reject };
        if (state === "ready") post(call);
        else waiting.push(call);
      }).then((result) => {
        if (name === "applyResponse" && typeof onApplyResponse === "function") {
          let stored = true;
          try {
            onApplyResponse(options && options.responseBody);
          } catch (e2) {
            stored = false;
            try {
              if (typeof diagnose === "function") diagnose({ level: "warn", kind: "decisions", disposition: "view-cache-failed", reason: `storing the applyResponse view propositions failed (${e2 && e2.message || e2})` });
            } catch (_) {
            }
          }
          if (hooks && typeof hooks.warmed === "function") hooks.warmed(stored);
        }
        return finish(name, wantsRender, result);
      });
    },
    dispose() {
      if (state === "failed") return;
      fail2("airlock command: the handle was disposed");
    }
  };
}

// adapters/eds/debug-log.js
var DEBUG_LOG_MESSAGE = "debug-log";
var LEVELS = /* @__PURE__ */ new Set(["log", "info", "warn", "error", "debug"]);
var MAX_ARGS = 20;
var MAX_LEN = 2e3;
var CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/g;
var IDENTITY_KEY = /kndctr_[\w-]{0,64}_identity/gi;
var OBJECT_WINDOW = 1500;
var VALUE_FIELD = /(\\*["']value\\*["']\s*:\s*)(\{[^{}]*\}?|\\*["'][^"'\\]*|[^\s,}\]"'\\]+)/gi;
function redactIdentityObjects(text) {
  let out = text;
  let from = 0;
  for (; ; ) {
    IDENTITY_KEY.lastIndex = from;
    const m2 = IDENTITY_KEY.exec(out);
    if (!m2) return out;
    const idx = m2.index;
    let start = idx;
    for (let i2 = idx - 1, depth = 0; i2 >= 0 && i2 >= idx - OBJECT_WINDOW; i2--) {
      const c2 = out[i2];
      if (c2 === "}") depth++;
      else if (c2 === "{") {
        if (depth === 0) {
          start = i2;
          break;
        }
        depth--;
      }
    }
    let end = out.length;
    for (let j2 = idx, depth = 0; j2 < out.length && j2 < idx + OBJECT_WINDOW; j2++) {
      const c2 = out[j2];
      if (c2 === "{") depth++;
      else if (c2 === "}") {
        if (depth === 0) {
          end = j2 + 1;
          break;
        }
        depth--;
      }
      if (j2 === idx + OBJECT_WINDOW - 1) end = j2 + 1;
    }
    const span = out.slice(start, end).replace(VALUE_FIELD, "$1[redacted]");
    out = out.slice(0, start) + span + out.slice(end);
    from = start + span.length;
  }
}
var redact = (text) => redactIdentityObjects(text.replace(/\b(Bearer|Basic)\s+[\w.~+/=-]+/gi, "$1 [redacted]").replace(/\b([\w-]{0,64}(?:authorization|token|secret|password|api[_-]?key))(\\*["']?\s*[:=]\s*\\*["']?)[^\s"',}\\]+/gi, "$1$2[redacted]").replace(/(\bkndctr_[\w-]{0,64}_identity\\*["']?(?:\s*[:=]\s*|%3[Dd])\\*["']?)[^\s"';,}%\\]+/gi, "$1[redacted]")).replace(/(?<!\d)\d{20,}(?!\d)/g, "[redacted-id]");
function scrubDebugLog(message) {
  const m2 = message || {};
  if (!LEVELS.has(m2.level) || !Array.isArray(m2.args)) return null;
  const args = m2.args.slice(0, MAX_ARGS).map((a2) => {
    const text = String(a2).replace(CONTROL, "");
    return redact(text.length > MAX_LEN ? text.slice(0, MAX_LEN).replace(/\d+$/, "") : text);
  });
  return { level: m2.level, args };
}
function relayDebugLog(worker, sink = globalThis.console) {
  worker.addEventListener("message", (e2) => {
    const m2 = e2 && e2.data;
    if (!m2 || m2.type !== DEBUG_LOG_MESSAGE) return;
    const line = scrubDebugLog(m2);
    if (!line) return;
    try {
      sink[line.level](...line.args);
    } catch (_) {
    }
  });
}

// core/sanitize-html.js
var ACTIVE_URL_ATTRS = ["href", "src", "xlink:href", "formaction", "action", "background", "poster"];
var STRIPPED_TAGS = ["script", "iframe", "object", "embed", "base", "meta", "link"];
var DANGEROUS_URL_SCHEMES = ["javascript:", "vbscript:", ["data", "text/html"].join(":")];
var CONTROL_OR_WHITESPACE_RE = /[\u0000-\u001F\u007F\s]+/g;
function isEventHandlerAttr(name) {
  return typeof name === "string" && /^on/i.test(name);
}
function isDangerousUrl(value) {
  if (typeof value !== "string") return false;
  const cleaned = value.replace(CONTROL_OR_WHITESPACE_RE, "").toLowerCase();
  return DANGEROUS_URL_SCHEMES.some((scheme) => cleaned.startsWith(scheme));
}
function isStrippedTag(tagName) {
  return typeof tagName === "string" && STRIPPED_TAGS.includes(tagName.trim().toLowerCase());
}
function defaultParse(html) {
  if (typeof DOMParser === "undefined") return null;
  return new DOMParser().parseFromString(html, "text/html");
}
function collectElements(root) {
  const found = Array.from(root.querySelectorAll("*"));
  const all = [];
  for (const el of found) {
    all.push(el);
    if (el.content && typeof el.content.querySelectorAll === "function") {
      all.push(...collectElements(el.content));
    }
  }
  return all;
}
function stripActiveMarkup(doc) {
  const all = collectElements(doc);
  for (const el of all) {
    const names = Array.from(el.attributes || []).map((a2) => a2.name);
    for (const name of names) {
      if (isEventHandlerAttr(name)) {
        el.removeAttribute(name);
      } else if (ACTIVE_URL_ATTRS.includes(String(name).toLowerCase()) && isDangerousUrl(el.getAttribute(name))) {
        el.removeAttribute(name);
      }
    }
  }
  for (const el of all) {
    if (isStrippedTag(el.tagName) && el.parentNode && typeof el.parentNode.removeChild === "function") {
      el.parentNode.removeChild(el);
    }
  }
}
function sanitizeHtml(html, opts = {}) {
  if (typeof html !== "string" || html.length === 0) return "";
  const parse = typeof opts.parse === "function" ? opts.parse : defaultParse;
  let doc;
  try {
    doc = parse(html);
  } catch {
    return "";
  }
  if (!doc || !doc.body || typeof doc.querySelectorAll !== "function") return "";
  try {
    stripActiveMarkup(doc);
    return typeof doc.body.innerHTML === "string" ? doc.body.innerHTML : "";
  } catch {
    return "";
  }
}

// adapters/eds/personalization-render.js
var NS = "https://ns.adobe.com/personalization/";
var SCHEMA = Object.freeze({
  DEFAULT: `${NS}default-content-item`,
  HTML: `${NS}html-content-item`,
  JSON: `${NS}json-content-item`,
  REDIRECT: `${NS}redirect-item`,
  RULESET: `${NS}ruleset-item`,
  DOM_ACTION: `${NS}dom-action`
});
var VIEW_SCOPE2 = "__view__";
var PREHIDING_ID = "alloy-prehiding";
var SELECTOR_WAIT_MS = 3e3;
var REDIRECT_DISPLAY_WAIT_MS = 1500;
var isObject = (v2) => v2 !== null && typeof v2 === "object" && !Array.isArray(v2);
var IDS_ATTR = "data-adobe-proposition-ids";
function isViewProposition(p2) {
  if (!isObject(p2) || typeof p2.scope !== "string" || p2.scope === VIEW_SCOPE2 || /^web:\/\//.test(p2.scope)) return false;
  const details = isObject(p2.scopeDetails) ? p2.scopeDetails : {};
  return isObject(details.characteristics) && details.characteristics.scopeType === "view";
}
var isRedirectSelection = (item) => !!item && item.schema === SCHEMA.REDIRECT && !!item.data && !!item.data.content;
function selectsRedirect(proposition) {
  return isObject(proposition) && Array.isArray(proposition.items) && proposition.items.some(isRedirectSelection);
}
function redirectOnly(proposition) {
  return { ...proposition, items: [proposition.items.find(isRedirectSelection)] };
}
function createViewCache() {
  let initialized = false;
  let fetches = 0;
  let latest = /* @__PURE__ */ new Map();
  const views = /* @__PURE__ */ new Map();
  const placeholder = (name) => ({ scope: name, scopeDetails: { characteristics: { scopeType: "view" } }, items: [{ schema: SCHEMA.DEFAULT }] });
  const pick2 = (map, name) => {
    const list = typeof name === "string" ? map.get(name.toLowerCase()) : null;
    return list && list.length ? list : [placeholder(name)];
  };
  return {
    isInitialized: () => initialized,
    markInitialized: () => {
      initialized = true;
    },
    /** How many fetched responses were stored; an event compares it to the count when it started. */
    fetchCount: () => fetches,
    /**
     * Store a response's view-scoped propositions (replacing per view name); returns them. A fetched response
     * also becomes the "latest" storage (064-29); an applied one only merges into the cache, as stock's does.
     */
    store(propositions, { fetched = true } = {}) {
      initialized = true;
      const byName = /* @__PURE__ */ new Map();
      for (const p2 of propositions) {
        const key = p2.scope.toLowerCase();
        byName.set(key, [...byName.get(key) || [], p2]);
      }
      for (const [key, list] of byName) views.set(key, list);
      if (fetched) {
        latest = byName;
        fetches += 1;
      }
    },
    /** Is there a cached entry for this view name (the placeholder `get` returns does not count)? */
    has: (name) => typeof name === "string" && !!(views.get(name.toLowerCase()) || []).length,
    /** The cached propositions for a view name, or the placeholder. */
    get: (name) => pick2(views, name),
    /** The named view of the most recent fetched response only (stock's `update()` on a fetch), or the placeholder. */
    getLatest: (name) => pick2(latest, name)
  };
}
function createDeliveryTracker() {
  const pending = /* @__PURE__ */ new Set();
  return {
    track(run) {
      const p2 = Promise.resolve(run).catch(() => {
      });
      pending.add(p2);
      p2.then(() => pending.delete(p2));
      return p2;
    },
    async settled() {
      while (pending.size) await Promise.all([...pending]);
    }
  };
}
function selectAll(doc, selector, root) {
  const parts = String(selector).split(/:eq\((\d+)\)/);
  let nodes = [root || doc];
  for (let i2 = 0; i2 < parts.length; i2 += 2) {
    const css = parts[i2].trim();
    const index = parts[i2 + 1];
    if (css) {
      const next = [];
      for (const n2 of nodes) {
        const found = n2.querySelectorAll(css);
        next.push(...found);
      }
      nodes = next;
    }
    if (index !== void 0) nodes = nodes[Number(index)] ? [nodes[Number(index)]] : [];
  }
  return nodes[0] === doc ? [] : nodes;
}
function awaitSelector(doc, selector, timeoutMs, win) {
  let found;
  try {
    found = selectAll(doc, selector);
  } catch (e2) {
    return Promise.resolve([]);
  }
  if (found.length || typeof win.MutationObserver !== "function") return Promise.resolve(found);
  return new Promise((resolve) => {
    const finish = () => {
      observer.disconnect();
      clearTimeout(timer);
      resolve(selectAll(doc, selector));
    };
    const observer = new win.MutationObserver(() => {
      try {
        if (selectAll(doc, selector).length) finish();
      } catch (e2) {
        finish();
      }
    });
    const timer = setTimeout(finish, timeoutMs);
    observer.observe(doc.documentElement || doc, { childList: true, subtree: true });
  });
}
var toPx = (v2) => String(v2).endsWith("px") ? v2 : `${v2}px`;
function createPropositionRenderer(deps = {}) {
  const win = deps.window || (typeof window !== "undefined" ? window : {});
  const doc = deps.document || (typeof document !== "undefined" ? document : null);
  const sanitize = deps.sanitize || ((html2) => sanitizeHtml(html2));
  const diagnose = deps.diagnose || (() => {
  });
  const waitMs = deps.selectorTimeoutMs ?? SELECTOR_WAIT_MS;
  const redirectWaitMs = deps.redirectTimeoutMs ?? REDIRECT_DISPLAY_WAIT_MS;
  const rendered = /* @__PURE__ */ new WeakMap();
  const clickMetas = /* @__PURE__ */ new Map();
  const autoCollect = { AJO: "always", TGT: "never", ...isObject(deps.autoCollectPropositionInteractions) ? deps.autoCollectPropositionInteractions : {} };
  const interactions = /* @__PURE__ */ new Map();
  let interactCounter = 0;
  let inserted = [];
  const prehidden = /* @__PURE__ */ new Map();
  const warn = (reason, extra) => diagnose({ level: "warn", kind: "decisions", disposition: "unrendered", reason, ...extra });
  function prehide(selector) {
    if (!doc || !selector || prehidden.has(selector)) return;
    const style = doc.createElement("style");
    style.textContent = `${selector} { visibility: hidden }`;
    (doc.head || doc.documentElement).appendChild(style);
    prehidden.set(selector, style);
  }
  function reveal(selector) {
    const style = prehidden.get(selector);
    if (style) {
      style.remove();
      prehidden.delete(selector);
    }
  }
  const html = (content) => sanitize(String(content == null ? "" : content));
  const fragmentNodes = (content) => {
    const tpl = doc.createElement("template");
    tpl.innerHTML = html(content);
    const nodes = [...tpl.content.childNodes];
    inserted = nodes;
    return nodes;
  };
  const setStyle = (el, style, priority) => {
    for (const [k2, v2] of Object.entries(style)) {
      el.style.setProperty(k2.replace(/[A-Z]/g, (c2) => `-${c2.toLowerCase()}`), String(v2), priority || "");
    }
  };
  function applyAction(type, el, content) {
    switch (type) {
      case "setHtml":
        el.replaceChildren(...fragmentNodes(content));
        return true;
      case "replaceHtml":
        el.replaceWith(...fragmentNodes(content));
        return true;
      // stock puts prepended content before the first ELEMENT child (after leading text), else appends
      case "prependHtml": {
        const first = el.firstElementChild;
        for (const n2 of fragmentNodes(content)) el.insertBefore(n2, first);
        return true;
      }
      case "appendHtml":
        el.append(...fragmentNodes(content));
        return true;
      case "insertBefore":
        el.before(...fragmentNodes(content));
        return true;
      case "insertAfter": {
        const parent = el.parentNode;
        const ref = el.nextElementSibling;
        if (parent) for (const n2 of fragmentNodes(content)) parent.insertBefore(n2, ref);
        return true;
      }
      case "setText":
        el.textContent = String(content == null ? "" : content);
        return true;
      case "setAttribute":
        if (isObject(content)) for (const [k2, v2] of Object.entries(content)) {
          const tag = String(el.tagName).toLowerCase();
          const risky = /^on/i.test(k2) || /^(srcdoc|data|http-equiv|formaction)$/i.test(k2) || /^(script|iframe|object|embed|base|meta|link)$/.test(tag) || /^(href|src|action|xlink:href|poster|background|ping)$/i.test(k2) && isDangerousUrl(v2);
          if (risky) {
            warn(`setAttribute "${k2}" on <${tag}> refused by the sanitizer policy`);
            continue;
          }
          el.setAttribute(k2, String(v2));
        }
        return true;
      case "setImageSource":
        if (String(el.tagName).toUpperCase() !== "IMG") return true;
        if (isDangerousUrl(content)) {
          warn("setImageSource refused: dangerous URL");
          return true;
        }
        el.removeAttribute("src");
        el.setAttribute("src", String(content));
        return true;
      case "setStyle": {
        const { priority, ...style } = isObject(content) ? content : {};
        setStyle(el, style, priority);
        return true;
      }
      case "move": {
        const { priority, ...style } = isObject(content) ? content : {};
        for (const k2 of ["left", "top"]) if (k2 in style) style[k2] = toPx(style[k2]);
        setStyle(el, style, priority);
        return true;
      }
      case "resize": {
        const { priority, ...style } = isObject(content) ? content : {};
        for (const k2 of ["width", "height"]) if (k2 in style) style[k2] = toPx(style[k2]);
        setStyle(el, style, priority);
        return true;
      }
      case "rearrange": {
        const { from, to } = isObject(content) ? content : {};
        const kids = [...el.children];
        const a2 = kids[from];
        const b2 = kids[to];
        if (a2 && b2) {
          if (from < to) b2.after(a2);
          else b2.before(a2);
        }
        return true;
      }
      case "remove":
        el.remove();
        return true;
      default:
        return false;
    }
  }
  const CONTAINER_ACTIONS = /* @__PURE__ */ new Set(["setHtml", "appendHtml", "setText", "setAttribute", "setStyle", "move", "resize"]);
  const INSERT_ACTIONS = /* @__PURE__ */ new Set(["prependHtml", "insertAfter", "insertBefore", "replaceHtml"]);
  function decorationTargets(type, el, content, before) {
    if (CONTAINER_ACTIONS.has(type)) return [el];
    if (INSERT_ACTIONS.has(type)) return inserted.filter((n2) => n2 && n2.tagName);
    if (type === "setImageSource") return String(el.tagName).toUpperCase() === "IMG" ? [el] : [];
    if (type === "rearrange") {
      const { from, to } = isObject(content) ? content : {};
      return [before[from], before[to]].filter(Boolean);
    }
    return [];
  }
  function decorate(target, item, proposition) {
    const provider = proposition.scopeDetails && proposition.scopeDetails.decisionProvider;
    const mode = autoCollect[provider];
    if (mode !== "always" && mode !== "decoratedElementsOnly") return;
    let interactId = target.getAttribute("data-aep-interact-id");
    if (!interactId) {
      interactCounter += 1;
      interactId = String(interactCounter);
      target.setAttribute("data-aep-interact-id", interactId);
    }
    const scopeType = proposition.scopeDetails && proposition.scopeDetails.characteristics && proposition.scopeDetails.characteristics.scopeType;
    const metas = interactions.get(interactId) || [];
    const have = metas.find((m2) => m2.id === proposition.id);
    if (!have) metas.push({ id: proposition.id, scope: proposition.scope, scopeDetails: proposition.scopeDetails, scopeType, provider, items: [{ id: item.id }] });
    else if (!have.items.some((i2) => i2.id === item.id)) have.items.push({ id: item.id });
    interactions.set(interactId, metas);
    const label = item.characteristics && item.characteristics.trackingLabel;
    if (label && !target.getAttribute("data-aep-click-label")) target.setAttribute("data-aep-click-label", label);
  }
  async function renderDomAction(item, proposition) {
    const data = isObject(item.data) ? item.data : {};
    const { type, selector, content, prehidingSelector } = data;
    if (!doc || typeof selector !== "string" || !selector) {
      warn("dom-action item has no selector", { scope: proposition.scope });
      return false;
    }
    if (type === "customCode") {
      warn("customCode actions are not rendered: they run arbitrary script on the main thread (incompatible, spec 064 2.2)", { scope: proposition.scope });
      return false;
    }
    if (type === "click") {
      const meta = { scope: proposition.scope, scopeDetails: proposition.scopeDetails, trackingLabel: item.characteristics && item.characteristics.trackingLabel, scopeType: proposition.scopeDetails && proposition.scopeDetails.characteristics && proposition.scopeDetails.characteristics.scopeType };
      const byProposition = clickMetas.get(selector) || {};
      byProposition[proposition.id] = meta;
      clickMetas.set(selector, byProposition);
      return "click";
    }
    prehide(prehidingSelector);
    try {
      const nodes = await awaitSelector(doc, selector, waitMs, win);
      let any = false;
      const viewScoped = isViewProposition(proposition);
      for (const el of nodes) {
        const done = rendered.get(el) || /* @__PURE__ */ new Set();
        if (done.has(item.id) && type === "rearrange") continue;
        const marked = viewScoped ? (el.getAttribute(IDS_ATTR) || "").split(",") : null;
        if (marked && marked.includes(String(item.id))) {
          any = true;
          continue;
        }
        const before = type === "rearrange" ? [...el.children] : null;
        inserted = [];
        if (applyAction(type, el, content)) {
          for (const t2 of decorationTargets(type, el, content, before)) decorate(t2, item, proposition);
          any = true;
          done.add(item.id);
          rendered.set(el, done);
          if (marked && el.setAttribute) el.setAttribute(IDS_ATTR, [...marked, String(item.id)].sort().join(","));
        } else {
          warn(`unknown dom-action type "${type}"`, { scope: proposition.scope });
          return false;
        }
      }
      if (!nodes.length) warn(`selector matched nothing: ${selector}`, { scope: proposition.scope });
      return any;
    } finally {
      reveal(prehidingSelector);
    }
  }
  function asDomAction(item, metadata) {
    const own = isObject(item.data) && typeof item.data.selector === "string" && typeof item.data.type === "string";
    if (own) return { ...item, schema: SCHEMA.DOM_ACTION };
    const meta = isObject(metadata) ? metadata : null;
    if (!meta || typeof meta.selector !== "string" || typeof meta.actionType !== "string") return null;
    return { ...item, schema: SCHEMA.DOM_ACTION, data: { ...item.data, selector: meta.selector, type: meta.actionType } };
  }
  const redirectUrl = (item) => {
    const url = item && item.schema === SCHEMA.REDIRECT && item.data ? item.data.content : void 0;
    return typeof url === "string" && /^https?:\/\//i.test(url) && !isDangerousUrl(url) ? url : null;
  };
  let redirecting = false;
  function redirect(url, proposition) {
    if (!redirectUrl({ schema: SCHEMA.REDIRECT, data: { content: url } })) {
      warn("redirect refused: only http(s) URLs are followed", { scope: proposition.scope });
      return false;
    }
    const problem = (disposition, reason) => {
      try {
        diagnose({ level: "warn", kind: "decisions", disposition, reason, scope: proposition.scope });
      } catch (e2) {
      }
    };
    let navigated = false;
    let failedNav = false;
    const navigate = () => {
      if (navigated) return;
      navigated = true;
      try {
        if (!win.location || typeof win.location.replace !== "function") throw new Error("location.replace is unavailable");
        win.location.replace(url);
      } catch (e2) {
        problem("redirect-display-failed", `the redirect could not navigate (${e2 && e2.message || e2})`);
        reveal("BODY");
        redirecting = false;
        failedNav = true;
      }
    };
    if (typeof deps.redirectDisplay !== "function") {
      navigate();
      return !failedNav;
    }
    prehide("BODY");
    const timer = setTimeout(() => {
      navigate();
      problem("redirect-display-held", `the redirect display notification was not sent within ${redirectWaitMs}ms (held at the seal or still queued); redirecting without it`);
    }, redirectWaitMs);
    const gate = () => {
      try {
        return Promise.resolve(typeof deps.navigationGate === "function" ? deps.navigationGate() : void 0).catch(() => {
        });
      } catch (e2) {
        return Promise.resolve();
      }
    };
    const settle = (fn) => (arg) => {
      clearTimeout(timer);
      fn(arg);
      gate().then(navigate);
    };
    let pending;
    try {
      pending = Promise.resolve(deps.redirectDisplay([{ id: proposition.id, scope: proposition.scope, scopeDetails: proposition.scopeDetails }]));
    } catch (e2) {
      pending = Promise.reject(e2);
    }
    pending.then(
      settle((r2) => {
        if (!(r2 && r2.sent)) problem("redirect-display-failed", `the redirect display notification was not sent (${r2 && r2.reason || "unknown"}); redirecting without it`);
      }),
      settle((e2) => problem("redirect-display-failed", `the redirect display notification failed (${e2 && e2.message || e2}); redirecting without it`))
    );
    return true;
  }
  async function render(propositions, { metadata = {} } = {}) {
    const out = [];
    const displayed = [];
    let redirected = false;
    const list = Array.isArray(propositions) ? propositions : [];
    const onlyProposition = redirecting ? null : list.find((p2) => selectsRedirect(p2));
    const only = onlyProposition ? redirectOnly(onlyProposition) : null;
    for (const original of list) {
      if (!isObject(original)) continue;
      const proposition = original === onlyProposition ? only : original;
      if (redirecting || only && proposition !== only) {
        out.push({ ...original, renderAttempted: false });
        continue;
      }
      if (proposition.scope === VIEW_SCOPE2 && proposition.renderAttempted) {
        out.push(original);
        continue;
      }
      const items = Array.isArray(proposition.items) ? proposition.items : [];
      const renderedItems = [];
      let notified = false;
      for (const item of items) {
        const schema = item && item.schema;
        if (redirecting) continue;
        let ok = false;
        try {
          if (schema === SCHEMA.DEFAULT) ok = true;
          else if (schema === SCHEMA.DOM_ACTION) ok = await renderDomAction(item, proposition);
          else if (schema === SCHEMA.HTML) {
            const action = asDomAction(item, metadata[proposition.scope]);
            if (action) ok = await renderDomAction(action, proposition);
          } else if (schema === SCHEMA.REDIRECT) {
            ok = redirect(item.data && item.data.content, proposition);
            redirected = redirected || ok;
            if (ok) redirecting = true;
          }
        } catch (e2) {
          warn(`item ${item && item.id} failed to render: ${e2 && e2.message}`, { scope: proposition.scope });
        }
        if (ok) {
          renderedItems.push(item);
          if (ok !== "click") notified = true;
        }
      }
      const attempted = renderedItems.length > 0;
      out.push({ ...original, renderAttempted: attempted });
      if (notified && !(redirected && proposition === only)) {
        displayed.push({ id: proposition.id, scope: proposition.scope, scopeDetails: proposition.scopeDetails });
      }
    }
    return { propositions: out, displayed, redirected };
  }
  const strip = ({ trackingLabel, scopeType, provider, ...notification }) => notification;
  const dedupe = (metas) => metas.filter((m2, i2) => metas.findIndex((o2) => JSON.stringify(o2) === JSON.stringify(m2)) === i2);
  const viewOf = (metas) => {
    const v2 = metas.find((m2) => m2.scopeType === "view");
    return v2 ? v2.scope : void 0;
  };
  function collectClicks(target) {
    const out = { metas: [], label: "", viewName: void 0 };
    let labelDepth = Infinity;
    let viewDepth = Infinity;
    for (const [selector, byProposition] of clickMetas) {
      let depth = 0;
      let node = target;
      for (; node; node = node.parentNode, depth += 1) {
        try {
          if (node.nodeType === 1 && selectAll(doc, selector).includes(node)) break;
        } catch (e2) {
          node = null;
          break;
        }
      }
      if (!node) continue;
      const metas = Object.entries(byProposition).map(([id, m2]) => ({ id, ...m2 }));
      const labelled = metas.find((m2) => m2.trackingLabel);
      if (labelled && depth <= labelDepth) {
        out.label = labelled.trackingLabel;
        labelDepth = depth;
      }
      const view = viewOf(metas);
      if (view && depth <= viewDepth) {
        out.viewName = view;
        viewDepth = depth;
      }
      out.metas.push(...metas);
    }
    out.metas = dedupe(out.metas.map(strip));
    return out;
  }
  function collectInteractions(target) {
    const ids = [];
    let label = "";
    let token;
    for (let node = target; node && node.nodeType !== 9 && node.tagName !== "HTML"; node = node.parentNode) {
      if (!node.getAttribute) continue;
      const id = node.getAttribute("data-aep-interact-id");
      if (id) ids.push(id);
      if (!label && node.getAttribute("data-aep-click-label")) label = node.getAttribute("data-aep-click-label");
      if (!token && node.getAttribute("data-aep-click-token")) token = node.getAttribute("data-aep-click-token");
    }
    const out = { metas: [], label: "", token: void 0, viewName: void 0 };
    if (!ids.length) return out;
    const merged = /* @__PURE__ */ new Map();
    for (const id of ids) for (const m2 of interactions.get(id) || []) {
      const have = merged.get(m2.id);
      if (!have) merged.set(m2.id, { ...m2, items: [...m2.items] });
      else for (const i2 of m2.items) if (!have.items.some((x2) => x2.id === i2.id)) have.items.push(i2);
    }
    const kept = [...merged.values()].filter((m2) => autoCollect[m2.provider] === "always" || autoCollect[m2.provider] === "decoratedElementsOnly" && (label || token));
    if (!kept.length) return out;
    return { metas: kept.map(strip), label, token, viewName: viewOf(kept) };
  }
  function collectInteraction(target) {
    const parts = [collectInteractions(target), collectClicks(target)];
    const out = { metas: [], label: "", token: void 0, viewName: void 0 };
    for (const p2 of parts) {
      out.metas.push(...p2.metas);
      out.label = out.label || p2.label || "";
      out.token = out.token || p2.token;
      out.viewName = out.viewName || p2.viewName;
    }
    out.metas = dedupe(out.metas);
    return out;
  }
  return { render, collectInteraction, isRedirecting: () => redirecting };
}
function displayNotificationXdm(displayed, viewName) {
  return {
    eventType: "decisioning.propositionDisplay",
    ...viewName ? { web: { webPageDetails: { viewName } } } : {},
    _experience: { decisioning: { propositions: displayed, propositionEventType: { display: 1 } } }
  };
}
function interactNotificationXdm({ metas, label, token, viewName }) {
  const decisioning = { propositions: metas, propositionEventType: { interact: 1 } };
  if (label || token) decisioning.propositionAction = { ...label ? { label } : {}, ...token ? { tokens: [token] } : {} };
  return { eventType: "decisioning.propositionInteract", ...viewName ? { web: { webPageDetails: { viewName } } } : {}, _experience: { decisioning } };
}
function applyPrehidingStyle(doc, css) {
  if (!doc || !css || typeof css !== "string") return () => {
  };
  if (doc.getElementById(PREHIDING_ID)) return () => {
  };
  const style = doc.createElement("style");
  style.id = PREHIDING_ID;
  style.textContent = css;
  (doc.head || doc.documentElement).appendChild(style);
  return () => {
    const el = doc.getElementById(PREHIDING_ID);
    if (el) el.remove();
  };
}

// connectors/alloy/click-filter.js
var OMIT = /* @__PURE__ */ Symbol("omit");
var isDomLike = (v2) => typeof v2.nodeType === "number" && typeof v2.nodeName === "string";
var PRIMITIVE = ["string", "number", "boolean"];
function dataOnly(v2, nodes, seen, depth = 0) {
  if (depth > 20) throw new Error("replacement is nested too deeply");
  if (v2 === null || PRIMITIVE.includes(typeof v2)) return v2;
  if (typeof v2 !== "object" || nodes.includes(v2)) return OMIT;
  if (seen.includes(v2)) throw new Error("replacement contains a cycle");
  if (Array.isArray(v2)) {
    seen.push(v2);
    const arr = [];
    for (let i2 = 0; i2 < v2.length; i2++) {
      const c2 = dataOnly(v2[i2], nodes, seen, depth + 1);
      arr.push(c2 === OMIT ? null : c2);
    }
    seen.pop();
    return arr;
  }
  const proto = Object.getPrototypeOf(v2);
  if (proto !== Object.prototype && proto !== null || isDomLike(v2)) return OMIT;
  seen.push(v2);
  const out = {};
  for (const k2 of Object.keys(v2)) {
    if (k2 === "__proto__") continue;
    const c2 = dataOnly(v2[k2], nodes, seen, depth + 1);
    if (c2 !== OMIT) Object.defineProperty(out, k2, { value: c2, enumerable: true, writable: true, configurable: true });
  }
  seen.pop();
  return out;
}
function plainObject(v2, nodes = []) {
  if (v2 === void 0 || v2 === null) return void 0;
  const c2 = dataOnly(v2, nodes, []);
  if (c2 === OMIT || c2 === null || typeof c2 !== "object" || Array.isArray(c2)) throw new Error("replacement is not a plain-data object");
  return c2;
}

// adapters/eds/link-click.js
var DEFAULT_DOWNLOAD_QUALIFIER = "\\.(exe|zip|wav|mp3|mov|mpg|avi|wmv|pdf|doc|docx|xls|xlsx|ppt|pptx)$";
var LANDMARK = /^(HEADER|MAIN|FOOTER|NAV)$/i;
var UNSUPPORTED = /^(SCRIPT|STYLE|LINK|CANVAS|NOSCRIPT|#COMMENT)$/i;
var clean = (s2) => s2 && String(s2).replace(/\s+/g, " ").trim() || "";
var stripQueryHash = (u2) => {
  const q2 = u2.indexOf("?");
  const h2 = u2.indexOf("#");
  return q2 >= 0 && (q2 < h2 || h2 < 0) ? u2.substring(0, q2) : h2 >= 0 ? u2.substring(0, h2) : u2;
};
var isLink = (e2) => !!e2.href && (e2.tagName === "A" || e2.tagName === "AREA") && !(e2.onclick && e2.protocol && e2.protocol.toLowerCase().indexOf("javascript") >= 0);
var isSubmit = (e2) => e2.tagName === "INPUT" && (e2.getAttribute("type") === "submit" || e2.getAttribute("type") === "image" && e2.src) || e2.tagName === "BUTTON" && e2.type === "submit";
function findClickable(el) {
  let n2 = el;
  while (n2 && (!n2.nodeName || n2.nodeName !== "BODY")) {
    if (isLink(n2) || !!n2.onclick || isSubmit(n2)) return n2;
    n2 = n2.parentNode;
  }
  return null;
}
function supportedNodes(node, acc = { nodes: [], unsupported: false }) {
  if (node && node.nodeName && UNSUPPORTED.test(node.nodeName)) {
    acc.unsupported = true;
    return acc;
  }
  acc.nodes.push(node);
  for (const c2 of Array.from(node && node.childNodes || [])) supportedNodes(c2, acc);
  return acc;
}
function linkName(el) {
  let name = clean(el.innerText || el.textContent);
  const { nodes, unsupported } = supportedNodes(el);
  if (!name || unsupported) {
    const f2 = { texts: [] };
    for (const n2 of nodes) {
      if (n2.getAttribute) {
        f2.alt = f2.alt || clean(n2.getAttribute("alt"));
        f2.title = f2.title || clean(n2.getAttribute("title"));
        f2.inputValue = f2.inputValue || (n2.tagName === "INPUT" ? clean(n2.getAttribute("value")) : "");
        f2.imgSrc = f2.imgSrc || (n2.tagName === "IMG" ? clean(n2.getAttribute("src")) : "");
        f2.ariaLabel = f2.ariaLabel || clean(n2.getAttribute("aria-label"));
        f2.name = f2.name || clean(n2.getAttribute("name"));
      }
      if (n2.nodeValue) f2.texts.push(n2.nodeValue);
    }
    name = clean(f2.texts.join("")) || f2.alt || f2.title || f2.inputValue || f2.imgSrc || f2.ariaLabel || f2.name;
  }
  return name || "";
}
function linkRegion(el) {
  let n2 = el.parentNode;
  while (n2) {
    const r2 = clean(n2.id || n2.role === "region" && n2["aria-label"] || (n2.nodeName && LANDMARK.test(n2.nodeName) ? n2.nodeName : ""));
    if (r2) return r2;
    n2 = n2.parentNode;
  }
  return "BODY";
}
function linkType(win, qualifier, url, el) {
  if (!url) return "other";
  if (el && el.download) return "download";
  if (qualifier && new RegExp(qualifier).test(stripQueryHash(url).toLowerCase())) return "download";
  const host = win.location && win.location.hostname && win.location.hostname.toLowerCase();
  if (host && stripQueryHash(url).toLowerCase().indexOf(host) < 0) return "exit";
  return "other";
}
var isFn = (f2) => typeof f2 === "function";
var FILTER_THREW = /* @__PURE__ */ Symbol("filter-threw");
function elementSnapshot(node) {
  const snap = { tagName: String(node.nodeName || ""), id: String(node.id || ""), className: typeof node.className === "string" ? node.className : "", href: typeof node.href === "string" ? node.href : "", text: String(node.textContent || "").trim().slice(0, 256), attributes: {} };
  try {
    const attrs = node.attributes ? Array.from(node.attributes).slice(0, 32) : [];
    for (const a2 of attrs) snap.attributes[a2.name] = String(a2.value).slice(0, 1024);
  } catch (e2) {
  }
  return snap;
}
var obj = (v2) => v2 && typeof v2 === "object" ? v2 : void 0;
function installLinkClickCollection({ document: doc, window: win = globalThis.window, enqueue, config = {}, collectInteraction, getPageName, linkClicksEnabled = true, onDiagnostic, consentOpen = () => true, persist = null, chamberFilter = null }) {
  if (!doc || typeof doc.addEventListener !== "function") return () => {
  };
  const cc = { internalLinkEnabled: true, externalLinkEnabled: true, downloadLinkEnabled: true, ...config.clickCollection || {} };
  const qualifier = typeof config.downloadLinkQualifier === "string" ? config.downloadLinkQualifier : DEFAULT_DOWNLOAD_QUALIFIER;
  const grouped = cc.eventGroupingEnabled === true;
  const modernFilter = isFn(cc.filterClickDetails) ? cc.filterClickDetails : null;
  const legacyFilter = !modernFilter && isFn(config.onBeforeLinkClickSend) ? config.onBeforeLinkClickSend : null;
  let pending = null;
  let gen = 0;
  let disposed = false;
  let loaded = false;
  const canPersist = () => !!persist && grouped && !disposed && persist.allowed();
  const store = () => {
    try {
      return win.sessionStorage || null;
    } catch (e2) {
      return null;
    }
  };
  const drop = (st) => {
    try {
      st.removeItem(persist.key);
    } catch (e2) {
    }
  };
  const ensureLoaded = () => {
    if (loaded || !canPersist()) return;
    const st = store();
    if (!st) return;
    loaded = true;
    let raw;
    try {
      raw = st.getItem(persist.key);
    } catch (e2) {
      return;
    }
    if (raw === null || raw === void 0 || raw === "") return;
    let v2;
    try {
      v2 = JSON.parse(raw);
    } catch (e2) {
      drop(st);
      return;
    }
    const plain = v2 && typeof v2 === "object" && !Array.isArray(v2) && Object.keys(v2).length <= 8 && Object.values(v2).every((x2) => x2 === void 0 || x2 === null || ["string", "number", "boolean"].includes(typeof x2));
    const pageOnly = plain && Object.keys(v2).every((k2) => k2 === "pageName" || k2 === "pageIDType");
    if (pageOnly) return;
    if (plain && (valid(v2) || mapValid(v2))) {
      if (!pending) pending = v2;
      return;
    }
    drop(st);
  };
  const save = (obj2) => {
    if (!canPersist()) return;
    const st = store();
    if (!st) return;
    try {
      st.setItem(persist.key, JSON.stringify(obj2));
    } catch (e2) {
    }
  };
  const savePage = (pageName, pageIDType) => save({ pageName, pageIDType });
  const SAVED = /* @__PURE__ */ Symbol("saved");
  const sameHost = (u2) => {
    try {
      return new URL(u2).hostname.toLowerCase() === String(win.location && win.location.hostname || "").toLowerCase();
    } catch (e2) {
      return false;
    }
  };
  const ok = (v2) => !!v2 && ["string", "number", "boolean"].includes(typeof v2);
  const valid = (p2) => ok(p2.linkUrl) && ok(p2.linkType) && ok(p2.linkName) && ok(p2.linkRegion);
  const mapValid = (p2) => ok(p2.pageName) && ok(p2.linkName) && ok(p2.linkRegion) && p2.pageIDType !== void 0 && p2.pageIDType !== null && ["string", "number", "boolean"].includes(typeof p2.pageIDType);
  const enabled = (type) => !(type === "download" && !cc.downloadLinkEnabled || type === "exit" && !cc.externalLinkEnabled || type === "other" && !cc.internalLinkEnabled);
  const diagnose = (record) => {
    if (typeof onDiagnostic === "function") {
      try {
        onDiagnostic({ level: "warn", ...record });
      } catch (e2) {
      }
    }
  };
  const buildXdm = (props) => ({ eventType: "web.webinteraction.linkClicks", web: { webInteraction: { name: props.linkName, region: props.linkRegion, type: props.linkType, URL: props.linkUrl, linkClicks: { value: 1 } } } });
  const buildData = (props) => ({ __adobe: { analytics: { contextData: { a: { activitymap: { page: props.pageName, link: props.linkName, region: props.linkRegion, pageIDType: props.pageIDType } } } } } });
  const listener = (event) => {
    try {
      if (event.s_fe) return;
      const target = typeof event.composedPath === "function" && event.composedPath().length > 0 ? event.composedPath()[0] : event.target;
      if (!target) return;
      if (doc.getElementById && doc.getElementById("cppXYctnr")) return;
      const interaction = collectInteraction ? collectInteraction(target) : null;
      const interact = interaction && interaction.metas.length ? interactNotificationXdm(interaction) : null;
      const finish = (link2) => {
        if (link2 === FILTER_THREW) return;
        if (link2 === SAVED) link2 = null;
        if (link2 && interact) {
          const { web: iw, _experience: ie, ...rest } = interact;
          const lw = link2.xdm.web || {};
          const le = link2.xdm._experience || {};
          const web = { ...lw, ...iw || {}, ...iw?.webPageDetails ? { webPageDetails: { ...lw.webPageDetails, ...iw.webPageDetails } } : {} };
          const _experience = { ...le, ...ie, decisioning: { ...le.decisioning, ...ie.decisioning } };
          enqueue({ event: "page_view", xdm: { ...link2.xdm, ...rest, web, _experience }, data: link2.data });
        } else if (link2) enqueue({ event: "page_view", ...link2 });
        else if (interact) enqueue({ event: "page_view", xdm: interact });
      };
      const link = linkClicksEnabled ? linkClick(target) : null;
      if (link && typeof link.then === "function") link.then(finish).catch(() => {
      });
      else finish(link);
    } catch (e2) {
    }
  };
  const linkClick = (target) => {
    const el = findClickable(target);
    if (!el) return null;
    const url = (() => {
      try {
        return new URL(el.href || "", win.location.href).href;
      } catch (e2) {
        return win.location.href;
      }
    })();
    const remembered = getPageName && getPageName();
    const props = { pageName: remembered || win.location.href, pageIDType: remembered ? 1 : 0, linkUrl: url, linkType: linkType(win, qualifier, url, el), linkRegion: linkRegion(el), linkName: linkName(el) };
    if (!modernFilter && !legacyFilter && chamberFilter && (chamberFilter.engaged && !chamberFilter.known || chamberFilter.modern || chamberFilter.legacy)) {
      return chamberFilter.whenKnown().then(() => chamberFilter.modern || chamberFilter.legacy ? viaChamber(target, el, props) : complete(target, el, props, props));
    }
    return viaMainThread(target, el, props);
  };
  const diagnoseThrew = (option, message) => diagnose({ kind: "click-filter-threw", option, reason: `${option} threw; the click event was not sent: ${message}` });
  const diagnoseInvalid = (option, reason) => diagnose({ kind: "click-filter-invalid-result", option, reason });
  const viaChamber = (target, el, props) => {
    const legacyOnly = !chamberFilter.modern;
    const req = { kind: legacyOnly ? "legacy" : "modern", element: elementSnapshot(target) };
    if (legacyOnly) {
      if (valid(props)) req.xdm = buildXdm(props);
      if (mapValid(props)) req.data = buildData(props);
      if (!req.xdm && !req.data) return complete(target, el, props, props);
    } else req.props = props;
    return chamberFilter.run(req).then((v2) => {
      if (v2.result === "none") return complete(target, el, props, props);
      if (v2.result === "threw") {
        diagnoseThrew(v2.option, v2.message);
        return FILTER_THREW;
      }
      if (v2.result === "invalid") {
        diagnoseInvalid(v2.option, v2.reason);
        return null;
      }
      if (v2.result === "drop") return null;
      if (legacyOnly) return fromLegacy(target, el, props, v2.xdm, v2.data);
      return complete(target, el, props, { ...props, ...v2.props || {} });
    });
  };
  const fromLegacy = (target, el, props, xdm, data) => {
    const effective = {};
    const wi = obj(xdm?.web?.webInteraction);
    if (wi) {
      effective.linkName = wi.name;
      effective.linkRegion = wi.region;
      effective.linkType = wi.type;
      effective.linkUrl = wi.URL;
    }
    const am = obj(data?.__adobe?.analytics?.contextData?.a?.activitymap);
    if (am) {
      effective.pageName = am.page || effective.pageName;
      effective.linkName = am.link || effective.linkName;
      effective.linkRegion = am.region || effective.linkRegion;
      if (am.pageIDType !== void 0) effective.pageIDType = am.pageIDType;
    }
    return complete(target, el, props, effective, xdm, data);
  };
  const viaMainThread = (target, el, props) => {
    let xdm;
    let data;
    let effective = props;
    if (modernFilter || legacyFilter) {
      const option = modernFilter ? "filterClickDetails" : "onBeforeLinkClickSend";
      const call = (fn, arg) => {
        try {
          return { value: fn(arg) };
        } catch (e2) {
          diagnoseThrew(option, e2 && e2.message ? e2.message : String(e2));
          return null;
        }
      };
      if (modernFilter) {
        const f2 = { ...props, clickedElement: target };
        const r2 = call(modernFilter, f2);
        if (!r2) return FILTER_THREW;
        if (r2.value === false) return null;
        effective = {};
        try {
          for (const k2 of Object.keys(props)) effective[k2] = f2[k2];
        } catch (e2) {
          diagnoseInvalid(option, `${option} left properties that could not be read (${e2 && e2.message ? e2.message : String(e2)}); the link click was not sent`);
          return null;
        }
      } else {
        const opts = { clickedElement: target };
        if (valid(props)) opts.xdm = buildXdm(props);
        if (mapValid(props)) opts.data = buildData(props);
        if (opts.xdm || opts.data) {
          const r2 = call(legacyFilter, opts);
          if (!r2) return FILTER_THREW;
          if (r2.value === false) return null;
          try {
            const nodes = [target, el];
            xdm = plainObject(opts.xdm, nodes);
            data = plainObject(opts.data, nodes);
          } catch (e2) {
            diagnoseInvalid(option, `${option} left an xdm/data that is not plain data (${e2.message}); the link click was not sent`);
            return null;
          }
          return fromLegacy(target, el, props, xdm, data);
        }
      }
    }
    return complete(target, el, props, effective, xdm, data);
  };
  const complete = (target, el, props, effective, xdm, data) => {
    const filtering = !!(modernFilter || legacyFilter || chamberFilter && (chamberFilter.modern || chamberFilter.legacy));
    const legacyOnly = !!legacyFilter || !modernFilter && !!chamberFilter && !chamberFilter.modern && chamberFilter.legacy;
    if (!valid(effective)) {
      if (grouped && mapValid(effective) && consentOpen()) {
        const { pageName, pageIDType, linkName: linkName2, linkRegion: linkRegion2 } = effective;
        gen++;
        pending = { pageName, pageIDType, linkName: linkName2, linkRegion: linkRegion2 };
        save(pending);
        return SAVED;
      }
      return null;
    }
    if (!enabled(effective.linkType)) return null;
    if (grouped) {
      if (!legacyOnly && effective.linkType === "other" && sameHost(effective.linkUrl) && consentOpen()) {
        const { linkName: linkName2, linkRegion: linkRegion2, linkType: linkType2, linkUrl, pageName, pageIDType } = effective;
        gen++;
        pending = { linkName: linkName2, linkRegion: linkRegion2, linkType: linkType2, linkUrl, pageName, pageIDType };
        save(pending);
        return SAVED;
      }
      gen++;
      pending = null;
      savePage(effective.pageName, effective.pageIDType);
    }
    const builtData = data || (filtering && !mapValid(effective) ? void 0 : buildData(effective));
    return { xdm: xdm || buildXdm(effective), ...builtData ? { data: builtData } : {} };
  };
  const recall = (event) => {
    ensureLoaded();
    gen++;
    const p2 = pending;
    pending = null;
    if (!p2 || !event || !event.params || !consentOpen()) return { event };
    const xp = event.params;
    const pageName = xp.xdm && xp.xdm.web && xp.xdm.web.webPageDetails && xp.xdm.web.webPageDetails.name || xp.page_title;
    if (pageName) savePage(pageName, 1);
    else savePage(p2.pageName, p2.pageIDType);
    const prm = event.params;
    const withXdm = valid(p2);
    const withMap = mapValid(p2);
    if (!withXdm && !withMap) return { event };
    const am = withMap ? buildData(p2).__adobe.analytics.contextData.a.activitymap : null;
    const mapOnly = !withXdm;
    const merged = (d2) => {
      const an = d2.__adobe && d2.__adobe.analytics || {};
      const cd = an.contextData || {};
      const a2 = cd.a || {};
      return { ...d2, __adobe: { ...d2.__adobe, analytics: { ...an, contextData: { ...cd, a: { ...a2, activitymap: { ...am, ...a2.activitymap || {} } } } } } };
    };
    const token = { link: p2, gen, used: false };
    if (mapOnly) return { event: { ...event, params: { ...prm, data: merged(prm.data || {}) } }, token };
    const wi = buildXdm(p2).web.webInteraction;
    const own = prm.xdm && typeof prm.xdm === "object" && !Array.isArray(prm.xdm);
    const url = prm.page_location || prm.URL;
    const nm = prm.page_title || prm.name;
    const details = { ...url ? { URL: url } : {}, ...nm ? { name: nm } : {} };
    const xdm = own ? prm.xdm : { eventType: "web.webpagedetails.pageViews", ...Object.keys(details).length ? { web: { webPageDetails: details } } : {} };
    const web = xdm.web || {};
    return { token, event: { ...event, params: { ...prm, xdm: { ...xdm, web: { ...web, webInteraction: { ...wi, ...web.webInteraction || {} } } }, ...withMap ? { data: merged(prm.data || {}) } : {} } } };
  };
  const restore = (token) => {
    if (!token || token.used || disposed || token.gen !== gen || pending) return false;
    token.used = true;
    pending = token.link;
    save(pending);
    return true;
  };
  doc.addEventListener("click", listener, true);
  const uninstall = () => {
    disposed = true;
    gen++;
    pending = null;
    doc.removeEventListener("click", listener, true);
  };
  uninstall.recall = grouped ? recall : (event) => ({ event });
  uninstall.restore = grouped ? restore : () => false;
  uninstall.clear = () => {
    gen++;
    pending = null;
    if (persist && !disposed) {
      const st = store();
      if (st) drop(st);
      loaded = true;
    }
  };
  ensureLoaded();
  return uninstall;
}

// adapters/eds/chamber-link-filter.js
function createChamberLinkFilter({ worker, timeoutMs = 5e3, knownTimeoutMs = 3e4 }) {
  const state = { engaged: false, known: false, modern: false, legacy: false };
  const waiting = /* @__PURE__ */ new Map();
  let nextId = 0;
  const knownWaiters = [];
  const markKnown = (modern, legacy) => {
    if (state.known) return;
    state.known = true;
    state.modern = modern === true;
    state.legacy = legacy === true;
    while (knownWaiters.length) knownWaiters.shift()();
  };
  return {
    /** True once `init` has been posted to the chamber (or it started its install phase): a click then waits for the announcement, bounded by `knownTimeoutMs`. */
    get engaged() {
      return state.engaged;
    },
    engage() {
      state.engaged = true;
    },
    get known() {
      return state.known;
    },
    get modern() {
      return state.modern;
    },
    get legacy() {
      return state.legacy;
    },
    /** Resolves once the chamber says which filters exist (or after a bounded wait, treated as none). */
    whenKnown() {
      if (state.known) return Promise.resolve();
      return new Promise((resolve) => {
        const timer = setTimeout(() => {
          markKnown(false, false);
        }, knownTimeoutMs);
        knownWaiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    },
    /** Feed every chamber message here; it ignores the ones that are not its own. */
    accept(m2) {
      if (!m2 || typeof m2 !== "object") return;
      if (m2.type === "phase" && m2.name === "install") state.engaged = true;
      if (m2.type === "link-filters") markKnown(m2.modern, m2.legacy);
      else if (m2.type === "fatal") markKnown(false, false);
      else if (m2.type === "link-filter-result" && typeof m2.id === "number") {
        const w2 = waiting.get(m2.id);
        if (!w2) return;
        waiting.delete(m2.id);
        clearTimeout(w2.timer);
        w2.resolve(m2.verdict && typeof m2.verdict === "object" ? m2.verdict : { result: "invalid", reason: "the chamber's link filter answer was not data" });
      }
    },
    /** Sends one request; always resolves with a verdict (a silent chamber is an "invalid" verdict, so the click is not sent). */
    run(req) {
      return new Promise((resolve) => {
        const id = ++nextId;
        const timer = setTimeout(() => {
          waiting.delete(id);
          resolve({ result: "invalid", option: req.kind === "legacy" ? "onBeforeLinkClickSend" : "filterClickDetails", reason: "the chamber did not answer the link filter in time; the link click was not sent" });
        }, timeoutMs);
        waiting.set(id, { resolve, timer });
        try {
          worker.postMessage({ type: "link-filter", id, ...req });
        } catch (e2) {
          waiting.delete(id);
          clearTimeout(timer);
          resolve({ result: "invalid", reason: `the link filter request could not be sent (${e2 && e2.message ? e2.message : String(e2)})` });
        }
      });
    }
  };
}

// adapters/eds/before-event-send.js
var ALLOY_VERSION = "2.31.1";
var DEFAULT_GROUPS = ["web", "device", "environment", "placeContext"];
var isObject2 = (v2) => !!v2 && typeof v2 === "object" && !Array.isArray(v2);
var clone = (v2) => v2 === void 0 ? void 0 : JSON.parse(JSON.stringify(v2));
function stockContextXdm(context, groups = DEFAULT_GROUPS) {
  const on = (g2) => !Array.isArray(groups) || groups.includes(g2);
  const { web = {}, device = {}, placeContext = {} } = context || {};
  const environment = on("environment") && isObject2(context) && Object.hasOwn(context, "environment") ? context.environment : void 0;
  const xdm = {};
  const webXdm = {};
  if (web.url !== void 0) webXdm.webPageDetails = { URL: web.url };
  if (typeof web.referrer === "string") webXdm.webReferrer = { URL: web.referrer };
  if (on("web") && Object.keys(webXdm).length) xdm.web = webXdm;
  const dev = {};
  if (device.screenWidth !== void 0) dev.screenWidth = device.screenWidth;
  if (device.screenHeight !== void 0) dev.screenHeight = device.screenHeight;
  if (device.screenOrientation) dev.screenOrientation = String(device.screenOrientation).startsWith("portrait") ? "portrait" : "landscape";
  if (on("device") && Object.keys(dev).length) xdm.device = dev;
  const browserDetails = {};
  if (isObject2(environment)) {
    if (Object.hasOwn(environment, "viewportWidth") && environment.viewportWidth !== void 0) browserDetails.viewportWidth = environment.viewportWidth;
    if (Object.hasOwn(environment, "viewportHeight") && environment.viewportHeight !== void 0) browserDetails.viewportHeight = environment.viewportHeight;
  }
  if (isObject2(environment)) xdm.environment = Object.keys(browserDetails).length ? { type: "browser", browserDetails } : { type: "browser" };
  if (on("placeContext") && placeContext.localTime !== void 0) xdm.placeContext = { localTime: placeContext.localTime, localTimezoneOffset: placeContext.timezoneOffset };
  xdm.timestamp = (/* @__PURE__ */ new Date()).toISOString();
  xdm.implementationDetails = { name: "https://ns.adobe.com/experience/alloy", version: ALLOY_VERSION, environment: "browser" };
  return xdm;
}
function merge(base, over) {
  if (!isObject2(base) || !isObject2(over)) return clone(over === void 0 ? base : over);
  const out = { ...clone(base) };
  for (const [k2, v2] of Object.entries(over)) out[k2] = isObject2(v2) && isObject2(out[k2]) ? merge(out[k2], v2) : clone(v2);
  return out;
}
function withoutUntouchedContext(edited, contextXdm, pageXdm) {
  if (!isObject2(edited)) return edited;
  const out = {};
  for (const [k2, v2] of Object.entries(edited)) {
    if (!(k2 in contextXdm)) {
      out[k2] = v2;
      continue;
    }
    if (isObject2(v2) && isObject2(contextXdm[k2])) {
      const sub = withoutUntouchedContext(v2, contextXdm[k2], isObject2(pageXdm) ? pageXdm[k2] : void 0);
      if (Object.keys(sub).length) out[k2] = sub;
    } else if (JSON.stringify(v2) !== JSON.stringify(contextXdm[k2]) || isObject2(pageXdm) && k2 in pageXdm) {
      out[k2] = v2;
    }
  }
  return out;
}
function runBeforeEventSend(content, { hook, context, contextGroups, diagnose = () => {
} } = {}) {
  const xdm = clone(content.xdm) || {};
  const data = clone(content.data);
  if (typeof hook !== "function") return { dropped: false, xdm, ...data === void 0 ? {} : { data } };
  const contextXdm = stockContextXdm(context, contextGroups);
  const seen = { xdm: merge(contextXdm, xdm), data: data === void 0 ? {} : data };
  const given = clone(seen);
  let verdict;
  try {
    verdict = hook(seen);
  } catch (e2) {
    diagnose({ level: "warn", kind: "hook-threw", option: "onBeforeEventSend", reason: `onBeforeEventSend threw (${String(e2 && e2.message || e2)}); the event is dropped` });
    return { dropped: true, xdm, error: e2 };
  }
  if (verdict === false) return { dropped: true, xdm };
  const out = { xdm: withoutUntouchedContext(isObject2(seen.xdm) ? seen.xdm : {}, contextXdm, xdm) };
  const pageEnv = xdm.environment;
  if (isObject2(pageEnv) && !Object.keys(pageEnv).length && isObject2(contextXdm.environment) && !("browserDetails" in contextXdm.environment) && !("environment" in out.xdm) && isObject2(seen.xdm) && JSON.stringify(seen.xdm.environment) === JSON.stringify(given.xdm.environment)) out.xdm.environment = {};
  if (JSON.stringify(seen.data) !== JSON.stringify(given.data)) out.data = clone(seen.data);
  else if (data !== void 0) out.data = data;
  return { dropped: false, ...out };
}
function withConfigFunctionText(result, functions) {
  const configs = result && result.libraryInfo && result.libraryInfo.configs;
  const entries = Object.entries(functions).filter(([, fn]) => typeof fn === "function");
  if (!entries.length || !configs || typeof configs !== "object") return result;
  const merged = { ...configs };
  for (const [name, fn] of entries) merged[name] = String(fn);
  return { ...result, libraryInfo: { ...result.libraryInfo, configs: merged } };
}

// connectors/ga4/cookies.js
var DIGITS2 = /^\d+$/;
var GA_COOKIE_MAX_AGE_S = 63072e3;
function parseGaClientId(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  const parts = value.split(".");
  if (parts.length < 2) return null;
  const random = parts[parts.length - 2];
  const seconds = parts[parts.length - 1];
  if (!DIGITS2.test(random) || !DIGITS2.test(seconds)) return null;
  return `${random}.${seconds}`;
}
function parseGaSessionId(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  const parts = value.split(".");
  if (parts.length < 3) return null;
  const field = parts[2];
  if (field.includes("$") || field.startsWith("s")) {
    for (const f2 of field.split("$")) {
      const m2 = /^s(\d+)$/.exec(f2);
      if (m2) return m2[1];
    }
    return null;
  }
  return DIGITS2.test(field) ? field : null;
}
function findGaStreamCookie(cookieString) {
  if (typeof cookieString !== "string" || cookieString.length === 0) return null;
  for (const pair of cookieString.split(";")) {
    const eq = pair.indexOf("=");
    if (eq === -1) continue;
    const name = pair.slice(0, eq).trim();
    if (name.startsWith("_ga_") && name.length > 4) {
      const raw = pair.slice(eq + 1).trim();
      try {
        return decodeURIComponent(raw);
      } catch {
        return raw;
      }
    }
  }
  return null;
}
function formatGaCookieValue(clientId) {
  return `GA1.1.${clientId}`;
}
async function sourceGa4Ctx({
  cookies,
  cookieString = "",
  now = Date.now,
  random = Math.random,
  storageGranted = true
}) {
  const bootSeconds = Math.floor(now() / 1e3);
  const mintEphemeralClientId = () => `${String(1e9 + Math.floor(random() * 9e9))}.${bootSeconds}`;
  if (!storageGranted) {
    return { clientId: mintEphemeralClientId(), sessionId: String(bootSeconds) };
  }
  const rawGa = await cookies.get("_ga");
  let clientId = parseGaClientId(rawGa);
  if (clientId === null) {
    clientId = mintEphemeralClientId();
    if (rawGa == null) {
      await cookies.set("_ga", formatGaCookieValue(clientId), {
        maxAge: GA_COOKIE_MAX_AGE_S,
        path: "/",
        sameSite: "lax"
      });
    }
  }
  const sessionId = parseGaSessionId(findGaStreamCookie(cookieString)) ?? String(bootSeconds);
  return { clientId, sessionId };
}
var DEFAULT_GA_SESSION_TIMEOUT_MINUTES = 30;
var GS2_TAIL_DEFAULT = ["j60", "l0", "h0"];
function parseGa4SessionState(value) {
  if (typeof value !== "string" || value.length === 0) return null;
  const parts = value.split(".");
  if (parts[0] !== "GS2" || parts.length < 3) return null;
  const known = {};
  const tail = [];
  for (const f2 of parts[2].split("$")) {
    const s2 = /^s(\d+)$/.exec(f2);
    if (s2 && known.sid === void 0) {
      known.sid = s2[1];
      continue;
    }
    const o2 = /^o(\d+)$/.exec(f2);
    if (o2 && known.sct === void 0) {
      known.sct = o2[1];
      continue;
    }
    const g2 = /^g(\d+)$/.exec(f2);
    if (g2 && known.engaged === void 0) {
      known.engaged = g2[1];
      continue;
    }
    const t2 = /^t(\d+)$/.exec(f2);
    if (t2 && known.lastHit === void 0) {
      known.lastHit = t2[1];
      continue;
    }
    tail.push(f2);
  }
  if (known.sid === void 0 || known.sct === void 0 || known.engaged === void 0 || known.lastHit === void 0) {
    return null;
  }
  return { sid: known.sid, sct: known.sct, engaged: known.engaged, lastHit: known.lastHit, tail };
}
function formatGa4SessionCookieValue({ sid, sct, engaged, lastHit, tail }) {
  const suffix = (tail || []).map((f2) => `$${f2}`).join("");
  return `GS2.1.s${sid}$o${sct}$g${engaged}$t${lastHit}${suffix}`;
}
async function writeGa4SessionState({
  cookies,
  streamCookieName,
  now = Date.now,
  sessionTimeoutMinutes = DEFAULT_GA_SESSION_TIMEOUT_MINUTES,
  storageGranted = true
}) {
  if (!storageGranted) {
    return null;
  }
  const nowSeconds = Math.floor(now() / 1e3);
  const existing = parseGa4SessionState(await cookies.get(streamCookieName));
  let next;
  let beacon;
  if (existing === null) {
    const sid = String(nowSeconds);
    next = { sid, sct: "1", engaged: "0", lastHit: sid, tail: [...GS2_TAIL_DEFAULT] };
    beacon = { sessionId: sid, sct: "1", seg: "0", _fv: "1", _ss: "1", _nsi: "1" };
  } else {
    const timeoutSeconds = sessionTimeoutMinutes * 60;
    const gapSeconds = nowSeconds - Number(existing.lastHit);
    if (gapSeconds > timeoutSeconds) {
      const sid = String(nowSeconds);
      const sct = String(Number(existing.sct) + 1);
      next = { sid, sct, engaged: "0", lastHit: sid, tail: existing.tail };
      beacon = { sessionId: sid, sct, seg: "0", _ss: "1", _nsi: "1" };
    } else {
      next = { sid: existing.sid, sct: existing.sct, engaged: "1", lastHit: String(nowSeconds), tail: existing.tail };
      beacon = { sessionId: existing.sid, sct: existing.sct, seg: "1" };
    }
  }
  await cookies.set(streamCookieName, formatGa4SessionCookieValue(next), {
    maxAge: GA_COOKIE_MAX_AGE_S,
    path: "/",
    sameSite: "lax"
  });
  return beacon;
}

// connectors/ga4/consent.js
var DATA_USE_PURPOSES = ["ad_user_data", "ad_personalization"];
var MP_VALUE = { granted: "GRANTED", denied: "DENIED" };
function shapeMpConsent(vector) {
  const consent = {};
  for (const purpose of DATA_USE_PURPOSES) {
    const state = resolveConsent(vector, purpose);
    if (state === "pending") continue;
    consent[purpose] = MP_VALUE[state];
  }
  return Object.keys(consent).length > 0 ? consent : void 0;
}

// connectors/ga4/coalesce.js
var GA4_BATCH_MAX_BYTES = 6e4;
var GA4_BATCH_MAX_EVENTS = 25;
function classifyKey(key) {
  if (key === "en" || key === "_et" || key.startsWith("ep.") || key.startsWith("epn.")) {
    return "per-event";
  }
  return "shared";
}
function splitUrl(url) {
  const qIndex = url.indexOf("?");
  if (qIndex === -1) return { base: url, query: "" };
  return { base: url.slice(0, qIndex), query: url.slice(qIndex + 1) };
}
function parseParamPairs(query) {
  if (!query) return [];
  return query.split("&").map((pair) => {
    const eq = pair.indexOf("=");
    const rawKey = eq === -1 ? pair : pair.slice(0, eq);
    return { key: decodeURIComponent(rawKey), pair };
  });
}
function parseRequest(request) {
  const { base, query } = splitUrl(request.url);
  const pairs = parseParamPairs(query);
  const sharedPairs = pairs.filter((p2) => classifyKey(p2.key) === "shared");
  const perEventPairs = pairs.filter((p2) => classifyKey(p2.key) === "per-event");
  const sharedSignature = sharedPairs.map((p2) => p2.pair).sort().join("&");
  return { original: request, base, sharedPairs, perEventPairs, sharedSignature };
}
function buildBodyLine(perEventPairs) {
  const enPair = perEventPairs.find((p2) => p2.key === "en");
  const etPair = perEventPairs.find((p2) => p2.key === "_et");
  const customPairs = perEventPairs.filter((p2) => p2 !== enPair && p2 !== etPair);
  const parts = [];
  if (enPair) parts.push(enPair.pair);
  parts.push("_ee=1");
  for (const p2 of customPairs) parts.push(p2.pair);
  if (etPair) parts.push(etPair.pair);
  return parts.join("&");
}
function buildBatchPost(items) {
  const { base, sharedPairs } = items[0];
  const url = sharedPairs.length ? `${base}?${sharedPairs.map((p2) => p2.pair).join("&")}` : base;
  const body = items.map((item) => buildBodyLine(item.perEventPairs)).join("\r\n");
  return { url, method: "POST", body };
}
function byteLength(str) {
  return new TextEncoder().encode(str).length;
}
function splitIntoPostGroups(items) {
  const groups = [];
  let current = [];
  let currentLines = [];
  for (const item of items) {
    const line = buildBodyLine(item.perEventPairs);
    const candidateLines = [...currentLines, line];
    const fitsCount = candidateLines.length <= GA4_BATCH_MAX_EVENTS;
    const fitsBytes = byteLength(candidateLines.join("\r\n")) <= GA4_BATCH_MAX_BYTES;
    if (current.length > 0 && (!fitsCount || !fitsBytes)) {
      groups.push(current);
      current = [];
      currentLines = [];
    }
    current.push(item);
    currentLines.push(line);
    if (current.length === 1 && byteLength(line) > GA4_BATCH_MAX_BYTES) {
      groups.push(current);
      current = [];
      currentLines = [];
    }
  }
  if (current.length > 0) groups.push(current);
  return groups;
}
function coalesceGa4(requests) {
  if (!Array.isArray(requests) || requests.length === 0) return [];
  const groups = [];
  for (const request of requests) {
    const parsed = parseRequest(request);
    let group = groups.find((g2) => g2.signature === parsed.sharedSignature);
    if (!group) {
      group = { signature: parsed.sharedSignature, items: [] };
      groups.push(group);
    }
    group.items.push(parsed);
  }
  const outputs = [];
  for (const group of groups) {
    if (group.items.length === 1) {
      outputs.push(group.items[0].original);
    } else {
      for (const chunk of splitIntoPostGroups(group.items)) {
        outputs.push(buildBatchPost(chunk));
      }
    }
  }
  return outputs;
}

// connectors/pixel/vendors/meta.js
var META_TR_ENDPOINT = "https://www.facebook.com/tr";
var SYNTHETIC_META_PIXEL_ID = "000000000000000";
var META_EGRESS_PURPOSES = ["ad_storage"];
function createMetaPixelConfig({ pixelId = SYNTHETIC_META_PIXEL_ID, endpoint = META_TR_ENDPOINT, externalId } = {}) {
  return {
    name: "airlock/pixel/meta",
    endpoint,
    eventMap: {
      page_view: "PageView",
      lead: "Lead"
    },
    paramMap: {
      id: { from: "static", value: pixelId },
      ev: { from: "event" },
      "cd[value]": { from: "params", key: "value" },
      "cd[currency]": { from: "params", key: "currency" },
      "cd[content_name]": { from: "params", key: "content_name" },
      "cd[content_category]": { from: "params", key: "content_category" }
    },
    egressPurposes: META_EGRESS_PURPOSES,
    // 026-04: the boot-time raw identity for the chamber's DEDICATED advanced-
    // matching channel — present ONLY when the host supplied `externalId`, so a
    // default Meta config stays byte-identical (no `advancedMatching` key, no
    // identity channel, no `ud[...]`). This is NOT a `paramMap` entry: `handle`
    // never reads it (026-01 AC1); the chamber hashes it off-`handle`.
    ...externalId != null && externalId !== "" ? { advancedMatching: { external_id: String(externalId) } } : {}
  };
}

// connectors/pixel/vendors/linkedin.js
var LINKEDIN_COLLECT_ENDPOINT = "https://px.ads.linkedin.com/collect";
var SYNTHETIC_LINKEDIN_PARTNER_ID = "0000000";
var SYNTHETIC_LINKEDIN_CONVERSION_ID = "00000000";
var LINKEDIN_EGRESS_PURPOSES = ["ad_storage"];
function createLinkedInInsightConfig({
  partnerId = SYNTHETIC_LINKEDIN_PARTNER_ID,
  conversionId = SYNTHETIC_LINKEDIN_CONVERSION_ID,
  endpoint = LINKEDIN_COLLECT_ENDPOINT
} = {}) {
  return {
    name: "airlock/pixel/linkedin",
    endpoint,
    eventMap: {
      page_view: null,
      // the base tag: fires with NO event-name/conversionId key at all
      lead: conversionId
      // a conversion: the "vendor event" IS the conversion id itself
    },
    paramMap: {
      pid: { from: "static", value: partnerId },
      fmt: { from: "static", value: "gif" },
      conversionId: { from: "event" }
      // omitted for page_view (null vendorEvent), present for lead
    },
    egressPurposes: LINKEDIN_EGRESS_PURPOSES
  };
}

// connectors/pixel/vendors/bing.js
var BING_UET_ENDPOINT = "https://bat.bing.com/action/0";
var SYNTHETIC_BING_TAG_ID = "00000000";
var BING_EGRESS_PURPOSES = ["ad_storage"];
function createBingUetConfig({ tagId = SYNTHETIC_BING_TAG_ID, endpoint = BING_UET_ENDPOINT } = {}) {
  return {
    name: "airlock/pixel/bing",
    endpoint,
    eventMap: {
      page_view: "pageLoad",
      lead: "custom"
    },
    paramMap: {
      ti: { from: "static", value: tagId },
      evt: { from: "event" },
      gv: { from: "params", key: "value" },
      ec: { from: "params", key: "event_category" }
    },
    egressPurposes: BING_EGRESS_PURPOSES
  };
}

// adapters/eds/cookies.js
function createCookieCapability(doc = typeof document !== "undefined" ? document : void 0) {
  return {
    async get(name) {
      return getCookieValue(doc && doc.cookie || "", name) ?? null;
    },
    async set(name, value, opts = {}) {
      if (!doc) return;
      let str = `${name}=${encodeURIComponent(value)}`;
      if (opts.maxAge !== void 0) str += `; max-age=${opts.maxAge}`;
      if (opts.path) str += `; path=${opts.path}`;
      if (opts.domain) str += `; domain=${opts.domain}`;
      if (opts.sameSite) str += `; samesite=${opts.sameSite}`;
      if (opts.secure) str += "; secure";
      doc.cookie = str;
    }
  };
}

// adapters/eds/exposure.js
var EXPOSURE_EVENT = "experiment_impression";
function readAppliedExperiment(doc) {
  const dataset = doc && doc.body && doc.body.dataset;
  if (!dataset) return null;
  const experimentId = dataset.experiment;
  const variantId = dataset.variant;
  if (!experimentId || !variantId) return null;
  return { experimentId, variantId };
}
function createExposureReporter(handle, { seen = /* @__PURE__ */ new Set() } = {}) {
  const report = (experimentId, variantId) => {
    if (!experimentId || !variantId) return;
    const key = `${experimentId}:${variantId}`;
    if (seen.has(key)) return;
    seen.add(key);
    handle.push({ event: EXPOSURE_EVENT, experiment_id: experimentId, variant_id: variantId });
  };
  return {
    /**
     * AC1 — eager page-level exposure: read the applied variant from the durable
     * body dataset and report it once. No experiment applied → no event.
     */
    reportFromBody(doc) {
      const applied = readAppliedExperiment(doc);
      if (!applied) return;
      report(applied.experimentId, applied.variantId);
    },
    /**
     * AC2 — post-boot exposure: the `aem:experimentation` CustomEvent's `detail`
     * carries `experiment`/`variant` (testbed plugin). Deduped against the boot read.
     */
    onAemExperimentation(detail) {
      if (!detail) return;
      report(detail.experiment, detail.variant);
    }
  };
}

// adapters/eds/blocks.js
var VIEW_BLOCK_EVENT = "view_block";
var metaMap = /* @__PURE__ */ new WeakMap();
function discoverBlocks(main) {
  if (!main || typeof main.querySelectorAll !== "function") return [];
  return Array.from(main.querySelectorAll("[data-block-status]"));
}
function blockName(el) {
  if (!el) return null;
  const fromData = el.dataset && el.dataset.blockName;
  if (fromData) return fromData;
  const cls = el.classList && el.classList[0];
  return cls || null;
}
function createBlockInstrumenter(handle, { observerFactory } = {}) {
  const onIntersect = (entries, observer) => {
    for (const entry of entries || []) {
      if (!entry || !entry.isIntersecting || entry.intersectionRatio < 0.5) continue;
      const target = entry.target;
      const meta = metaMap.get(target);
      if (!meta) continue;
      handle.push({ event: VIEW_BLOCK_EVENT, block_name: meta.block_name });
      if (observer && typeof observer.unobserve === "function") observer.unobserve(target);
    }
  };
  return {
    /**
     * Instrument the decorated blocks within `main`: associate each in the WeakMap
     * (no DOM write) and register it for a first-view report at threshold 0.5. A
     * no-op when there is no observer factory, no `main`, or no blocks.
     */
    instrument(main) {
      if (typeof observerFactory !== "function") return;
      const blocks = discoverBlocks(main);
      if (blocks.length === 0) return;
      const observer = observerFactory(onIntersect, { threshold: 0.5 });
      if (!observer || typeof observer.observe !== "function") return;
      for (const block of blocks) {
        metaMap.set(block, { block_name: blockName(block) });
        observer.observe(block);
      }
    }
  };
}

// connectors/helix-rum/cwv-capture.js
function isScalar(value) {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean";
}
function projectCwv(metric) {
  const projected = { name: metric && metric.name, value: metric && metric.value };
  const attribution = metric && metric.attribution;
  if (attribution && typeof attribution === "object") {
    for (const key of Object.keys(attribution)) {
      if (isScalar(attribution[key])) projected[key] = attribution[key];
    }
  }
  return projected;
}
function startCwvCapture({ push, onLCP, onCLS, onINP }) {
  const onMetric = (metric) => push({ event: "cwv", ...projectCwv(metric) });
  onLCP(onMetric);
  onCLS(onMetric);
  onINP(onMetric);
}

// connectors/helix-rum/connector.js
var DEFAULT_COLLECT_BASE_URL = "https://ot.aem.live";
var DEFAULT_WEIGHT = RATE_WEIGHTS.medium;
var HELIX_RUM_EVENTS = Object.freeze(["top", "error", "cwv"]);
var HELIX_RUM_EGRESS_PURPOSES = Object.freeze(["measurement"]);

// ../../node_modules/web-vitals/dist/web-vitals.attribution.js
var t = class {
  t;
  o = 0;
  i = [];
  l(t2) {
    if (t2.hadRecentInput) return;
    const n2 = this.i[0], e2 = this.i.at(-1);
    this.o && n2 && e2 && t2.startTime - e2.startTime < 1e3 && t2.startTime - n2.startTime < 5e3 ? (this.o += t2.value, this.i.push(t2)) : (this.o = t2.value, this.i = [t2]), this.t?.(t2);
  }
};
var n = () => {
  const t2 = performance.getEntriesByType("navigation")[0];
  if (t2 && t2.responseStart > 0 && t2.responseStart < performance.now()) return t2;
};
var e = (t2) => {
  if ("loading" === document.readyState) return "loading";
  const e2 = n();
  if (e2) {
    if (t2 < e2.domInteractive) return "loading";
    if (0 === e2.domContentLoadedEventStart || t2 < e2.domContentLoadedEventStart) return "dom-interactive";
    if (0 === e2.domComplete || t2 < e2.domComplete) return "dom-content-loaded";
  }
  return "complete";
};
var o = (t2) => {
  const n2 = t2.nodeName;
  return 1 === t2.nodeType ? n2.toLowerCase() : n2.toUpperCase().replace(/^#/, "");
};
var i = (t2) => {
  let n2 = "";
  try {
    for (; 9 !== t2?.nodeType; ) {
      const e2 = t2, i2 = e2.id ? "#" + e2.id : [o(e2), ...Array.from(e2.classList ?? []).sort()].join(".");
      if (n2.length + i2.length > 99) return n2 || i2;
      if (n2 = n2 ? i2 + ">" + n2 : i2, e2.id) break;
      t2 = e2.parentNode;
    }
  } catch {
  }
  return n2;
};
var a = /* @__PURE__ */ new WeakMap();
function r(t2, n2) {
  let e2 = a.get(n2);
  return e2 || (e2 = /* @__PURE__ */ new WeakMap(), a.set(n2, e2)), e2.get(t2) || e2.set(t2, new n2()), e2.get(t2);
}
var s = -1;
var c = () => s;
var f = (t2) => {
  addEventListener("pageshow", (n2) => {
    n2.persisted && (s = n2.timeStamp, t2(n2));
  }, true);
};
var l = (t2, n2, e2, o2) => {
  let i2, a2;
  return (r2) => {
    n2.value >= 0 && (r2 || o2) && (a2 = n2.value - (i2 ?? 0), (a2 || void 0 === i2) && (i2 = n2.value, n2.delta = a2, n2.rating = ((t3, n3) => t3 > n3[1] ? "poor" : t3 > n3[0] ? "needs-improvement" : "good")(n2.value, e2), t2(n2)));
  };
};
var u = (t2) => {
  requestAnimationFrame(() => requestAnimationFrame(() => t2()));
};
var d = () => n()?.activationStart ?? 0;
var h = -1;
var g = /* @__PURE__ */ new Set();
var v = () => "hidden" !== document.visibilityState || document.prerendering ? 1 / 0 : 0;
var p = (t2) => {
  if ("hidden" === document.visibilityState) {
    if ("visibilitychange" === t2.type) for (const t3 of g) t3();
    isFinite(h) || (h = "visibilitychange" === t2.type ? t2.timeStamp : 0, removeEventListener("prerenderingchange", p, true));
  }
};
var m = (t2 = false) => {
  if (t2 && (h = 1 / 0), h < 0) {
    const t3 = d(), n2 = document.prerendering ? void 0 : globalThis.performance.getEntriesByType("visibility-state").find((n3) => "hidden" === n3.name && n3.startTime >= t3)?.startTime;
    h = n2 ?? v(), addEventListener("visibilitychange", p, true), addEventListener("prerenderingchange", p, true), f(() => {
      setTimeout(() => {
        h = v();
      });
    });
  }
  return { get firstHiddenTime() {
    return h;
  }, onHidden(t3) {
    g.add(t3);
  } };
};
var y = (t2, e2 = -1, o2, i2 = 0, a2, r2, s2) => {
  const f2 = n(), l2 = f2?.navigationId || 0;
  let u2 = "navigate";
  o2 ? u2 = o2 : c() >= 0 ? u2 = "back-forward-cache" : f2 && (document.prerendering || d() > 0 ? u2 = "prerender" : document.wasDiscarded ? u2 = "restore" : f2.type && (u2 = f2.type.replace(/_/g, "-")));
  return { name: t2, value: e2, rating: "good", delta: 0, entries: [], id: `v6-${Date.now()}-${Math.floor(8999999999999 * Math.random()) + 1e12}`, navigationType: u2, navigationId: i2 || l2, navigationInteractionId: a2, navigationURL: r2 || f2?.name, navigationStartTime: s2 || 0 };
};
var b = (t2, n2, e2 = {}) => {
  try {
    const o2 = t2.filter((t3) => PerformanceObserver.supportedEntryTypes.includes(t3));
    if (o2.length > 0) {
      const t3 = new PerformanceObserver((t4) => {
        queueMicrotask(() => {
          const e3 = t4.getEntries();
          o2.length > 1 && e3.sort((t5, n3) => t5.startTime + t5.duration - (n3.startTime + n3.duration)), n2(e3);
        });
      });
      for (const n3 of o2) t3.observe({ type: n3, buffered: true, ...e2 });
      return t3;
    }
  } catch {
  }
};
var M = (t2) => globalThis.PerformanceObserver?.supportedEntryTypes?.includes("soft-navigation") && "function" == typeof globalThis.PerformanceSoftNavigation?.prototype?.getLargestInteractionContentfulPaint && t2 && t2.reportSoftNavs;
var T = (t2, n2) => {
  if (t2.set(n2.navigationId, n2), t2.size > 2) {
    const n3 = t2.keys().next().value;
    void 0 !== n3 && t2.delete(n3);
  }
};
var E = (t2) => {
  let n2 = false;
  return () => {
    n2 || (t2(), n2 = true);
  };
};
var D = class {
  u;
};
var w = (t2) => {
  document.prerendering ? addEventListener("prerenderingchange", t2, true) : t2();
};
var S = [1800, 3e3];
var k = (t2, n2 = {}) => {
  const e2 = M(n2);
  w(() => {
    const o2 = r(n2, D), i2 = m();
    let a2, s2 = y("FCP");
    const h2 = b(["paint"], (t3) => {
      for (const n3 of t3) "first-contentful-paint" === n3.name && (h2.disconnect(), n3.startTime < i2.firstHiddenTime && (s2.value = Math.max(n3.startTime - d(), 0), s2.entries.push(n3), s2.navigationId = n3.navigationId || s2.navigationId, a2(true)));
    });
    if (h2 && (a2 = l(t2, s2, S, n2.reportAllChanges), f((e3) => {
      s2 = y("FCP", -1, "back-forward-cache", s2.navigationId, s2.navigationInteractionId, s2.navigationURL, c()), a2 = l(t2, s2, S, n2.reportAllChanges), u(() => {
        s2.value = performance.now() - e3.timeStamp, a2(true);
      });
    })), e2) {
      b(["soft-navigation"], (e3) => {
        e3.forEach((e4) => {
          o2.u && e4.navigationId && T(o2.u, e4);
          const i3 = Math.max((e4.presentationTime || e4.paintTime || 0) - e4.startTime, 0);
          s2 = y("FCP", i3, "soft-navigation", e4.navigationId, e4.interactionId, e4.name, e4.startTime), a2 = l(t2, s2, S, n2.reportAllChanges), a2(true);
        });
      }, n2);
    }
  });
};
var L = [0.1, 0.25];
var P = (t2) => t2.find((t3) => 1 === t3.node?.nodeType) || t2[0];
var F = (n2, o2 = {}) => {
  const a2 = r(o2 = Object.assign({}, o2), t), s2 = /* @__PURE__ */ new WeakMap();
  a2.t = (t2) => {
    if (t2?.sources?.length) {
      const n3 = P(t2.sources), e2 = n3?.node;
      if (e2) {
        const t3 = o2.generateTarget?.(e2) ?? i(e2);
        s2.set(n3, t3);
      }
    }
  };
  ((n3, e2 = {}) => {
    const o3 = m();
    k(E(() => {
      let i2, a3 = y("CLS", 0);
      const s3 = r(e2, t), d2 = (t2, o4, r2, c2, f2) => {
        a3 = y("CLS", 0, t2, o4, r2, c2, f2), s3.o = 0, i2 = l(n3, a3, L, e2.reportAllChanges);
      }, h2 = (t2 = false) => {
        s3.o > a3.value && (a3.value = s3.o, a3.entries = s3.i), i2(t2);
      }, g2 = (t2) => {
        h2(true), d2("soft-navigation", t2.navigationId, t2.interactionId, t2.name, t2.startTime);
      }, v2 = (t2) => {
        for (const n4 of t2) "soft-navigation" !== n4.entryType ? s3.l(n4) : g2(n4);
        h2();
      }, p2 = ["layout-shift"];
      M(e2) && p2.push("soft-navigation");
      const m2 = b(p2, v2);
      m2 && (i2 = l(n3, a3, L, e2.reportAllChanges), o3.onHidden(() => {
        v2(m2.takeRecords()), i2(true);
      }), f(() => {
        d2("back-forward-cache", a3.navigationId, a3.navigationInteractionId, a3.navigationURL, c()), u(i2);
      }), setTimeout(i2));
    }));
  })((t2) => {
    n2(((t3) => {
      let n3 = {};
      if (t3.entries.length) {
        const o3 = t3.entries.reduce((t4, n4) => t4.value > n4.value ? t4 : n4);
        if (o3?.sources?.length) {
          const t4 = P(o3.sources);
          t4 && (n3 = { largestShiftTarget: s2.get(t4), largestShiftTime: o3.startTime, largestShiftValue: o3.value, largestShiftSource: t4, largestShiftEntry: o3, loadState: e(o3.startTime) });
        }
      }
      return Object.assign(t3, { attribution: n3 });
    })(t2));
  }, o2);
};
var C = 0;
var I = 1 / 0;
var B = 0;
var O = (t2) => {
  for (const n2 of t2) n2.interactionId && (I = Math.min(I, n2.interactionId), B = Math.max(B, n2.interactionId), C = B ? (B - I) / 7 + 1 : 0);
};
var j;
var A = () => j ? C : performance.interactionCount ?? 0;
var N = () => {
  "interactionCount" in performance || j || (j = b(["event"], O, { durationThreshold: 0 }));
};
var q = class {
  h = 0;
  v = [];
  p = /* @__PURE__ */ new Map();
  m;
  M;
  T() {
    return A() - this.h;
  }
  D() {
    this.h = A(), this.v.length = 0, this.p.clear();
  }
  S(t2) {
    const n2 = this.T(), e2 = Math.min(this.v.length - 1, Math.floor(n2 / 50));
    return !n2 || -1 !== e2 || "soft-navigation" !== t2 && "back-forward-cache" !== t2 ? this.v[e2] : { k: 8, id: -1, entries: [] };
  }
  l(t2) {
    if (this.m?.(t2), !t2.interactionId) return;
    const n2 = this.v.at(-1);
    let e2 = this.p.get(t2.interactionId);
    if (e2 || this.v.length < 10 || t2.duration > n2.k) {
      if (e2 ? t2.duration > e2.k ? (e2.entries = [t2], e2.k = t2.duration) : t2.duration === e2.k && t2.startTime === e2.entries[0].startTime && e2.entries.push(t2) : (e2 = { id: t2.interactionId, entries: [t2], k: t2.duration }, this.p.set(e2.id, e2), this.v.push(e2)), this.v.sort((t3, n3) => n3.k - t3.k), this.v.length > 10) {
        const t3 = this.v.splice(10);
        for (const n3 of t3) this.p.delete(n3.id);
      }
      this.M?.(e2);
    }
  }
};
var W = (t2) => {
  const n2 = "requestIdleCallback" in globalThis ? 1e3 : 0, e2 = globalThis.requestIdleCallback || setTimeout, o2 = globalThis.cancelIdleCallback || clearTimeout;
  if ("hidden" === document.visibilityState) t2();
  else {
    const i2 = E(t2);
    let a2 = -1;
    const r2 = () => {
      o2(a2), i2();
    };
    addEventListener("visibilitychange", r2, { once: true, capture: true }), a2 = e2(() => {
      removeEventListener("visibilitychange", r2, { capture: true }), i2();
    }, { timeout: n2 });
  }
};
var x = [200, 500];
var R = (t2, n2 = {}) => {
  const o2 = r(n2 = Object.assign({}, n2), q);
  let a2 = [], s2 = [], u2 = 0;
  const d2 = /* @__PURE__ */ new WeakMap(), h2 = /* @__PURE__ */ new WeakMap();
  let g2 = false;
  const v2 = () => {
    g2 || (W(p2), g2 = true);
  }, p2 = () => {
    const t3 = new Set(o2.v.map((t4) => d2.get(t4.entries[0]))), n3 = s2.length - 10;
    s2 = s2.filter((e3, o3) => o3 >= n3 || t3.has(e3));
    const e2 = /* @__PURE__ */ new Set();
    for (const t4 of s2) {
      const n4 = T2(t4.startTime, t4.processingEnd);
      for (const t5 of n4) e2.add(t5);
    }
    a2 = a2.filter((t4) => t4.startTime > u2 || e2.has(t4)), g2 = false;
  };
  o2.m = (t3) => {
    const e2 = t3.startTime + t3.duration;
    let o3;
    u2 = Math.max(u2, t3.processingEnd);
    for (let i2 = s2.length - 1; i2 >= 0; i2--) {
      const a3 = s2[i2];
      if (Math.abs(e2 - a3.renderTime) <= 8) {
        o3 = a3, o3.startTime = Math.min(t3.startTime, o3.startTime), o3.processingStart = Math.min(t3.processingStart, o3.processingStart), o3.processingEnd = Math.max(t3.processingEnd, o3.processingEnd), n2.includeProcessedEventEntries && o3.entries.push(t3);
        break;
      }
    }
    o3 || (o3 = { startTime: t3.startTime, processingStart: t3.processingStart, processingEnd: t3.processingEnd, renderTime: e2, entries: n2.includeProcessedEventEntries ? [t3] : [] }, s2.push(o3)), t3.interactionId && d2.set(t3, o3), v2();
  }, o2.M = (t3) => {
    if (!h2.get(t3)) {
      const e2 = t3.entries.find((t4) => t4.target)?.target;
      if (e2) {
        const o3 = n2.generateTarget?.(e2) ?? i(e2);
        h2.set(t3, o3);
      } else {
        const n3 = t3.entries.find((t4) => t4.targetSelector)?.targetSelector;
        n3 && h2.set(t3, n3);
      }
    }
  };
  const T2 = (t3, n3) => {
    const e2 = [];
    for (const o3 of a2) if (!(o3.startTime + o3.duration < t3)) {
      if (o3.startTime > n3) break;
      e2.push(o3);
    }
    return e2;
  }, E2 = (t3) => {
    if (0 === t3.entries.length) {
      const n4 = t3.navigationStartTime || 0, o3 = { processedEventEntries: [], longAnimationFrameEntries: [], inputDelay: 0, processingDuration: 0, presentationDelay: t3.value, loadState: e(n4) };
      return Object.assign(t3, { attribution: o3 });
    }
    const n3 = t3.entries[0], i2 = d2.get(n3), a3 = Math.max(i2.processingStart, n3.startTime), r2 = Math.max(n3.startTime + n3.duration, a3), s3 = Math.min(i2.processingEnd, r2), c2 = i2.entries.sort((t4, n4) => t4.processingStart - n4.processingStart), f2 = T2(n3.startTime, s3), l2 = o2.p.get(n3.interactionId), u3 = { interactionTarget: h2.get(l2), interactionType: n3.name.startsWith("key") ? "keyboard" : "pointer", interactionTime: n3.startTime, nextPaintTime: r2, processedEventEntries: c2, longAnimationFrameEntries: f2, inputDelay: a3 - n3.startTime, processingDuration: s3 - a3, presentationDelay: r2 - s3, loadState: e(n3.startTime), longestScript: void 0, totalScriptDuration: void 0, totalStyleAndLayoutDuration: void 0, totalPaintDuration: void 0, totalUnattributedDuration: void 0 };
    return ((t4) => {
      const n4 = t4.interactionTime, e2 = t4.nextPaintTime;
      if (!t4.longAnimationFrameEntries?.length || !n4 || !e2) return;
      const o3 = t4.inputDelay, i3 = t4.processingDuration;
      let a4, r3, s4 = 0, c3 = 0, f3 = 0, l3 = 0;
      for (const e3 of t4.longAnimationFrameEntries) {
        c3 = c3 + e3.startTime + e3.duration - e3.styleAndLayoutStart;
        for (const t5 of e3.scripts) {
          const e4 = t5.startTime + t5.duration;
          if (e4 < n4) continue;
          const f4 = e4 - Math.max(n4, t5.startTime), u5 = t5.duration ? f4 / t5.duration * t5.forcedStyleAndLayoutDuration : 0;
          s4 += f4 - u5, c3 += u5, f4 > l3 && (r3 = t5.startTime < n4 + o3 ? "input-delay" : t5.startTime >= n4 + o3 + i3 ? "presentation-delay" : "processing-duration", a4 = t5, l3 = f4);
        }
      }
      const u4 = t4.longAnimationFrameEntries.at(-1), d3 = u4 ? u4.startTime + u4.duration : 0;
      d3 >= n4 + o3 + i3 && (f3 = e2 - d3), a4 && r3 && (t4.longestScript = { entry: a4, subpart: r3, intersectingDuration: l3 }), t4.totalScriptDuration = s4, t4.totalStyleAndLayoutDuration = c3, t4.totalPaintDuration = f3, t4.totalUnattributedDuration = e2 - n4 - s4 - c3 - f3;
    })(u3), Object.assign(t3, { attribution: u3 });
  };
  b(["long-animation-frame"], (t3) => {
    a2 = a2.concat(t3), v2();
  }, n2), ((t3, n3 = {}) => {
    if (!globalThis.PerformanceEventTiming || !("interactionId" in PerformanceEventTiming.prototype)) return;
    const e2 = m();
    w(() => {
      N();
      let o3, i2 = y("INP");
      const a3 = r(n3, q), s3 = (e3, r2, s4, c2, f2) => {
        a3.D(), i2 = y("INP", -1, e3, r2, s4, c2, f2), o3 = l(t3, i2, x, n3.reportAllChanges);
      }, u3 = () => {
        const t4 = a3.S(i2.navigationType);
        t4 && t4.k !== i2.value && (i2.value = t4.k, i2.entries = t4.entries, o3());
      }, d3 = (t4) => {
        u3(), o3(true), s3("soft-navigation", t4.navigationId, t4.interactionId, t4.name, t4.startTime);
      }, h3 = (t4, n4 = false) => {
        W(() => {
          for (const n5 of t4) "soft-navigation" !== n5.entryType ? a3.l(n5) : d3(n5);
          u3(), n4 && o3(true);
        });
      }, g3 = ["event", "first-input"];
      M(n3) && g3.push("soft-navigation");
      const v3 = b(g3, h3, { ...n3, durationThreshold: n3.durationThreshold ?? 40 });
      o3 = l(t3, i2, x, n3.reportAllChanges), v3 && (e2.onHidden(() => {
        h3(v3.takeRecords(), true);
      }), f(() => {
        s3("back-forward-cache", i2.navigationId, i2.navigationInteractionId, i2.navigationURL, c());
      }));
    });
  })((n3) => {
    t2(E2(n3));
  }, n2);
};
var U = class {
  m;
  u;
  l(t2) {
    this.m?.(t2);
  }
};
var $ = [2500, 4e3];
var H = 50;
var V = [];
b(["resource"], (t2) => {
  for (const n2 of t2) V.push(n2), V.length > H && V.shift();
});
var z = (t2, e2 = {}) => {
  null != (e2 = Object.assign({}, e2)).resourceBufferSize && (H = e2.resourceBufferSize);
  const o2 = r(e2, U), a2 = /* @__PURE__ */ new WeakMap();
  M(e2) && (o2.u = /* @__PURE__ */ new Map()), o2.m = (t3) => {
    const n2 = t3.element;
    if (n2) {
      const o3 = e2.generateTarget?.(n2) ?? i(n2);
      a2.set(t3, o3);
    } else t3.id && a2.set(t3, `#${t3.id}`);
  };
  ((t3, n2 = {}) => {
    let e3 = false;
    const o3 = M(n2);
    w(() => {
      let i2, a3 = m(), s2 = y("LCP");
      const h2 = r(n2, U), g2 = (o4, r2, c2, f2, u2) => {
        s2 = y("LCP", -1, o4, r2, c2, f2, u2), i2 = l(t3, s2, $, n2.reportAllChanges), e3 = false, "soft-navigation" === o4 && (a3 = m(true));
      }, v2 = (t4) => {
        h2.u && t4.navigationId && T(h2.u, t4), e3 || i2(true), g2("soft-navigation", t4.navigationId, t4.interactionId, t4.name, t4.startTime);
        const n3 = t4.getLargestInteractionContentfulPaint?.();
        n3 && p2([n3]);
      }, p2 = (t4) => {
        n2.reportAllChanges || o3 || (t4 = t4.slice(-1));
        for (const n3 of t4) {
          if (!n3) continue;
          if ("soft-navigation" === n3.entryType) {
            v2(n3);
            continue;
          }
          let t5 = 0, e4 = [], o4 = n3.startTime;
          if ("largest-contentful-paint" === n3.entryType) t5 = Math.max(n3.startTime - d(), 0), h2.l(n3), e4 = [n3];
          else if ("interaction-contentful-paint" === n3.entryType) {
            const i3 = n3;
            if (!s2.navigationId) continue;
            if ("interactionId" in i3 && i3.interactionId != s2.navigationInteractionId) continue;
            o4 = i3.largestContentfulPaint?.renderTime || 0, t5 = Math.max(o4 - n3.startTime, 0), i3.largestContentfulPaint && (h2.l(i3.largestContentfulPaint), e4 = [i3.largestContentfulPaint]);
          }
          o4 < a3.firstHiddenTime && (s2.value = t5, s2.entries = e4, i2());
        }
      }, M2 = ["largest-contentful-paint"];
      o3 && M2.push("interaction-contentful-paint", "soft-navigation");
      const E2 = b(M2, p2);
      if (E2) {
        i2 = l(t3, s2, $, n2.reportAllChanges);
        const a4 = ["keydown", "click", "visibilitychange"], r2 = (t4) => {
          if (t4.isTrusted && !e3) {
            const t5 = s2.id;
            W(() => {
              if (!e3) {
                if (!o3) {
                  E2.disconnect();
                  for (const t6 of a4) removeEventListener(t6, r2, { capture: true });
                }
                t5 === s2.id && (e3 = true, i2(true));
              }
            });
          }
        };
        for (const t4 of a4) addEventListener(t4, r2, { capture: true });
        f((o4) => {
          g2("back-forward-cache", s2.navigationId, s2.navigationInteractionId, s2.navigationURL, c()), i2 = l(t3, s2, $, n2.reportAllChanges), u(() => {
            s2.value = performance.now() - o4.timeStamp, e3 = true, i2(true);
          });
        });
      }
    });
  })((e3) => {
    t2(((t3) => {
      let e4 = { timeToFirstByte: 0, resourceLoadDelay: 0, resourceLoadDuration: 0, elementRenderDelay: t3.value };
      if (t3.entries.length) {
        const i2 = t3.entries.at(-1), r2 = i2.url && (V.findLast((t4) => t4.name === i2.url) || performance.getEntriesByType("resource").findLast((t4) => t4.name === i2.url));
        let s2;
        e4.target = a2.get(i2), e4.lcpEntry = i2, i2.url && (e4.url = i2.url), r2 && (e4.lcpResourceEntry = r2);
        let c2 = 0, f2 = 0;
        if ("soft-navigation" !== t3.navigationType ? (s2 = n(), c2 = s2?.activationStart ?? 0, f2 = s2?.responseStart ?? 0) : (c2 = t3.navigationStartTime || 0, s2 = o2.u?.get(t3.navigationId)), s2) {
          const n2 = Math.max(0, f2 - c2), o3 = Math.max(n2, r2 ? (r2.requestStart || r2.startTime) - c2 : 0), i3 = Math.min(t3.value, Math.max(o3, r2 ? r2.responseEnd - c2 : 0));
          e4 = { ...e4, timeToFirstByte: n2, resourceLoadDelay: o3 - n2, resourceLoadDuration: i3 - o3, elementRenderDelay: t3.value - i3, navigationEntry: s2 };
        }
      }
      return Object.assign(t3, { attribution: e4 });
    })(e3));
  }, e2);
};

// adapters/eds/chamber-config.js
var FILE = "airlock/chambers/alloy.config.js";
function chamberConfigBootError(detail) {
  const d2 = detail && typeof detail === "object" ? detail : {};
  const message = String(d2.message == null ? "" : d2.message);
  if (d2.code === "chamber-config-key" || d2.code === "chamber-config-conflict") return Object.assign(new Error(message), { code: d2.code });
  if (d2.name === "NetworkError") {
    return new Error(`airlock bootAlloy: chamber config ${FILE} is required but could not be loaded (${message}); create it (defineChamberConfig({}) is enough)`);
  }
  return new Error(`airlock bootAlloy: chamber config ${FILE} failed to load: ${message}`);
}
var CLICK_DATA_KEYS = ["internalLinkEnabled", "externalLinkEnabled", "downloadLinkEnabled", "eventGroupingEnabled", "sessionStorageEnabled"];
function pageClickData(clickCollection) {
  if (!clickCollection || typeof clickCollection !== "object") return {};
  const out = {};
  for (const k2 of CLICK_DATA_KEYS) if (typeof clickCollection[k2] === "boolean") out[k2] = clickCollection[k2];
  return Object.keys(out).length ? { clickCollection: out } : {};
}
var FILE_PATH = "airlock/chambers/alloy.config.js";
var isObject3 = (v2) => v2 !== null && typeof v2 === "object" && !Array.isArray(v2);
var sameData = (a2, b2) => {
  try {
    return JSON.stringify(a2) === JSON.stringify(b2);
  } catch {
    return false;
  }
};
var show = (v2) => {
  try {
    return JSON.stringify(v2);
  } catch {
    return String(v2);
  }
};
var HOST_OPTIONS = /* @__PURE__ */ new Set(["bundleUrl", "workerUrl", "consent", "consentHold", "payloadDenylist", "payloadDenylistOverride", "cookieGrantNarrowing", "storageGrantNarrowing", "minimalXdm", "reservedPlacements", "compositeEmit", "allowEdgeConfigOverrides", "prehidingTimeoutMs", "redirectDisplayTimeoutMs", "renderDecisions", "chamberConfig", "onDiagnostic", "onDecisions"]);
var CLICK_FLAGS = ["internalLinkEnabled", "externalLinkEnabled", "downloadLinkEnabled", "eventGroupingEnabled", "sessionStorageEnabled"];
var DATASTREAM_KEYS = ["datastreamId", "datastream", "edgeConfigId"];
var PLAIN_KEYS = ["orgId", "edgeDomain", "edgeBasePath", "defaultConsent", "edgeConfigOverrides", "thirdPartyCookiesEnabled", "clickCollectionEnabled", "downloadLinkQualifier", "context", "placements", "prehidingStyle", "autoCollectPropositionInteractions", "targetMigrationEnabled", "personalizationStorageEnabled"];
var OVERRIDE_KEYS = [...DATASTREAM_KEYS, ...PLAIN_KEYS, "clickCollection", "environment"];
var conflict = (key, top, over) => Object.assign(new Error(`airlock bootAlloy: ${key} differs between the bootAlloy option (${show(top)}) and chamberConfig.${key} (${show(over)}); the page is the single source, so set it once or make both equal`), { code: "chamber-config-conflict" });
function debugEnabledError() {
  return new Error('airlock bootAlloy: debugEnabled is set in the chamber config file airlock/chambers/alloy.config.js, not on the page; switch it at run time with handle.command("setDebug", { enabled })');
}
function shouldProcessEventError() {
  return new Error(`airlock initMartech: shouldProcessEvent was removed; it is aem-martech's option, not an Alloy setting. Gate events before calling the library, or return false from onBeforeEventSend in ${FILE_PATH}`);
}
function functionInConfigMessage(path) {
  return `airlock bootAlloy: ${path} is a function; callbacks belong in the chamber config file ${FILE_PATH} under ${path}`;
}
function findConfigFunction(value, path = "", seen = /* @__PURE__ */ new Set()) {
  if (typeof value === "function") return path || "<root>";
  if (!isObject3(value) && !Array.isArray(value)) return null;
  if (seen.has(value)) return null;
  seen.add(value);
  const entries = Array.isArray(value) ? value.map((v2, i2) => [`${path}[${i2}]`, v2]) : Object.keys(value).map((k2) => [path ? `${path}.${k2}` : k2, value[k2]]);
  for (const [p2, v2] of entries) {
    const found = findConfigFunction(v2, p2, seen);
    if (found) return found;
  }
  return null;
}
function assertNoPageFunctions(opts) {
  for (const key of Object.keys(opts)) {
    if (HOST_OPTIONS.has(key) && key !== "chamberConfig") continue;
    const found = findConfigFunction(opts[key], key);
    if (found) throw new Error(functionInConfigMessage(found));
  }
}
function resolvePageOptions(opts) {
  const cc = opts.chamberConfig;
  if (cc === void 0) return { options: opts, environment: void 0 };
  if (!isObject3(cc) || Object.getPrototypeOf(cc) !== Object.prototype && Object.getPrototypeOf(cc) !== null) {
    throw new Error(`airlock bootAlloy: chamberConfig must be a plain object; allowed keys: ${OVERRIDE_KEYS.join(", ")}`);
  }
  if (cc.debugEnabled !== void 0) throw debugEnabledError();
  for (const key of Object.keys(cc)) {
    if (!OVERRIDE_KEYS.includes(key)) throw new Error(`airlock bootAlloy: chamberConfig.${key} is not an allowed key; allowed keys: ${OVERRIDE_KEYS.join(", ")}`);
  }
  if (cc.environment !== void 0 && typeof cc.environment !== "string") throw new Error("airlock bootAlloy: chamberConfig.environment must be a string");
  const options = { ...opts };
  const topId = DATASTREAM_KEYS.map((k2) => opts[k2]).find((v2) => v2 !== void 0);
  const overId = DATASTREAM_KEYS.map((k2) => cc[k2]).find((v2) => v2 !== void 0);
  if (topId !== void 0 && overId !== void 0 && !sameData(topId, overId)) throw conflict("datastreamId", topId, overId);
  if (topId === void 0 && overId !== void 0) options.datastreamId = overId;
  for (const key of PLAIN_KEYS) {
    if (cc[key] === void 0) continue;
    if (opts[key] !== void 0 && !sameData(opts[key], cc[key])) throw conflict(key, opts[key], cc[key]);
    if (opts[key] === void 0) options[key] = cc[key];
  }
  if (cc.clickCollection !== void 0) {
    if (!isObject3(cc.clickCollection)) throw new Error(`airlock bootAlloy: chamberConfig.clickCollection must be an object; allowed keys: ${CLICK_FLAGS.join(", ")}`);
    for (const sub of Object.keys(cc.clickCollection)) {
      if (!CLICK_FLAGS.includes(sub)) throw new Error(`airlock bootAlloy: chamberConfig.clickCollection.${sub} is not an allowed key; allowed keys: ${CLICK_FLAGS.join(", ")}`);
    }
    const top = isObject3(opts.clickCollection) ? opts.clickCollection : {};
    for (const sub of CLICK_FLAGS) {
      if (cc.clickCollection[sub] !== void 0 && top[sub] !== void 0 && !sameData(top[sub], cc.clickCollection[sub])) throw conflict(`clickCollection.${sub}`, top[sub], cc.clickCollection[sub]);
    }
    options.clickCollection = { ...top, ...cc.clickCollection };
  }
  return { options, environment: cc.environment };
}

// adapters/eds/alloy-bridge.js
function consentToVector(consent) {
  const entries = Array.isArray(consent) ? consent : [];
  const adobe = entries.find((c2) => c2 && c2.standard === "Adobe" && c2.value && typeof c2.value === "object");
  if (!adobe) return null;
  const v2 = adobe.value;
  const verdict = (x2) => x2 && x2.val === "y" ? "granted" : "denied";
  const out = {};
  if (v2.collect) out.analytics_storage = verdict(v2.collect);
  if (v2.personalize && v2.personalize.content) out.personalization = verdict(v2.personalize.content);
  return Object.keys(out).length ? out : null;
}
function isEdgeConsent(consent) {
  try {
    return Array.isArray(consent) && consent.some((c2) => c2 && typeof c2 === "object" && (typeof c2.standard === "string" && c2.standard.startsWith("IAB TCF") || c2.standard === "Adobe" && c2.version === "1.0"));
  } catch {
    return false;
  }
}
function classifyAdobeConsent(consent) {
  let plain = null;
  let problem;
  try {
    problem = plainDataProblem(consent, "consent");
  } catch (e2) {
    problem = `consent could not be inspected (${e2 && e2.message})`;
  }
  if (!problem) {
    try {
      plain = JSON.parse(JSON.stringify(consent));
    } catch (e2) {
      problem = `consent could not be copied (${e2 && e2.message})`;
    }
  }
  let vector = null;
  try {
    vector = consentToVector(plain ?? consent);
  } catch {
    vector = null;
  }
  if (!problem && isEdgeConsent(plain)) return vector && vector.analytics_storage === "denied" ? { kind: "send", vector, consent: plain } : { kind: "edge", vector, consent: plain };
  if (!vector) return { kind: "none" };
  const fallback = (reason) => ({ kind: "fallback", vector, reason });
  if (problem) return fallback(problem);
  const adobe = plain.filter((c2) => c2 && c2.standard === "Adobe");
  if (adobe.length !== 1) return fallback("more than one Adobe consent entry");
  const [entry] = adobe;
  if (plain[0] !== entry) return fallback("the Adobe consent entry is not the first entry");
  if (entry.version !== "2.0") return fallback(`Adobe consent version ${JSON.stringify(entry.version)} is not "2.0"`);
  const yn = (x2) => Boolean(x2) && typeof x2 === "object" && (x2.val === "y" || x2.val === "n");
  const v2 = entry.value;
  if (!yn(v2.collect)) return fallback('collect has no val of exactly "y" or "n"');
  if (v2.personalize && v2.personalize.content !== void 0 && !yn(v2.personalize.content)) return fallback('personalize.content has no val of exactly "y" or "n"');
  return { kind: "send", vector, consent: plain };
}
var clone2 = (x2) => x2 === void 0 ? void 0 : JSON.parse(JSON.stringify(x2));
var FLAG_KEYS = /* @__PURE__ */ new Set(["defaultPersonalizationEnabled", "sendDisplayEvent", "includeRenderedPropositions", "decisionScopes", "surfaces"]);
var opaque = (v2) => typeof v2 === "function" || typeof v2 === "symbol";
var lenient = (v2) => {
  try {
    return structuredClone(v2);
  } catch {
    return clone2(v2);
  }
};
function rejectOpaqueEntries(root) {
  const seen = /* @__PURE__ */ new Set();
  const walk = (v2) => {
    if (opaque(v2)) structuredClone(v2);
    if (v2 === null || typeof v2 !== "object" || seen.has(v2)) return;
    seen.add(v2);
    if (Array.isArray(v2)) {
      for (let i2 = 0; i2 < v2.length; i2++) walk(v2[i2]);
      return;
    }
    for (const k2 of Object.keys(v2)) walk(v2[k2]);
  };
  walk(root);
}
var scopeListClone = (arr, whole) => {
  if (whole) {
    rejectOpaqueEntries(arr);
    try {
      return structuredClone(arr);
    } catch {
    }
  }
  return Array.from(arr, (e2) => e2).map((e2) => {
    if (e2 === void 0 || e2 === null || typeof e2 === "string") return e2;
    let c2;
    try {
      c2 = lenient(e2);
    } catch {
      return {};
    }
    return c2 === null || typeof c2 === "string" ? {} : c2;
  });
};
var flagClone = (v2) => {
  const c2 = lenient(v2);
  const object = v2 !== null && typeof v2 === "object";
  return object && (c2 === null || typeof c2 !== "object" || Array.isArray(c2) !== Array.isArray(v2)) ? {} : c2;
};
var isIndex = (k2) => {
  const c2 = k2.charCodeAt(0);
  return c2 >= 48 && c2 <= 57 && /^(0|[1-9]\d*)$/.test(k2) && Number(k2) < 4294967295;
};
var replayFailure = (st, v2, depth) => {
  const f2 = st.failed.get(v2);
  if (!f2) return;
  if (f2.e instanceof RangeError && depth < f2.depth) {
    st.failed.delete(v2);
    return;
  }
  st.at = f2.at;
  throw f2.e;
};
var fail = (v2, e2, seen, st, depth, leaf) => {
  if (!leaf) {
    if (st.at === void 0) st.at = depth;
    seen.delete(v2);
    st.failed.set(v2, { e: e2, at: st.at, depth });
    throw e2;
  }
  st.at = void 0;
  let fallback;
  try {
    fallback = clone2(v2);
  } catch {
    fallback = {};
  }
  seen.set(v2, fallback);
  return fallback;
};
var walkArray = (v2, out, seen, st, depth) => {
  for (let i2 = 0; i2 < v2.length; i2++) {
    const e2 = v2[i2];
    out[i2] = opaque(e2) ? null : stripOpaque(e2, seen, st, depth + 1);
  }
  for (const k2 of Object.keys(v2)) {
    if (isIndex(k2)) continue;
    const e2 = v2[k2];
    if (!opaque(e2)) out[k2] = stripOpaque(e2, seen, st, depth + 1);
  }
};
var stripOpaque = (v2, seen, st, depth) => {
  if (v2 === null || typeof v2 !== "object") return v2;
  if (st.failed.size) replayFailure(st, v2, depth);
  if (seen.has(v2)) return seen.get(v2);
  try {
    return structuredClone(v2);
  } catch {
  }
  let leaf = false;
  try {
    const plain = depth > 0 && Object.getPrototypeOf(v2) === Object.prototype;
    const isArray = Array.isArray(v2);
    leaf = depth > 0 && !plain && !isArray;
    const out = isArray ? [] : {};
    seen.set(v2, out);
    if (isArray) walkArray(v2, out, seen, st, depth);
    else for (const k2 of Object.keys(v2)) {
      const e2 = v2[k2];
      if (!opaque(e2)) out[k2] = stripOpaque(e2, seen, st, depth + 1);
    }
    return out;
  } catch (e2) {
    return fail(v2, e2, seen, st, depth, leaf);
  }
};
var contextClone = (v2) => {
  const st = { at: void 0, failed: /* @__PURE__ */ new Map() };
  try {
    return stripOpaque(v2, /* @__PURE__ */ new Map(), st, 0);
  } catch (e2) {
    if (!(e2 instanceof RangeError) || st.at === void 0 || st.at < 1e3) throw e2;
    return clone2(v2);
  }
};
var isObj = (v2) => v2 !== null && typeof v2 === "object" && !Array.isArray(v2);
var nil = (v2) => v2 === void 0 || v2 === null;
var strList = (v2) => nil(v2) || Array.isArray(v2) && v2.every((x2) => nil(x2) || typeof x2 === "string") && new Set(v2).size === v2.length;
var identityMapRejected = (m2) => {
  if (nil(m2)) return false;
  if (!isObj(m2)) return true;
  return Object.values(m2).some((list) => !Array.isArray(list) || list.some((e2) => !nil(e2) && (!isObj(e2) || !(nil(e2.authenticatedState) || ["ambiguous", "authenticated", "loggedOut"].includes(e2.authenticatedState)) || !(nil(e2.id) || typeof e2.id === "string") || !(nil(e2.primary) || typeof e2.primary === "boolean") || !(nil(e2.xid) || typeof e2.xid === "string") || !(nil(e2.namespace) || isObj(e2.namespace) && Object.keys(e2.namespace).every((k2) => k2 === "code") && (nil(e2.namespace.code) || typeof e2.namespace.code === "string")) || Object.keys(e2).some((k2) => !["authenticatedState", "id", "namespace", "primary", "xid"].includes(k2)))));
};
function wireIdentityMap(m2) {
  if (nil(m2) || !isObj(m2)) return null;
  const out = {};
  for (const [k2, list] of Object.entries(m2)) if (Array.isArray(list) && list.length) out[k2] = clone2(list);
  return Object.keys(out).length ? out : null;
}
var STOCK_OPTION_KEYS = /* @__PURE__ */ new Set(["type", "xdm", "data", "documentUnloading", "renderDecisions", "decisionScopes", "personalization", "datasetId", "mergeId", "edgeConfigOverrides", "initializePersonalization", "advertising"]);
var advertisingRejected = (a2) => !nil(a2) && (!isObj(a2) || !(nil(a2.handleAdvertisingData) || ["disabled", "wait", "auto"].includes(a2.handleAdvertisingData)));
var personalizationRejected = (p2) => {
  if (nil(p2)) return false;
  if (!isObj(p2)) return true;
  return ["sendDisplayEvent", "includeRenderedPropositions", "defaultPersonalizationEnabled"].some((k2) => !nil(p2[k2]) && typeof p2[k2] !== "boolean") || !strList(p2.decisionScopes) || !strList(p2.surfaces) || !(nil(p2.decisionContext) || isObj(p2.decisionContext));
};
function clonePersonalization(p2) {
  if (p2 === void 0 || p2 === null) return void 0;
  if (opaque(p2)) return structuredClone(p2);
  if (typeof p2 !== "object" || Array.isArray(p2)) return structuredClone(p2);
  const out = {};
  const copy = {};
  const order = [];
  for (const k2 of Object.keys(p2)) {
    const v2 = p2[k2];
    if (v2 === void 0) continue;
    if (FLAG_KEYS.has(k2)) out[k2] = opaque(v2) ? structuredClone(v2) : (k2 === "decisionScopes" || k2 === "surfaces") && Array.isArray(v2) ? scopeListClone(v2, true) : flagClone(v2);
    else if (k2 === "decisionContext") out[k2] = opaque(v2) ? structuredClone(v2) : contextClone(v2);
    else {
      try {
        const s2 = JSON.stringify(v2);
        if (s2 !== void 0) copy[k2] = JSON.parse(s2);
      } catch {
      }
    }
    order.push(k2);
  }
  const result = {};
  for (const k2 of order) {
    if (k2 in out) result[k2] = out[k2];
    else if (k2 in copy) result[k2] = copy[k2];
  }
  return result;
}
var CONSUMED_OPTIONS = /* @__PURE__ */ new Set(["xdm", "data", "type", "documentUnloading", "decisionScopes", "personalization", "renderDecisions", "edgeConfigOverrides", "datasetId"]);
function cloneUnknownOptions(options) {
  const extra = {};
  let any = false;
  for (const k2 of Object.keys(options)) {
    if (CONSUMED_OPTIONS.has(k2) || options[k2] === void 0) continue;
    Object.defineProperty(extra, k2, { value: options[k2], enumerable: true, writable: true, configurable: true });
    any = true;
  }
  return any ? structuredClone(extra) : void 0;
}
function createAlloyCommandBridge(handle, opts = {}) {
  const { onBeforeEventSend: _ignored, ...rest } = opts || {};
  return buildAlloyBridge(handle, rest, null);
}
function buildAlloyBridge(handle, opts, libraryHook) {
  let onBeforeEventSend = libraryHook;
  const getContext = typeof opts.getContext === "function" ? opts.getContext : () => collectStockContext();
  const diagnose = typeof opts.onDiagnostic === "function" ? opts.onDiagnostic : (r2) => console.warn(r2);
  let contextGroups;
  const configure = (options = {}) => {
    const fn = findConfigFunction(options);
    if (fn) return Promise.reject(new Error(functionInConfigMessage(fn)));
    if (Array.isArray(options.context)) contextGroups = options.context.filter((g2) => typeof g2 === "string");
    return Promise.resolve({});
  };
  const sendEvent = async (options = {}) => {
    if (typeof options === "function" || typeof options === "symbol") structuredClone(options);
    if (options === null || typeof options !== "object" || Array.isArray(options)) throw new Error("airlock sendEvent: options must be a plain object");
    const { xdm, data, type, documentUnloading, decisionScopes, personalization, renderDecisions, edgeConfigOverrides, datasetId } = options;
    const notObject = (v2) => v2 != null && (typeof v2 !== "object" || Array.isArray(v2));
    if (notObject(xdm) || notObject(data) || notObject(edgeConfigOverrides)) throw new Error("airlock sendEvent: xdm, data and edgeConfigOverrides must be objects");
    const pznOut = clonePersonalization(personalization);
    const unknownOptions = cloneUnknownOptions(options);
    if (Array.isArray(decisionScopes)) rejectOpaqueEntries(decisionScopes);
    const badScopes = decisionScopes != null && !Array.isArray(decisionScopes) ? structuredClone(decisionScopes) : void 0;
    const invalidOptions = {};
    if (type != null && typeof type !== "string") invalidOptions.type = structuredClone(type);
    if (renderDecisions != null && typeof renderDecisions !== "boolean") invalidOptions.renderDecisions = structuredClone(renderDecisions);
    if (documentUnloading != null && typeof documentUnloading !== "boolean") invalidOptions.documentUnloading = structuredClone(documentUnloading);
    const content = { xdm: clone2(xdm) || {}, ...data === void 0 ? {} : { data: clone2(data) } };
    const objXdm = xdm !== null && typeof xdm === "object";
    const ownEventType = objXdm && Object.keys(xdm).includes("eventType");
    const readEventType = objXdm && !ownEventType ? xdm.eventType : void 0;
    const userSetsEventType = ownEventType || readEventType !== void 0;
    if (objXdm && !ownEventType && readEventType !== void 0) {
      const carried = clone2({ eventType: readEventType }).eventType;
      if (carried !== void 0) content.xdm.eventType = carried;
    }
    if (typeof type === "string" && type && !userSetsEventType) content.xdm.eventType = type;
    const clickReachable = () => {
      try {
        if (Object.keys(invalidOptions).length || badScopes !== void 0 || !strList(decisionScopes)) return false;
        if (!nil(datasetId) && typeof datasetId !== "string") return false;
        if (personalizationRejected(personalization) || advertisingRejected(options.advertising)) return false;
        if (identityMapRejected(objXdm ? xdm.identityMap : void 0)) return false;
        const userEventType = ownEventType ? xdm.eventType : readEventType;
        if (!nil(userEventType) && typeof userEventType !== "string") return false;
        for (const k2 of Object.keys(options)) {
          if (STOCK_OPTION_KEYS.has(k2)) continue;
          return false;
        }
        if (!nil(options.mergeId) && typeof options.mergeId !== "string") return false;
        if (!nil(options.initializePersonalization) && typeof options.initializePersonalization !== "boolean") return false;
        return true;
      } catch {
        return false;
      }
    };
    const ran = runBeforeEventSend(content, { hook: onBeforeEventSend, context: onBeforeEventSend ? getContext() : void 0, contextGroups, diagnose });
    if (ran.dropped) {
      if (clickReachable() && typeof handle.consumeClick === "function") handle.consumeClick(content.xdm);
      if (ran.error !== void 0) throw new Error(`[alloy] [DataCollector] An error occurred while executing the sendEvent command.
Caused by: ${String(ran.error && ran.error.message || ran.error)}`);
      return {};
    }
    let overridesOut;
    if (edgeConfigOverrides && Object.keys(edgeConfigOverrides).length) {
      const copy = {};
      for (const k2 of Object.keys(edgeConfigOverrides)) {
        const v2 = edgeConfigOverrides[k2];
        if (v2 === void 0) continue;
        let c2;
        try {
          c2 = clone2(v2);
        } catch {
          c2 = void 0;
        }
        if (c2 === void 0) diagnose({ level: "warn", kind: "unsupported-option", option: "edgeConfigOverrides", reason: `the per-event config override "${k2}" is not serialisable and was not carried`, keys: [k2] });
        else Object.defineProperty(copy, k2, { value: c2, enumerable: true, writable: true, configurable: true });
      }
      if (Object.keys(copy).length) overridesOut = copy;
    }
    const event = {
      event: "page_view",
      xdm: ran.xdm,
      ...ran.data === void 0 ? {} : { data: ran.data },
      ...documentUnloading === true ? { documentUnloading: true } : {},
      ...Array.isArray(decisionScopes) ? { decisionScopes: scopeListClone(decisionScopes, false) } : decisionScopes != null ? { decisionScopes: badScopes } : {},
      ...Object.keys(invalidOptions).length ? { invalidOptions } : {},
      ...pznOut !== void 0 ? { personalization: pznOut } : {},
      ...unknownOptions ? { unknownOptions } : {},
      ...datasetId !== void 0 ? { datasetId } : {},
      ...overridesOut ? { edgeConfigOverrides: overridesOut } : {},
      renderDecisions: renderDecisions === true
      // stock defaults to false; the host default would render
    };
    if (typeof handle.sendEvent === "function") return handle.sendEvent(event);
    handle.push(event);
    return {};
  };
  const setConsent = async (options = {}) => {
    let mapBad;
    try {
      mapBad = identityMapRejected(options.identityMap);
    } catch {
      mapBad = true;
    }
    if (mapBad) throw new Error("setConsent: identityMap is not a valid identity map");
    const hasOverrides = !nil(options.edgeConfigOverrides);
    const mapOpts = nil(options.identityMap) && !hasOverrides ? void 0 : { ...nil(options.identityMap) ? {} : { identityMap: clone2(options.identityMap) }, ...hasOverrides ? { edgeConfigOverrides: options.edgeConfigOverrides } : {} };
    let vector;
    try {
      vector = consentToVector(options.consent);
    } catch {
      vector = null;
    }
    if (!vector && !isEdgeConsent(options.consent)) diagnose({ level: "warn", kind: "unsupported-consent", reason: "setConsent carried no Adobe 2.0 collect/personalize value; nothing was applied" });
    else if (!vector) await (mapOpts ? handle.setAdobeConsent?.(options.consent, mapOpts) : handle.setAdobeConsent?.(options.consent));
    else if (typeof handle.setAdobeConsent === "function") await (mapOpts ? handle.setAdobeConsent(options.consent, mapOpts) : handle.setAdobeConsent(options.consent));
    else handle.setConsent(vector);
    return {};
  };
  return function alloy(command, options) {
    switch (command) {
      case "configure":
        return configure(options);
      case "sendEvent":
        return sendEvent(options);
      case "setConsent":
        return setConsent(options);
      case "applyPropositions":
        if (!options || !Array.isArray(options.propositions) || options.propositions.length === 0) return Promise.resolve({ propositions: [] });
        return handle.applyPropositions(options);
      case "subscribeRulesetItems":
        return handle.subscribeRulesetItems(options);
      // Bug 009: report the page's configured onBeforeEventSend as stock does, merged host-side into a copy of the reply.
      case "getLibraryInfo":
        return handle.command(command, options).then((r2) => withConfigFunctionText(r2, { onBeforeEventSend }));
      default:
        return handle.command(command, options);
    }
  };
}

// adapters/eds/index.js
var DEFAULT_ENDPOINTS = ["https://www.google-analytics.com/mp/collect"];
var UC2_EVENTS = {
  engage: "cta_engage",
  // AC1: non-navigating CTA → steady-state worker cycle (push)
  outbound: "outbound_click",
  // AC2: navigating anchor leaving the page → fast path (pushCritical)
  closing: "page_view"
  // AC2: closing beacon on pagehide → fast path (pushCritical)
};
function pageOrigin(loc) {
  try {
    return new URL(loc.href).origin;
  } catch {
    return null;
  }
}
function navigatesAway(anchor, loc) {
  const href = anchor && anchor.href;
  if (typeof href !== "string" || href.length === 0) return false;
  let url;
  try {
    url = new URL(href, loc.href);
  } catch {
    return false;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return false;
  const origin = pageOrigin(loc);
  if (origin && url.origin !== origin) return true;
  return url.pathname === "/signup";
}
function opensElsewhere(e2, anchor) {
  if (e2.defaultPrevented || e2.metaKey || e2.ctrlKey || e2.shiftKey || e2.altKey) return true;
  if (!anchor) return false;
  if (anchor.target === "_blank") return true;
  return typeof anchor.hasAttribute === "function" && anchor.hasAttribute("download");
}
function writeBackCookie(reconciled, withAttrs, doc = typeof document === "undefined" ? void 0 : document, secureCtx = typeof isSecureContext !== "undefined" && isSecureContext === true) {
  try {
    if (!doc) return;
    doc.cookie = secureCtx && typeof withAttrs === "string" ? withAttrs : reconciled;
  } catch (e2) {
  }
}
function wireInteractions(handle, io = {}) {
  const doc = io.doc || (typeof document !== "undefined" ? document : void 0);
  const win = io.win || (typeof window !== "undefined" ? window : void 0);
  const loc = io.loc || (typeof location !== "undefined" ? location : void 0);
  if (!doc || !win || !loc || typeof doc.addEventListener !== "function") return;
  if (doc.__airlockWired) return;
  doc.__airlockWired = true;
  doc.addEventListener("click", (e2) => {
    const t2 = e2 && e2.target;
    if (!t2 || typeof t2.closest !== "function") return;
    const engage = t2.closest("#cta-engage");
    if (engage) {
      const label = String(engage.textContent || "").trim().slice(0, 100);
      handle.push({ event: UC2_EVENTS.engage, link_text: label, page_location: loc.href });
      return;
    }
    const anchor = t2.closest("a[href]");
    if (anchor && !opensElsewhere(e2, anchor) && navigatesAway(anchor, loc)) {
      handle.pushCritical({
        event: UC2_EVENTS.outbound,
        link_url: anchor.href,
        page_location: loc.href
      });
    }
  });
  win.addEventListener("pagehide", () => {
    handle.pushCritical({ event: UC2_EVENTS.closing, page_location: loc.href });
  });
}
function wireExposure(handle, io = {}) {
  const doc = io.doc || (typeof document !== "undefined" ? document : void 0);
  if (!doc || typeof doc.addEventListener !== "function") return;
  if (doc.__airlockExposureWired) return;
  doc.__airlockExposureWired = true;
  const reporter = createExposureReporter(handle, { seen: /* @__PURE__ */ new Set() });
  reporter.reportFromBody(doc);
  doc.addEventListener(
    "aem:experimentation",
    (e2) => reporter.onAemExperimentation(e2 && e2.detail)
  );
}
function wireBlocks(handle, io = {}) {
  const doc = io.doc || (typeof document !== "undefined" ? document : void 0);
  const win = io.win || (typeof window !== "undefined" ? window : void 0);
  if (!doc || typeof doc.querySelector !== "function") return;
  if (doc.__airlockBlocksWired) return;
  const IntersectionObserverCtor = win && win.IntersectionObserver;
  if (typeof IntersectionObserverCtor !== "function") return;
  const main = doc.querySelector("main");
  if (!main) return;
  doc.__airlockBlocksWired = true;
  const observerFactory = (cb, opts) => new IntersectionObserverCtor(cb, opts);
  createBlockInstrumenter(handle, { observerFactory }).instrument(main);
}
function installOnWindow(handle) {
  if (typeof window === "undefined") return handle;
  if (window.airlock && typeof window.airlock.dispose === "function") window.airlock.dispose();
  window.airlock = handle;
  return handle;
}
async function bootGa4Core(opts = {}) {
  const {
    ctx: providedCtx,
    consent: providedConsent,
    onetrust,
    consentStrict = false,
    consentHold,
    endpoints = DEFAULT_ENDPOINTS,
    trackers = endpoints.length,
    payloadDenylist,
    payloadDenylistOverride,
    onDiagnostic
  } = opts;
  const globalWin = typeof window !== "undefined" ? window : void 0;
  const consent = onetrust ? resolveOnetrustBootConsent({ ...onetrust, win: globalWin }) : providedConsent;
  const storageGranted = consent ? resolveConsent(consent, "analytics_storage") === "granted" : true;
  const ctx = providedCtx ?? await sourceGa4Ctx({
    cookies: createCookieCapability(document),
    cookieString: document.cookie,
    storageGranted
  });
  const shapedConsent = consent ? shapeMpConsent(consent) : void 0;
  const ctxWithConsent = shapedConsent ? { ...ctx, consent: shapedConsent } : ctx;
  const airlock = createAirlock({
    trackers,
    workFactor: 0,
    endpoints,
    ctx: ctxWithConsent,
    consent,
    egressPurposes: GA4_EGRESS_PURPOSES,
    consentHold,
    consentStrict,
    payloadDenylist,
    payloadDenylistOverride,
    // spec 028: thread the inspector's diagnostic sink so a PROD-booted instance's
    // enforcement decisions (held/dropped/stripped) are observable — without it the
    // 028 inspector is blind to production boots (docs/inbox.md, 2026-09-03). Absent
    // -> createAirlock falls back to its console default (back-compat).
    onDiagnostic
  });
  let unsubscribeOnetrust = null;
  const handle = {
    push: (evt) => airlock.push(evt),
    pushCritical: (evt) => airlock.pushCritical(evt),
    setConsent: (v2) => airlock.setConsent(v2),
    // 017-03 AC2: mid-session grant -> flushes held beacons
    getState: (path) => airlock.getState(path),
    // whole projection or dotted-path read (push-api.md)
    flushNow: () => airlock.flushNow(),
    // force-drain the ring to the worker (deterministic teardown/test)
    stats: () => airlock.stats(),
    dispose: () => {
      if (unsubscribeOnetrust) unsubscribeOnetrust();
      airlock.dispose();
    }
  };
  if (onetrust) {
    unsubscribeOnetrust = subscribeOnetrustConsentChanges({
      onetrust: onetrust.onetrust ?? (globalWin && globalWin.OneTrust),
      win: onetrust.win ?? globalWin,
      groupPurposeMap: onetrust.groupPurposeMap,
      onChange: (vector) => handle.setConsent(vector)
    });
  }
  wireInteractions(handle);
  wireExposure(handle);
  wireBlocks(handle);
  return handle;
}
async function bootEdsAnalytics(opts = {}) {
  return installOnWindow(await bootGa4Core(opts));
}
async function bootGa4Gtag(opts = {}) {
  const {
    ctx: providedCtx,
    measurementId,
    consent,
    consentDefault,
    consentStrict = false,
    consentHold,
    payloadDenylist,
    payloadDenylistOverride,
    streamCookieName,
    endpoint = GA4_GTAG_COLLECT_ENDPOINT,
    onDiagnostic
  } = opts;
  const storageGranted = consent ? resolveConsent(consent, "analytics_storage") === "granted" : true;
  const cookies = providedCtx ? null : createCookieCapability(document);
  const ctx = providedCtx ?? await sourceGa4Ctx({
    cookies,
    cookieString: document.cookie,
    storageGranted
  });
  let ctxWithSessionState = ctx;
  if (!providedCtx && streamCookieName) {
    const sessionWrite = await writeGa4SessionState({
      streamCookieName,
      cookies,
      storageGranted
    });
    if (sessionWrite) {
      const { sessionId, ...sessionState } = sessionWrite;
      ctxWithSessionState = { ...ctx, sessionId, sessionState };
    }
  }
  const ctxWithConsent = { ...ctxWithSessionState, consent, consentDefault };
  const airlock = createAirlock({
    connector: "ga4-gtag",
    connectorConfig: { measurementId, ctx: ctxWithConsent, endpoint },
    endpoints: [endpoint],
    ctx: ctxWithConsent,
    consent,
    egressPurposes: GA4_GTAG_EGRESS_PURPOSES,
    consentHold,
    consentStrict,
    payloadDenylist,
    payloadDenylistOverride,
    // 041-03: wire the 040-03/040-05 GA4 batching strategy onto the 040-02 core
    // coalescing seam — a same-context cycle of >=2 /g/collect GETs now
    // egresses as gtag's own batched-POST convention (split when oversized),
    // matching the container tag this connector reproduces. `coalesceGa4` is
    // GA4-specific and DEFAULT-OFF everywhere else (no other `createAirlock`
    // caller in this file passes `coalesce` — the pixel/RUM/MP paths are
    // byte-unchanged; Alloy boots via `core/wrapped-sdk-host.js`, not
    // `createAirlock`, so it is trivially unaffected); governance (seal +
    // endpoint ceiling) is unaffected — it already runs on every input AND
    // every coalesced output (040-02 AC1).
    coalesce: coalesceGa4,
    onDiagnostic
    // spec 028: inspector diagnostic sink pass-through (see bootGa4Core)
  });
  return {
    push: (evt) => airlock.push(evt),
    setConsent: (v2) => airlock.setConsent(v2),
    getState: (path) => airlock.getState(path),
    flushNow: () => airlock.flushNow(),
    stats: () => airlock.stats(),
    dispose: () => airlock.dispose()
  };
}
async function bootGoogleAds(opts = {}) {
  const {
    ctx: providedCtx,
    conversionId,
    consent,
    consentDefault,
    consentStrict = false,
    consentHold,
    payloadDenylist,
    payloadDenylistOverride,
    endpoint = GOOGLE_ADS_CCM_COLLECT_ENDPOINT,
    onDiagnostic
  } = opts;
  const adStorageGranted = consent ? resolveConsent(consent, "ad_storage") === "granted" : true;
  const ctx = providedCtx ?? sourceGoogleAdsCtx({
    cookieString: typeof document !== "undefined" ? document.cookie : "",
    landingUrl: typeof document !== "undefined" && document.location ? document.location.href : "",
    adStorageGranted
  });
  const ctxWithConsent = { ...ctx, consent, consentDefault };
  const airlock = createAirlock({
    connector: "google-ads",
    connectorConfig: { conversionId, ctx: ctxWithConsent, endpoint },
    endpoints: [endpoint],
    ctx: ctxWithConsent,
    consent,
    egressPurposes: GOOGLE_ADS_EGRESS_PURPOSES,
    consentHold,
    consentStrict,
    // 045-01/044-02 (ADR-0023 Option E): g-ads OPTS IN to hold-on-denied — grounded on
    // R-009 §(b) (the container HELD the AW family under reject-all). Unconditional:
    // inert only when the hold is off (`consentHold: false`, no consent), since the
    // seal's hold/gate logic is gated on `egressPurposes.length` in core/airlock.js.
    holdOnDenied: true,
    // The connector's held→grant-flush re-mapper (045-01, test/google-ads-seal.test.js).
    // A fresh `readCookieString` closure re-reads `document.cookie` on EVERY call (never
    // cached) — the load-bearing re-source-at-flush-time behavior AC4 proves. `consentDefault`
    // MUST be threaded here too (fix round, 2026-09-14): `createGoogleAdsRemap` re-encodes
    // `gcd` via the SAME `encodeGcd(consent, consentDefault)` the steady-state path uses
    // (connectors/google-ads/connector.js) — an omitted `consentDefault` here would make a
    // flushed beacon fall back to the absent-default (implicit denied-all) `gcd` scope gate
    // instead of the host's ACTUAL declared default, diverging from the steady-state beacon's
    // own `gcd` whenever that declared default isn't denied-all.
    remap: createGoogleAdsRemap({
      conversionId,
      endpoint,
      consentDefault,
      readCookieString: () => typeof document !== "undefined" ? document.cookie : ""
    }),
    payloadDenylist,
    payloadDenylistOverride,
    onDiagnostic
  });
  return {
    push: (evt) => airlock.push(evt),
    pushCritical: (evt) => airlock.pushCritical(evt),
    setConsent: (v2) => airlock.setConsent(v2),
    getState: (path) => airlock.getState(path),
    flushNow: () => airlock.flushNow(),
    stats: () => airlock.stats(),
    dispose: () => airlock.dispose()
  };
}
async function bootFloodlight(opts = {}) {
  const {
    ctx: providedCtx,
    conversionId,
    src,
    activityType,
    cat,
    consent,
    consentDefault,
    consentStrict = false,
    consentHold,
    payloadDenylist,
    payloadDenylistOverride,
    endpoint = FLOODLIGHT_CCM_COLLECT_ENDPOINT,
    activityEndpoint = FLOODLIGHT_ACTIVITY_ENDPOINT,
    onDiagnostic
  } = opts;
  const adStorageGranted = consent ? resolveConsent(consent, "ad_storage") === "granted" : true;
  const ctx = providedCtx ?? sourceGoogleAdsCtx({
    cookieString: typeof document !== "undefined" ? document.cookie : "",
    landingUrl: typeof document !== "undefined" && document.location ? document.location.href : "",
    adStorageGranted
  });
  const ctxWithConsent = { ...ctx, consent, consentDefault };
  const connectorConfig = { conversionId, src, type: activityType, cat, ctx: ctxWithConsent, endpoint, activityEndpoint };
  const hasActivityIdentity = src !== void 0 && src !== null;
  const endpoints = hasActivityIdentity ? [endpoint, deriveActivityCeilingEndpoint({ src, activityEndpoint })] : [endpoint];
  const airlock = createAirlock({
    connector: "floodlight",
    connectorConfig,
    endpoints,
    ctx: ctxWithConsent,
    consent,
    egressPurposes: FLOODLIGHT_EGRESS_PURPOSES,
    consentHold,
    consentStrict,
    // 045-01 (ADR-0023 Option E): DC OPTS IN to hold-on-denied — grounded on R-009 §(b) (the container
    // held the WHOLE DC family under reject-all, "none — fully held"), mirrors bootGoogleAds/044-02.
    holdOnDenied: true,
    // The connector's KEY-AWARE held->grant-flush re-mapper (046-03/ADR-0024) — dispatches on the
    // seal's third `remap` argument (`remapKey: "ccm"`/`"activity"`) to rebuild the correct wire form
    // per beacon. `consentDefault` threaded too (mirrors bootGoogleAds' own fix-round correction) so a
    // held->flushed beacon's `gcd` matches a steady-state granted beacon's, for BOTH forms.
    remap: createFloodlightRemap({
      conversionId,
      src,
      type: activityType,
      cat,
      endpoint,
      activityEndpoint,
      consentDefault,
      readCookieString: () => typeof document !== "undefined" ? document.cookie : ""
    }),
    payloadDenylist,
    payloadDenylistOverride,
    onDiagnostic
  });
  return {
    push: (evt) => airlock.push(evt),
    pushCritical: (evt) => airlock.pushCritical(evt),
    setConsent: (v2) => airlock.setConsent(v2),
    getState: (path) => airlock.getState(path),
    flushNow: () => airlock.flushNow(),
    stats: () => airlock.stats(),
    dispose: () => airlock.dispose()
  };
}
var PIXEL_VENDORS = {
  // 026-04: `advancedMatching: true` marks the vendors whose connector supports
  // hashed `ud[...]` advanced matching — bootPixelConnector then sources
  // `external_id` host-side and exposes `setIdentity` for that vendor. Meta is
  // the grounded case; linkedin/bing stay identity-free (no flag -> byte-identical).
  meta: { createConfig: createMetaPixelConfig, egressPurposes: META_EGRESS_PURPOSES, advancedMatching: true },
  linkedin: { createConfig: createLinkedInInsightConfig, egressPurposes: LINKEDIN_EGRESS_PURPOSES },
  bing: { createConfig: createBingUetConfig, egressPurposes: BING_EGRESS_PURPOSES }
};
function bootPixelConnector(vendor, opts = {}) {
  const entry = PIXEL_VENDORS[vendor];
  if (!entry) {
    throw new Error(`airlock: unknown pixel vendor "${vendor}" (expected one of ${Object.keys(PIXEL_VENDORS).join(", ")})`);
  }
  const { consent, consentStrict = false, consentHold, payloadDenylist, payloadDenylistOverride, externalId, externalIdCookie, onDiagnostic, ...ids } = opts;
  const resolvedExternalId = entry.advancedMatching ? externalId != null && externalId !== "" ? String(externalId) : externalIdCookie ? getCookieValue(typeof document !== "undefined" ? document.cookie : "", externalIdCookie) : void 0 : void 0;
  const connectorConfig = entry.createConfig(
    resolvedExternalId != null && resolvedExternalId !== "" ? { ...ids, externalId: resolvedExternalId } : ids
  );
  const airlock = createAirlock({
    trackers: 1,
    workFactor: 0,
    endpoints: [connectorConfig.endpoint],
    ctx: {},
    // no host-sourced ctx crosses into a pixel instance (026-01 scope); advanced-matching identity rides the dedicated channel, not ctx
    connector: "pixel",
    connectorConfig,
    consent,
    egressPurposes: entry.egressPurposes,
    consentHold,
    consentStrict,
    payloadDenylist,
    payloadDenylistOverride,
    onDiagnostic
    // spec 028: inspector diagnostic sink pass-through (see bootGa4Core)
  });
  const handle = {
    push: (evt) => airlock.push(evt),
    setConsent: (v2) => airlock.setConsent(v2),
    getState: (path) => airlock.getState(path),
    flushNow: () => airlock.flushNow(),
    stats: () => airlock.stats(),
    dispose: () => airlock.dispose()
  };
  if (entry.advancedMatching) handle.setIdentity = (raw) => airlock.setIdentity(raw);
  return handle;
}
async function bootMetaPixel(opts = {}) {
  return bootPixelConnector("meta", opts);
}
async function bootLinkedInInsight(opts = {}) {
  return bootPixelConnector("linkedin", opts);
}
async function bootBingUet(opts = {}) {
  return bootPixelConnector("bing", opts);
}
function bootHelixRum(opts = {}) {
  const {
    collectBaseURL = DEFAULT_COLLECT_BASE_URL,
    rate,
    weight: weightOverride,
    referer = typeof document !== "undefined" && document.referrer || "",
    forceSelect,
    consent,
    consentStrict,
    onLCP: onLCPImpl = z,
    onCLS: onCLSImpl = F,
    onINP: onINPImpl = R,
    onDiagnostic
  } = opts;
  const weight = resolveWeight({ rate, weight: weightOverride });
  const id = crypto.randomUUID().slice(-9);
  const isSelected = forceSelect !== void 0 ? !!forceSelect : weight > 0 && Math.random() * weight < 1;
  const endpoint = rumUrl(collectBaseURL, weight);
  if (!isSelected) {
    const noop = () => {
    };
    return { push: noop, pushCritical: noop, setConsent: noop, getState: () => void 0, flushNow: noop, stats: () => ({}), dispose: noop, sampled: false };
  }
  const ctx = { referer };
  const airlock = createAirlock({
    connector: "helix-rum",
    // The worker connector gets the SAME sampling (id/weight/isSelected) so its
    // steady-state beacons match; `sampling` also drives the main-thread unload
    // mapper (mapToRum) via core/airlock.js's 030-01 criticalMapper selection.
    connectorConfig: { collectBaseURL, weight, id, isSelected: true, ctx, sampling: { weight, id } },
    endpoints: [endpoint],
    // host-owned ceiling (ADR-0006) — byte-matches the connector's endpoint
    ctx,
    // 067-11: the measurement purpose is granted by default (no consent input -> sends, as stock EDS does);
    // an explicit `denied` holds the beacon at the seal. Still confined to `ot.aem.live`.
    egressPurposes: HELIX_RUM_EGRESS_PURPOSES,
    holdOnDenied: true,
    consent,
    consentStrict,
    trackers: 1,
    onDiagnostic
    // spec 028: inspector diagnostic sink pass-through (see bootGa4Core)
  });
  const push = (evt) => airlock.push(evt);
  push({ event: "top" });
  if (typeof addEventListener === "function") {
    addEventListener("error", (e2) => push({ event: "error", source: e2 && e2.filename, target: e2 && e2.message }));
    addEventListener("unhandledrejection", (e2) => push({ event: "error", source: "unhandledrejection", target: e2 && String(e2.reason) }));
    addEventListener("securitypolicyviolation", (e2) => push({ event: "error", source: e2 && e2.blockedURI, target: e2 && e2.violatedDirective }));
  }
  startCwvCapture({ push, onLCP: onLCPImpl, onCLS: onCLSImpl, onINP: onINPImpl });
  return {
    push,
    pushCritical: (evt) => airlock.pushCritical(evt),
    setConsent: (v2) => airlock.setConsent(v2),
    getState: (p2) => airlock.getState(p2),
    flushNow: () => airlock.flushNow(),
    stats: () => airlock.stats(),
    dispose: () => airlock.dispose(),
    sampled: true
  };
}
function decisionDiagnostic(record) {
  const fn = record.level === "error" ? console.error : console.warn;
  fn("airlock:", record);
}
function deriveDecisionScopes(placements, reserved) {
  const fromPlacements = Array.isArray(placements) ? placements.map((p2) => p2 && p2.scope) : [];
  const fromReserved = reserved && typeof reserved === "object" ? Object.keys(reserved) : [];
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const s2 of [...fromPlacements, ...fromReserved]) {
    if (typeof s2 === "string" && s2 && !seen.has(s2)) {
      seen.add(s2);
      out.push(s2);
    }
  }
  return out;
}
function noteAttempts(ctx, rendered) {
  if (!ctx) return;
  ctx.attempts = ctx.attempts || /* @__PURE__ */ new Map();
  for (const p2 of rendered || []) {
    if (!isViewProposition(p2)) continue;
    const key = p2.scope.toLowerCase();
    ctx.attempts.set(key, ctx.attempts.get(key) || p2.renderAttempted === true);
  }
}
function deliverRulesetEntries(decisions, held, { personalization, diagnose }) {
  const rulesetBatch = (decisions || []).filter((d2) => d2 && d2.channel === "ruleset-items");
  if (rulesetBatch.some((d2) => d2.content === void 0)) {
    diagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason: "a ruleset-items entry carried no content; the batch was not delivered to subscribers" });
  } else if (rulesetBatch.length) Object.assign(held, personalization.rulesetItems(rulesetBatch.filter((d2) => d2.content !== null).map((d2) => d2.content)));
}
var isPageWideScope = (scope) => typeof scope === "string" && (scope === "__view__" || scope.startsWith("web://") && !scope.includes("#"));
function wireAlloyDecisions({ caps, reserved, diagnose, compositeEmit, renderer, personalization, renderDecisions = true, unconfigured = false, viewCache, getContext = () => null }) {
  const exposureReporter = createPropositionExposureReporter(
    {
      // The exposure routes through the WIRED composite-emit ref (034-03 AC2/AC3) — `{ accepts,
      // emit }` bound by boot() to THE composite this alloy booted under, NOT the mutable
      // window.airlock global (which a mid-session re-boot swaps — the reachable misroute this
      // fixes). The ref is deferred (populated after createComposite), so this closure reads it
      // LAZILY at report time. GATE via accepts("proposition_display") — the unambiguous
      // analytics-["*"]-sink signal (034-03 AC1, replacing 033-03's push count-return):
      //   - no ref / un-populated ref (a standalone bootAlloy, never wired) -> drop + diagnose;
      //   - ref present but accepts()===false (alloy-only boot, no ["*"] sink) -> drop + diagnose;
      //   - else emit() -> the composite fans the exposure to GA4 (["*"], captures); alloy's own
      //     ["page_view"] handle IGNORES it (no second interact / no proposition loop).
      // Either drop is never a throw: the DISPLAY already happened (fill); only exposure
      // TELEMETRY needs an analytics connector in the same boot(config) (documented, AC3).
      push: (evt) => {
        const ref = compositeEmit;
        if (!ref || typeof ref.accepts !== "function" || typeof ref.emit !== "function") {
          diagnose({ level: "warn", kind: "decisions", disposition: "exposure-dropped", reason: "no analytics sink for the proposition_display exposure (no wired composite-emit ref \u2014 a standalone bootAlloy)", scope: evt && evt.scope });
          return;
        }
        if (!ref.accepts(PROPOSITION_EXPOSURE_EVENT)) {
          diagnose({ level: "warn", kind: "decisions", disposition: "exposure-dropped", reason: "no analytics ['*'] sink accepted the proposition_display exposure (alloy-only boot) \u2014 the display works; exposure telemetry needs an analytics connector in the same boot(config)", scope: evt && evt.scope });
          return;
        }
        ref.emit(evt);
      }
    },
    { seen: /* @__PURE__ */ new Set() }
  );
  const deliverBody = async (decisions, held) => {
    const displayed = [];
    const sink = [];
    const rendered = /* @__PURE__ */ new Set();
    const ctx = getContext();
    const render = ctx ? ctx.render : renderDecisions !== false;
    const currentView = ctx && ctx.viewName ? ctx.viewName.toLowerCase() : void 0;
    const renderable = (d2) => !unconfigured || isPageWideScope(d2 && d2.scope) || !!currentView && isViewProposition(d2 && d2.content) && String(d2.scope).toLowerCase() === currentView;
    const redirectEligible = (d2) => isPageWideScope(d2 && d2.scope) || !!currentView && isViewProposition(d2 && d2.content) && String(d2.scope).toLowerCase() === currentView;
    const redirectCandidates = (decisions || []).filter((d2) => d2 && d2.content && renderable(d2) && redirectEligible(d2) && selectsRedirect(d2.content));
    const redirectDecision = render ? redirectCandidates.find((d2) => isPageWideScope(d2.scope)) || redirectCandidates[0] : void 0;
    deliverRulesetEntries(decisions, held, { personalization, diagnose });
    for (const decision of decisions || []) {
      const scope = decision && decision.scope;
      if (decision && decision.channel === "ruleset-items") continue;
      if (decision && decision.content) sink.push(decision.content);
      if (render && !renderable(decision)) continue;
      if (render && (redirectDecision ? decision !== redirectDecision : renderer.isRedirecting())) continue;
      const handlePromise = scope != null ? reserved[scope] : void 0;
      if (!handlePromise && decision && isViewProposition(decision.content)) continue;
      if (ctx && ctx.direct && !ctx.render) continue;
      if (handlePromise && decision === redirectDecision && !isPageWideScope(scope)) continue;
      if (!handlePromise || !htmlOfDecision(decision) || decision === redirectDecision && isPageWideScope(scope)) {
        if (!render) continue;
        if (!redirectEligible(decision) && selectsRedirect(decision && decision.content)) continue;
        const selected = decision === redirectDecision;
        const out = await renderer.render([selected ? redirectOnly(decision.content) : decision && decision.content]);
        for (const q2 of out.propositions) if (q2 && q2.renderAttempted) rendered.add(q2.id);
        if (selected && !out.displayed.length && !out.redirected) continue;
        if (out.displayed.length) {
          displayed.push(...out.displayed);
          continue;
        }
        if (out.redirected) continue;
        if (handlePromise) {
          diagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason: "the decision carried no renderable html-content-item (a JSON offer / redirect)", scope });
          continue;
        }
        if (unconfigured) continue;
        diagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason: "no reserved placement for this scope \u2014 the eager reservePersonalization was skipped/mis-wired, or the scope is unconfigured (NOT lazily reserved \u2014 that would reintroduce the flicker AC2 fixes)", scope });
        continue;
      }
      let handle;
      try {
        handle = await handlePromise;
      } catch (e2) {
        diagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason: "the reserved placement handle rejected (selector matched nothing at reserve time) \u2014 the prehide-timeout backstop reveals the box", scope });
        continue;
      }
      const html = htmlOfDecision(decision);
      if (!html) {
        diagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason: "the decision carried no renderable html-content-item (a JSON offer / redirect)", scope });
        continue;
      }
      handle.fill(html);
      if (decision.content) rendered.add(decision.content.id);
      exposureReporter.report(decision);
    }
    if (render && ctx && ctx.viewName && !ctx.warm && !ctx.viewHandled) {
      ctx.viewHandled = true;
      const latest = viewCache.getLatest(ctx.viewName);
      if (redirectDecision) {
        const winner = isPageWideScope(redirectDecision.scope) ? void 0 : redirectDecision.content;
        for (const p2 of latest) {
          const out = winner && p2.id === winner.id ? await renderer.render([redirectOnly(p2)]) : { propositions: [{ ...p2, renderAttempted: false }], displayed: [] };
          noteAttempts(ctx, out.propositions);
          displayed.push(...out.displayed);
        }
      } else {
        const out = await renderer.render(latest);
        noteAttempts(ctx, out.propositions);
        displayed.push(...out.displayed);
      }
    }
    const attempted = ctx && ctx.attempts || /* @__PURE__ */ new Map();
    const viewAttempt = (p2) => isViewProposition(p2) && attempted.has(p2.scope.toLowerCase());
    const marked = sink.map((p2) => viewAttempt(p2) ? { ...p2, renderAttempted: attempted.get(p2.scope.toLowerCase()) } : p2);
    if (ctx) ctx.collected = [...ctx.collected || [], ...marked.map((p2, i2) => viewAttempt(sink[i2]) ? p2 : { ...p2, renderAttempted: rendered.has(p2.id) })];
    personalization.decided(marked, displayed, ctx && ctx.render ? ctx.viewName : void 0, ctx);
  };
  const deliver = async (decisions) => {
    const held = {};
    try {
      return await deliverBody(decisions, held);
    } finally {
      if (held.threw) Promise.reject(held.error);
    }
  };
  caps.decisions = {
    deliver: (decisions) => {
      const run = deliver(decisions);
      personalization.track(run);
      return run;
    }
  };
}
function pageStorage() {
  const out = {};
  for (const area of ["localStorage", "sessionStorage"]) {
    try {
      out[area] = globalThis[area];
    } catch (e2) {
      out[area] = void 0;
    }
  }
  return out;
}
function probeApexDomain(granted) {
  if (Array.isArray(granted) && !granted.includes("com.adobe.alloy.getTld")) return "";
  if (typeof document === "undefined" || typeof location === "undefined" || !location.hostname) return "";
  const parts = location.hostname.split(".");
  const name = "com.adobe.alloy.getTld";
  for (let i2 = parts.length - 1; i2 >= 0; i2--) {
    const candidate = parts.slice(i2).join(".");
    try {
      document.cookie = `${name}=1; domain=${candidate}`;
      if (document.cookie.includes(`${name}=1`)) {
        document.cookie = `${name}=; domain=${candidate}; expires=Thu, 01 Jan 1970 00:00:00 GMT`;
        return candidate;
      }
    } catch {
    }
  }
  return "";
}
var SUBSCRIBE_OPTION_KEYS = { surfaces: true, schemas: true, callback: true };
var stockOptionValue = (v2) => JSON.stringify(v2);
var isUniqueList = (values) => {
  const stored = /* @__PURE__ */ Object.create(null);
  for (let i2 = 0; i2 < values.length; i2 += 1) {
    const item = values[i2];
    if (item in stored) return false;
    stored[item] = true;
  }
  return true;
};
var subscribeFilter = (key, value) => {
  if (value == null) return { errors: [], copy: value };
  if (!Array.isArray(value)) return { errors: [`'${key}': Expected an array, but got ${stockOptionValue(value)}.`], copy: null };
  const bad = [];
  const copy = value.map((item, i2) => {
    try {
      if (item != null && typeof item !== "string") bad.push(`'${key}[${i2}]': Expected a string, but got ${stockOptionValue(item)}.`);
      return item;
    } catch (e2) {
      bad.push(e2.message);
      return void 0;
    }
  });
  if (bad.length) return { errors: bad, copy: null };
  if (copy != null && !isUniqueList(copy)) return { errors: [`'${key}': Expected array values to be unique, but got ${stockOptionValue(copy)}.`], copy: null };
  return { errors: [], copy };
};
var toAlloyError = (v2) => {
  const e2 = v2 instanceof Error ? v2 : new Error(v2);
  try {
    e2.message = `[alloy] ${e2.message}`;
  } catch (_) {
  }
  return e2;
};
function validateSubscribeRulesetOptions(options) {
  if (options === null) (({ surfaces, schemas, callback }) => [surfaces, schemas, callback])(options);
  try {
    if (typeof options !== "object" || Array.isArray(options)) throw new Error(`'undefined': Expected an object, but got ${stockOptionValue(options)}.`);
    const errors = [];
    const validated = {};
    const read = (key, check) => {
      const value = options[key];
      try {
        const out = check(value);
        if (out !== void 0) validated[key] = out;
      } catch (e2) {
        errors.push(e2.message);
      }
    };
    for (const key of ["surfaces", "schemas"]) {
      read(key, (value) => {
        const { errors: found, copy } = subscribeFilter(key, value);
        if (found.length) throw new Error(found.join("\n"));
        return copy;
      });
    }
    read("callback", (value) => {
      if (value == null) throw new Error("'callback' is a required option");
      if (typeof value !== "function") throw new Error(`'callback': Expected a function, but got ${stockOptionValue(value)}.`);
      return value;
    });
    const keys = Object.keys(options);
    const reread = {};
    for (const k2 of keys) if (!Object.prototype.hasOwnProperty.call(validated, k2)) reread[k2] = options[k2];
    if (errors.length) throw new Error(errors.join("\n"));
    const unknown = keys.filter((k2) => !SUBSCRIBE_OPTION_KEYS[k2]).map((k2) => `'${k2}': Unknown field.`);
    if (unknown.length) throw new Error(unknown.join("\n"));
    const pick2 = (k2) => {
      const v2 = k2 in validated ? validated[k2] : reread[k2];
      return v2 instanceof Array ? v2 : null;
    };
    return { surfaces: pick2("surfaces"), schemas: pick2("schemas"), callback: validated.callback };
  } catch (e2) {
    throw new Error(`Invalid subscribeRulesetItems command options:
	 - ${e2} For command documentation see: https://adobe.ly/3sHgQHb`, { cause: e2 });
  }
}
async function bootAlloy(pageOpts = {}) {
  if (pageOpts.shouldProcessEvent !== void 0) throw shouldProcessEventError();
  assertNoPageFunctions(pageOpts);
  if (pageOpts.debugEnabled !== void 0) throw debugEnabledError();
  const { options: opts, environment: chamberEnvironment } = resolvePageOptions(pageOpts);
  const { bundleUrl, datastreamId, orgId, datastream, edgeConfigId, consent, consentHold, minimalXdm, payloadDenylist, payloadDenylistOverride, cookieGrantNarrowing, storageGrantNarrowing, workerUrl, reservedPlacements, compositeEmit, edgeDomain, thirdPartyCookiesEnabled, targetMigrationEnabled, personalizationStorageEnabled, clickCollectionEnabled, allowEdgeConfigOverrides, defaultConsent, edgeConfigOverrides } = opts;
  const edgeBasePath = opts.edgeBasePath ?? void 0;
  const context = Array.isArray(opts.context) ? opts.context : ALLOY_DEFAULT_CONTEXT;
  if (typeof bundleUrl !== "string" || bundleUrl.length === 0) {
    throw new Error("airlock bootAlloy: `bundleUrl` is required (the adopter-supplied stock @adobe/alloy bundle URL \u2014 ADR-0016)");
  }
  const resolvedDatastreamId = datastreamId ?? datastream ?? edgeConfigId;
  if (thirdPartyCookiesEnabled !== void 0 && typeof thirdPartyCookiesEnabled !== "boolean") {
    throw new Error("airlock bootAlloy: `thirdPartyCookiesEnabled` must be a boolean");
  }
  const cookieNames = alloyCookieNames(targetMigrationEnabled);
  if (defaultConsent === "in") {
    throw new Error('airlock bootAlloy: defaultConsent "in" is refused: a grant is given only by the consent manager, so boot with "out" or "pending" and grant through setConsent');
  }
  if (defaultConsent === "out" && consentHold === false && !consent) {
    throw new Error('airlock bootAlloy: defaultConsent "out" cannot be lifted with `consentHold: false` and no `consent`: no grant could reach the chamber, so wire the consent manager (pass `consent` or drop `consentHold: false`)');
  }
  if (defaultConsent !== void 0 && defaultConsent !== "out" && defaultConsent !== "pending") {
    throw new Error(`[alloy] Resolve these configuration problems:
	 - 'defaultConsent': Expected one of these values: ["in","out","pending"], but got ${JSON.stringify(defaultConsent)}.
For configuration documentation see: https://adobe.ly/3sHh553`);
  }
  if (clickCollectionEnabled !== void 0 && typeof clickCollectionEnabled !== "boolean") {
    throw new Error("airlock bootAlloy: `clickCollectionEnabled` must be a boolean");
  }
  if (allowEdgeConfigOverrides !== void 0 && allowEdgeConfigOverrides !== true && !(Array.isArray(allowEdgeConfigOverrides) && allowEdgeConfigOverrides.every((k2) => typeof k2 === "string"))) {
    throw new Error("airlock bootAlloy: `allowEdgeConfigOverrides` must be `true` or an array of override key strings");
  }
  if (edgeBasePath !== void 0) {
    if (typeof edgeBasePath !== "string") throw new Error(`[alloy] Resolve these configuration problems:
	 - Error: 'edgeBasePath': Expected a string, but got ${JSON.stringify(edgeBasePath)}.
For configuration documentation see: https://adobe.ly/3sHh553`);
    if (edgeBasePath === "") throw new Error(`[alloy] Resolve these configuration problems:
	 - Error: 'edgeBasePath': Expected a non-empty string, but got "".
For configuration documentation see: https://adobe.ly/3sHh553`);
    if (!/^[A-Za-z0-9_-][A-Za-z0-9._-]*$/.test(edgeBasePath)) throw new Error(`airlock bootAlloy: edgeBasePath must be one path segment of letters, digits, "-", "_" or ".", got ${JSON.stringify(edgeBasePath)}`);
  }
  const basePath = edgeBasePath === void 0 ? "ee" : edgeBasePath;
  const edgeDomainHost = edgeDomain == null ? null : (allowlistForEdgeDomain(edgeDomain), String(edgeDomain).trim().toLowerCase());
  if (typeof resolvedDatastreamId !== "string" || resolvedDatastreamId.length === 0) {
    throw new Error("airlock bootAlloy: a datastream id is required: set chamberConfig.datastreamId or datastreamId on the page");
  }
  const worker = workerUrl ? new Worker(workerUrl) : new Worker(new URL("./alloy-chamber.worker.js", import.meta.url));
  relayDebugLog(worker);
  const chamber = {
    postMessage: (msg) => worker.postMessage(msg),
    onMessage: (cb) => worker.addEventListener("message", (e2) => cb(e2.data))
  };
  const consentHoldOff = consentHold === false;
  const consentRef = consent ? { ...consent } : consentHoldOff ? null : {};
  let consentInputWired = Boolean(consent);
  let chamberLinkFilter = null;
  let uninstallClicks = Object.assign(() => {
  }, { recall: (e2) => ({ event: e2 }), restore: () => false, clear() {
  } });
  let noInputWarned = false;
  const warnDiagnostic = typeof opts.onDiagnostic === "function" ? opts.onDiagnostic : decisionDiagnostic;
  if (consentHoldOff && !consent) {
    warnDiagnostic({
      level: "warn",
      kind: "consent",
      disposition: "hold-off",
      reason: "consentHold: false \u2014 the consent hold is off for this connector; it sends without waiting for consent"
    });
  }
  const applyVector = (v2) => {
    if (!consentRef || !v2) return;
    consentInputWired = true;
    Object.assign(consentRef, v2);
    if (resolveConsent(consentRef, "analytics_storage") !== "granted") uninstallClicks.clear();
    if (consentRef.analytics_storage === "denied") {
      consentEpoch += 1;
      for (const x2 of edgeRegs) x2.stale = true;
    }
    addOptOutGeneration();
    host.setConsent(consentRef);
  };
  let edgeRegs = [];
  let consentEpoch = 0;
  let sentHashes = /* @__PURE__ */ new Map();
  const savedHashes = /* @__PURE__ */ new Map();
  const entryHashes = (array) => new Map(array.filter((c2) => c2 && typeof c2 === "object").map((c2) => [`${c2.standard}.${c2.version}`, canon(c2)]));
  const syncEdgeRegs = () => host.expectEdgeConsent(edgeRegs.map((x2) => x2.array));
  const rollbackEdgeHashes = () => {
    sentHashes = new Map(savedHashes);
  };
  const edgeRequestFailed = (req, why) => {
    if (!req.edgeConsent) return;
    rollbackEdgeHashes();
    warnDiagnostic({ level: "warn", kind: "consent", disposition: "consent-request-failed", reason: `the TCF / Adobe 1.0 consent request failed (${why}) \u2014 consent stays pending and events stay held until stock retries or the page makes a changed call` });
  };
  const readEdgeVerdict = (parsed) => {
    for (const h2 of Array.isArray(parsed && parsed.handle) ? parsed.handle : []) {
      if (!h2 || h2.type !== "state:store" || !Array.isArray(h2.payload)) continue;
      for (const e2 of h2.payload) {
        const m2 = e2 && typeof e2.key === "string" && /^kndctr_.+_consent$/.test(e2.key) && typeof e2.value === "string" ? /(?:^|;)general=(in|out)(?:;|$)/.exec(e2.value) : null;
        if (m2) return m2[1];
      }
    }
    return null;
  };
  const applyEdgeVerdict = (reg, verdict) => {
    if (!consentRef) return;
    if (verdict === "in") {
      if (reg.stale || reg.epoch !== consentEpoch) {
        warnDiagnostic({ level: "warn", kind: "consent", disposition: "consent-verdict-ignored", reason: "the Edge answered in after the page refused consent \u2014 the refusal stands" });
        return;
      }
      consentRef.analytics_storage = "granted";
      if (reg.vector && reg.vector.personalization) consentRef.personalization = reg.vector.personalization;
    } else {
      consentRef.analytics_storage = "denied";
      consentRef.personalization = "denied";
      uninstallClicks.clear();
      addOptOutGeneration();
    }
    host.reconsider();
  };
  const relayConsentOnly = (rawBody) => {
    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return rawBody;
    }
    if (!parsed || !Array.isArray(parsed.handle)) return rawBody;
    const handle2 = parsed.handle.filter((h2) => !(h2 && h2.type === "identity:result")).map((h2) => h2 && h2.type === "state:store" && Array.isArray(h2.payload) ? { ...h2, payload: h2.payload.filter((e2) => e2 && typeof e2.key === "string" && /^kndctr_.+_consent$/.test(e2.key)) } : h2);
    return JSON.stringify({ ...parsed, handle: handle2 });
  };
  const finishEdgeResponse = (req, rawBody) => {
    let sentConsent;
    try {
      sentConsent = JSON.parse(req.body).consent;
    } catch {
      sentConsent = void 0;
    }
    const at = edgeRegs.findIndex((x2) => x2.key === canon(sentConsent));
    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      parsed = null;
    }
    if (at >= 0) {
      const reg = edgeRegs[at];
      for (const [k2, h2] of entryHashes(reg.array)) savedHashes.set(k2, h2);
      const latest = at === edgeRegs.length - 1;
      edgeRegs = edgeRegs.slice(at + 1);
      syncEdgeRegs();
      if (latest) {
        const verdict = readEdgeVerdict(parsed);
        if (verdict) applyEdgeVerdict(reg, verdict);
        else warnDiagnostic({ level: "warn", kind: "consent", disposition: "consent-verdict-missing", reason: "the Edge answered without a consent cookie entry \u2014 consent stays pending, events stay held" });
      }
    }
    return relayConsentOnly(rawBody);
  };
  const caps = {
    egress: {
      // The ADR-0010 capability's orchestrator-side implementation: the REAL
      // main-thread fetch (ADR-0004). The host runs the endpoint/consent/config
      // gates BEFORE calling this, so a held interact never reaches the network.
      // 064-34: the host's own timeout answered the chamber while this request was still pending, so Alloy saw a failure
      // and may resend: restore the generation now (once; a late failure of the same request then restores nothing).
      onTimeout(req) {
        restoreOnTimeout.get(req)?.();
      },
      async dispatch(req) {
        const matchedGeneration = retireOptOutGenerations(req.body);
        let restored = false;
        const restoreOnce = () => {
          if (restored) return;
          restored = true;
          restoreAfterFailure(matchedGeneration);
        };
        if (matchedGeneration) restoreOnTimeout.set(req, restoreOnce);
        const watch = redirectWatches.size ? [...redirectWatches].find((w2) => w2.matches(req.body)) : void 0;
        if (watch) redirectWatches.delete(watch);
        let res;
        try {
          const sent = fetch(req.url, { method: req.method || "POST", headers: req.headers || {}, body: req.body, ...req.init || {} });
          if (watch && req.init && req.init.keepalive === true) watch.issued();
          res = await sent;
          if (watch) watch.issued();
        } catch (e2) {
          if (watch) watch.failed(e2);
          restoreOnce();
          edgeRequestFailed(req, "the request threw");
          throw e2;
        }
        try {
          if (res.ok === false) {
            restoreOnce();
            edgeRequestFailed(req, `HTTP ${res.status}`);
          }
          if (watch && res.ok === false) watch.failed(new Error(`HTTP ${res.status}`));
          const body = typeof res.text === "function" ? await res.text() : "";
          const headers = {};
          if (res.headers && typeof res.headers.forEach === "function") res.headers.forEach((v2, k2) => {
            headers[k2] = v2;
          });
          if (!headers["content-type"]) headers["content-type"] = "application/json";
          if (res.ok !== false) cacheViewPropositions(req.body, body);
          if (req.edgeConsent) return { status: res.status, statusText: res.statusText, headers, body: res.ok !== false ? finishEdgeResponse(req, body) : relayConsentOnly(body) };
          return { status: res.status, statusText: res.statusText, headers, body };
        } catch (e2) {
          restoreOnce();
          edgeRequestFailed(req, "the request threw");
          throw e2;
        }
      }
    },
    cookies: {
      // The chamber's async cookie write-back (the server-assigned ECID). `reconciled` is the plain-http-safe form
      // (Domain/Secure/SameSite dropped); `withAttrs` adds only the allowlisted server-given SameSite/Secure
      // (bug 010, owner decision A). The form is chosen up front by isSecureContext: a non-secure origin always
      // gets the safe form, so an updated value or an opt-out is never skipped by a rejected attribute write.
      reconcile: (reconciled, withAttrs) => writeBackCookie(reconciled, withAttrs)
    },
    storage: {
      // 067-12: the chamber's storage write-back, already filtered by the host seam against the
      // grant. A null value is a removal. The page Storage self-guards (quota, SecurityError).
      reconcile: (area, key, value) => {
        try {
          const store = pageStorage()[area];
          if (!store) return;
          if (value === null) store.removeItem(key);
          else store.setItem(key, value);
        } catch (e2) {
        }
      }
    }
  };
  const diagnose = typeof opts.onDiagnostic === "function" ? opts.onDiagnostic : decisionDiagnostic;
  const reserved = reservedPlacements && typeof reservedPlacements === "object" ? reservedPlacements : {};
  const personalizationConfigured = Array.isArray(opts.placements) && opts.placements.length > 0 || Object.keys(reserved).length > 0 || typeof opts.onDecisions === "function";
  const redirectWatches = /* @__PURE__ */ new Set();
  let redirectDisplay = () => Promise.resolve({ sent: false, reason: "not wired" });
  const renderer = createPropositionRenderer({ diagnose, redirectDisplay: (displayed) => redirectDisplay(displayed), navigationGate: () => navigationGate(), redirectTimeoutMs: opts.redirectDisplayTimeoutMs, autoCollectPropositionInteractions: opts.autoCollectPropositionInteractions });
  const viewCache = createViewCache();
  let currentEvent = null;
  let heldDisplays = [];
  const displayKey = (p2) => `${p2 && p2.id}|${p2 && p2.scope}`;
  const holdDisplayed = (displayed) => {
    const keys = new Set(displayed.map(displayKey));
    heldDisplays = [...heldDisplays.filter((p2) => !keys.has(displayKey(p2))), ...displayed];
  };
  let destSlot = null;
  const viewPropositionsOf = (handles) => {
    const found = [];
    for (const h2 of Array.isArray(handles) ? handles : []) {
      if (h2 && h2.type === "personalization:decisions" && Array.isArray(h2.payload)) found.push(...h2.payload.filter(isViewProposition));
    }
    return found;
  };
  const cacheViewPropositions = (requestBody, responseBody) => {
    try {
      const asked = JSON.parse(requestBody);
      if (!(asked && asked.events && asked.events.some((ev) => ev && ev.query && ev.query.personalization))) return;
      viewCache.store(viewPropositionsOf(JSON.parse(responseBody).handle));
    } catch (e2) {
    }
  };
  const cacheAppliedResponse = (responseBody) => {
    viewCache.store(viewPropositionsOf(responseBody && responseBody.handle), { fetched: false });
  };
  const withPageFunctionConfigs = (result) => withConfigFunctionText(result, { onBeforeLinkClickSend: opts.onBeforeLinkClickSend });
  const commands = createHostCommandEntry({ worker, renderer, onApplyResponse: cacheAppliedResponse, diagnose });
  const applyInFlight = /* @__PURE__ */ new Set();
  let appliesIssued = 0;
  const rulesetSubscribers = /* @__PURE__ */ new Set();
  let rulesetLatest = null;
  let rulesetDisposed = false;
  const COLLECT_TYPES = ["display", "interact", "trigger", "dismiss", "suppressDisplay"];
  const collectSeen = /* @__PURE__ */ new Set();
  const collectEvent = (type, propositions = []) => {
    if (!COLLECT_TYPES.includes(type) || !Array.isArray(propositions)) return Promise.resolve();
    const inCall = /* @__PURE__ */ new Set();
    const meta = [];
    propositions.forEach(({ id, scope, scopeDetails }) => {
      const key = [type, id].join("-");
      const dupCall = inCall.has(key);
      const dupSession = collectSeen.has(key);
      inCall.add(key);
      collectSeen.add(key);
      if (dupCall || dupSession && type !== "interact" && type !== "dismiss") return;
      meta.push({ id, scope, scopeDetails });
    });
    if (!meta.length) return Promise.resolve();
    if (disposed) return Promise.resolve({});
    return sendOne({
      xdm: {
        eventType: `decisioning.proposition${type[0].toUpperCase()}${type.slice(1)}`,
        _experience: { decisioning: { propositions: meta, propositionEventType: { [type]: 1 } } }
      },
      documentUnloading: true
    }, { page: true });
  };
  const callRulesetSubscriber = (sub, propositions) => {
    const matched = [];
    for (const proposition of propositions) {
      const items = (proposition.items || []).filter((i2) => !sub.schemas || sub.schemas.includes(i2.schema));
      if (!items.length || sub.surfaces && !sub.surfaces.includes(proposition.scope)) continue;
      matched.push({ ...proposition, items });
    }
    try {
      sub.callback({ propositions: matched }, collectEvent);
    } catch (e2) {
      let reason;
      try {
        reason = String(e2 && e2.message || e2);
      } catch (_) {
        reason = "a subscriber threw a value that cannot be stringified";
      }
      diagnose({ level: "warn", kind: "decisions", disposition: "sink-threw", reason });
      return { threw: true, error: e2 };
    }
    return { threw: false };
  };
  const deliveries = createDeliveryTracker();
  const pendingIssue = /* @__PURE__ */ new Set();
  const NAVIGATION_GATE_MS = 250;
  const navigationGate = () => new Promise((resolve) => {
    setTimeout(() => {
      if (!pendingIssue.size) {
        resolve();
        return;
      }
      const done = () => {
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(done, NAVIGATION_GATE_MS);
      Promise.all([...pendingIssue].map((e2) => e2.issued)).then(done);
    }, 0);
  });
  let notifyDisplayed = () => {
  };
  const personalization = {
    track: (run) => {
      deliveries.track(run);
    },
    decided: (propositions, displayed, viewName, ctx) => {
      if (typeof opts.onDecisions === "function" && propositions.length) {
        try {
          opts.onDecisions(propositions);
        } catch (e2) {
          let reason;
          try {
            reason = String(e2 && e2.message || e2);
          } catch (_) {
            reason = "a subscriber threw a value that cannot be stringified";
          }
          diagnose({ level: "warn", kind: "decisions", disposition: "sink-threw", reason });
        }
      }
      if (displayed.length) {
        if (ctx && ctx.holdDisplay) holdDisplayed(displayed);
        else notifyDisplayed(displayed, viewName);
      }
    },
    rulesetItems: (propositions) => {
      if (rulesetDisposed) return { threw: false };
      rulesetLatest = [...propositions];
      for (const sub of [...rulesetSubscribers]) {
        if (rulesetDisposed) return { threw: false };
        const result = callRulesetSubscriber(sub, propositions);
        if (result.threw) return result;
      }
      return { threw: false };
    }
  };
  wireAlloyDecisions({ caps, reserved: personalizationConfigured ? reserved : {}, diagnose, compositeEmit, renderer, personalization, renderDecisions: personalizationConfigured ? opts.renderDecisions : false, unconfigured: !personalizationConfigured, viewCache, getContext: () => currentEvent });
  {
    const decisionsSink = caps.decisions;
    const isDestination = (e2) => !!e2 && typeof e2 === "object" && e2.channel === "destinations";
    caps.decisions = {
      deliver: (entries) => {
        if (!Array.isArray(entries)) return personalizationConfigured ? decisionsSink.deliver(entries) : void 0;
        const rest = [];
        for (const e2 of entries) {
          if (!isDestination(e2)) rest.push(e2);
          else if (destSlot) destSlot.items.push(e2.content);
        }
        if (!rest.length) return Promise.resolve();
        return decisionsSink.deliver(rest);
      }
    };
  }
  let removePrehiding = null;
  let prehidingTimer = null;
  const beginPrehiding = () => {
    if (removePrehiding || typeof document === "undefined") return;
    removePrehiding = applyPrehidingStyle(document, opts.prehidingStyle);
    if (typeof opts.prehidingStyle === "string" && opts.prehidingStyle) {
      prehidingTimer = setTimeout(endPrehiding, Number.isFinite(opts.prehidingTimeoutMs) ? opts.prehidingTimeoutMs : 3e3);
    }
  };
  const endPrehiding = () => {
    if (prehidingTimer) {
      clearTimeout(prehidingTimer);
      prehidingTimer = null;
    }
    if (removePrehiding) {
      removePrehiding();
      removePrehiding = null;
    }
  };
  const stockStorage = alloyStorageGrant(orgId, { personalizationStorageEnabled });
  const clickKey = opts.clickCollection && opts.clickCollection.sessionStorageEnabled === true && opts.clickCollection.eventGroupingEnabled === true ? alloyClickDataKey(orgId) : null;
  let chamberNarrowing = storageGrantNarrowing;
  let clickGranted = !!clickKey;
  if (clickKey && storageGrantNarrowing && typeof storageGrantNarrowing === "object" && Array.isArray(storageGrantNarrowing.sessionStorage)) {
    clickGranted = storageGrantNarrowing.sessionStorage.includes(clickKey);
    chamberNarrowing = { ...storageGrantNarrowing, sessionStorage: storageGrantNarrowing.sessionStorage.filter((k2) => k2 !== clickKey) };
  }
  const host = createWrappedSdkHost({
    chamber,
    caps,
    // spec 028: thread the inspector's diagnostic sink onto THIS seam — critically,
    // config-integrity emits from createWrappedSdkHost ALONE (collector.js's three-seam
    // note), so an alloy boot that only wired createAirlock would leave the inspector
    // blind to re-tenant holds. Pass `opts.onDiagnostic` DIRECTLY, not the `diagnose`
    // wrapper above (which defaults to decisionDiagnostic): absent -> the host keeps its
    // own console fallback, so back-compat is byte-exact.
    onDiagnostic: opts.onDiagnostic,
    // ADR-0011 / spec 015 — the TRUSTED config-integrity TENANT pin. A cross-origin/untrusted
    // adopter bundle (ADR-0016) can re-`configure` alloy or craft its own interact fetch to an
    // ATTACKER's Adobe org; the seam pins the tenant to the host-owned datastream (`configId` on
    // adobedc.demdex.net — the live Edge routes by it, 013-03) and HOLDS (fail-closed) any
    // re-tenant. The pin is chamber-immutable (built here, on main), not chamber-supplied.
    configIntegrity: {
      pinnedHost: hostOf(ALLOY_INTERACT_ENDPOINT),
      // 064-18: the same tenant pin on the Adobe edge domain and, when set, the first-party edge domain.
      extraHosts: ["edge.adobedc.net", ...edgeDomainHost ? [edgeDomainHost] : []],
      tenantKey: "configId",
      pinnedTenant: resolvedDatastreamId,
      disposition: "hold"
    },
    // ADR-0006 / spec 016 — the host-owned endpoint CEILING. Since 064-18 it is the stock Edge and
    // demdex endpoints (incl. the location-hint path) plus the first-party edge domain, when set; any
    // other destination is HELD and surfaced. ID-sync image loads (cm/dd and dpm /ibs: both admitted, the latter via the ADR-0068 {id} entry) go through the seam.
    endpointCeiling: [...stockEndpointsForBasePath(basePath), ...edgeDomainHost ? allowlistForEdgeDomain(edgeDomainHost, basePath) : []],
    knownHandleTypes: ALLOY_KNOWN_HANDLE_TYPES,
    consent: consentRef,
    // 020-02: the TRUSTED strict seam gate; 067-03: on unless the hold is explicitly off.
    egressPurposes: consentRef ? ALLOY_EGRESS_PURPOSES : [],
    consentHold,
    flushOnGrant: true,
    consentOptOut: ALLOY_CONSENT_OPT_OUT,
    consentEdge: ALLOY_CONSENT_EDGE,
    payloadDenylist,
    payloadDenylistOverride,
    // spec 035-01 AC2/AC3 — the WRITE-side name-scope + validation gate, wired to
    // the SAME ALLOY_COOKIE_NAMES the READ-side seed filter uses (above) — one
    // source of truth, both enforcement seams.
    grantedCookieNames: cookieNames,
    // 067-05: the default grant IS the stock set above; a site may narrow it (never widen),
    // and a denied storage purpose blocks the write-back of the cookies it governs.
    cookieGrantNarrowing,
    cookiePurposes: alloyCookiePurposes(targetMigrationEnabled),
    // 067-12: the storage twin: stock set by area (064-27), opt-in narrowing,
    // and the storage-purpose write denial.
    grantedStorage: stockStorage.names,
    storageGrantNarrowing: chamberNarrowing,
    storagePurposes: stockStorage.purposes
  });
  const decisionScopes = deriveDecisionScopes(opts.placements, reserved);
  const config = structuredClone({ datastreamId: resolvedDatastreamId, orgId, context, ...edgeDomainHost ? { edgeDomain: edgeDomainHost } : {}, ...edgeBasePath !== void 0 ? { edgeBasePath } : {}, ...defaultConsent !== void 0 ? { defaultConsent } : {}, ...typeof thirdPartyCookiesEnabled === "boolean" ? { thirdPartyCookiesEnabled } : {}, ...targetMigrationEnabled === true ? { targetMigrationEnabled } : {}, ...personalizationStorageEnabled === true ? { personalizationStorageEnabled } : {}, ...typeof clickCollectionEnabled === "boolean" ? { clickCollectionEnabled } : {}, ...typeof opts.downloadLinkQualifier === "string" ? { downloadLinkQualifier: opts.downloadLinkQualifier } : {}, ...pageClickData(opts.clickCollection), ...minimalXdm ? { minimalXdm: true } : {}, ...decisionScopes.length ? { decisionScopes } : {} });
  const pageRaw = {
    ...edgeDomain == null ? {} : { edgeDomain: String(edgeDomain) },
    ...edgeBasePath !== void 0 ? { edgeBasePath } : {},
    ...edgeConfigOverrides !== void 0 ? { edgeConfigOverrides } : {}
  };
  const rawSeedCookie = typeof document !== "undefined" && document.cookie || "";
  const seedCookie = scopeSeedCookies(rawSeedCookie, resolveCookieGrant(cookieNames, cookieGrantNarrowing).names);
  const stockGroups = context;
  const stockOverride = resolveDenylist(payloadDenylistOverride);
  const stockBuiltin = stockOverride.overridden ? stockOverride.list : DEFAULT_DENYLIST;
  let stockFingerprint = null;
  const sendStockContext = () => {
    const withHost = stockGroups.includes("web") ? stockGroups : [...stockGroups, "web"];
    const collected = collectStockContext({ groups: withHost, denylist: payloadDenylist, builtin: stockBuiltin });
    if (!stockGroups.includes("web") && collected.web) {
      const keep = ["origin", "protocol", "host", "hostname", ...stockGroups.includes("oneTimeAnalyticsReferrer") ? ["referrer"] : []];
      collected.web = Object.fromEntries(keep.filter((k2) => k2 in collected.web).map((k2) => [k2, collected.web[k2]]));
    }
    if (!Object.values(collected).some((r2) => r2 && Object.keys(r2).length)) return;
    const fp = stockContextFingerprint(collected);
    if (fp === stockFingerprint) return;
    stockFingerprint = fp;
    worker.postMessage({ type: STOCK_CONTEXT_MESSAGE, context: collected });
  };
  sendStockContext();
  const storageGrant = resolveStorageGrant(stockStorage.names, chamberNarrowing);
  const storageSeed = storageGrant.active ? scopeSeedStorage(pageStorage(), storageGrant.areas) : null;
  const storedConsentHashes = /* @__PURE__ */ new Map();
  if (storageSeed && /(?:^|;\s*)kndctr_[^=;]+_identity=/.test(seedCookie || "") && /(?:^|;\s*)kndctr_[^=;]+_consent=(?:[^;]*?&)?general=(?:in|out)(?:&|;|$)/.test(seedCookie || "")) {
    for (const [name, value] of Object.entries(storageSeed.localStorage)) {
      const m2 = /\.consentHashes\.(.+)$/.exec(name);
      if (m2) storedConsentHashes.set(m2[1], value);
    }
  }
  const stockConsentHash = (c2) => {
    const { standard: _s, version: _v, ...rest } = c2;
    let t2 = 2166136261;
    for (const b2 of new TextEncoder().encode(canon(rest))) {
      t2 ^= b2;
      t2 = Math.imul(t2, 16777619);
    }
    return (t2 >>> 0).toString(16).padStart(8, "0");
  };
  const isExplicitGrant = (c2) => {
    if (!c2 || typeof c2 !== "object" || !c2.value || typeof c2.value !== "object") return false;
    if (c2.standard === "Adobe" && c2.version === "1.0") return c2.value.general === "in";
    if (c2.standard === "Adobe" && c2.version === "2.0") {
      const vals = Object.values(c2.value);
      return vals.length > 0 && vals.every((v2) => v2 && v2.val === "y");
    }
    return false;
  };
  const adoptStoredHashes = (array) => {
    if (!Array.isArray(array) || !array.every(isExplicitGrant)) return;
    for (const c2 of array) {
      const k2 = `${c2.standard}.${c2.version}`;
      if (sentHashes.has(k2) || storedConsentHashes.get(k2) !== stockConsentHash(c2)) continue;
      sentHashes.set(k2, canon(c2));
      savedHashes.set(k2, canon(c2));
    }
  };
  let pageConsentObject = null;
  let optOutGenerations = [];
  let lastUpdateKey = null;
  const genMaps = /* @__PURE__ */ new WeakMap();
  let lastGeneration = null;
  let pendingIdentityMap = null;
  const registerOptOutConsent = () => {
    const values = [];
    const companions = [];
    for (const g2 of optOutGenerations) {
      const maps = genMaps.get(g2) || [];
      g2.forEach((v2, i2) => {
        values.push(v2);
        companions.push(i2 === 0 && g2.length === 2 && maps.length ? { identityMap: maps } : null);
      });
    }
    host.expectOptOutConsent(values, companions);
  };
  const canon = (v2) => JSON.stringify(v2, (_k, x2) => x2 && typeof x2 === "object" && !Array.isArray(x2) ? Object.fromEntries(Object.entries(x2).sort(([a2], [b2]) => a2 < b2 ? -1 : 1)) : x2);
  const addOptOutGeneration = () => {
    const values = consentRef ? [...pageConsentObject ? [pageConsentObject] : [], shapeAlloyConsent(consentRef).consent] : [];
    const key = canon(values);
    const map = pendingIdentityMap;
    pendingIdentityMap = null;
    if (key === lastUpdateKey) {
      if (map && lastGeneration) {
        const maps = genMaps.get(lastGeneration) || [];
        if (!maps.some((x2) => canon(x2) === canon(map))) maps.push(map);
        genMaps.set(lastGeneration, maps);
        if (optOutGenerations.includes(lastGeneration)) registerOptOutConsent();
      }
      return;
    }
    lastUpdateKey = key;
    lastGeneration = values;
    genMaps.set(values, map ? [map] : []);
    optOutGenerations.push(values);
    registerOptOutConsent();
  };
  const retireOptOutGenerations = (body) => {
    if (!optOutGenerations.length || typeof body !== "string") return null;
    let sent;
    let sentMap;
    try {
      const parsed = JSON.parse(body);
      sent = parsed.consent;
      sentMap = parsed.identityMap;
    } catch {
      return null;
    }
    if (sent === void 0) return null;
    const want = canon(sent);
    const matching = [];
    optOutGenerations.forEach((g2, i2) => {
      if (g2.some((v2) => canon(v2) === want)) matching.push(i2);
    });
    if (!matching.length) return null;
    let at = matching[0];
    if (sentMap && typeof sentMap === "object") {
      const entries = matching.flatMap((i2) => (genMaps.get(optOutGenerations[i2]) || []).map((m2) => ({ i: i2, m: m2 })));
      const chosen = pickContained(entries.map((e2) => e2.m), sentMap);
      if (chosen !== void 0) at = entries.filter((e2) => e2.m === chosen).pop().i;
    }
    const matched = optOutGenerations[at];
    optOutGenerations = optOutGenerations.slice(at + 1);
    registerOptOutConsent();
    return matched;
  };
  const restoreAfterFailure = (matched) => {
    if (!matched || optOutGenerations.includes(matched)) return;
    optOutGenerations.unshift(matched);
    registerOptOutConsent();
  };
  const restoreOnTimeout = /* @__PURE__ */ new WeakMap();
  const allowedEdgeConfigOverrides = (given, scope = "per-event") => {
    if (given === void 0 || given === null) return void 0;
    const isObj2 = typeof given === "object" && !Array.isArray(given);
    const keys = isObj2 ? Object.keys(given) : [];
    if (!keys.length) return void 0;
    const allowed = allowEdgeConfigOverrides === true ? keys : Array.isArray(allowEdgeConfigOverrides) ? keys.filter((k2) => allowEdgeConfigOverrides.includes(k2)) : [];
    const dropped = keys.filter((k2) => !allowed.includes(k2));
    if (dropped.length) diagnose({ level: "warn", kind: "unsupported-option", option: "edgeConfigOverrides", reason: allowEdgeConfigOverrides === void 0 ? `${scope} config overrides are host-owned: set the boot option allowEdgeConfigOverrides to carry them` : `${scope} config override keys not in the host's allowEdgeConfigOverrides were not carried: ${dropped.join(", ")}`, keys: dropped });
    if (!allowed.length) return void 0;
    const out = {};
    for (const k2 of allowed) {
      const v2 = given[k2];
      if (v2 === void 0) continue;
      let cloned;
      try {
        const text = JSON.stringify(v2);
        cloned = text === void 0 ? void 0 : JSON.parse(text);
      } catch (_) {
        cloned = void 0;
      }
      if (cloned === void 0) {
        diagnose({ level: "warn", kind: "unsupported-option", option: "edgeConfigOverrides", reason: `the ${scope} config override "${k2}" is not serialisable and was not carried`, keys: [k2] });
        continue;
      }
      Object.defineProperty(out, k2, { value: cloned, enumerable: true, writable: true, configurable: true });
    }
    return Object.keys(out).length ? out : void 0;
  };
  const carriedConfigOverrides = allowedEdgeConfigOverrides(edgeConfigOverrides, "configuration-level");
  if (carriedConfigOverrides) config.edgeConfigOverrides = carriedConfigOverrides;
  addOptOutGeneration();
  const apex = probeApexDomain(resolveCookieGrant(cookieNames, cookieGrantNarrowing).narrowed ? resolveCookieGrant(cookieNames, cookieGrantNarrowing).names : null);
  host.init({ cookie: seedCookie, config, ...Object.keys(pageRaw).length ? { pageRaw } : {}, ...chamberEnvironment !== void 0 ? { environment: chamberEnvironment } : {}, bundleUrl, consent: consentRef, ...apex ? { apex } : {}, ...storageSeed ? { storage: storageSeed } : {} });
  if (consentRef && !consent && typeof document !== "undefined" && storedAlloyConsentIn(document.cookie, orgId)) {
    consentRef.analytics_storage = "granted";
    consentRef.personalization = "granted";
    consentInputWired = true;
  }
  const waiting = [];
  let running = false;
  const eventContext = (event, cacheWarm, origin, coldQuery = false) => {
    if (isRenderlessNotification(event) && !coldQuery) return null;
    const prm = event && event.params || {};
    const xdm = prm.xdm || {};
    const name = xdm.web && xdm.web.webPageDetails && xdm.web.webPageDetails.viewName;
    const direct = origin === "direct";
    const click = origin === "click";
    return {
      viewName: typeof name === "string" && name ? name : void 0,
      // 071-28: a direct call renders (and fills reserved boxes) only on an explicit per-call `true`; automatic capture keeps the boot default.
      direct,
      click,
      render: direct ? prm.renderDecisions === true : typeof prm.renderDecisions === "boolean" ? prm.renderDecisions : opts.renderDecisions !== false,
      // A push that carries a personalization query fetches, and stock answers its named view from that fetch alone (064-29).
      warm: cacheWarm && !carriesQuery(prm),
      fetches: viewCache.fetchCount(),
      viewHandled: false,
      // 071-32: strict booleans on the call's own `personalization`; automatic capture never holds or attaches.
      holdDisplay: direct && !!prm.personalization && typeof prm.personalization === "object" && prm.personalization.sendDisplayEvent === false,
      attachHeld: direct && !!prm.personalization && typeof prm.personalization === "object" && prm.personalization.includeRenderedPropositions === true
    };
  };
  const carriesQuery = carriesPersonalizationQuery;
  const withViewDisplay = async (event, viewName) => {
    const out = await renderer.render(viewCache.get(viewName));
    noteAttempts(currentEvent, out.propositions);
    if (currentEvent) currentEvent.warmResult = out.propositions;
    if (out.redirected) return null;
    if (!out.displayed.length) return event;
    if (currentEvent && currentEvent.holdDisplay) {
      holdDisplayed(out.displayed);
      return event;
    }
    return foldDisplayed(event, out.displayed);
  };
  const foldDisplayed = (event, displayed) => {
    const xdm = event.params.xdm ? { ...event.params.xdm } : {};
    const have = xdm._experience && xdm._experience.decisioning || {};
    const present = new Set((have.propositions || []).map(displayKey));
    xdm._experience = { ...xdm._experience || {}, decisioning: { ...have, propositions: [...have.propositions || [], ...displayed.filter((p2) => !present.has(displayKey(p2)))], propositionEventType: { ...have.propositionEventType || {}, display: 1 } } };
    return { ...event, params: { ...event.params, xdm } };
  };
  const finishEvent = async (ctx) => {
    if (!ctx) return;
    if (ctx.render && ctx.viewName && !ctx.warm && !ctx.viewHandled && viewCache.fetchCount() > ctx.fetches) {
      const out = await renderer.render(viewCache.getLatest(ctx.viewName));
      ctx.collected = [...ctx.collected || [], ...out.propositions];
      if (out.displayed.length) {
        if (ctx.holdDisplay) holdDisplayed(out.displayed);
        else notifyDisplayed(out.displayed, ctx.viewName);
      }
    }
  };
  const sendResult = (ctx, slot) => {
    const destinations = [...slot ? slot.items : []];
    if (!ctx) return { propositions: [], decisions: [], destinations };
    const seen = /* @__PURE__ */ new Set();
    let list = [...ctx.warmResult || [], ...ctx.collected || []];
    if (ctx.warm && ctx.viewName && !ctx.render) list = [...list, ...viewCache.get(ctx.viewName).map((p2) => ({ ...p2, renderAttempted: false }))];
    const propositions = list.filter((p2) => {
      if (!p2.id) return false;
      const k2 = `${p2.id}|${p2.scope}`;
      if (seen.has(k2)) return false;
      seen.add(k2);
      return true;
    });
    const decisions = propositions.filter((p2) => p2.renderAttempted === false).map(({ renderAttempted: _r, ...rest }) => rest);
    return { propositions, decisions, destinations };
  };
  const consentOpen = () => resolveConsent(consentRef, "analytics_storage") === "granted";
  const withCacheHint = (event, cacheWarm, cacheCold = false, pageColdNotification = false) => {
    if (!event) return event;
    const { viewCacheWarm: _ignored, viewCacheCold: _ignoredCold, ...params } = event.params || {};
    if (isNotificationDescriptor(event)) return pageColdNotification ? { ...event, params: { ...params, viewCacheCold: true } } : { ...event, params };
    return { ...event, params: cacheWarm ? { ...params, viewCacheWarm: true } : cacheCold ? { ...params, viewCacheCold: true } : params };
  };
  let wake = null;
  const cacheWarmFor = (calledWarm) => !!(calledWarm && calledWarm()) && viewCache.isInitialized() || viewCache.fetchCount() > 0;
  const cacheColdFor = (warm, appliedAfterCall) => !warm && !cacheStartedByCall && !!(appliedAfterCall && appliedAfterCall());
  let cacheStartedByCall = false;
  let runningCall = null;
  const onChamberRequest = (e2) => {
    const m2 = e2 && e2.data;
    if (m2 && m2.type === "intercepted-fetch" && runningCall) runningCall.requested = true;
    if (!m2 || m2.type !== "intercepted-fetch" || !runningCall || typeof m2.body !== "string") return;
    try {
      const asked = JSON.parse(m2.body);
      if (asked && Array.isArray(asked.events) && asked.events.some((ev) => ev && ev.query && ev.query.personalization && typeof ev.query.personalization === "object" && ev.query.personalization.enabled !== false)) cacheStartedByCall = true;
    } catch (err) {
    }
  };
  const runEntry = async (entry) => {
    const { event, resolve, reject, gate, onSettled, calledWarm, appliedAfterCall, origin, clickToken, pageRec, pageCall, noApplyAtCall } = entry;
    const outerCall = runningCall;
    runningCall = entry.display ? null : entry;
    try {
      await runEntryBody({ event, resolve, reject, gate, onSettled, calledWarm, appliedAfterCall, origin, clickToken, pageRec, pageCall, noApplyAtCall });
    } finally {
      runningCall = outerCall;
      if (entry.markIssued) entry.markIssued();
    }
  };
  const edgeSends = () => host.getState().mainDispatch.requests.filter((r2) => !/\/privacy\/set-consent/.test(r2.url)).length;
  const runEntryBody = async ({ event, resolve, reject, gate, onSettled, calledWarm, appliedAfterCall, origin, clickToken, pageRec, pageCall, noApplyAtCall }) => {
    if (gate) await drainDisplaysUntil(gate);
    const outerSlot = destSlot;
    const slot = { items: [] };
    destSlot = slot;
    const warm = cacheWarmFor(calledWarm);
    const coldNotification = !!pageCall && !!noApplyAtCall && isRenderlessNotification(event) && !warm && !cacheStartedByCall;
    const coldQuery = coldNotification && !(event.params && event.params.personalization && event.params.personalization.defaultPersonalizationEnabled === false);
    const notification = isRenderlessNotification(event) && !coldQuery;
    if (personalizationConfigured) currentEvent = eventContext(event, warm, origin, coldQuery);
    else {
      const explicit = !!event && !!event.params && event.params.renderDecisions === true;
      const base = eventContext(event, warm, origin, coldQuery);
      currentEvent = base ? explicit ? base : { ...base, render: false } : null;
    }
    const ctx = currentEvent;
    const self = runningCall;
    const sendsBefore = edgeSends();
    let attached = [];
    let failure;
    let driven;
    try {
      if (!notification && ctx && ctx.render && !ctx.warm && !ctx.click && !(consentRef && consentRef.analytics_storage === "denied")) beginPrehiding();
      sendStockContext();
      if (ctx && ctx.attachHeld) {
        attached = heldDisplays;
        heldDisplays = [];
      }
      let toSend = withCacheHint(event, warm, cacheColdFor(warm, appliedAfterCall), coldNotification);
      if (ctx && ctx.warm && ctx.viewName && ctx.render) toSend = await withViewDisplay(toSend, ctx.viewName);
      if (toSend && attached.length) toSend = foldDisplayed(toSend, attached);
      driven = toSend ? await host.driveEvent(toSend) : void 0;
      const verdictRejected = !!(driven && driven.summary && driven.summary.validationRejected === true && Array.isArray(driven.summary.dropped) && driven.summary.dropped.length > 0);
      if (clickToken && verdictRejected) uninstallClicks.restore(clickToken);
      if (pageRec && driven) {
        if (verdictRejected) rejectPageName(pageRec);
        else acceptPageName(pageRec);
      }
      resolve(driven);
    } catch (e2) {
      failure = e2;
      reject(e2);
    } finally {
      if (pageRec) acceptPageName(pageRec);
      if (attached.length && !(self && self.requested) && (failure || !driven || driven.summary && Array.isArray(driven.summary.dropped) && driven.summary.dropped.length)) {
        const now = new Set(heldDisplays.map(displayKey));
        heldDisplays = [...attached.filter((p2) => !now.has(displayKey(p2))), ...heldDisplays];
      }
      try {
        if (!notification) {
          await settleDeliveries(ctx);
          await finishEvent(ctx);
          endPrehiding();
        }
      } catch (e2) {
        failure = failure || e2;
        warnDiagnostic({ level: "warn", kind: "settle-failed", reason: `finishing an event failed (${String(e2 && e2.message || e2)})` });
      } finally {
        currentEvent = null;
        destSlot = outerSlot;
        if (onSettled) onSettled(failure, driven, ctx, slot, edgeSends() > sendsBefore);
      }
    }
  };
  const settleDeliveries = (ctx) => drainDisplaysUntil(deliveries.settled(), ctx);
  const drainDisplaysUntil = async (promise, ctx) => {
    let done = false;
    const all = promise.then(() => {
      done = true;
    });
    while (!done) {
      if (waiting.length && waiting[0].display) {
        await runEntry(waiting.shift());
        currentEvent = ctx || null;
        continue;
      }
      await Promise.race([all, new Promise((r2) => {
        wake = r2;
      })]);
      wake = null;
    }
  };
  const pump = async () => {
    if (running) return;
    running = true;
    while (waiting.length) await runEntry(waiting.shift());
    running = false;
  };
  let pageNameHead = null;
  const rejectPageName = (rec) => {
    if (rec.next) rec.next.prev = rec.prev;
    if (rec.prev) rec.prev.next = rec.next;
    if (pageNameHead === rec) pageNameHead = rec.prev;
    rec.prev = null;
    rec.next = null;
  };
  const acceptPageName = (rec) => {
    if (rec.prev) rec.prev.next = null;
    rec.prev = null;
  };
  const warnNoConsentInput = () => {
    if (consentRef && !consentInputWired && !noInputWarned) {
      noInputWarned = true;
      warnDiagnostic({
        level: "warn",
        kind: "consent",
        disposition: "held",
        purpose: ALLOY_EGRESS_PURPOSES.join(","),
        reason: "no consent input wired \u2014 events are held until consent is granted; pass `consent` or call setConsent (consentHold: false turns the hold off)"
      });
    }
  };
  const pageNameOf = (prm) => {
    const nm = prm && (prm.xdm && prm.xdm.web && prm.xdm.web.webPageDetails && prm.xdm.web.webPageDetails.name || prm.page_title);
    return nm && !(prm.xdm && /^web\.webinteraction\./.test(prm.xdm.eventType || "")) ? nm : void 0;
  };
  const enqueue = (event, { front = false, onDrop, onSettled, origin, pageCall = false } = {}) => {
    let clickToken;
    let pageRec;
    const prm = event && event.params;
    const nm = pageNameOf(prm);
    if (nm) {
      pageRec = { name: nm, prev: pageNameHead, next: null };
      if (pageNameHead) pageNameHead.next = pageRec;
      pageNameHead = pageRec;
      const recalled = uninstallClicks.recall(event);
      event = recalled.event;
      clickToken = recalled.token;
    }
    warnNoConsentInput();
    const run = new Promise((resolve, reject) => {
      const applies = [...applyInFlight];
      const initializedAtCall = viewCache.isInitialized();
      const appliesAtCall = appliesIssued;
      const gated = !front && (!isNotificationDescriptor(event) || carriesQuery(event.params)) && applies.length;
      const entry = {
        event,
        resolve,
        reject,
        display: front,
        onDrop,
        onSettled,
        origin,
        clickToken,
        pageRec,
        pageCall,
        noApplyAtCall: applies.length === 0,
        calledWarm: () => initializedAtCall || applies.some((a2) => a2.ok),
        // Decided from the call order alone: an apply issued after this call has warmed the chamber's Alloy cache, but stock runs this push first, cold.
        appliedAfterCall: () => appliesIssued > appliesAtCall,
        gate: gated ? Promise.all(applies.map((a2) => a2.warmed)) : null
      };
      if (!front) {
        entry.issued = new Promise((r2) => {
          entry.markIssued = r2;
        });
        pendingIssue.add(entry);
        entry.issued.then(() => pendingIssue.delete(entry));
      }
      if (front) waiting.unshift(entry);
      else waiting.push(entry);
      if (wake) wake();
      if (consentRef && !consentOpen()) {
        while (waiting.length > MAX_HELD_BEACONS) {
          const at = waiting.findIndex((w2) => !w2.display);
          const dropped = waiting.splice(at < 0 ? waiting.length - 1 : at, 1)[0];
          dropped.resolve(void 0);
          if (dropped.markIssued) dropped.markIssued();
          if (dropped.pageRec) acceptPageName(dropped.pageRec);
          if (typeof dropped.onDrop === "function") dropped.onDrop();
          warnDiagnostic({
            level: "warn",
            kind: "consent",
            disposition: "dropped",
            purpose: ALLOY_EGRESS_PURPOSES.join(","),
            reason: `consent hold ring full (cap ${MAX_HELD_BEACONS}) \u2014 oldest held event dropped`
          });
        }
      }
    });
    run.catch(() => {
    });
    pump();
    return run;
  };
  const isRenderlessNotification = (d2) => isNotificationDescriptor(d2) && !carriesQuery(d2.params);
  const isNotificationDescriptor = (d2) => !!(d2 && d2.params && d2.params.xdm && typeof d2.params.xdm.eventType === "string" && /^decisioning\.proposition(Display|Interact|Dismiss|Trigger|SuppressDisplay)$/.test(d2.params.xdm.eventType));
  const toDescriptor = (evt) => {
    const { event, datasetId: _datasetId, edgeConfigOverrides: _overrides, ...params } = evt || {};
    return { type: event, params };
  };
  const sendRedirectDisplay = (displayed) => new Promise((resolve) => {
    const ids = displayed.map((d2) => JSON.stringify(d2.id));
    let issued = false;
    const watch = {
      matches: (body) => typeof body === "string" && body.includes("decisioning.propositionDisplay") && ids.every((id) => body.includes(id)),
      issued: () => {
        issued = true;
        resolve({ sent: true });
      },
      // A failure after the request left (the page is already navigating) is diagnosed, never retried.
      failed: (e2) => {
        if (!issued) resolve({ sent: false, reason: String(e2 && e2.message || e2) });
        else diagnose({ level: "warn", kind: "decisions", disposition: "redirect-display-failed", reason: `the redirect display notification failed after it was sent (${e2 && e2.message || e2})`, scope: displayed[0] && displayed[0].scope });
      }
    };
    redirectWatches.add(watch);
    setTimeout(() => redirectWatches.delete(watch), 6e4);
    const run = enqueue({ type: "page_view", params: { xdm: displayNotificationXdm(displayed), documentUnloading: true } }, {
      front: true,
      // A display the consent ring drops never leaves: settle the caller now rather than leaving it to the renderer's timer.
      onDrop: () => {
        redirectWatches.delete(watch);
        resolve({ sent: false, reason: "dropped by the consent hold ring" });
      }
    });
    run.catch((e2) => resolve({ sent: false, reason: String(e2 && e2.message || e2) }));
  });
  redirectDisplay = (displayed) => {
    const sent = sendRedirectDisplay(displayed);
    deliveries.track(new Promise((resolve) => {
      const timer = setTimeout(resolve, opts.redirectDisplayTimeoutMs ?? REDIRECT_DISPLAY_WAIT_MS);
      sent.then(() => {
        clearTimeout(timer);
        resolve();
      });
    }));
    return sent;
  };
  notifyDisplayed = (displayed, viewName) => {
    enqueue({ type: "page_view", params: { xdm: displayNotificationXdm(displayed, viewName) } });
  };
  chamberLinkFilter = worker && typeof worker.postMessage === "function" ? createChamberLinkFilter({ worker }) : null;
  if (chamberLinkFilter) chamberLinkFilter.engage();
  uninstallClicks = typeof document !== "undefined" ? installLinkClickCollection({
    document,
    enqueue: (evt) => {
      enqueue(toDescriptor(evt), { origin: "click" });
    },
    linkClicksEnabled: opts.clickCollectionEnabled !== false,
    config: { clickCollection: opts.clickCollection, downloadLinkQualifier: opts.downloadLinkQualifier, onBeforeLinkClickSend: opts.onBeforeLinkClickSend },
    onDiagnostic: typeof opts.onDiagnostic === "function" ? opts.onDiagnostic : decisionDiagnostic,
    collectInteraction: renderer.collectInteraction,
    getPageName: () => pageNameHead ? pageNameHead.name : void 0,
    consentOpen: () => !consentRef || consentOpen(),
    persist: clickGranted ? { key: clickKey, allowed: () => !consentRef || consentOpen() } : null,
    chamberFilter: chamberLinkFilter
  }) : Object.assign(() => {
  }, { recall: (e2) => ({ event: e2 }), restore: () => false, clear() {
  } });
  let disposed = false;
  const CONSENT_OUTCOME_TIMEOUT_MS = 1e4;
  let consentCallId = 0;
  const consentOutcomes = /* @__PURE__ */ new Map();
  const onConsentOutcome = (e2) => {
    onChamberRequest(e2);
    const m2 = e2 && e2.data;
    if (chamberLinkFilter) chamberLinkFilter.accept(m2);
    if (!m2 || m2.type !== "consent-outcome" || typeof m2.id !== "number") return;
    const o2 = consentOutcomes.get(m2.id);
    if (!o2) return;
    consentOutcomes.delete(m2.id);
    clearTimeout(o2.timer);
    if (m2.ok === true) o2.resolve({});
    else o2.reject(new Error(typeof m2.message === "string" ? m2.message : "Alloy rejected setConsent"));
  };
  if (worker && typeof worker.addEventListener === "function") worker.addEventListener("message", onConsentOutcome);
  const pendingSends = /* @__PURE__ */ new Set();
  const sendOne = (options, { page = false } = {}) => new Promise((resolve, reject) => {
    const send = { done: () => {
      pendingSends.delete(send);
      resolve({});
    } };
    pendingSends.add(send);
    const finish = (fn) => {
      if (!pendingSends.delete(send)) return;
      fn();
    };
    const prm = options && typeof options === "object" && !Array.isArray(options) ? options : {};
    const descriptor = toDescriptor({ event: "page_view", ...prm });
    if (prm.datasetId !== void 0) descriptor.params.datasetId = prm.datasetId;
    const carriedOverrides = allowedEdgeConfigOverrides(prm.edgeConfigOverrides);
    if (carriedOverrides) descriptor.params.edgeConfigOverrides = carriedOverrides;
    enqueue(descriptor, {
      origin: "direct",
      pageCall: page,
      onDrop: () => finish(() => resolve({})),
      onSettled: (failure, driven, ctx, slot, sent) => finish(() => {
        try {
          const dropped = driven && driven.summary && Array.isArray(driven.summary.dropped) ? driven.summary.dropped : [];
          if (failure) reject(new Error(String(failure && failure.message || failure)));
          else if (dropped.length) reject(new Error(String(dropped[0].reason || "sendEvent was dropped")));
          else if (!sent && consentRef && !consentOpen()) resolve({});
          else resolve(sendResult(ctx, slot));
        } catch (e2) {
          reject(new Error(String(e2 && e2.message || e2)));
        }
      })
    });
  });
  const handle = {
    /**
     * 069-01: stock `sendEvent` — the same queue, order, seal and consent hold as `push`; resolves with the interact
     * result `{ propositions, decisions, destinations }` once the event's deliveries settle. The propositions are collected
     * on the main thread from what the event delivered (so `renderAttempted` is the host's). Without personalization
     * configured (`placements`, `reservedPlacements` or `onDecisions`) they are data only: nothing renders (071-20). On a configured boot (071-28) the call likewise renders, fills reserved boxes and reports exposure only with an explicit `renderDecisions:true`; omitted or `false` makes no DOM mutation, and the answer still reaches `onDecisions`.
     * `destinations` (stock's `activation:pull` payloads) never need it.
     */
    sendEvent: (options) => disposed ? Promise.resolve({}) : sendOne(options, { page: true }),
    /**
     * 071-48: the bridge dropped a named call because the page's `onBeforeEventSend` returned false or threw. Stock recalls the
     * saved click before it runs the hook, so the click is spent even though nothing is sent; the bridge calls this to do the same.
     */
    consumeClick: (xdm) => {
      const params = { xdm };
      if (!disposed && pageNameOf(params)) uninstallClicks.recall({ type: "page_view", params });
    },
    /**
     * 064-20: stock `applyPropositions` — render propositions the site holds (returned by a prior
     * response / `onDecisions`) on the main thread. Like stock it sends NO notification of its own; the
     * site reports them with `push` (stock folds them into the next event only on request).
     */
    applyPropositions: async ({ propositions, metadata, viewName } = {}) => {
      if (typeof viewName === "string") {
        if (disposed) return {};
        const cached = viewCache.has(viewName) ? viewCache.get(viewName) : [];
        if (propositions === void 0 && !cached.length) return { propositions: [] };
        const both = await renderer.render([...propositions || [], ...cached], { metadata });
        return { propositions: both.propositions };
      }
      const out = await renderer.render(propositions, { metadata });
      return { propositions: out.propositions };
    },
    /**
     * 064-26 (ADR-0063): the host command entry. Runs one of `getIdentity`, `appendIdentityToUrl`, `applyResponse`,
     * `getLibraryInfo`, `createEventMergeId` in the Alloy chamber and resolves with the stock result (plain data).
     * Options must be plain data (no functions). Any other name rejects with a plain Error. A caller sees an Alloy `TypeError` as a plain Error with the original name on `alloyName`. `applyResponse` renders
     * its propositions on the main thread only when called with `renderDecisions: true`, as stock.
     * @param {string} name
     * @param {object} [options]
     * @returns {Promise<unknown>}
     */
    command: (name, options) => {
      if (name === "getIdentity") warnNoConsentInput();
      if (name === "getIdentity" && options && typeof options === "object" && !Array.isArray(options) && "edgeConfigOverrides" in options) {
        const { edgeConfigOverrides: given, ...rest } = options;
        const carried = allowedEdgeConfigOverrides(given, "per-call getIdentity");
        options = carried ? { ...rest, edgeConfigOverrides: carried } : rest;
      }
      if (name === "getLibraryInfo") return commands.command(name, options).then(withPageFunctionConfigs);
      if (name !== "applyResponse") return commands.command(name, options);
      const apply = { ok: false, warmed: null };
      let markWarmed;
      apply.warmed = new Promise((r2) => {
        markWarmed = r2;
      });
      const accepted = () => {
        appliesIssued += 1;
        applyInFlight.add(apply);
      };
      const run = commands.command(name, options, { accepted, warmed: (stored) => {
        if (stored !== false) apply.ok = true;
        markWarmed();
      } });
      run.then(() => {
      }, () => {
      }).then(() => {
        markWarmed();
        applyInFlight.delete(apply);
      });
      return run;
    },
    /** 064-20 M3: ruleset items arrive as data through `decisions`; returns the unsubscribe. */
    subscribeRulesetItems: (options = {}) => {
      const sub = { surfaces: null, schemas: null, callback: null, cancelled: false };
      const unsubscribe = () => {
        sub.cancelled = true;
        rulesetSubscribers.delete(sub);
      };
      return Promise.resolve().then(() => {
        try {
          const valid = validateSubscribeRulesetOptions(options);
          Object.assign(sub, valid);
          if (!sub.cancelled && !rulesetDisposed) {
            rulesetSubscribers.add(sub);
            if (rulesetLatest) {
              const replay = callRulesetSubscriber(sub, rulesetLatest);
              if (replay.threw) throw replay.error;
            }
          }
        } catch (e2) {
          throw toAlloyError(e2);
        }
        return { unsubscribe };
      });
    },
    push: (evt) => {
      enqueue(toDescriptor(evt), { origin: "direct" });
    },
    // alloy's interact is a synchronous vendor round-trip (not a sync sendBeacon), so
    // pushCritical rides the SAME queued driveEvent — best-effort on unload; a true
    // unload fast path for the wrapped-SDK interact is a named follow-on.
    pushCritical: (evt) => {
      enqueue(toDescriptor(evt), { origin: "direct" });
    },
    // spec 045-02 (ADR-0023): a mid-session consent update does BOTH halves, so a
    // grant that releases a pending hold is honored end-to-end:
    //   (a) mutate the TRUSTED seam's LIVE consent ref (the object the host reads
    //       per-interact) — so the flushed interact AND the set-consent request pass
    //       the strict seam gate (they are granted then), and the 034-01 strip re-derives;
    //   (b) drive alloy's OWN setConsent in the chamber (host.setConsent -> the
    //       {type:"setConsent"} message) — alloy natively FLUSHES its
    //       defaultConsent:"pending" queue (grounded: rig/alloy-consent-pending.mjs).
    // Gated on `consentRef`: only a `consentHold: false` boot with no consent vector has none,
    // leaves the gate off and posts NO chamber message.
    setConsent: (v2) => {
      if (v2) pageConsentObject = null;
      applyVector(v2);
    },
    // 064-30 (ADR-0064): the page's Adobe 2.0 object. ONE synchronous call: post the object to the chamber first
    // (it waits there for the very next vector message), then apply the vector DERIVED FROM THE SAME OBJECT, which
    // updates the seam's ref and posts the vector message. The object is never a seal signal: only the vector is.
    setAdobeConsent: (consent2, opts2) => {
      const refuse = (message) => {
        const p2 = Promise.reject(new Error(message));
        p2.catch(() => {
        });
        return p2;
      };
      if (disposed) return refuse("airlock: the handle is disposed");
      const rawMap = opts2 && typeof opts2 === "object" ? opts2.identityMap : void 0;
      let mapBad;
      try {
        mapBad = identityMapRejected(rawMap);
      } catch {
        mapBad = true;
      }
      if (mapBad) return refuse("airlock: setConsent identityMap is not a valid identity map");
      const carriedOverrides = allowedEdgeConfigOverrides(opts2 && typeof opts2 === "object" ? opts2.edgeConfigOverrides : void 0, "per-call setConsent");
      let pageMap = null;
      if (rawMap !== void 0 && rawMap !== null) {
        try {
          pageMap = JSON.parse(JSON.stringify(rawMap));
        } catch {
          return refuse("airlock: setConsent identityMap could not be copied");
        }
      }
      if (!consentRef) return Promise.resolve({});
      let r2 = classifyAdobeConsent(consent2);
      if ((r2.kind === "edge" || r2.kind === "send") && r2.vector && r2.vector.analytics_storage === "denied" && isEdgeConsent(r2.consent)) {
        for (const [k2, h2] of entryHashes(r2.consent)) {
          sentHashes.set(k2, h2);
          savedHashes.set(k2, h2);
        }
        edgeRegs = [];
        syncEdgeRegs();
        r2 = { kind: "send", vector: r2.vector, consent: r2.consent };
      }
      let wireMap = null;
      const dropMap = (why) => {
        if (pageMap && wireIdentityMap(pageMap)) warnDiagnostic({ level: "warn", kind: "consent-identity-dropped", reason: why });
      };
      const awaitOutcome = () => {
        const waitId = consentCallId += 1;
        const o2 = new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            consentOutcomes.delete(waitId);
            reject(new Error(`the Alloy chamber did not answer setConsent within ${CONSENT_OUTCOME_TIMEOUT_MS} ms`));
          }, CONSENT_OUTCOME_TIMEOUT_MS);
          consentOutcomes.set(waitId, { resolve, reject, timer });
        });
        o2.catch(() => {
        });
        return { waitId, o: o2 };
      };
      if (r2.kind === "edge") {
        adoptStoredHashes(r2.consent);
        const hashes = entryHashes(r2.consent);
        const outstanding = (k2, h2) => edgeRegs.some((x2) => entryHashes(x2.array).get(k2) === h2);
        if (![...hashes].some(([k2, h2]) => sentHashes.get(k2) !== h2 || savedHashes.get(k2) !== h2 && !outstanding(k2, h2))) return Promise.resolve({});
        const { waitId, o: o2 } = awaitOutcome();
        const reg = { array: r2.consent, key: canon(r2.consent), vector: r2.vector, epoch: consentEpoch, stale: false };
        const before = new Map(sentHashes);
        for (const [k2, h2] of hashes) sentHashes.set(k2, h2);
        edgeRegs = edgeRegs.filter((x2) => x2.key !== reg.key);
        edgeRegs.push(reg);
        syncEdgeRegs();
        dropMap("the identity map is not sent with a TCF / Adobe 1.0 consent call");
        try {
          worker.postMessage({ type: "adobeConsent", id: waitId, consent: r2.consent, ...carriedOverrides ? { edgeConfigOverrides: carriedOverrides } : {} });
        } catch (e2) {
          edgeRegs = edgeRegs.filter((x2) => x2 !== reg);
          syncEdgeRegs();
          sentHashes = before;
          const od = consentOutcomes.get(waitId);
          consentOutcomes.delete(waitId);
          if (od) clearTimeout(od.timer);
          return refuse(`the consent object could not be posted (${e2 && e2.message})`);
        }
        pageConsentObject = r2.consent;
        consentInputWired = true;
        consentRef.analytics_storage = "pending";
        if (r2.vector && r2.vector.personalization) consentRef.personalization = "pending";
        host.setConsent(consentRef);
        return o2;
      }
      if (r2.kind === "none") {
        warnDiagnostic({ level: "warn", kind: "unsupported-consent", reason: "setAdobeConsent carried no Adobe collect/personalize value; nothing was applied" });
        return refuse("setAdobeConsent carried no Adobe collect/personalize value");
      }
      let id = null;
      let outcome = Promise.resolve({});
      if (r2.kind === "send") {
        id = consentCallId += 1;
        const waitId = id;
        outcome = new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            consentOutcomes.delete(waitId);
            reject(new Error(`the Alloy chamber did not answer setConsent within ${CONSENT_OUTCOME_TIMEOUT_MS} ms`));
          }, CONSENT_OUTCOME_TIMEOUT_MS);
          consentOutcomes.set(waitId, { resolve, reject, timer });
        });
        outcome.catch(() => {
        });
      }
      let sent = false;
      const carry = r2.kind === "send" && !isEdgeConsent(r2.consent);
      if (r2.kind === "send") {
        if (carry) wireMap = wireIdentityMap(pageMap);
        else dropMap("the identity map is not sent with a TCF / Adobe 1.0 consent call");
        try {
          worker.postMessage({ type: "adobeConsent", id, consent: r2.consent, ...carry && pageMap ? { identityMap: pageMap } : {}, ...carriedOverrides ? { edgeConfigOverrides: carriedOverrides } : {} });
          sent = true;
        } catch (e2) {
          r2.reason = `the consent object could not be posted (${e2 && e2.message})`;
        }
      }
      if (!sent) {
        wireMap = null;
        if (carry || r2.kind !== "send") dropMap("the vector-shaped fallback carries no identity map");
        warnDiagnostic({ level: "warn", kind: "consent-object-fallback", reason: `${r2.reason}; the chamber drives Alloy's setConsent from the consent vector instead` });
        if (id !== null) {
          const o2 = consentOutcomes.get(id);
          consentOutcomes.delete(id);
          if (o2) {
            clearTimeout(o2.timer);
            o2.resolve({});
          }
        }
      }
      pageConsentObject = sent ? r2.consent : null;
      pendingIdentityMap = sent ? wireMap : null;
      try {
        applyVector(r2.vector);
      } finally {
        pendingIdentityMap = null;
      }
      return outcome;
    },
    getState: () => ({ ...host.getState(), sdkConfig: structuredClone(config) }),
    stats: () => host.getState(),
    dispose: () => {
      if (disposed) return;
      disposed = true;
      rulesetDisposed = true;
      rulesetSubscribers.clear();
      rulesetLatest = null;
      for (const e2 of [...pendingIssue]) if (e2.markIssued) e2.markIssued();
      for (const send of [...pendingSends]) send.done();
      for (const [id, o2] of [...consentOutcomes]) {
        clearTimeout(o2.timer);
        consentOutcomes.delete(id);
        o2.reject(new Error("airlock: the handle was disposed before Alloy answered setConsent"));
      }
      if (worker && typeof worker.removeEventListener === "function") worker.removeEventListener("message", onConsentOutcome);
      commands.dispose();
      host.dispose();
      uninstallClicks();
      endPrehiding();
      if (worker && typeof worker.terminate === "function") worker.terminate();
    }
  };
  const workerFailed = new Promise((_, reject) => {
    const fail2 = (e2) => {
      const reason = e2 && (e2.message || e2.error && e2.error.message) || "";
      reject({ workerStart: Object.assign(new Error(`airlock bootAlloy: the alloy chamber worker failed to start${reason ? ` (${reason})` : ""}`), { code: "chamber-worker-start" }) });
    };
    if (typeof worker.addEventListener === "function") {
      worker.addEventListener("error", fail2);
      worker.addEventListener("messageerror", fail2);
    }
  });
  workerFailed.catch(() => {
  });
  try {
    await Promise.race([host.configSettled, workerFailed]);
  } catch (err) {
    handle.dispose();
    throw err && err.workerStart || chamberConfigBootError(err && err.detail);
  }
  return handle;
}
var acceptsEvent = (events, name) => events.includes("*") || events.includes(name);
function createComposite(connectors) {
  return {
    // push/pushCritical FAN OUT (void — the public write-surface contract 032-01 established),
    // gated by each connector's declared vocabulary. (033-03 briefly overloaded these to RETURN
    // the fan-out count for the exposure sink's alloy-only detection; 034-03 AC1 reverted that in
    // favor of a scoped `accepts(name)` predicate — 037-01's 1.0 API pin (ADR-0017) then removed
    // `accepts` from the INSTALLED handle entirely (an internal fan-out detail, not part of the
    // frozen `window.airlock` surface, which is exactly `{ push, pushCritical, setConsent,
    // getState, flushNow, stats, dispose }`). `boot()` rebinds the alloy exposure reporter's
    // `compositeEmit.accepts` to a LOCAL predicate over `booted` instead — see `boot()` below.)
    push: (evt) => {
      const name = evt && evt.event;
      for (const c2 of connectors) if (acceptsEvent(c2.events, name)) c2.handle.push(evt);
    },
    pushCritical: (evt) => {
      const name = evt && evt.event;
      for (const c2 of connectors) {
        if (typeof c2.handle.pushCritical === "function" && acceptsEvent(c2.events, name)) c2.handle.pushCritical(evt);
      }
    },
    setConsent: (v2) => {
      for (const c2 of connectors) if (typeof c2.handle.setConsent === "function") c2.handle.setConsent(v2);
    },
    getState: (path) => connectors.length ? connectors[0].handle.getState(path) : void 0,
    flushNow: () => {
      for (const c2 of connectors) if (typeof c2.handle.flushNow === "function") c2.handle.flushNow();
    },
    stats: () => connectors.length ? connectors[0].handle.stats() : {},
    dispose: () => {
      for (const c2 of connectors) if (typeof c2.handle.dispose === "function") c2.handle.dispose();
    }
  };
}
var KNOWN_CONNECTOR_TYPES = ["ga4", "ga4-gtag", "pixel", "helix-rum", "alloy", "google-ads", "floodlight"];
var BOOT_CONFIG_TOP_LEVEL_FIELDS = ["connectors", "consent", "consentStrict", "payloadDenylist", "onetrust"];
var PIXEL_REQUIRED_ID = { meta: "pixelId", linkedin: "partnerId", bing: "tagId" };
function validateConfig(config) {
  if (config === null || typeof config !== "object" || Array.isArray(config)) {
    throw new Error("airlock boot(config): config must be an object");
  }
  const { connectors, consent, consentStrict, payloadDenylist, onetrust } = config;
  if (connectors !== void 0 && !Array.isArray(connectors)) {
    throw new Error('airlock boot(config): "connectors" must be an array');
  }
  if (consent !== void 0 && (consent === null || typeof consent !== "object" || Array.isArray(consent))) {
    throw new Error('airlock boot(config): "consent" must be an object (a purpose -> state map)');
  }
  if (consentStrict !== void 0 && typeof consentStrict !== "boolean") {
    throw new Error('airlock boot(config): "consentStrict" must be a boolean');
  }
  if (payloadDenylist !== void 0 && (!Array.isArray(payloadDenylist) || payloadDenylist.some((k2) => typeof k2 !== "string"))) {
    throw new Error('airlock boot(config): "payloadDenylist" must be an array of strings');
  }
  if (onetrust !== void 0) {
    if (onetrust === null || typeof onetrust !== "object" || Array.isArray(onetrust)) {
      throw new Error('airlock boot(config): "onetrust" must be an object ({ groupPurposeMap, activeGroups? })');
    }
    const { groupPurposeMap } = onetrust;
    if (groupPurposeMap === void 0 || groupPurposeMap === null || typeof groupPurposeMap !== "object" || Array.isArray(groupPurposeMap)) {
      throw new Error('airlock boot(config): "onetrust.groupPurposeMap" must be an object (a group id -> purpose[] map)');
    }
  }
  for (const key of Object.keys(config)) {
    if (!BOOT_CONFIG_TOP_LEVEL_FIELDS.includes(key)) {
      throw new Error(
        `airlock boot(config): unknown config field ${JSON.stringify(key)} \u2014 expected one of: ${BOOT_CONFIG_TOP_LEVEL_FIELDS.join(", ")}`
      );
    }
  }
}
function validateConnectorEntry(entry, index) {
  const at = `connectors[${index}]`;
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
    throw new Error(`airlock boot(config): ${at} must be a connector object`);
  }
  const { type } = entry;
  if (!KNOWN_CONNECTOR_TYPES.includes(type)) {
    throw new Error(
      `airlock boot(config): ${at} has unknown connector type ${JSON.stringify(type)} \u2014 expected one of: ${KNOWN_CONNECTOR_TYPES.join(", ")}`
    );
  }
  if (type === "pixel") {
    const idField = PIXEL_REQUIRED_ID[entry.vendor];
    if (!idField) {
      throw new Error(
        `airlock boot(config): ${at} (pixel) has unknown vendor ${JSON.stringify(entry.vendor)} \u2014 expected one of: ${Object.keys(PIXEL_REQUIRED_ID).join(", ")}`
      );
    }
    if (typeof entry[idField] !== "string" || entry[idField].length === 0) {
      throw new Error(
        `airlock boot(config): ${at} (pixel/${entry.vendor}) is missing required id field ${JSON.stringify(idField)} (a non-empty string)`
      );
    }
  }
  if (type === "ga4-gtag") {
    if (typeof entry.measurementId !== "string" || entry.measurementId.length === 0) {
      throw new Error(
        `airlock boot(config): ${at} (ga4-gtag) is missing required field "measurementId" (a non-empty string \u2014 the GA4 measurement id, "tid")`
      );
    }
  }
  if (type === "google-ads") {
    if (typeof entry.conversionId !== "string" || entry.conversionId.length === 0) {
      throw new Error(
        `airlock boot(config): ${at} (google-ads) is missing required field "conversionId" (a non-empty string \u2014 the AW conversion id, "tid")`
      );
    }
  }
  if (type === "floodlight") {
    if (typeof entry.conversionId !== "string" || entry.conversionId.length === 0) {
      throw new Error(
        `airlock boot(config): ${at} (floodlight) is missing required field "conversionId" (a non-empty string \u2014 the DC conversion id, "tid")`
      );
    }
  }
  if (type === "helix-rum" && "weight" in entry && typeof entry.weight !== "number") {
    throw new Error(`airlock boot(config): ${at} (helix-rum) field "weight" must be a number`);
  }
  if (type === "alloy") {
    if (typeof entry.bundleUrl !== "string" || entry.bundleUrl.length === 0) {
      throw new Error(`airlock boot(config): ${at} (alloy) is missing required field "bundleUrl" (a non-empty string \u2014 the adopter-supplied stock @adobe/alloy bundle URL, ADR-0016)`);
    }
    const dsId = entry.datastreamId ?? entry.datastream ?? entry.edgeConfigId;
    if (typeof dsId !== "string" || dsId.length === 0) {
      throw new Error(`airlock boot(config): ${at} (alloy) is missing a datastream id \u2014 set "datastreamId" (or its "datastream"/"edgeConfigId" alias); alloy configure() + the config-integrity tenant pin both require it`);
    }
    if ("placements" in entry && entry.placements !== void 0) {
      if (!Array.isArray(entry.placements)) {
        throw new Error(`airlock boot(config): ${at} (alloy) field "placements" must be an array of { scope, selector, minHeight }`);
      }
      for (const p2 of entry.placements) {
        if (!p2 || typeof p2 !== "object" || Array.isArray(p2)) {
          throw new Error(`airlock boot(config): ${at} (alloy) each placement must be an object { scope, selector, minHeight }`);
        }
        if (typeof p2.scope !== "string" || p2.scope.length === 0) {
          throw new Error(`airlock boot(config): ${at} (alloy) placement is missing required "scope" (a non-empty personalization scope string, e.g. "${VIEW_SCOPE}")`);
        }
        if (typeof p2.selector !== "string" || p2.selector.length === 0) {
          throw new Error(`airlock boot(config): ${at} (alloy) placement is missing required "selector" (a non-empty CSS selector string)`);
        }
        if (typeof p2.minHeight !== "number" || !Number.isFinite(p2.minHeight) || p2.minHeight < 0) {
          throw new Error(`airlock boot(config): ${at} (alloy) placement has a missing/invalid "minHeight" (a finite number >= 0 \u2014 the box's reserved height in px, sized before paint)`);
        }
      }
      const dup = firstDuplicateScope(entry.placements);
      if (dup) {
        throw new Error(`airlock boot(config): ${at} (alloy) has a duplicate placement scope ${JSON.stringify(dup)} \u2014 each scope may appear at most once (the scope\u2192placement map is keyed by scope; a duplicate would collapse last-wins)`);
      }
    }
  }
}
async function bootConnector(entry, governance, index, reservedPlacements, compositeEmit, onDiagnostic) {
  validateConnectorEntry(entry, index);
  const { type, onetrust: _ignoredPerConnectorOnetrust, ...rest } = entry || {};
  switch (type) {
    case "ga4":
      return { handle: await bootGa4Core({ ...rest, ...governance, onDiagnostic }), events: GA4_EVENTS };
    case "ga4-gtag":
      return { handle: await bootGa4Gtag({ ...rest, ...governance, onDiagnostic }), events: GA4_GTAG_EVENTS };
    case "google-ads":
      return { handle: await bootGoogleAds({ ...rest, ...governance, onDiagnostic }), events: GOOGLE_ADS_EVENTS };
    case "floodlight":
      return { handle: await bootFloodlight({ ...rest, ...governance, onDiagnostic }), events: FLOODLIGHT_EVENTS };
    case "pixel": {
      const { vendor, ...ids } = rest;
      const handle = bootPixelConnector(vendor, { ...ids, ...governance, onDiagnostic });
      const events = Object.keys(PIXEL_VENDORS[vendor].createConfig(ids).eventMap);
      return { handle, events };
    }
    case "helix-rum":
      return { handle: bootHelixRum({ ...rest, consent: governance.consent, consentStrict: governance.consentStrict, onDiagnostic }), events: HELIX_RUM_EVENTS };
    case "alloy":
      return { handle: await bootAlloy({ ...rest, ...governance, reservedPlacements, compositeEmit, onDiagnostic }), events: ALLOY_EVENTS };
    default:
      throw new Error(`airlock boot(config): unknown connector type ${JSON.stringify(type)}`);
  }
}
async function boot(config = {}, opts = {}) {
  validateConfig(config);
  const { connectors = [], consent, consentStrict, payloadDenylist, onetrust } = config;
  const globalWin = typeof window !== "undefined" ? window : void 0;
  const derivedConsent = onetrust ? resolveOnetrustBootConsent({ ...onetrust, win: globalWin }) : consent;
  const governance = { consent: derivedConsent, consentStrict, payloadDenylist };
  const reservedPlacements = opts && opts.reservedPlacements ? opts.reservedPlacements : void 0;
  const onDiagnostic = opts && opts.onDiagnostic;
  const compositeEmit = { accepts: null, emit: null };
  const booted = [];
  try {
    for (let i2 = 0; i2 < connectors.length; i2++) {
      booted.push(await bootConnector(connectors[i2], governance, i2, reservedPlacements, compositeEmit, onDiagnostic));
    }
  } catch (err) {
    for (const c2 of booted) {
      if (c2 && c2.handle && typeof c2.handle.dispose === "function") c2.handle.dispose();
    }
    throw err;
  }
  const composite = createComposite(booted);
  if (onetrust) {
    const unsubscribeOnetrust = subscribeOnetrustConsentChanges({
      onetrust: onetrust.onetrust ?? (globalWin && globalWin.OneTrust),
      win: onetrust.win ?? globalWin,
      groupPurposeMap: onetrust.groupPurposeMap,
      onChange: (vector) => composite.setConsent(vector)
    });
    const baseDispose = composite.dispose;
    composite.dispose = () => {
      unsubscribeOnetrust();
      baseDispose();
    };
  }
  compositeEmit.accepts = (name) => booted.some((c2) => acceptsEvent(c2.events, name));
  compositeEmit.emit = (evt) => composite.push(evt);
  return installOnWindow(composite);
}
var eds_default = bootEdsAnalytics;
export {
  BING_EGRESS_PURPOSES,
  LINKEDIN_EGRESS_PURPOSES,
  META_EGRESS_PURPOSES,
  UC2_EVENTS,
  boot,
  bootAlloy,
  bootBingUet,
  bootEdsAnalytics,
  bootFloodlight,
  bootGa4Gtag,
  bootGoogleAds,
  bootHelixRum,
  bootLinkedInInsight,
  bootMetaPixel,
  classifyAdobeConsent,
  consentToVector,
  createAlloyCommandBridge,
  eds_default as default,
  wireBlocks,
  wireExposure,
  wireInteractions,
  writeBackCookie
};
