// core/endpoint-ceiling.js
function originPath(url) {
  try {
    const u = new URL(url, "https://airlock.local");
    return u.origin + u.pathname;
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
  const bad2 = { matcher: null, malformed: true };
  const prefix = endpoint.slice(0, -ID_SEGMENT.length);
  if (!endpoint.endsWith(ID_SEGMENT) || ID_TAINT.test(prefix) || /[?#;]/.test(endpoint) || endpoint.includes(HINT_SEGMENT) || prefix.includes("__id__")) return bad2;
  try {
    const base = new URL(prefix);
    const probe = new URL(`${prefix}__id__`);
    if (probe.origin !== base.origin || !probe.pathname.endsWith("__id__") || probe.pathname === "/__id__" && !prefix.endsWith("/")) return bad2;
    const escaped = (probe.origin + probe.pathname.slice(0, -"__id__".length)).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return { matcher: new RegExp(`^${escaped}${ID_PATTERN}$`), malformed: false };
  } catch {
    return bad2;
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
    if (!Array.isArray(stock) || !stock.length || stock.some((e) => typeof e !== "string" || !originPath(e) || idMatcher(e)?.malformed)) {
      throw new TypeError("stockEndpoints must be a non-empty array of parseable endpoint URLs");
    }
  }
  const base = Array.isArray(stock) ? stock : null;
  if (narrowing === void 0) {
    return { endpoints: base || declared || [], narrowed: false, fromStock: Boolean(base) };
  }
  if (!Array.isArray(narrowing) || !narrowing.length || narrowing.some((n) => typeof n !== "string")) {
    throw new TypeError("endpointNarrowing must be a non-empty array of endpoint URLs");
  }
  if (!base) {
    throw new TypeError("endpointNarrowing requires the connector to declare a stock endpoint set (narrowing can't widen)");
  }
  const outside = narrowing.find((n) => !coveredByStock(n, base));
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

// connectors/helix-rum/map.js
var RATE_WEIGHTS = { on: 1, off: 0, high: 10, medium: 100, low: 1e3 };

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
  for (const p of purposes || []) {
    const state = resolveConsent(vector, p);
    if (strict && state !== "granted") return "drop";
    if (state === "pending" && verdict === "send") verdict = "hold";
    if (holdOnDenied && state === "denied" && verdict === "send") verdict = "hold";
  }
  return verdict;
}

// connectors/ga4/gtag.js
var GA4_GTAG_EVENTS = Object.freeze(["*"]);
var GA4_GTAG_EGRESS_PURPOSES = Object.freeze(["analytics_storage"]);

// connectors/google-ads/connector.js
var PAGE_LOAD_EVENT = "page_view";
var GOOGLE_ADS_EVENTS = Object.freeze([PAGE_LOAD_EVENT]);
var GOOGLE_ADS_EGRESS_PURPOSES = Object.freeze(["ad_storage"]);

// connectors/floodlight/connector.js
var PAGE_LOAD_EVENT2 = "page_view";
var FLOODLIGHT_EVENTS = Object.freeze([PAGE_LOAD_EVENT2]);
var FLOODLIGHT_EGRESS_PURPOSES = Object.freeze(["ad_storage"]);

// connectors/pixel/advanced-matching.js
var collapse = (v) => String(v).trim().toLowerCase().replace(/[\s\p{P}]/gu, "");
var NORMALIZERS = {
  em: (v) => String(v).trim().toLowerCase(),
  ph: (v) => String(v).replace(/[^0-9]/g, "").replace(/^0+/, ""),
  fn: collapse,
  ln: collapse,
  db: (v) => String(v).replace(/[^0-9]/g, ""),
  ge: (v) => String(v).trim().toLowerCase().slice(0, 1),
  ct: collapse,
  st: collapse,
  zp: (v) => collapse(v).slice(0, 5),
  country: collapse,
  external_id: (v) => String(v)
};
var ADVANCED_MATCHING_FIELDS = Object.freeze(Object.keys(NORMALIZERS));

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
  if (override !== void 0 && override !== false && !(Array.isArray(override) && override.every((k) => typeof k === "string"))) {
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
  for (let i = 0; i < segments.length - 1; i++) {
    const key = findKeyCaseInsensitive(cur, segments[i]);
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
  const entries = Array.isArray(denylist) ? denylist.filter((e) => typeof e === "string" && e.length > 0) : [];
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
  const s = win.screen;
  if (s) {
    pick(out, "screenWidth", s.width);
    pick(out, "screenHeight", s.height);
    pick(out, "screenOrientation", screenOrientation(win, s));
    pick(out, "colorDepth", s.colorDepth);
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
  const n = win.navigator;
  if (n) {
    pick(out, "userAgent", n.userAgent);
    pick(out, "language", n.language);
    if (Array.isArray(n.languages) || n.languages && typeof n.languages.length === "number") {
      out.languages = Array.from(n.languages);
    }
    if (typeof n.cookieEnabled === "boolean") out.cookieEnabled = n.cookieEnabled;
    pick(out, "doNotTrack", n.doNotTrack);
    const uad = n.userAgentData;
    if (uad) {
      pick(out, "platform", uad.platform);
      if (typeof uad.mobile === "boolean") out.mobile = uad.mobile;
      if (Array.isArray(uad.brands)) out.brands = uad.brands.map((b2) => `${b2.brand}/${b2.version}`);
    }
  }
  return out;
}
var pad = (n, w = 2) => String(Math.abs(n)).padStart(w, "0");
function placeContextGroup(now) {
  const d = now();
  const off = d.getTimezoneOffset();
  const sign = off > 0 ? "-" : "+";
  const local = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}${sign}${pad(Math.trunc(off / 60))}:${pad(off % 60)}`;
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
  const wanted = Array.isArray(groups) ? groups.filter((g) => Object.hasOwn(COLLECTORS, g)) : [];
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
var EGRESS_TEXT_ENCODER = new TextEncoder();
var MAX_HELD_BEACONS = 200;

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
  const s = String(scheme).toLowerCase();
  return s.endsWith(":") ? s : `${s}:`;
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
  const u = new URL(url, "https://airlock.local");
  u.protocol = normalizeScheme(pin.pinnedScheme) || DEFAULT_PINNED_SCHEME;
  u.host = pin.pinnedHost;
  u.searchParams.delete(pin.tenantKey);
  u.searchParams.set(pin.tenantKey, pin.pinnedTenant);
  return u.toString();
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
  return stock.some((s) => typeof s === "string" && s.endsWith("_") && entry.startsWith(s));
}
function resolveCookieGrant(stock, narrowing) {
  const base = Array.isArray(stock) ? stock : null;
  if (narrowing === void 0) return { names: base, narrowed: false };
  if (!Array.isArray(narrowing) || narrowing.some((n) => typeof n !== "string")) {
    throw new TypeError("cookieGrantNarrowing must be an array of cookie names");
  }
  if (base) {
    const outside = narrowing.find((n) => !coveredByStock2(n, base));
    if (outside !== void 0) throw new TypeError(`cookieGrantNarrowing entry "${outside}" is outside the connector's stock cookie set (narrowing can't widen)`);
  }
  return { names: [...narrowing], narrowed: true };
}

// core/storage-scope.js
var STORAGE_AREAS = Object.freeze(["localStorage", "sessionStorage"]);
function resolveStorageGrant(stock, narrowing) {
  const declared = stock && typeof stock === "object" ? stock : null;
  if (narrowing !== void 0 && (!narrowing || typeof narrowing !== "object" || Array.isArray(narrowing) || Object.keys(narrowing).some((k) => !STORAGE_AREAS.includes(k)))) {
    throw new TypeError("storageGrantNarrowing must be an object keyed by localStorage and/or sessionStorage");
  }
  const areas = {};
  let narrowed = false;
  for (const area of STORAGE_AREAS) {
    const stockNames = declared ? Array.isArray(declared[area]) ? declared[area] : [] : [];
    const narrow = narrowing ? narrowing[area] : void 0;
    try {
      const r = resolveCookieGrant(stockNames, narrow);
      areas[area] = declared ? r.names : null;
      narrowed = narrowed || r.narrowed;
    } catch (e) {
      throw new TypeError(`storageGrantNarrowing.${area} is invalid or outside the connector's stock ${area} set (narrowing can't widen): ${e.message}`, { cause: e });
    }
  }
  return { areas, narrowed, active: STORAGE_AREAS.some((a) => areas[a] !== null) };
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
      for (let i = 0; i < store.length; i++) {
        const key = store.key(i);
        if (!matchesGrantedName(key, names)) continue;
        const value = store.getItem(key);
        if (typeof value === "string") seed[area][key] = value;
      }
    } catch (e) {
    }
  }
  return seed;
}

// core/wrapped-sdk-host.js
function consoleDiagnostic(record) {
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
      if ((purposes || []).some((p) => p.endsWith("_storage") && resolveConsent(consent, p) === "denied")) return true;
    }
    return false;
  }
  const storageAreas = resolveStorageGrant(stockStorage, storageGrantNarrowing).areas;
  function storageWriteDenied(area, key) {
    const table = storagePurposes && storagePurposes[area];
    if (!table || !consent) return false;
    for (const [entry, purposes] of Object.entries(table)) {
      if (!matchesGrantedName(key, [entry])) continue;
      if ((purposes || []).some((p) => p.endsWith("_storage") && resolveConsent(consent, p) === "denied")) return true;
    }
    return false;
  }
  const diagnose = typeof onDiagnostic === "function" ? onDiagnostic : consoleDiagnostic;
  const pinnedHosts = new Set(configIntegrity ? [configIntegrity.pinnedHost, ...configIntegrity.extraHosts || []] : []);
  const pinFor = (url) => {
    const host = hostOf(url);
    return host && host !== configIntegrity.pinnedHost && pinnedHosts.has(host) ? { ...configIntegrity, pinnedHost: host } : configIntegrity;
  };
  const knownHandles = Array.isArray(knownHandleTypes) ? new Set(knownHandleTypes) : null;
  function checkHandleTypes(m, res) {
    if (!knownHandles || !res || typeof res.body !== "string" || !(res.status >= 200 && res.status < 300)) return;
    let parsed;
    try {
      parsed = JSON.parse(res.body);
    } catch {
      return;
    }
    const handles = parsed && Array.isArray(parsed.handle) ? parsed.handle : [];
    const unknown = [...new Set(handles.map((h) => h && typeof h.type === "string" ? h.type : "<untyped>").filter((t) => !knownHandles.has(t)))];
    if (!unknown.length) return;
    try {
      diagnose({
        level: "error",
        kind: "unknown-handle",
        disposition: "ignored",
        handleTypes: unknown,
        reason: `response carried handle type(s) outside the known list: ${unknown.join(", ")} \u2014 the connector does not act on them`,
        beaconId: `${inspectorTag}#${m.id}`,
        destination: hostOf(m.url)
      });
    } catch {
      consoleDiagnostic({ level: "error", kind: "diagnostic-sink", disposition: "ignored", reason: "unknown-handle diagnostic callback threw" });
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
  function dispatchInterceptedFetch(m) {
    const original = m;
    if (endpointCeiling) {
      const c = checkEndpointCeiling(m.url, endpointCeiling);
      if (c.verdict === "hold") {
        state.ceilingHeld += 1;
        diagnose({ level: "error", kind: "endpoint-ceiling", disposition: "held", destination: c.destination, reason: c.reason, beaconId: `${inspectorTag}#${m.id}` });
        chamber.postMessage({ type: "intercepted-fetch-response", id: m.id, status: 0, statusText: "held at the seal: endpoint-ceiling", body: "" });
        return;
      }
    }
    const runConfigIntegrity = configIntegrity && (!endpointCeiling || pinnedHosts.has(hostOf(m.url)));
    if (runConfigIntegrity) {
      const check = checkConfigIntegrity(m.url, pinFor(m.url));
      if (check.verdict === "hold") {
        const pinComplete = !!(configIntegrity.pinnedHost && configIntegrity.tenantKey && configIntegrity.pinnedTenant);
        if (configIntegrity.disposition === "override" && pinComplete) {
          state.overridden += 1;
          diagnose({ level: "error", kind: "config-integrity", disposition: "overridden", reason: check.reason, beaconId: `${inspectorTag}#${m.id}`, destination: hostOf(m.url) });
          m = { ...m, url: pinnedDispatchUrl(m.url, pinFor(m.url)) };
        } else {
          state.held += 1;
          diagnose({ level: "error", kind: "config-integrity", disposition: "held", reason: check.reason, beaconId: `${inspectorTag}#${m.id}`, destination: hostOf(m.url) });
          chamber.postMessage({ type: "intercepted-fetch-response", id: m.id, status: 0, statusText: "held at the seal: config-integrity", body: "" });
          return;
        }
      }
    } else if (endpointCeiling && configIntegrity && !pinnedHosts.has(hostOf(m.url))) {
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
      const splitPersonalization = egressPurposes.includes("personalization") && resolveConsent(consent, "personalization") !== "granted" && egressPurposes.some((p) => p !== "personalization");
      const effectivePurposes = splitPersonalization ? egressPurposes.filter((p) => p !== "personalization") : egressPurposes;
      function hold() {
        const denied = effectivePurposes.some((p) => resolveConsent(consent, p) === "denied");
        if (denied && consentOptOut) {
          const forwarded = optOutForward(m, consentOptOut, optOutExpected, optOutCompanions);
          if (forwarded) {
            m = forwarded;
            if (!heldSeen.has(original)) diagnose({
              level: "warn",
              kind: "consent",
              disposition: "opt-out-forwarded",
              purpose: egressPurposes.join(","),
              reason: "explicit refusal \u2014 the declared opt-out signal is forwarded alone, everything else stays held",
              beaconId: `${inspectorTag}#${m.id}`,
              destination: hostOf(m.url)
            });
            heldSeen.add(original);
            return true;
          }
        }
        if (!denied && consentEdge) {
          const forwarded = edgeForward(m, consentEdge, edgeExpected);
          if (forwarded) {
            m = forwarded;
            edgeSent = true;
            if (!heldSeen.has(original)) diagnose({
              level: "warn",
              kind: "consent",
              disposition: "edge-consent-forwarded",
              purpose: egressPurposes.join(","),
              reason: "pending \u2014 the registered Edge consent request is forwarded stripped of identity so the Edge verdict can decide",
              beaconId: `${inspectorTag}#${m.id}`,
              destination: hostOf(m.url)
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
          beaconId: `${inspectorTag}#${m.id}`,
          destination: hostOf(m.url)
        });
        onHold(denied);
        return false;
      }
      if (egressVerdict(consent, effectivePurposes, { strict: true }) !== "send") return hold();
      if (splitPersonalization && m.body) {
        const strippedBody = stripInterceptedPersonalizationQuery(
          m.body,
          () => diagnose({
            level: "warn",
            kind: "consent",
            disposition: "personalization-stripped",
            purpose: "personalization",
            reason: "personalization un-granted \u2014 per-event query stripped; analytics-only interact dispatched",
            beaconId: `${inspectorTag}#${m.id}`,
            destination: hostOf(m.url)
          })
        );
        if (strippedBody !== m.body) m = { ...m, body: strippedBody };
      }
      if (egressVerdict(consent, effectivePurposes, { strict: true }) !== "send") return hold();
      return true;
    }
    if (!applyConsent((denied) => {
      if (denied || disposed || !flushOnGrant || consentOptOut && optOutParse(original, consentOptOut)) rejectHeld(m, "held at the seal: consent");
      else park(original);
    })) return;
    if (effectiveDenylist.length && m.body) {
      const strippedBody = stripInterceptedXdmBody(
        m.body,
        effectiveDenylist,
        (field) => diagnose({ level: "warn", kind: "payload-governance", disposition: "stripped", field }),
        (reason) => diagnose({ level: "error", kind: "payload-governance", disposition: "skipped", reason })
      );
      if (strippedBody !== m.body) m = { ...m, body: strippedBody };
    }
    let settled = false;
    let dispatched = null;
    const respond = (payload) => {
      if (settled) return;
      settled = true;
      chamber.postMessage({ type: "intercepted-fetch-response", id: m.id, ...payload });
    };
    const timer = setTimeout(() => {
      if (dispatched && !settled && typeof caps.egress.onTimeout === "function") {
        try {
          caps.egress.onTimeout(dispatched);
        } catch {
        }
      }
      if (m.beacon && dispatched) {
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
      const init = sanitizeFetchInit(m.init);
      let slot = null;
      if (m.beacon || init.keepalive === true) {
        const bytes = m.method === "GET" || m.body == null ? 0 : new TextEncoder().encode(String(m.body)).length;
        slot = keepaliveTracker.reserve(bytes);
        init.keepalive = slot.keepalive;
      }
      state.mainDispatch.requests.push({ url: m.url, method: m.method, body: m.body, ...Object.keys(init).length ? { init } : {}, ...m.beacon ? { beacon: true } : {} });
      let sent;
      try {
        dispatched = { url: m.url, method: m.method, headers: m.headers, body: m.body, ...Object.keys(init).length ? { init } : {}, ...edgeSent ? { edgeConsent: true } : {} };
        sent = caps.egress.dispatch(dispatched);
      } catch (err) {
        slot?.release();
        throw err;
      }
      return slot ? Promise.resolve(sent).finally(slot.release) : sent;
    }).then((res) => {
      clearTimeout(timer);
      if (settled) return;
      if (m.beacon) {
        settled = true;
        return;
      }
      checkHandleTypes(m, res);
      respond({
        status: res && res.status || 0,
        statusText: res && res.statusText || "",
        headers: res && res.headers || { "content-type": "application/json" },
        body: res && res.body != null ? res.body : ""
      });
    }).catch((err) => {
      clearTimeout(timer);
      if (m.beacon && !settled) {
        settled = true;
        return;
      }
      respond({ status: 0, statusText: String(err && err.message || err), body: "", networkError: true });
    });
  }
  function handleMessage(raw) {
    const m = raw || {};
    if (m.type === "phase") {
      state.phases.push(m.name);
      if (m.name === "loaded" || m.name === "configured") settleConfig.resolve();
      if (m.name === "configured") {
        configured = true;
        if (queuedEvent) {
          const event = queuedEvent;
          queuedEvent = null;
          chamber.postMessage({ type: "event", event });
        }
      }
    } else if (m.type === "intercepted-fetch") {
      dispatchInterceptedFetch(m);
    } else if (m.type === "unbridged-load") {
      diagnose({ level: "warn", kind: "unbridged-load", disposition: "not-bridged", tag: m.tag, destination: hostOf(m.url), reason: m.reason, beaconId: `${inspectorTag}#load` });
    } else if (m.type === "decisions") {
      if (caps.decisions && typeof caps.decisions.deliver === "function") {
        try {
          caps.decisions.deliver(m.decisions);
        } catch (e) {
        }
      }
    } else if (m.type === "cookie-writeback") {
      state.writeBacks.push(m.value);
      const cookieName = String(m.value).split("=")[0].trim();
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
        const reconciled = reconcileForBrokerJar(m.value);
        const attrs = serverAttrForm(m.value);
        if (attrs.rejected !== void 0) {
          diagnose({ level: "warn", kind: "cookie-attr", disposition: "dropped", reason: "SameSite value outside Lax/Strict/None \u2014 safe form written", name: cookieName });
        }
        if (caps.cookies && typeof caps.cookies.reconcile === "function") {
          try {
            caps.cookies.reconcile(reconciled, attrs.form);
          } catch (e) {
          }
        }
      }
    } else if (m.type === "storage-writeback") {
      const { area, key, value } = m;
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
        } catch (e) {
        }
      }
    } else if (m.type === "result") {
      state.summary = m.summary;
      state.ready = m.ready || [];
      if (onResult) {
        const { resolve } = onResult;
        onResult = null;
        resolve({ summary: m.summary, ready: m.ready || [] });
      }
    } else if (m.type === "diagnostic" && m.kind === "chamber-config-callback-threw") {
      diagnose({ level: "warn", kind: "chamber-config-callback-threw", disposition: "not-bridged", reason: `a callback in chamber config threw: ${String(m.key)}`, beaconId: `${inspectorTag}#config` });
    } else if (m.type === "fatal") {
      state.fatal = m;
      if (m.phase === "config") settleConfig.reject(Object.assign(new Error(m.message || "chamber config failed"), { detail: m.detail || { name: "Error", message: m.message } }));
      else settleConfig.resolve();
      if (onResult) {
        const { reject } = onResult;
        onResult = null;
        reject(Object.assign(new Error(m.message || "chamber fatal"), { detail: m }));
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
  return String(raw).split(";").map((s) => s.trim()).filter((seg) => {
    const s = seg.toLowerCase();
    return !s.startsWith("domain=") && s !== "secure" && !s.startsWith("samesite=");
  }).join("; ");
}
function serverAttrForm(raw) {
  const safe = reconcileForBrokerJar(raw);
  let sameSite;
  let secure = false;
  for (const seg of String(raw).split(";").map((x) => x.trim())) {
    const low = seg.toLowerCase();
    if (low === "secure") secure = true;
    else if (low.startsWith("samesite=")) {
      const v = low.slice("samesite=".length);
      if (v !== "lax" && v !== "strict" && v !== "none") return { form: void 0, rejected: seg.slice("samesite=".length) };
      sameSite = v[0].toUpperCase() + v.slice(1);
    }
  }
  if (sameSite === "None") secure = true;
  if (sameSite === void 0 && !secure) return { form: void 0 };
  return { form: `${safe}${sameSite ? `; SameSite=${sameSite}` : ""}${secure ? "; Secure" : ""}` };
}
function optOutParse(m, optOut) {
  let pathname;
  try {
    pathname = new URL(m.url).pathname;
  } catch (e) {
    return null;
  }
  if (!pathname.endsWith(optOut.path) || typeof m.body !== "string") return null;
  let parsed;
  try {
    parsed = JSON.parse(m.body);
  } catch (e) {
    return null;
  }
  const find = (node, steps) => {
    if (!steps.length) return node === optOut.match.equals;
    if (node == null || typeof node !== "object") return false;
    const [key, ...rest] = steps;
    if (key === "*") return Array.isArray(node) && node.some((x) => find(x, rest));
    return find(node[key], rest);
  };
  return find(parsed, optOut.match.path) ? parsed : null;
}
function edgeForward(m, edge, expected) {
  let parsed;
  try {
    if (!new URL(m.url).pathname.endsWith(edge.path) || typeof m.body !== "string") return null;
    parsed = JSON.parse(m.body);
  } catch (e) {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || !Object.hasOwn(parsed, "consent")) return null;
  if (!expected.some((v) => jsonEqual(v, parsed.consent))) return null;
  for (const path of edge.dropPaths) {
    let node = parsed;
    for (const key of path.slice(0, -1)) node = node && typeof node === "object" ? node[key] : void 0;
    if (node && typeof node === "object") delete node[path[path.length - 1]];
  }
  const body = edgeAllowBody(parsed, edge);
  const headers = {};
  for (const [k, v] of Object.entries(m.headers || {})) if (k.toLowerCase() !== "cookie") headers[k] = v;
  return { ...m, headers, body: JSON.stringify(body), init: { ...m.init || {}, credentials: "omit" } };
}
var filterStateEntries = (entries, pattern) => {
  const re = new RegExp(pattern);
  return entries.filter((e) => e && typeof e.key === "string" && re.test(e.key));
};
var isPlainJson = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
var jsonLeaf = (v, depth) => {
  if (v === null || ["string", "number", "boolean"].includes(typeof v)) return typeof v !== "number" || Number.isFinite(v);
  if (depth <= 0) return false;
  if (Array.isArray(v)) return v.every((x) => jsonLeaf(x, depth - 1));
  return isPlainJson(v) && Object.values(v).every((x) => jsonLeaf(x, depth - 1));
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
function jsonEqual(a, b2) {
  if (Object.is(a, b2)) return true;
  if (a == null || b2 == null || typeof a !== "object" || typeof b2 !== "object") return false;
  if (Array.isArray(a) !== Array.isArray(b2)) return false;
  if (Array.isArray(a)) return a.length === b2.length && a.every((v, i) => jsonEqual(v, b2[i]));
  const ka = Object.keys(a);
  return ka.length === Object.keys(b2).length && ka.every((k) => Object.hasOwn(b2, k) && jsonEqual(a[k], b2[k]));
}
function optOutForward(m, optOut, expected, companions = []) {
  const parsed = optOutParse(m, optOut);
  if (!parsed || !Object.hasOwn(parsed, "consent")) return null;
  if (!expected.some((v) => jsonEqual(v, parsed.consent))) return null;
  const kept = {};
  for (const key of optOut.forward) if (Object.hasOwn(parsed, key)) kept[key] = parsed[key];
  for (const key of optOut.forwardChecked || []) {
    if (!Object.hasOwn(parsed, key)) continue;
    const candidates = [];
    expected.forEach((v, i) => {
      if (!jsonEqual(v, parsed.consent)) return;
      const list = companions[i] && companions[i][key];
      if (Array.isArray(list)) candidates.push(...list);
    });
    const chosen = pickContained(candidates, parsed[key]);
    if (chosen !== void 0) kept[key] = chosen;
  }
  const fe = optOut.filterEntries;
  const st = kept.meta && isPlainJson(kept.meta) && isPlainJson(kept.meta.state) ? kept.meta.state : null;
  if (fe && st && Array.isArray(st.entries)) kept.meta = { ...kept.meta, state: { ...st, entries: filterStateEntries(st.entries, fe.keyPattern) } };
  return { ...m, body: JSON.stringify(kept) };
}
var isPlainObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
function mapContainedIn(a, b2) {
  if (!isPlainObject(a) || !isPlainObject(b2)) return false;
  return Object.keys(a).every((k) => {
    if (!Array.isArray(a[k]) || !Array.isArray(b2[k])) return false;
    const pool = [...b2[k]];
    return a[k].every((item) => {
      const at = pool.findIndex((x) => jsonEqual(x, item));
      if (at < 0) return false;
      pool.splice(at, 1);
      return true;
    });
  });
}
function pickContained(registered, wire) {
  const contained = registered.filter((r) => mapContainedIn(r, wire));
  const maximal = contained.filter((r) => !contained.some((o) => mapContainedIn(r, o) && !mapContainedIn(o, r)));
  return maximal.length ? maximal[maximal.length - 1] : void 0;
}
function stripInterceptedXdmBody(rawBody, denylist, onStripped, onError) {
  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch (e) {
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
    for (const k of keys) {
      if (!(k in obj2)) continue;
      const g = govern(obj2[k]);
      if (g !== obj2[k]) out = out === obj2 ? { ...obj2, [k]: g } : { ...out, [k]: g };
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
  } catch (e) {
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
var HTML_CONTENT_ITEM_SCHEMA = "https://ns.adobe.com/personalization/html-content-item";
function contentOf(x) {
  return x && x.content && typeof x.content === "object" ? x.content : x;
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
  return ALLOY_STOCK_ENDPOINTS.map((e) => e.replace(/^(https:\/\/[^/]+)\/ee\//, `$1/${edgeBasePath}/`));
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
      localStorage: Object.freeze(Object.fromEntries(local.map((k) => [k, k === decisioningKey ? DECISIONING_PURPOSES : ALLOY_STORAGE_PURPOSES.localStorage[k] || FUNCTIONAL]))),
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
  const p = params && typeof params === "object" ? params : {};
  const pzn = p.personalization && typeof p.personalization === "object" && !Array.isArray(p.personalization) ? p.personalization : {};
  const given = (v) => v !== void 0 && v !== null && !(Array.isArray(v) && v.length === 0);
  return given(p.decisionScopes) || given(pzn.decisionScopes) || given(pzn.surfaces) || pzn.defaultPersonalizationEnabled === true;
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
    const i = part.indexOf("=");
    if (i < 0 || part.slice(0, i).trim() !== name) continue;
    let value = part.slice(i + 1).trim();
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
var ERP_INTUIT_GROUP_PURPOSE_MAP = Object.freeze({
  4: ["ad_storage", "analytics_storage", "ad_user_data", "ad_personalization"]
});

// connectors/ga4/connector.js
var GA4_EVENTS = Object.freeze(["*"]);
var GA4_EGRESS_PURPOSES = Object.freeze(["analytics_storage"]);

// adapters/eds/decisions-exposure.js
var PROPOSITION_EXPOSURE_EVENT = "proposition_display";
function propositionOf(x) {
  if (x && typeof x === "object" && x.content && typeof x.content === "object" && ("scope" in x.content || "id" in x.content)) {
    return contentOf(x);
  }
  return x;
}
function mapPropositionToExposure(decisionOrProposition) {
  const p = propositionOf(decisionOrProposition);
  if (!p || typeof p !== "object") return null;
  const scope = p.scope;
  const propositionId = p.id;
  if (!scope || !propositionId) return null;
  const sd = p.scopeDetails || {};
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
      for (const d of decisions || []) report(d);
    }
  };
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
      for (let i = 0; i < value.length; i += 1) {
        const p = plainDataProblem(value[i], `${path}[${i}]`, seen);
        if (p) return p;
      }
      return null;
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) return `${path} is not a plain object`;
    for (const key of Object.keys(value)) {
      const p = plainDataProblem(value[key], `${path}.${key}`, seen);
      if (p) return p;
    }
    return null;
  } finally {
    seen.delete(value);
  }
}
function errorFromEnvelope(envelope) {
  const e = envelope || {};
  const out = new Error(String(e.message || "command failed"));
  if (e.name && e.name !== "Error") {
    out.alloyName = e.name;
    if (e.name !== "TypeError") out.name = e.name;
  }
  if (e.code !== void 0) out.code = e.code;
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
  worker.addEventListener("message", (e) => {
    const m = e && e.data || {};
    if (m.type === "phase" && m.name === "configured") {
      if (typeof m.configureSettled === "string" && m.configureSettled.startsWith("rejected")) return void fail2(`airlock command: the Alloy chamber failed to configure (${m.configureSettled})`);
      if (state !== "booting") return;
      state = "ready";
      for (const call of waiting.splice(0)) post(call);
    } else if (m.type === "fatal" && (m.phase === "load" || m.phase === "post-load" || m.phase === "config")) {
      fail2(`airlock command: the Alloy chamber was lost (${m.message || m.phase})`);
    } else if (m.type === COMMAND_RESULT_MESSAGE) {
      const call = pending.get(m.id);
      if (!call) return;
      pending.delete(m.id);
      if (m.error) call.reject(errorFromEnvelope(m.error));
      else call.resolve(m.result);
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
          } catch (e) {
            stored = false;
            try {
              if (typeof diagnose === "function") diagnose({ level: "warn", kind: "decisions", disposition: "view-cache-failed", reason: `storing the applyResponse view propositions failed (${e && e.message || e})` });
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
    const m = IDENTITY_KEY.exec(out);
    if (!m) return out;
    const idx = m.index;
    let start = idx;
    for (let i = idx - 1, depth = 0; i >= 0 && i >= idx - OBJECT_WINDOW; i--) {
      const c = out[i];
      if (c === "}") depth++;
      else if (c === "{") {
        if (depth === 0) {
          start = i;
          break;
        }
        depth--;
      }
    }
    let end = out.length;
    for (let j = idx, depth = 0; j < out.length && j < idx + OBJECT_WINDOW; j++) {
      const c = out[j];
      if (c === "{") depth++;
      else if (c === "}") {
        if (depth === 0) {
          end = j + 1;
          break;
        }
        depth--;
      }
      if (j === idx + OBJECT_WINDOW - 1) end = j + 1;
    }
    const span = out.slice(start, end).replace(VALUE_FIELD, "$1[redacted]");
    out = out.slice(0, start) + span + out.slice(end);
    from = start + span.length;
  }
}
var redact = (text) => redactIdentityObjects(text.replace(/\b(Bearer|Basic)\s+[\w.~+/=-]+/gi, "$1 [redacted]").replace(/\b([\w-]{0,64}(?:authorization|token|secret|password|api[_-]?key))(\\*["']?\s*[:=]\s*\\*["']?)[^\s"',}\\]+/gi, "$1$2[redacted]").replace(/(\bkndctr_[\w-]{0,64}_identity\\*["']?(?:\s*[:=]\s*|%3[Dd])\\*["']?)[^\s"';,}%\\]+/gi, "$1[redacted]")).replace(/(?<!\d)\d{20,}(?!\d)/g, "[redacted-id]");
function scrubDebugLog(message) {
  const m = message || {};
  if (!LEVELS.has(m.level) || !Array.isArray(m.args)) return null;
  const args = m.args.slice(0, MAX_ARGS).map((a) => {
    const text = String(a).replace(CONTROL, "");
    return redact(text.length > MAX_LEN ? text.slice(0, MAX_LEN).replace(/\d+$/, "") : text);
  });
  return { level: m.level, args };
}
function relayDebugLog(worker, sink = globalThis.console) {
  worker.addEventListener("message", (e) => {
    const m = e && e.data;
    if (!m || m.type !== DEBUG_LOG_MESSAGE) return;
    const line = scrubDebugLog(m);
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
    const names = Array.from(el.attributes || []).map((a) => a.name);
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
var isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
var IDS_ATTR = "data-adobe-proposition-ids";
function isViewProposition(p) {
  if (!isObject(p) || typeof p.scope !== "string" || p.scope === VIEW_SCOPE2 || /^web:\/\//.test(p.scope)) return false;
  const details = isObject(p.scopeDetails) ? p.scopeDetails : {};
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
      for (const p of propositions) {
        const key = p.scope.toLowerCase();
        byName.set(key, [...byName.get(key) || [], p]);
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
      const p = Promise.resolve(run).catch(() => {
      });
      pending.add(p);
      p.then(() => pending.delete(p));
      return p;
    },
    async settled() {
      while (pending.size) await Promise.all([...pending]);
    }
  };
}
function selectAll(doc, selector, root) {
  const parts = String(selector).split(/:eq\((\d+)\)/);
  let nodes = [root || doc];
  for (let i = 0; i < parts.length; i += 2) {
    const css = parts[i].trim();
    const index = parts[i + 1];
    if (css) {
      const next = [];
      for (const n of nodes) {
        const found = n.querySelectorAll(css);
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
  } catch (e) {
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
      } catch (e) {
        finish();
      }
    });
    const timer = setTimeout(finish, timeoutMs);
    observer.observe(doc.documentElement || doc, { childList: true, subtree: true });
  });
}
var toPx = (v) => String(v).endsWith("px") ? v : `${v}px`;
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
    for (const [k, v] of Object.entries(style)) {
      el.style.setProperty(k.replace(/[A-Z]/g, (c) => `-${c.toLowerCase()}`), String(v), priority || "");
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
        for (const n of fragmentNodes(content)) el.insertBefore(n, first);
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
        if (parent) for (const n of fragmentNodes(content)) parent.insertBefore(n, ref);
        return true;
      }
      case "setText":
        el.textContent = String(content == null ? "" : content);
        return true;
      case "setAttribute":
        if (isObject(content)) for (const [k, v] of Object.entries(content)) {
          const tag = String(el.tagName).toLowerCase();
          const risky = /^on/i.test(k) || /^(srcdoc|data|http-equiv|formaction)$/i.test(k) || /^(script|iframe|object|embed|base|meta|link)$/.test(tag) || /^(href|src|action|xlink:href|poster|background|ping)$/i.test(k) && isDangerousUrl(v);
          if (risky) {
            warn(`setAttribute "${k}" on <${tag}> refused by the sanitizer policy`);
            continue;
          }
          el.setAttribute(k, String(v));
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
        for (const k of ["left", "top"]) if (k in style) style[k] = toPx(style[k]);
        setStyle(el, style, priority);
        return true;
      }
      case "resize": {
        const { priority, ...style } = isObject(content) ? content : {};
        for (const k of ["width", "height"]) if (k in style) style[k] = toPx(style[k]);
        setStyle(el, style, priority);
        return true;
      }
      case "rearrange": {
        const { from, to } = isObject(content) ? content : {};
        const kids = [...el.children];
        const a = kids[from];
        const b2 = kids[to];
        if (a && b2) {
          if (from < to) b2.after(a);
          else b2.before(a);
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
    if (INSERT_ACTIONS.has(type)) return inserted.filter((n) => n && n.tagName);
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
    const have = metas.find((m) => m.id === proposition.id);
    if (!have) metas.push({ id: proposition.id, scope: proposition.scope, scopeDetails: proposition.scopeDetails, scopeType, provider, items: [{ id: item.id }] });
    else if (!have.items.some((i) => i.id === item.id)) have.items.push({ id: item.id });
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
          for (const t of decorationTargets(type, el, content, before)) decorate(t, item, proposition);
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
      } catch (e) {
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
      } catch (e) {
        problem("redirect-display-failed", `the redirect could not navigate (${e && e.message || e})`);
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
      } catch (e) {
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
    } catch (e) {
      pending = Promise.reject(e);
    }
    pending.then(
      settle((r) => {
        if (!(r && r.sent)) problem("redirect-display-failed", `the redirect display notification was not sent (${r && r.reason || "unknown"}); redirecting without it`);
      }),
      settle((e) => problem("redirect-display-failed", `the redirect display notification failed (${e && e.message || e}); redirecting without it`))
    );
    return true;
  }
  async function render(propositions, { metadata = {} } = {}) {
    const out = [];
    const displayed = [];
    let redirected = false;
    const list = Array.isArray(propositions) ? propositions : [];
    const onlyProposition = redirecting ? null : list.find((p) => selectsRedirect(p));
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
        } catch (e) {
          warn(`item ${item && item.id} failed to render: ${e && e.message}`, { scope: proposition.scope });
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
  const dedupe = (metas) => metas.filter((m, i) => metas.findIndex((o) => JSON.stringify(o) === JSON.stringify(m)) === i);
  const viewOf = (metas) => {
    const v = metas.find((m) => m.scopeType === "view");
    return v ? v.scope : void 0;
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
        } catch (e) {
          node = null;
          break;
        }
      }
      if (!node) continue;
      const metas = Object.entries(byProposition).map(([id, m]) => ({ id, ...m }));
      const labelled = metas.find((m) => m.trackingLabel);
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
    for (const id of ids) for (const m of interactions.get(id) || []) {
      const have = merged.get(m.id);
      if (!have) merged.set(m.id, { ...m, items: [...m.items] });
      else for (const i of m.items) if (!have.items.some((x) => x.id === i.id)) have.items.push(i);
    }
    const kept = [...merged.values()].filter((m) => autoCollect[m.provider] === "always" || autoCollect[m.provider] === "decoratedElementsOnly" && (label || token));
    if (!kept.length) return out;
    return { metas: kept.map(strip), label, token, viewName: viewOf(kept) };
  }
  function collectInteraction(target) {
    const parts = [collectInteractions(target), collectClicks(target)];
    const out = { metas: [], label: "", token: void 0, viewName: void 0 };
    for (const p of parts) {
      out.metas.push(...p.metas);
      out.label = out.label || p.label || "";
      out.token = out.token || p.token;
      out.viewName = out.viewName || p.viewName;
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
var isDomLike = (v) => typeof v.nodeType === "number" && typeof v.nodeName === "string";
var PRIMITIVE = ["string", "number", "boolean"];
function dataOnly(v, nodes, seen, depth = 0) {
  if (depth > 20) throw new Error("replacement is nested too deeply");
  if (v === null || PRIMITIVE.includes(typeof v)) return v;
  if (typeof v !== "object" || nodes.includes(v)) return OMIT;
  if (seen.includes(v)) throw new Error("replacement contains a cycle");
  if (Array.isArray(v)) {
    seen.push(v);
    const arr = [];
    for (let i = 0; i < v.length; i++) {
      const c = dataOnly(v[i], nodes, seen, depth + 1);
      arr.push(c === OMIT ? null : c);
    }
    seen.pop();
    return arr;
  }
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null || isDomLike(v)) return OMIT;
  seen.push(v);
  const out = {};
  for (const k of Object.keys(v)) {
    if (k === "__proto__") continue;
    const c = dataOnly(v[k], nodes, seen, depth + 1);
    if (c !== OMIT) Object.defineProperty(out, k, { value: c, enumerable: true, writable: true, configurable: true });
  }
  seen.pop();
  return out;
}
function plainObject(v, nodes = []) {
  if (v === void 0 || v === null) return void 0;
  const c = dataOnly(v, nodes, []);
  if (c === OMIT || c === null || typeof c !== "object" || Array.isArray(c)) throw new Error("replacement is not a plain-data object");
  return c;
}

// adapters/eds/link-click.js
var DEFAULT_DOWNLOAD_QUALIFIER = "\\.(exe|zip|wav|mp3|mov|mpg|avi|wmv|pdf|doc|docx|xls|xlsx|ppt|pptx)$";
var LANDMARK = /^(HEADER|MAIN|FOOTER|NAV)$/i;
var UNSUPPORTED = /^(SCRIPT|STYLE|LINK|CANVAS|NOSCRIPT|#COMMENT)$/i;
var clean = (s) => s && String(s).replace(/\s+/g, " ").trim() || "";
var stripQueryHash = (u) => {
  const q = u.indexOf("?");
  const h = u.indexOf("#");
  return q >= 0 && (q < h || h < 0) ? u.substring(0, q) : h >= 0 ? u.substring(0, h) : u;
};
var isLink = (e) => !!e.href && (e.tagName === "A" || e.tagName === "AREA") && !(e.onclick && e.protocol && e.protocol.toLowerCase().indexOf("javascript") >= 0);
var isSubmit = (e) => e.tagName === "INPUT" && (e.getAttribute("type") === "submit" || e.getAttribute("type") === "image" && e.src) || e.tagName === "BUTTON" && e.type === "submit";
function findClickable(el) {
  let n = el;
  while (n && (!n.nodeName || n.nodeName !== "BODY")) {
    if (isLink(n) || !!n.onclick || isSubmit(n)) return n;
    n = n.parentNode;
  }
  return null;
}
function supportedNodes(node, acc = { nodes: [], unsupported: false }) {
  if (node && node.nodeName && UNSUPPORTED.test(node.nodeName)) {
    acc.unsupported = true;
    return acc;
  }
  acc.nodes.push(node);
  for (const c of Array.from(node && node.childNodes || [])) supportedNodes(c, acc);
  return acc;
}
function linkName(el) {
  let name = clean(el.innerText || el.textContent);
  const { nodes, unsupported } = supportedNodes(el);
  if (!name || unsupported) {
    const f = { texts: [] };
    for (const n of nodes) {
      if (n.getAttribute) {
        f.alt = f.alt || clean(n.getAttribute("alt"));
        f.title = f.title || clean(n.getAttribute("title"));
        f.inputValue = f.inputValue || (n.tagName === "INPUT" ? clean(n.getAttribute("value")) : "");
        f.imgSrc = f.imgSrc || (n.tagName === "IMG" ? clean(n.getAttribute("src")) : "");
        f.ariaLabel = f.ariaLabel || clean(n.getAttribute("aria-label"));
        f.name = f.name || clean(n.getAttribute("name"));
      }
      if (n.nodeValue) f.texts.push(n.nodeValue);
    }
    name = clean(f.texts.join("")) || f.alt || f.title || f.inputValue || f.imgSrc || f.ariaLabel || f.name;
  }
  return name || "";
}
function linkRegion(el) {
  let n = el.parentNode;
  while (n) {
    const r = clean(n.id || n.role === "region" && n["aria-label"] || (n.nodeName && LANDMARK.test(n.nodeName) ? n.nodeName : ""));
    if (r) return r;
    n = n.parentNode;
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
var isFn = (f) => typeof f === "function";
var FILTER_THREW = /* @__PURE__ */ Symbol("filter-threw");
function elementSnapshot(node) {
  const snap = { tagName: String(node.nodeName || ""), id: String(node.id || ""), className: typeof node.className === "string" ? node.className : "", href: typeof node.href === "string" ? node.href : "", text: String(node.textContent || "").trim().slice(0, 256), attributes: {} };
  try {
    const attrs = node.attributes ? Array.from(node.attributes).slice(0, 32) : [];
    for (const a of attrs) snap.attributes[a.name] = String(a.value).slice(0, 1024);
  } catch (e) {
  }
  return snap;
}
var obj = (v) => v && typeof v === "object" ? v : void 0;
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
    } catch (e) {
      return null;
    }
  };
  const drop = (st) => {
    try {
      st.removeItem(persist.key);
    } catch (e) {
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
    } catch (e) {
      return;
    }
    if (raw === null || raw === void 0 || raw === "") return;
    let v;
    try {
      v = JSON.parse(raw);
    } catch (e) {
      drop(st);
      return;
    }
    const plain = v && typeof v === "object" && !Array.isArray(v) && Object.keys(v).length <= 8 && Object.values(v).every((x) => x === void 0 || x === null || ["string", "number", "boolean"].includes(typeof x));
    const pageOnly = plain && Object.keys(v).every((k) => k === "pageName" || k === "pageIDType");
    if (pageOnly) return;
    if (plain && (valid(v) || mapValid(v))) {
      if (!pending) pending = v;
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
    } catch (e) {
    }
  };
  const savePage = (pageName, pageIDType) => save({ pageName, pageIDType });
  const SAVED = /* @__PURE__ */ Symbol("saved");
  const sameHost = (u) => {
    try {
      return new URL(u).hostname.toLowerCase() === String(win.location && win.location.hostname || "").toLowerCase();
    } catch (e) {
      return false;
    }
  };
  const ok = (v) => !!v && ["string", "number", "boolean"].includes(typeof v);
  const valid = (p) => ok(p.linkUrl) && ok(p.linkType) && ok(p.linkName) && ok(p.linkRegion);
  const mapValid = (p) => ok(p.pageName) && ok(p.linkName) && ok(p.linkRegion) && p.pageIDType !== void 0 && p.pageIDType !== null && ["string", "number", "boolean"].includes(typeof p.pageIDType);
  const enabled = (type) => !(type === "download" && !cc.downloadLinkEnabled || type === "exit" && !cc.externalLinkEnabled || type === "other" && !cc.internalLinkEnabled);
  const diagnose = (record) => {
    if (typeof onDiagnostic === "function") {
      try {
        onDiagnostic({ level: "warn", ...record });
      } catch (e) {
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
    } catch (e) {
    }
  };
  const linkClick = (target) => {
    const el = findClickable(target);
    if (!el) return null;
    const url = (() => {
      try {
        return new URL(el.href || "", win.location.href).href;
      } catch (e) {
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
    return chamberFilter.run(req).then((v) => {
      if (v.result === "none") return complete(target, el, props, props);
      if (v.result === "threw") {
        diagnoseThrew(v.option, v.message);
        return FILTER_THREW;
      }
      if (v.result === "invalid") {
        diagnoseInvalid(v.option, v.reason);
        return null;
      }
      if (v.result === "drop") return null;
      if (legacyOnly) return fromLegacy(target, el, props, v.xdm, v.data);
      return complete(target, el, props, { ...props, ...v.props || {} });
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
        } catch (e) {
          diagnoseThrew(option, e && e.message ? e.message : String(e));
          return null;
        }
      };
      if (modernFilter) {
        const f = { ...props, clickedElement: target };
        const r = call(modernFilter, f);
        if (!r) return FILTER_THREW;
        if (r.value === false) return null;
        effective = {};
        try {
          for (const k of Object.keys(props)) effective[k] = f[k];
        } catch (e) {
          diagnoseInvalid(option, `${option} left properties that could not be read (${e && e.message ? e.message : String(e)}); the link click was not sent`);
          return null;
        }
      } else {
        const opts = { clickedElement: target };
        if (valid(props)) opts.xdm = buildXdm(props);
        if (mapValid(props)) opts.data = buildData(props);
        if (opts.xdm || opts.data) {
          const r = call(legacyFilter, opts);
          if (!r) return FILTER_THREW;
          if (r.value === false) return null;
          try {
            const nodes = [target, el];
            xdm = plainObject(opts.xdm, nodes);
            data = plainObject(opts.data, nodes);
          } catch (e) {
            diagnoseInvalid(option, `${option} left an xdm/data that is not plain data (${e.message}); the link click was not sent`);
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
    const p = pending;
    pending = null;
    if (!p || !event || !event.params || !consentOpen()) return { event };
    const xp = event.params;
    const pageName = xp.xdm && xp.xdm.web && xp.xdm.web.webPageDetails && xp.xdm.web.webPageDetails.name || xp.page_title;
    if (pageName) savePage(pageName, 1);
    else savePage(p.pageName, p.pageIDType);
    const prm = event.params;
    const withXdm = valid(p);
    const withMap = mapValid(p);
    if (!withXdm && !withMap) return { event };
    const am = withMap ? buildData(p).__adobe.analytics.contextData.a.activitymap : null;
    const mapOnly = !withXdm;
    const merged = (d) => {
      const an = d.__adobe && d.__adobe.analytics || {};
      const cd = an.contextData || {};
      const a = cd.a || {};
      return { ...d, __adobe: { ...d.__adobe, analytics: { ...an, contextData: { ...cd, a: { ...a, activitymap: { ...am, ...a.activitymap || {} } } } } } };
    };
    const token = { link: p, gen, used: false };
    if (mapOnly) return { event: { ...event, params: { ...prm, data: merged(prm.data || {}) } }, token };
    const wi = buildXdm(p).web.webInteraction;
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
    accept(m) {
      if (!m || typeof m !== "object") return;
      if (m.type === "phase" && m.name === "install") state.engaged = true;
      if (m.type === "link-filters") markKnown(m.modern, m.legacy);
      else if (m.type === "fatal") markKnown(false, false);
      else if (m.type === "link-filter-result" && typeof m.id === "number") {
        const w = waiting.get(m.id);
        if (!w) return;
        waiting.delete(m.id);
        clearTimeout(w.timer);
        w.resolve(m.verdict && typeof m.verdict === "object" ? m.verdict : { result: "invalid", reason: "the chamber's link filter answer was not data" });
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
        } catch (e) {
          waiting.delete(id);
          clearTimeout(timer);
          resolve({ result: "invalid", reason: `the link filter request could not be sent (${e && e.message ? e.message : String(e)})` });
        }
      });
    }
  };
}

// adapters/eds/before-event-send.js
var ALLOY_VERSION = "2.31.1";
var DEFAULT_GROUPS = ["web", "device", "environment", "placeContext"];
var isObject2 = (v) => !!v && typeof v === "object" && !Array.isArray(v);
var clone = (v) => v === void 0 ? void 0 : JSON.parse(JSON.stringify(v));
function stockContextXdm(context, groups = DEFAULT_GROUPS) {
  const on = (g) => !Array.isArray(groups) || groups.includes(g);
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
  for (const [k, v] of Object.entries(over)) out[k] = isObject2(v) && isObject2(out[k]) ? merge(out[k], v) : clone(v);
  return out;
}
function withoutUntouchedContext(edited, contextXdm, pageXdm) {
  if (!isObject2(edited)) return edited;
  const out = {};
  for (const [k, v] of Object.entries(edited)) {
    if (!(k in contextXdm)) {
      out[k] = v;
      continue;
    }
    if (isObject2(v) && isObject2(contextXdm[k])) {
      const sub = withoutUntouchedContext(v, contextXdm[k], isObject2(pageXdm) ? pageXdm[k] : void 0);
      if (Object.keys(sub).length) out[k] = sub;
    } else if (JSON.stringify(v) !== JSON.stringify(contextXdm[k]) || isObject2(pageXdm) && k in pageXdm) {
      out[k] = v;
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
  } catch (e) {
    diagnose({ level: "warn", kind: "hook-threw", option: "onBeforeEventSend", reason: `onBeforeEventSend threw (${String(e && e.message || e)}); the event is dropped` });
    return { dropped: true, xdm, error: e };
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

// connectors/helix-rum/connector.js
var DEFAULT_WEIGHT = RATE_WEIGHTS.medium;
var HELIX_RUM_EVENTS = Object.freeze(["top", "error", "cwv"]);
var HELIX_RUM_EGRESS_PURPOSES = Object.freeze(["measurement"]);

// ../../node_modules/web-vitals/dist/web-vitals.attribution.js
var b = (t, n, e = {}) => {
  try {
    const o = t.filter((t2) => PerformanceObserver.supportedEntryTypes.includes(t2));
    if (o.length > 0) {
      const t2 = new PerformanceObserver((t3) => {
        queueMicrotask(() => {
          const e2 = t3.getEntries();
          o.length > 1 && e2.sort((t4, n2) => t4.startTime + t4.duration - (n2.startTime + n2.duration)), n(e2);
        });
      });
      for (const n2 of o) t2.observe({ type: n2, buffered: true, ...e });
      return t2;
    }
  } catch {
  }
};
var I = 1 / 0;
var H = 50;
var V = [];
b(["resource"], (t) => {
  for (const n of t) V.push(n), V.length > H && V.shift();
});

// adapters/eds/chamber-config.js
var FILE = "airlock/chambers/alloy.config.js";
function chamberConfigBootError(detail) {
  const d = detail && typeof detail === "object" ? detail : {};
  const message = String(d.message == null ? "" : d.message);
  if (d.code === "chamber-config-key" || d.code === "chamber-config-conflict") return Object.assign(new Error(message), { code: d.code });
  if (d.name === "NetworkError") {
    return new Error(`airlock bootAlloy: chamber config ${FILE} is required but could not be loaded (${message}); create it (defineChamberConfig({}) is enough)`);
  }
  return new Error(`airlock bootAlloy: chamber config ${FILE} failed to load: ${message}`);
}
var CLICK_DATA_KEYS = ["internalLinkEnabled", "externalLinkEnabled", "downloadLinkEnabled", "eventGroupingEnabled", "sessionStorageEnabled"];
function pageClickData(clickCollection) {
  if (!clickCollection || typeof clickCollection !== "object") return {};
  const out = {};
  for (const k of CLICK_DATA_KEYS) if (typeof clickCollection[k] === "boolean") out[k] = clickCollection[k];
  return Object.keys(out).length ? { clickCollection: out } : {};
}
var FILE_PATH = "airlock/chambers/alloy.config.js";
var isObject3 = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
var sameData = (a, b2) => {
  try {
    return JSON.stringify(a) === JSON.stringify(b2);
  } catch {
    return false;
  }
};
var show = (v) => {
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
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
  const entries = Array.isArray(value) ? value.map((v, i) => [`${path}[${i}]`, v]) : Object.keys(value).map((k) => [path ? `${path}.${k}` : k, value[k]]);
  for (const [p, v] of entries) {
    const found = findConfigFunction(v, p, seen);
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
  const topId = DATASTREAM_KEYS.map((k) => opts[k]).find((v) => v !== void 0);
  const overId = DATASTREAM_KEYS.map((k) => cc[k]).find((v) => v !== void 0);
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
  const adobe = entries.find((c) => c && c.standard === "Adobe" && c.value && typeof c.value === "object");
  if (!adobe) return null;
  const v = adobe.value;
  const verdict = (x) => x && x.val === "y" ? "granted" : "denied";
  const out = {};
  if (v.collect) out.analytics_storage = verdict(v.collect);
  if (v.personalize && v.personalize.content) out.personalization = verdict(v.personalize.content);
  return Object.keys(out).length ? out : null;
}
function isEdgeConsent(consent) {
  try {
    return Array.isArray(consent) && consent.some((c) => c && typeof c === "object" && (typeof c.standard === "string" && c.standard.startsWith("IAB TCF") || c.standard === "Adobe" && c.version === "1.0"));
  } catch {
    return false;
  }
}
function classifyAdobeConsent(consent) {
  let plain = null;
  let problem;
  try {
    problem = plainDataProblem(consent, "consent");
  } catch (e) {
    problem = `consent could not be inspected (${e && e.message})`;
  }
  if (!problem) {
    try {
      plain = JSON.parse(JSON.stringify(consent));
    } catch (e) {
      problem = `consent could not be copied (${e && e.message})`;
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
  const adobe = plain.filter((c) => c && c.standard === "Adobe");
  if (adobe.length !== 1) return fallback("more than one Adobe consent entry");
  const [entry] = adobe;
  if (plain[0] !== entry) return fallback("the Adobe consent entry is not the first entry");
  if (entry.version !== "2.0") return fallback(`Adobe consent version ${JSON.stringify(entry.version)} is not "2.0"`);
  const yn = (x) => Boolean(x) && typeof x === "object" && (x.val === "y" || x.val === "n");
  const v = entry.value;
  if (!yn(v.collect)) return fallback('collect has no val of exactly "y" or "n"');
  if (v.personalize && v.personalize.content !== void 0 && !yn(v.personalize.content)) return fallback('personalize.content has no val of exactly "y" or "n"');
  return { kind: "send", vector, consent: plain };
}
var clone2 = (x) => x === void 0 ? void 0 : JSON.parse(JSON.stringify(x));
var FLAG_KEYS = /* @__PURE__ */ new Set(["defaultPersonalizationEnabled", "sendDisplayEvent", "includeRenderedPropositions", "decisionScopes", "surfaces"]);
var opaque = (v) => typeof v === "function" || typeof v === "symbol";
var lenient = (v) => {
  try {
    return structuredClone(v);
  } catch {
    return clone2(v);
  }
};
function rejectOpaqueEntries(root) {
  const seen = /* @__PURE__ */ new Set();
  const walk = (v) => {
    if (opaque(v)) structuredClone(v);
    if (v === null || typeof v !== "object" || seen.has(v)) return;
    seen.add(v);
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) walk(v[i]);
      return;
    }
    for (const k of Object.keys(v)) walk(v[k]);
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
  return Array.from(arr, (e) => e).map((e) => {
    if (e === void 0 || e === null || typeof e === "string") return e;
    let c;
    try {
      c = lenient(e);
    } catch {
      return {};
    }
    return c === null || typeof c === "string" ? {} : c;
  });
};
var flagClone = (v) => {
  const c = lenient(v);
  const object = v !== null && typeof v === "object";
  return object && (c === null || typeof c !== "object" || Array.isArray(c) !== Array.isArray(v)) ? {} : c;
};
var isIndex = (k) => {
  const c = k.charCodeAt(0);
  return c >= 48 && c <= 57 && /^(0|[1-9]\d*)$/.test(k) && Number(k) < 4294967295;
};
var replayFailure = (st, v, depth) => {
  const f = st.failed.get(v);
  if (!f) return;
  if (f.e instanceof RangeError && depth < f.depth) {
    st.failed.delete(v);
    return;
  }
  st.at = f.at;
  throw f.e;
};
var fail = (v, e, seen, st, depth, leaf) => {
  if (!leaf) {
    if (st.at === void 0) st.at = depth;
    seen.delete(v);
    st.failed.set(v, { e, at: st.at, depth });
    throw e;
  }
  st.at = void 0;
  let fallback;
  try {
    fallback = clone2(v);
  } catch {
    fallback = {};
  }
  seen.set(v, fallback);
  return fallback;
};
var walkArray = (v, out, seen, st, depth) => {
  for (let i = 0; i < v.length; i++) {
    const e = v[i];
    out[i] = opaque(e) ? null : stripOpaque(e, seen, st, depth + 1);
  }
  for (const k of Object.keys(v)) {
    if (isIndex(k)) continue;
    const e = v[k];
    if (!opaque(e)) out[k] = stripOpaque(e, seen, st, depth + 1);
  }
};
var stripOpaque = (v, seen, st, depth) => {
  if (v === null || typeof v !== "object") return v;
  if (st.failed.size) replayFailure(st, v, depth);
  if (seen.has(v)) return seen.get(v);
  try {
    return structuredClone(v);
  } catch {
  }
  let leaf = false;
  try {
    const plain = depth > 0 && Object.getPrototypeOf(v) === Object.prototype;
    const isArray = Array.isArray(v);
    leaf = depth > 0 && !plain && !isArray;
    const out = isArray ? [] : {};
    seen.set(v, out);
    if (isArray) walkArray(v, out, seen, st, depth);
    else for (const k of Object.keys(v)) {
      const e = v[k];
      if (!opaque(e)) out[k] = stripOpaque(e, seen, st, depth + 1);
    }
    return out;
  } catch (e) {
    return fail(v, e, seen, st, depth, leaf);
  }
};
var contextClone = (v) => {
  const st = { at: void 0, failed: /* @__PURE__ */ new Map() };
  try {
    return stripOpaque(v, /* @__PURE__ */ new Map(), st, 0);
  } catch (e) {
    if (!(e instanceof RangeError) || st.at === void 0 || st.at < 1e3) throw e;
    return clone2(v);
  }
};
var isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
var nil = (v) => v === void 0 || v === null;
var strList = (v) => nil(v) || Array.isArray(v) && v.every((x) => nil(x) || typeof x === "string") && new Set(v).size === v.length;
var identityMapRejected = (m) => {
  if (nil(m)) return false;
  if (!isObj(m)) return true;
  return Object.values(m).some((list) => !Array.isArray(list) || list.some((e) => !nil(e) && (!isObj(e) || !(nil(e.authenticatedState) || ["ambiguous", "authenticated", "loggedOut"].includes(e.authenticatedState)) || !(nil(e.id) || typeof e.id === "string") || !(nil(e.primary) || typeof e.primary === "boolean") || !(nil(e.xid) || typeof e.xid === "string") || !(nil(e.namespace) || isObj(e.namespace) && Object.keys(e.namespace).every((k) => k === "code") && (nil(e.namespace.code) || typeof e.namespace.code === "string")) || Object.keys(e).some((k) => !["authenticatedState", "id", "namespace", "primary", "xid"].includes(k)))));
};
function wireIdentityMap(m) {
  if (nil(m) || !isObj(m)) return null;
  const out = {};
  for (const [k, list] of Object.entries(m)) if (Array.isArray(list) && list.length) out[k] = clone2(list);
  return Object.keys(out).length ? out : null;
}
var STOCK_OPTION_KEYS = /* @__PURE__ */ new Set(["type", "xdm", "data", "documentUnloading", "renderDecisions", "decisionScopes", "personalization", "datasetId", "mergeId", "edgeConfigOverrides", "initializePersonalization", "advertising"]);
var advertisingRejected = (a) => !nil(a) && (!isObj(a) || !(nil(a.handleAdvertisingData) || ["disabled", "wait", "auto"].includes(a.handleAdvertisingData)));
var personalizationRejected = (p) => {
  if (nil(p)) return false;
  if (!isObj(p)) return true;
  return ["sendDisplayEvent", "includeRenderedPropositions", "defaultPersonalizationEnabled"].some((k) => !nil(p[k]) && typeof p[k] !== "boolean") || !strList(p.decisionScopes) || !strList(p.surfaces) || !(nil(p.decisionContext) || isObj(p.decisionContext));
};
function clonePersonalization(p) {
  if (p === void 0 || p === null) return void 0;
  if (opaque(p)) return structuredClone(p);
  if (typeof p !== "object" || Array.isArray(p)) return structuredClone(p);
  const out = {};
  const copy = {};
  const order = [];
  for (const k of Object.keys(p)) {
    const v = p[k];
    if (v === void 0) continue;
    if (FLAG_KEYS.has(k)) out[k] = opaque(v) ? structuredClone(v) : (k === "decisionScopes" || k === "surfaces") && Array.isArray(v) ? scopeListClone(v, true) : flagClone(v);
    else if (k === "decisionContext") out[k] = opaque(v) ? structuredClone(v) : contextClone(v);
    else {
      try {
        const s = JSON.stringify(v);
        if (s !== void 0) copy[k] = JSON.parse(s);
      } catch {
      }
    }
    order.push(k);
  }
  const result = {};
  for (const k of order) {
    if (k in out) result[k] = out[k];
    else if (k in copy) result[k] = copy[k];
  }
  return result;
}
var CONSUMED_OPTIONS = /* @__PURE__ */ new Set(["xdm", "data", "type", "documentUnloading", "decisionScopes", "personalization", "renderDecisions", "edgeConfigOverrides", "datasetId"]);
function cloneUnknownOptions(options) {
  const extra = {};
  let any = false;
  for (const k of Object.keys(options)) {
    if (CONSUMED_OPTIONS.has(k) || options[k] === void 0) continue;
    Object.defineProperty(extra, k, { value: options[k], enumerable: true, writable: true, configurable: true });
    any = true;
  }
  return any ? structuredClone(extra) : void 0;
}
function createLibraryAlloyBridge(handle, opts = {}) {
  const { onBeforeEventSend, ...rest } = opts || {};
  return buildAlloyBridge(handle, rest, typeof onBeforeEventSend === "function" ? onBeforeEventSend : null);
}
function buildAlloyBridge(handle, opts, libraryHook) {
  let onBeforeEventSend = libraryHook;
  const getContext = typeof opts.getContext === "function" ? opts.getContext : () => collectStockContext();
  const diagnose = typeof opts.onDiagnostic === "function" ? opts.onDiagnostic : (r) => console.warn(r);
  let contextGroups;
  const configure = (options = {}) => {
    const fn = findConfigFunction(options);
    if (fn) return Promise.reject(new Error(functionInConfigMessage(fn)));
    if (Array.isArray(options.context)) contextGroups = options.context.filter((g) => typeof g === "string");
    return Promise.resolve({});
  };
  const sendEvent2 = async (options = {}) => {
    if (typeof options === "function" || typeof options === "symbol") structuredClone(options);
    if (options === null || typeof options !== "object" || Array.isArray(options)) throw new Error("airlock sendEvent: options must be a plain object");
    const { xdm, data, type, documentUnloading, decisionScopes, personalization, renderDecisions, edgeConfigOverrides, datasetId } = options;
    const notObject = (v) => v != null && (typeof v !== "object" || Array.isArray(v));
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
        for (const k of Object.keys(options)) {
          if (STOCK_OPTION_KEYS.has(k)) continue;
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
      for (const k of Object.keys(edgeConfigOverrides)) {
        const v = edgeConfigOverrides[k];
        if (v === void 0) continue;
        let c;
        try {
          c = clone2(v);
        } catch {
          c = void 0;
        }
        if (c === void 0) diagnose({ level: "warn", kind: "unsupported-option", option: "edgeConfigOverrides", reason: `the per-event config override "${k}" is not serialisable and was not carried`, keys: [k] });
        else Object.defineProperty(copy, k, { value: c, enumerable: true, writable: true, configurable: true });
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
        return sendEvent2(options);
      case "setConsent":
        return setConsent(options);
      case "applyPropositions":
        if (!options || !Array.isArray(options.propositions) || options.propositions.length === 0) return Promise.resolve({ propositions: [] });
        return handle.applyPropositions(options);
      case "subscribeRulesetItems":
        return handle.subscribeRulesetItems(options);
      // Bug 009: report the page's configured onBeforeEventSend as stock does, merged host-side into a copy of the reply.
      case "getLibraryInfo":
        return handle.command(command, options).then((r) => withConfigFunctionText(r, { onBeforeEventSend }));
      default:
        return handle.command(command, options);
    }
  };
}

// adapters/eds/index.js
function writeBackCookie(reconciled, withAttrs, doc = typeof document === "undefined" ? void 0 : document, secureCtx = typeof isSecureContext !== "undefined" && isSecureContext === true) {
  try {
    if (!doc) return;
    doc.cookie = secureCtx && typeof withAttrs === "string" ? withAttrs : reconciled;
  } catch (e) {
  }
}
function decisionDiagnostic(record) {
  const fn = record.level === "error" ? console.error : console.warn;
  fn("airlock:", record);
}
function deriveDecisionScopes(placements, reserved) {
  const fromPlacements = Array.isArray(placements) ? placements.map((p) => p && p.scope) : [];
  const fromReserved = reserved && typeof reserved === "object" ? Object.keys(reserved) : [];
  const out = [];
  const seen = /* @__PURE__ */ new Set();
  for (const s of [...fromPlacements, ...fromReserved]) {
    if (typeof s === "string" && s && !seen.has(s)) {
      seen.add(s);
      out.push(s);
    }
  }
  return out;
}
function noteAttempts(ctx, rendered) {
  if (!ctx) return;
  ctx.attempts = ctx.attempts || /* @__PURE__ */ new Map();
  for (const p of rendered || []) {
    if (!isViewProposition(p)) continue;
    const key = p.scope.toLowerCase();
    ctx.attempts.set(key, ctx.attempts.get(key) || p.renderAttempted === true);
  }
}
function deliverRulesetEntries(decisions, held, { personalization, diagnose }) {
  const rulesetBatch = (decisions || []).filter((d) => d && d.channel === "ruleset-items");
  if (rulesetBatch.some((d) => d.content === void 0)) {
    diagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason: "a ruleset-items entry carried no content; the batch was not delivered to subscribers" });
  } else if (rulesetBatch.length) Object.assign(held, personalization.rulesetItems(rulesetBatch.filter((d) => d.content !== null).map((d) => d.content)));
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
    const renderable = (d) => !unconfigured || isPageWideScope(d && d.scope) || !!currentView && isViewProposition(d && d.content) && String(d.scope).toLowerCase() === currentView;
    const redirectEligible = (d) => isPageWideScope(d && d.scope) || !!currentView && isViewProposition(d && d.content) && String(d.scope).toLowerCase() === currentView;
    const redirectCandidates = (decisions || []).filter((d) => d && d.content && renderable(d) && redirectEligible(d) && selectsRedirect(d.content));
    const redirectDecision = render ? redirectCandidates.find((d) => isPageWideScope(d.scope)) || redirectCandidates[0] : void 0;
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
        for (const q of out.propositions) if (q && q.renderAttempted) rendered.add(q.id);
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
      } catch (e) {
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
        for (const p of latest) {
          const out = winner && p.id === winner.id ? await renderer.render([redirectOnly(p)]) : { propositions: [{ ...p, renderAttempted: false }], displayed: [] };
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
    const viewAttempt = (p) => isViewProposition(p) && attempted.has(p.scope.toLowerCase());
    const marked = sink.map((p) => viewAttempt(p) ? { ...p, renderAttempted: attempted.get(p.scope.toLowerCase()) } : p);
    if (ctx) ctx.collected = [...ctx.collected || [], ...marked.map((p, i) => viewAttempt(sink[i]) ? p : { ...p, renderAttempted: rendered.has(p.id) })];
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
    } catch (e) {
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
  for (let i = parts.length - 1; i >= 0; i--) {
    const candidate = parts.slice(i).join(".");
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
var stockOptionValue = (v) => JSON.stringify(v);
var isUniqueList = (values) => {
  const stored = /* @__PURE__ */ Object.create(null);
  for (let i = 0; i < values.length; i += 1) {
    const item = values[i];
    if (item in stored) return false;
    stored[item] = true;
  }
  return true;
};
var subscribeFilter = (key, value) => {
  if (value == null) return { errors: [], copy: value };
  if (!Array.isArray(value)) return { errors: [`'${key}': Expected an array, but got ${stockOptionValue(value)}.`], copy: null };
  const bad2 = [];
  const copy = value.map((item, i) => {
    try {
      if (item != null && typeof item !== "string") bad2.push(`'${key}[${i}]': Expected a string, but got ${stockOptionValue(item)}.`);
      return item;
    } catch (e) {
      bad2.push(e.message);
      return void 0;
    }
  });
  if (bad2.length) return { errors: bad2, copy: null };
  if (copy != null && !isUniqueList(copy)) return { errors: [`'${key}': Expected array values to be unique, but got ${stockOptionValue(copy)}.`], copy: null };
  return { errors: [], copy };
};
var toAlloyError = (v) => {
  const e = v instanceof Error ? v : new Error(v);
  try {
    e.message = `[alloy] ${e.message}`;
  } catch (_) {
  }
  return e;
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
      } catch (e) {
        errors.push(e.message);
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
    for (const k of keys) if (!Object.prototype.hasOwnProperty.call(validated, k)) reread[k] = options[k];
    if (errors.length) throw new Error(errors.join("\n"));
    const unknown = keys.filter((k) => !SUBSCRIBE_OPTION_KEYS[k]).map((k) => `'${k}': Unknown field.`);
    if (unknown.length) throw new Error(unknown.join("\n"));
    const pick2 = (k) => {
      const v = k in validated ? validated[k] : reread[k];
      return v instanceof Array ? v : null;
    };
    return { surfaces: pick2("surfaces"), schemas: pick2("schemas"), callback: validated.callback };
  } catch (e) {
    throw new Error(`Invalid subscribeRulesetItems command options:
	 - ${e} For command documentation see: https://adobe.ly/3sHgQHb`, { cause: e });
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
  if (allowEdgeConfigOverrides !== void 0 && allowEdgeConfigOverrides !== true && !(Array.isArray(allowEdgeConfigOverrides) && allowEdgeConfigOverrides.every((k) => typeof k === "string"))) {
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
    onMessage: (cb) => worker.addEventListener("message", (e) => cb(e.data))
  };
  const consentHoldOff = consentHold === false;
  const consentRef = consent ? { ...consent } : consentHoldOff ? null : {};
  let consentInputWired = Boolean(consent);
  let chamberLinkFilter = null;
  let uninstallClicks = Object.assign(() => {
  }, { recall: (e) => ({ event: e }), restore: () => false, clear() {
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
  const applyVector = (v) => {
    if (!consentRef || !v) return;
    consentInputWired = true;
    Object.assign(consentRef, v);
    if (resolveConsent(consentRef, "analytics_storage") !== "granted") uninstallClicks.clear();
    if (consentRef.analytics_storage === "denied") {
      consentEpoch += 1;
      for (const x of edgeRegs) x.stale = true;
    }
    addOptOutGeneration();
    host.setConsent(consentRef);
  };
  let edgeRegs = [];
  let consentEpoch = 0;
  let sentHashes = /* @__PURE__ */ new Map();
  const savedHashes = /* @__PURE__ */ new Map();
  const entryHashes = (array) => new Map(array.filter((c) => c && typeof c === "object").map((c) => [`${c.standard}.${c.version}`, canon(c)]));
  const syncEdgeRegs = () => host.expectEdgeConsent(edgeRegs.map((x) => x.array));
  const rollbackEdgeHashes = () => {
    sentHashes = new Map(savedHashes);
  };
  const edgeRequestFailed = (req, why) => {
    if (!req.edgeConsent) return;
    rollbackEdgeHashes();
    warnDiagnostic({ level: "warn", kind: "consent", disposition: "consent-request-failed", reason: `the TCF / Adobe 1.0 consent request failed (${why}) \u2014 consent stays pending and events stay held until stock retries or the page makes a changed call` });
  };
  const readEdgeVerdict = (parsed) => {
    for (const h of Array.isArray(parsed && parsed.handle) ? parsed.handle : []) {
      if (!h || h.type !== "state:store" || !Array.isArray(h.payload)) continue;
      for (const e of h.payload) {
        const m = e && typeof e.key === "string" && /^kndctr_.+_consent$/.test(e.key) && typeof e.value === "string" ? /(?:^|;)general=(in|out)(?:;|$)/.exec(e.value) : null;
        if (m) return m[1];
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
    const handle2 = parsed.handle.filter((h) => !(h && h.type === "identity:result")).map((h) => h && h.type === "state:store" && Array.isArray(h.payload) ? { ...h, payload: h.payload.filter((e) => e && typeof e.key === "string" && /^kndctr_.+_consent$/.test(e.key)) } : h);
    return JSON.stringify({ ...parsed, handle: handle2 });
  };
  const finishEdgeResponse = (req, rawBody) => {
    let sentConsent;
    try {
      sentConsent = JSON.parse(req.body).consent;
    } catch {
      sentConsent = void 0;
    }
    const at = edgeRegs.findIndex((x) => x.key === canon(sentConsent));
    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      parsed = null;
    }
    if (at >= 0) {
      const reg = edgeRegs[at];
      for (const [k, h] of entryHashes(reg.array)) savedHashes.set(k, h);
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
        const watch = redirectWatches.size ? [...redirectWatches].find((w) => w.matches(req.body)) : void 0;
        if (watch) redirectWatches.delete(watch);
        let res;
        try {
          const sent = fetch(req.url, { method: req.method || "POST", headers: req.headers || {}, body: req.body, ...req.init || {} });
          if (watch && req.init && req.init.keepalive === true) watch.issued();
          res = await sent;
          if (watch) watch.issued();
        } catch (e) {
          if (watch) watch.failed(e);
          restoreOnce();
          edgeRequestFailed(req, "the request threw");
          throw e;
        }
        try {
          if (res.ok === false) {
            restoreOnce();
            edgeRequestFailed(req, `HTTP ${res.status}`);
          }
          if (watch && res.ok === false) watch.failed(new Error(`HTTP ${res.status}`));
          const body = typeof res.text === "function" ? await res.text() : "";
          const headers = {};
          if (res.headers && typeof res.headers.forEach === "function") res.headers.forEach((v, k) => {
            headers[k] = v;
          });
          if (!headers["content-type"]) headers["content-type"] = "application/json";
          if (res.ok !== false) cacheViewPropositions(req.body, body);
          if (req.edgeConsent) return { status: res.status, statusText: res.statusText, headers, body: res.ok !== false ? finishEdgeResponse(req, body) : relayConsentOnly(body) };
          return { status: res.status, statusText: res.statusText, headers, body };
        } catch (e) {
          restoreOnce();
          edgeRequestFailed(req, "the request threw");
          throw e;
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
        } catch (e) {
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
  const displayKey = (p) => `${p && p.id}|${p && p.scope}`;
  const holdDisplayed = (displayed) => {
    const keys = new Set(displayed.map(displayKey));
    heldDisplays = [...heldDisplays.filter((p) => !keys.has(displayKey(p))), ...displayed];
  };
  let destSlot = null;
  const viewPropositionsOf = (handles) => {
    const found = [];
    for (const h of Array.isArray(handles) ? handles : []) {
      if (h && h.type === "personalization:decisions" && Array.isArray(h.payload)) found.push(...h.payload.filter(isViewProposition));
    }
    return found;
  };
  const cacheViewPropositions = (requestBody, responseBody) => {
    try {
      const asked = JSON.parse(requestBody);
      if (!(asked && asked.events && asked.events.some((ev) => ev && ev.query && ev.query.personalization))) return;
      viewCache.store(viewPropositionsOf(JSON.parse(responseBody).handle));
    } catch (e) {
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
      const items = (proposition.items || []).filter((i) => !sub.schemas || sub.schemas.includes(i.schema));
      if (!items.length || sub.surfaces && !sub.surfaces.includes(proposition.scope)) continue;
      matched.push({ ...proposition, items });
    }
    try {
      sub.callback({ propositions: matched }, collectEvent);
    } catch (e) {
      let reason;
      try {
        reason = String(e && e.message || e);
      } catch (_) {
        reason = "a subscriber threw a value that cannot be stringified";
      }
      diagnose({ level: "warn", kind: "decisions", disposition: "sink-threw", reason });
      return { threw: true, error: e };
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
      Promise.all([...pendingIssue].map((e) => e.issued)).then(done);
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
        } catch (e) {
          let reason;
          try {
            reason = String(e && e.message || e);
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
    const isDestination = (e) => !!e && typeof e === "object" && e.channel === "destinations";
    caps.decisions = {
      deliver: (entries) => {
        if (!Array.isArray(entries)) return personalizationConfigured ? decisionsSink.deliver(entries) : void 0;
        const rest = [];
        for (const e of entries) {
          if (!isDestination(e)) rest.push(e);
          else if (destSlot) destSlot.items.push(e.content);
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
    chamberNarrowing = { ...storageGrantNarrowing, sessionStorage: storageGrantNarrowing.sessionStorage.filter((k) => k !== clickKey) };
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
      collected.web = Object.fromEntries(keep.filter((k) => k in collected.web).map((k) => [k, collected.web[k]]));
    }
    if (!Object.values(collected).some((r) => r && Object.keys(r).length)) return;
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
      const m = /\.consentHashes\.(.+)$/.exec(name);
      if (m) storedConsentHashes.set(m[1], value);
    }
  }
  const stockConsentHash = (c) => {
    const { standard: _s, version: _v, ...rest } = c;
    let t = 2166136261;
    for (const b2 of new TextEncoder().encode(canon(rest))) {
      t ^= b2;
      t = Math.imul(t, 16777619);
    }
    return (t >>> 0).toString(16).padStart(8, "0");
  };
  const isExplicitGrant = (c) => {
    if (!c || typeof c !== "object" || !c.value || typeof c.value !== "object") return false;
    if (c.standard === "Adobe" && c.version === "1.0") return c.value.general === "in";
    if (c.standard === "Adobe" && c.version === "2.0") {
      const vals = Object.values(c.value);
      return vals.length > 0 && vals.every((v) => v && v.val === "y");
    }
    return false;
  };
  const adoptStoredHashes = (array) => {
    if (!Array.isArray(array) || !array.every(isExplicitGrant)) return;
    for (const c of array) {
      const k = `${c.standard}.${c.version}`;
      if (sentHashes.has(k) || storedConsentHashes.get(k) !== stockConsentHash(c)) continue;
      sentHashes.set(k, canon(c));
      savedHashes.set(k, canon(c));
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
    for (const g of optOutGenerations) {
      const maps = genMaps.get(g) || [];
      g.forEach((v, i) => {
        values.push(v);
        companions.push(i === 0 && g.length === 2 && maps.length ? { identityMap: maps } : null);
      });
    }
    host.expectOptOutConsent(values, companions);
  };
  const canon = (v) => JSON.stringify(v, (_k, x) => x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.entries(x).sort(([a], [b2]) => a < b2 ? -1 : 1)) : x);
  const addOptOutGeneration = () => {
    const values = consentRef ? [...pageConsentObject ? [pageConsentObject] : [], shapeAlloyConsent(consentRef).consent] : [];
    const key = canon(values);
    const map = pendingIdentityMap;
    pendingIdentityMap = null;
    if (key === lastUpdateKey) {
      if (map && lastGeneration) {
        const maps = genMaps.get(lastGeneration) || [];
        if (!maps.some((x) => canon(x) === canon(map))) maps.push(map);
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
    optOutGenerations.forEach((g, i) => {
      if (g.some((v) => canon(v) === want)) matching.push(i);
    });
    if (!matching.length) return null;
    let at = matching[0];
    if (sentMap && typeof sentMap === "object") {
      const entries = matching.flatMap((i) => (genMaps.get(optOutGenerations[i]) || []).map((m) => ({ i, m })));
      const chosen = pickContained(entries.map((e) => e.m), sentMap);
      if (chosen !== void 0) at = entries.filter((e) => e.m === chosen).pop().i;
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
    const isObj3 = typeof given === "object" && !Array.isArray(given);
    const keys = isObj3 ? Object.keys(given) : [];
    if (!keys.length) return void 0;
    const allowed = allowEdgeConfigOverrides === true ? keys : Array.isArray(allowEdgeConfigOverrides) ? keys.filter((k) => allowEdgeConfigOverrides.includes(k)) : [];
    const dropped = keys.filter((k) => !allowed.includes(k));
    if (dropped.length) diagnose({ level: "warn", kind: "unsupported-option", option: "edgeConfigOverrides", reason: allowEdgeConfigOverrides === void 0 ? `${scope} config overrides are host-owned: set the boot option allowEdgeConfigOverrides to carry them` : `${scope} config override keys not in the host's allowEdgeConfigOverrides were not carried: ${dropped.join(", ")}`, keys: dropped });
    if (!allowed.length) return void 0;
    const out = {};
    for (const k of allowed) {
      const v = given[k];
      if (v === void 0) continue;
      let cloned;
      try {
        const text = JSON.stringify(v);
        cloned = text === void 0 ? void 0 : JSON.parse(text);
      } catch (_) {
        cloned = void 0;
      }
      if (cloned === void 0) {
        diagnose({ level: "warn", kind: "unsupported-option", option: "edgeConfigOverrides", reason: `the ${scope} config override "${k}" is not serialisable and was not carried`, keys: [k] });
        continue;
      }
      Object.defineProperty(out, k, { value: cloned, enumerable: true, writable: true, configurable: true });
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
    xdm._experience = { ...xdm._experience || {}, decisioning: { ...have, propositions: [...have.propositions || [], ...displayed.filter((p) => !present.has(displayKey(p)))], propositionEventType: { ...have.propositionEventType || {}, display: 1 } } };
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
    if (ctx.warm && ctx.viewName && !ctx.render) list = [...list, ...viewCache.get(ctx.viewName).map((p) => ({ ...p, renderAttempted: false }))];
    const propositions = list.filter((p) => {
      if (!p.id) return false;
      const k = `${p.id}|${p.scope}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
    const decisions = propositions.filter((p) => p.renderAttempted === false).map(({ renderAttempted: _r, ...rest }) => rest);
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
  const onChamberRequest = (e) => {
    const m = e && e.data;
    if (m && m.type === "intercepted-fetch" && runningCall) runningCall.requested = true;
    if (!m || m.type !== "intercepted-fetch" || !runningCall || typeof m.body !== "string") return;
    try {
      const asked = JSON.parse(m.body);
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
  const edgeSends = () => host.getState().mainDispatch.requests.filter((r) => !/\/privacy\/set-consent/.test(r.url)).length;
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
    } catch (e) {
      failure = e;
      reject(e);
    } finally {
      if (pageRec) acceptPageName(pageRec);
      if (attached.length && !(self && self.requested) && (failure || !driven || driven.summary && Array.isArray(driven.summary.dropped) && driven.summary.dropped.length)) {
        const now = new Set(heldDisplays.map(displayKey));
        heldDisplays = [...attached.filter((p) => !now.has(displayKey(p))), ...heldDisplays];
      }
      try {
        if (!notification) {
          await settleDeliveries(ctx);
          await finishEvent(ctx);
          endPrehiding();
        }
      } catch (e) {
        failure = failure || e;
        warnDiagnostic({ level: "warn", kind: "settle-failed", reason: `finishing an event failed (${String(e && e.message || e)})` });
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
      await Promise.race([all, new Promise((r) => {
        wake = r;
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
        calledWarm: () => initializedAtCall || applies.some((a) => a.ok),
        // Decided from the call order alone: an apply issued after this call has warmed the chamber's Alloy cache, but stock runs this push first, cold.
        appliedAfterCall: () => appliesIssued > appliesAtCall,
        gate: gated ? Promise.all(applies.map((a) => a.warmed)) : null
      };
      if (!front) {
        entry.issued = new Promise((r) => {
          entry.markIssued = r;
        });
        pendingIssue.add(entry);
        entry.issued.then(() => pendingIssue.delete(entry));
      }
      if (front) waiting.unshift(entry);
      else waiting.push(entry);
      if (wake) wake();
      if (consentRef && !consentOpen()) {
        while (waiting.length > MAX_HELD_BEACONS) {
          const at = waiting.findIndex((w) => !w.display);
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
  const isRenderlessNotification = (d) => isNotificationDescriptor(d) && !carriesQuery(d.params);
  const isNotificationDescriptor = (d) => !!(d && d.params && d.params.xdm && typeof d.params.xdm.eventType === "string" && /^decisioning\.proposition(Display|Interact|Dismiss|Trigger|SuppressDisplay)$/.test(d.params.xdm.eventType));
  const toDescriptor = (evt) => {
    const { event, datasetId: _datasetId, edgeConfigOverrides: _overrides, ...params } = evt || {};
    return { type: event, params };
  };
  const sendRedirectDisplay = (displayed) => new Promise((resolve) => {
    const ids = displayed.map((d) => JSON.stringify(d.id));
    let issued = false;
    const watch = {
      matches: (body) => typeof body === "string" && body.includes("decisioning.propositionDisplay") && ids.every((id) => body.includes(id)),
      issued: () => {
        issued = true;
        resolve({ sent: true });
      },
      // A failure after the request left (the page is already navigating) is diagnosed, never retried.
      failed: (e) => {
        if (!issued) resolve({ sent: false, reason: String(e && e.message || e) });
        else diagnose({ level: "warn", kind: "decisions", disposition: "redirect-display-failed", reason: `the redirect display notification failed after it was sent (${e && e.message || e})`, scope: displayed[0] && displayed[0].scope });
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
    run.catch((e) => resolve({ sent: false, reason: String(e && e.message || e) }));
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
  }, { recall: (e) => ({ event: e }), restore: () => false, clear() {
  } });
  let disposed = false;
  const CONSENT_OUTCOME_TIMEOUT_MS = 1e4;
  let consentCallId = 0;
  const consentOutcomes = /* @__PURE__ */ new Map();
  const onConsentOutcome = (e) => {
    onChamberRequest(e);
    const m = e && e.data;
    if (chamberLinkFilter) chamberLinkFilter.accept(m);
    if (!m || m.type !== "consent-outcome" || typeof m.id !== "number") return;
    const o = consentOutcomes.get(m.id);
    if (!o) return;
    consentOutcomes.delete(m.id);
    clearTimeout(o.timer);
    if (m.ok === true) o.resolve({});
    else o.reject(new Error(typeof m.message === "string" ? m.message : "Alloy rejected setConsent"));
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
        } catch (e) {
          reject(new Error(String(e && e.message || e)));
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
      apply.warmed = new Promise((r) => {
        markWarmed = r;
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
        } catch (e) {
          throw toAlloyError(e);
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
    setConsent: (v) => {
      if (v) pageConsentObject = null;
      applyVector(v);
    },
    // 064-30 (ADR-0064): the page's Adobe 2.0 object. ONE synchronous call: post the object to the chamber first
    // (it waits there for the very next vector message), then apply the vector DERIVED FROM THE SAME OBJECT, which
    // updates the seam's ref and posts the vector message. The object is never a seal signal: only the vector is.
    setAdobeConsent: (consent2, opts2) => {
      const refuse = (message) => {
        const p = Promise.reject(new Error(message));
        p.catch(() => {
        });
        return p;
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
      let r = classifyAdobeConsent(consent2);
      if ((r.kind === "edge" || r.kind === "send") && r.vector && r.vector.analytics_storage === "denied" && isEdgeConsent(r.consent)) {
        for (const [k, h] of entryHashes(r.consent)) {
          sentHashes.set(k, h);
          savedHashes.set(k, h);
        }
        edgeRegs = [];
        syncEdgeRegs();
        r = { kind: "send", vector: r.vector, consent: r.consent };
      }
      let wireMap = null;
      const dropMap = (why) => {
        if (pageMap && wireIdentityMap(pageMap)) warnDiagnostic({ level: "warn", kind: "consent-identity-dropped", reason: why });
      };
      const awaitOutcome = () => {
        const waitId = consentCallId += 1;
        const o = new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            consentOutcomes.delete(waitId);
            reject(new Error(`the Alloy chamber did not answer setConsent within ${CONSENT_OUTCOME_TIMEOUT_MS} ms`));
          }, CONSENT_OUTCOME_TIMEOUT_MS);
          consentOutcomes.set(waitId, { resolve, reject, timer });
        });
        o.catch(() => {
        });
        return { waitId, o };
      };
      if (r.kind === "edge") {
        adoptStoredHashes(r.consent);
        const hashes = entryHashes(r.consent);
        const outstanding = (k, h) => edgeRegs.some((x) => entryHashes(x.array).get(k) === h);
        if (![...hashes].some(([k, h]) => sentHashes.get(k) !== h || savedHashes.get(k) !== h && !outstanding(k, h))) return Promise.resolve({});
        const { waitId, o } = awaitOutcome();
        const reg = { array: r.consent, key: canon(r.consent), vector: r.vector, epoch: consentEpoch, stale: false };
        const before = new Map(sentHashes);
        for (const [k, h] of hashes) sentHashes.set(k, h);
        edgeRegs = edgeRegs.filter((x) => x.key !== reg.key);
        edgeRegs.push(reg);
        syncEdgeRegs();
        dropMap("the identity map is not sent with a TCF / Adobe 1.0 consent call");
        try {
          worker.postMessage({ type: "adobeConsent", id: waitId, consent: r.consent, ...carriedOverrides ? { edgeConfigOverrides: carriedOverrides } : {} });
        } catch (e) {
          edgeRegs = edgeRegs.filter((x) => x !== reg);
          syncEdgeRegs();
          sentHashes = before;
          const od = consentOutcomes.get(waitId);
          consentOutcomes.delete(waitId);
          if (od) clearTimeout(od.timer);
          return refuse(`the consent object could not be posted (${e && e.message})`);
        }
        pageConsentObject = r.consent;
        consentInputWired = true;
        consentRef.analytics_storage = "pending";
        if (r.vector && r.vector.personalization) consentRef.personalization = "pending";
        host.setConsent(consentRef);
        return o;
      }
      if (r.kind === "none") {
        warnDiagnostic({ level: "warn", kind: "unsupported-consent", reason: "setAdobeConsent carried no Adobe collect/personalize value; nothing was applied" });
        return refuse("setAdobeConsent carried no Adobe collect/personalize value");
      }
      let id = null;
      let outcome = Promise.resolve({});
      if (r.kind === "send") {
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
      const carry = r.kind === "send" && !isEdgeConsent(r.consent);
      if (r.kind === "send") {
        if (carry) wireMap = wireIdentityMap(pageMap);
        else dropMap("the identity map is not sent with a TCF / Adobe 1.0 consent call");
        try {
          worker.postMessage({ type: "adobeConsent", id, consent: r.consent, ...carry && pageMap ? { identityMap: pageMap } : {}, ...carriedOverrides ? { edgeConfigOverrides: carriedOverrides } : {} });
          sent = true;
        } catch (e) {
          r.reason = `the consent object could not be posted (${e && e.message})`;
        }
      }
      if (!sent) {
        wireMap = null;
        if (carry || r.kind !== "send") dropMap("the vector-shaped fallback carries no identity map");
        warnDiagnostic({ level: "warn", kind: "consent-object-fallback", reason: `${r.reason}; the chamber drives Alloy's setConsent from the consent vector instead` });
        if (id !== null) {
          const o = consentOutcomes.get(id);
          consentOutcomes.delete(id);
          if (o) {
            clearTimeout(o.timer);
            o.resolve({});
          }
        }
      }
      pageConsentObject = sent ? r.consent : null;
      pendingIdentityMap = sent ? wireMap : null;
      try {
        applyVector(r.vector);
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
      for (const e of [...pendingIssue]) if (e.markIssued) e.markIssued();
      for (const send of [...pendingSends]) send.done();
      for (const [id, o] of [...consentOutcomes]) {
        clearTimeout(o.timer);
        consentOutcomes.delete(id);
        o.reject(new Error("airlock: the handle was disposed before Alloy answered setConsent"));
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
    const fail2 = (e) => {
      const reason = e && (e.message || e.error && e.error.message) || "";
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

// adapters/eds/martech-datalayer.js
var UNSAFE = /* @__PURE__ */ new Set(["__proto__", "constructor", "prototype"]);
var MAX_DEPTH = 32;
var MAX_PUSH_NODES = 1e5;
var MAX_HELD_EVENTS = 200;
var FORWARD_SKIP_EVENTS = Object.freeze(["page_view"]);
var FORBIDDEN_INSTANCE_NAMES = /* @__PURE__ */ new Set(["alloy", "__alloyNS"]);
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var isObj2 = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
var BadPush = class extends Error {
};
var bad = (reason) => new BadPush(reason);
function copyValue(v, depth, ancestors, counter, path, budget) {
  if (v === null || typeof v === "string" || typeof v === "boolean" || typeof v === "number") return v;
  if (typeof v !== "object") throw bad(`${typeof v} value at ${path}`);
  if (depth > MAX_DEPTH) throw bad(`deeper than ${MAX_DEPTH} levels at ${path}`);
  if (ancestors.has(v)) throw bad(`cyclic value at ${path}`);
  const spend = () => {
    budget.n += 1;
    if (budget.n > MAX_PUSH_NODES) throw bad(`more than ${MAX_PUSH_NODES} values (shared references or a huge array) at ${path}`);
  };
  spend();
  counter.visits += 1;
  ancestors.add(v);
  try {
    const array = Array.isArray(v);
    const proto = Object.getPrototypeOf(v);
    if (array ? proto !== Array.prototype : proto !== Object.prototype && proto !== null) throw bad(`non-plain prototype at ${path}`);
    const descriptors = Object.getOwnPropertyDescriptors(v);
    if (array) {
      const out2 = [];
      for (let i = 0; i < descriptors.length.value; i += 1) {
        spend();
        const d = descriptors[i];
        if (!d) {
          out2.push(null);
          continue;
        }
        if (!("value" in d)) throw bad(`accessor property at ${path}[${i}]`);
        out2.push(d.value === void 0 ? null : copyValue(d.value, depth + 1, ancestors, counter, `${path}[${i}]`, budget));
      }
      return out2;
    }
    const out = {};
    for (const key of Object.keys(descriptors)) {
      spend();
      const d = descriptors[key];
      if (!d.enumerable) continue;
      if (!("value" in d)) throw bad(`accessor property at ${path}.${key}`);
      if (d.value === void 0 || UNSAFE.has(key)) continue;
      out[key] = copyValue(d.value, depth + 1, ancestors, counter, `${path}.${key}`, budget);
    }
    return out;
  } finally {
    ancestors.delete(v);
  }
}
function plainCopy(v) {
  if (Array.isArray(v)) return v.map(plainCopy);
  if (v === null || typeof v !== "object") return v;
  const out = {};
  for (const key of Object.keys(v)) out[key] = plainCopy(v[key]);
  return out;
}
function deepCopy(v) {
  if (Array.isArray(v)) return v.filter((e) => e !== null).map(deepCopy);
  if (!isObj2(v)) return v;
  const out = {};
  for (const key of Object.keys(v)) if (!UNSAFE.has(key) && v[key] !== null) out[key] = deepCopy(v[key]);
  return out;
}
function foldInto(target, source, counter) {
  for (const key of Object.keys(source)) {
    if (UNSAFE.has(key)) continue;
    counter.visits += 1;
    const value = source[key];
    if (value === null) {
      delete target[key];
    } else if (isObj2(value)) {
      if (!hasOwn(target, key)) target[key] = {};
      if (isObj2(target[key])) foldInto(target[key], value, counter);
    } else {
      target[key] = deepCopy(value);
    }
  }
}
function readPath(state, path) {
  if (path === void 0 || path === null || path === "") return state;
  const keys = String(path).split(".");
  let cur = state;
  for (const key of keys) {
    if (UNSAFE.has(key) || cur === null || typeof cur !== "object" || !hasOwn(cur, key)) return void 0;
    cur = cur[key];
  }
  return cur;
}
function createDataLayer({ onEvent = () => {
}, diagnose = () => {
}, airlock } = {}) {
  const state = {};
  const pushCounter = { visits: 0 };
  const foldCounter = { visits: 0 };
  const foldQueue = [];
  const sendQueue = [];
  let foldHead = 0;
  let sendHead = 0;
  let scheduled = false;
  let attached = false;
  let mapEvents = true;
  const proxyChecks = [];
  const installed = /* @__PURE__ */ new Map();
  const say = (record) => {
    try {
      diagnose({ level: "warn", ...record });
    } catch (e) {
    }
  };
  function dropBad(reason) {
    console.warn(`airlock: data layer push dropped \u2014 ${reason}`);
    say({ kind: "datalayer-bad-push", reason });
  }
  function foldThrough(target) {
    while (foldHead < foldQueue.length) {
      const item = foldQueue[foldHead];
      foldHead += 1;
      if (!item.folded) {
        item.folded = true;
        const { event, eventInfo, ...rest } = item.payload;
        foldInto(state, rest, foldCounter);
      }
      if (item === target) break;
    }
    if (foldHead === foldQueue.length) {
      foldQueue.length = 0;
      foldHead = 0;
    }
  }
  const foldAll = () => foldThrough(null);
  function forward(event, payload) {
    if (!airlock || FORWARD_SKIP_EVENTS.includes(event)) return;
    const params = {};
    if (payload.xdm !== void 0) params.xdm = plainCopy(payload.xdm);
    if (payload.data !== void 0) params.data = plainCopy(payload.data);
    try {
      airlock.push({ event, ...params });
    } catch (e) {
      say({ kind: "datalayer-forward-threw", reason: String(e && e.message || e) });
    }
  }
  function mapEvent(item) {
    const { payload } = item;
    foldThrough(item);
    const { event, xdm, data, configOverrides } = plainCopy(payload);
    const onEventFailed = (e) => say({ kind: "datalayer-onevent-threw", reason: String(e && e.message || e) });
    try {
      const result = onEvent({ eventType: event, ...isObj2(xdm) ? xdm : {} }, data, configOverrides);
      if (result && typeof result.then === "function") result.then(void 0, onEventFailed);
    } catch (e) {
      onEventFailed(e);
    }
    forward(event, payload);
  }
  function drain() {
    scheduled = false;
    for (const check of proxyChecks.slice()) {
      try {
        check();
      } catch (e) {
        proxyChecks.splice(proxyChecks.indexOf(check), 1);
        say({ kind: "datalayer-proxy-check-threw", reason: `reading the proxied push threw (${String(e && e.message || e)}); the proxy is no longer checked` });
      }
    }
    if (attached) {
      const end = sendQueue.length;
      while (sendHead < end) {
        const entry = sendQueue[sendHead];
        sendHead += 1;
        if (entry.call) {
          try {
            entry.call();
          } catch (e) {
            say({ kind: "datalayer-call-threw", reason: String(e && e.message || e) });
          }
        } else if (mapEvents) {
          mapEvent(entry);
        }
      }
      sendQueue.splice(0, sendHead);
      sendHead = 0;
      if (sendQueue.length) schedule();
    }
    foldAll();
  }
  function schedule() {
    if (scheduled) return;
    scheduled = true;
    setTimeout(drain, 0);
  }
  function holdOrQueue(entry) {
    sendQueue.push(entry);
    while (!attached && sendQueue.length > MAX_HELD_EVENTS) {
      const dropped = sendQueue.shift();
      if (dropped && dropped.call && typeof dropped.call.onDrop === "function") {
        try {
          dropped.call.onDrop();
        } catch (e) {
        }
      }
      say({ kind: "datalayer-held-overflow", reason: `held-event ring full (cap ${MAX_HELD_EVENTS}) before attach \u2014 oldest held event dropped` });
    }
  }
  function push(raw) {
    if (typeof raw === "function") {
      say({ kind: "datalayer-function-push-dropped", reason: "a function push is never executed: page code cannot run in the capture path" });
      return;
    }
    if (raw === null || typeof raw !== "object") {
      dropBad("a push must be a plain data object");
      return;
    }
    let payload;
    try {
      if (Array.isArray(raw)) throw bad("a push must be a plain data object");
      payload = copyValue(raw, 0, /* @__PURE__ */ new Set(), pushCounter, "push", { n: 0 });
      if (typeof structuredClone === "function") structuredClone(raw);
    } catch (e) {
      dropBad(e instanceof BadPush ? e.message : "not plain data (a Proxy or an uncloneable value)");
      return;
    }
    if (hasOwn(payload, "event") && (typeof payload.event !== "string" || payload.event.length === 0)) {
      dropBad("`event` must be a non-empty string");
      return;
    }
    const item = { payload, folded: false };
    foldQueue.push(item);
    if (typeof payload.event === "string") holdOrQueue(item);
    schedule();
  }
  function getState(path) {
    foldAll();
    return readPath(state, path);
  }
  function getStateSnapshot() {
    foldAll();
    return typeof structuredClone === "function" ? structuredClone(state) : deepCopy(state);
  }
  function attach({ analytics = true } = {}) {
    attached = true;
    mapEvents = analytics !== false;
    schedule();
  }
  function enqueue(fn) {
    holdOrQueue({ call: fn });
    schedule();
  }
  function flushCalls() {
    if (attached) return;
    for (; ; ) {
      const at = sendQueue.findIndex((entry) => entry.call);
      if (at < 0) return;
      const [{ call }] = sendQueue.splice(at, 1);
      try {
        call();
      } catch (e) {
        say({ kind: "datalayer-call-threw", reason: String(e && e.message || e) });
      }
    }
  }
  function scanBlocks(doc = globalThis.document) {
    const ids = [];
    if (!doc || typeof doc.querySelectorAll !== "function") return ids;
    for (const el of [...doc.querySelectorAll("[data-block-data-layer]")]) {
      let data;
      try {
        data = JSON.parse(el.dataset.blockDataLayer);
      } catch (e) {
        data = {};
      }
      if (!el.id) {
        const blockClass = el.classList[0];
        const escape = typeof CSS !== "undefined" && typeof CSS.escape === "function" ? CSS.escape : (s) => s;
        const siblings = blockClass ? [...doc.querySelectorAll(`.${escape(blockClass)}`)] : [...doc.querySelectorAll("[data-block-data-layer]")].filter((e) => !e.classList.length);
        el.id = `${data?.parentId ? `${data.parentId}-` : ""}${siblings.indexOf(el) + 1}`;
      }
      push({ blocks: { [el.id]: data } });
      ids.push(el.id);
    }
    return ids;
  }
  function installAdobeDataLayerProxy2({ instanceName = "adobeDataLayer" } = {}) {
    if (typeof instanceName !== "string" || !instanceName || FORBIDDEN_INSTANCE_NAMES.has(instanceName)) {
      throw new Error(`installAdobeDataLayerProxy: "${String(instanceName)}" is not a valid data layer instance name`);
    }
    const win = typeof window !== "undefined" ? window : globalThis;
    let arr = win[instanceName];
    const known = installed.get(instanceName);
    if (known && known.arr === arr) return known.isActive() ? { installed: true, instanceName } : { installed: false };
    let foreign;
    try {
      foreign = !Array.isArray(arr) || typeof arr.getState === "function" || typeof arr.addEventListener === "function";
    } catch (e) {
      foreign = true;
    }
    if (arr === void 0 || arr === null) {
      arr = [];
      win[instanceName] = arr;
    } else if (foreign) {
      say({ kind: "datalayer-foreign-implementation", reason: `window.${instanceName} already holds a data layer implementation; the proxy was not installed` });
      return { installed: false };
    }
    const nativePush = Array.prototype.push;
    const define = (name, fn) => Object.defineProperty(arr, name, { value: fn, writable: true, configurable: true, enumerable: false });
    const take = (entry) => {
      if (typeof entry === "function") say({ kind: "datalayer-function-push-dropped", reason: "a function push is never executed: page code cannot run in the capture path" });
      else push(entry);
    };
    let active = true;
    const stop = () => {
      if (!active) return;
      active = false;
      say({ kind: "datalayer-foreign-implementation", reason: `another implementation replaced window.${instanceName}.push; the proxy stopped forwarding` });
    };
    let current = proxiedPush;
    function proxiedPush(...items) {
      if (active) for (const item of items) take(item);
      return nativePush.apply(arr, items);
    }
    for (const entry of arr.slice()) take(entry);
    Object.defineProperty(arr, "push", { get: () => current, set: (fn) => {
      if (fn !== proxiedPush) stop();
      current = fn;
    }, configurable: true, enumerable: false });
    define("getState", (path) => getState(path));
    for (const name of ["addEventListener", "removeEventListener", "on", "off"]) {
      define(name, () => {
        say({ kind: "datalayer-listener-not-supported", reason: `${name} registers nothing: listeners cannot cross the airlock` });
      });
    }
    proxyChecks.push(() => {
      if (active && arr.push !== proxiedPush) stop();
    });
    installed.set(instanceName, { arr, isActive: () => active });
    return { installed: true, instanceName };
  }
  return {
    push,
    getState,
    getStateSnapshot,
    attach,
    enqueue,
    flushCalls,
    scanBlocks,
    installAdobeDataLayerProxy: installAdobeDataLayerProxy2,
    stats: () => ({ pushVisits: pushCounter.visits, foldVisits: foldCounter.visits })
  };
}

// adapters/eds/martech.js
var DEFAULT_CONFIG = {
  analytics: true,
  alloyInstanceName: "alloy",
  trackPageView: true,
  dataLayer: true,
  dataLayerInstanceName: "adobeDataLayer",
  includeDataLayerState: true,
  launchUrls: [],
  personalization: true,
  performanceOptimized: true,
  personalizationTimeout: 1e3,
  decisionScopes: []
};
var AIRLOCK_KEYS = /* @__PURE__ */ new Set(["bundleUrl", "workerUrl", "reservedPlacements"]);
var CARRIED_WEBSDK = /* @__PURE__ */ new Set(["orgId", "datastreamId", "edgeConfigId", "edgeDomain", "context", "thirdPartyCookiesEnabled", "clickCollectionEnabled", "defaultConsent", "targetMigrationEnabled"]);
var INERT_WEBSDK = /* @__PURE__ */ new Set(["debugEnabled", "autoCollectPropositionInteractions"]);
var FORBIDDEN_NAMES = ["alloy", "__alloyNS"];
var DOM_ACTION = "https://ns.adobe.com/personalization/dom-action";
function promiseWithTimeout(promise, timeout = 1e3) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`Operation timed out after ${timeout}ms`)), timeout);
    })
  ]).finally(() => clearTimeout(timer));
}
function handleRejectedPromise(error) {
  try {
    const [, file, line] = error.stack.split("\n")[1].trim().split(" ")[1].match(/(.*):(\d+):(\d+)/);
    error.sourceURL = file;
    error.line = line;
  } catch (err) {
  }
  throw error;
}
function onPageActivation(cb) {
  if (document.prerendering) document.addEventListener("prerenderingchange", cb, { once: true });
  else cb();
}
function onDecoratedElement(fn) {
  if (document.querySelector('[data-block-status="loaded"],[data-section-status="loaded"]')) fn();
  const observer = new MutationObserver((mutations) => {
    if (mutations.some((m) => m.target.tagName === "BODY" || m.target.dataset.sectionStatus === "loaded" || m.target.dataset.blockStatus === "loaded")) fn();
  });
  const main = document.querySelector("main");
  if (main) observer.observe(main, { subtree: true, attributes: true, attributeFilter: ["data-block-status", "data-section-status"] });
  observer.observe(document.body, { childList: true });
  return () => observer.disconnect();
}
function buildConsentObject(consent) {
  let marketingConfig;
  if (typeof consent.marketing === "boolean") {
    marketingConfig = { any: { val: consent.marketing ? "y" : "n" }, preferred: "email" };
  } else if (typeof consent.marketing === "object") {
    marketingConfig = {
      preferred: consent.marketing.preferred || "email",
      any: { val: consent.marketing.email || consent.marketing.push || consent.marketing.sms ? "y" : "n" },
      email: { val: consent.marketing.email ? "y" : "n" },
      push: { val: consent.marketing.push ? "y" : "n" },
      sms: { val: consent.marketing.sms ? "y" : "n" }
    };
  }
  return [{
    standard: "Adobe",
    version: "2.0",
    value: {
      collect: { val: consent.collect ? "y" : "n" },
      marketing: marketingConfig,
      personalize: { content: { val: consent.personalize ? "y" : "n" } },
      share: { val: consent.share ? "y" : "n" }
    }
  }];
}
function createMartech(handle, opts = {}) {
  if (handle !== void 0 && handle !== null) assertHandle(handle);
  const diagnose = typeof opts.onDiagnostic === "function" ? opts.onDiagnostic : (r) => console.warn(r);
  const boot = typeof opts.boot === "function" ? opts.boot : bootAlloy;
  const say = (kind, option, reason) => safeDiagnose({ level: "warn", kind, ...option ? { option } : {}, reason });
  function safeDiagnose(record) {
    try {
      diagnose(record);
    } catch (e) {
    }
  }
  let config;
  let theHandle = handle || null;
  let alloy = null;
  let dl = null;
  let booting = null;
  let booted = false;
  let bootError = null;
  let outstanding = 0;
  const pending = /* @__PURE__ */ new Set();
  const direct = [];
  let consentOut = false;
  let granted = false;
  let consentSeq = 0;
  let pendingConsent = null;
  let viewScopesWarned = false;
  let response;
  let domActionPropositionIds = /* @__PURE__ */ new Set();
  const renderedPropositionIds = /* @__PURE__ */ new Set();
  const reportedPropositionIds = /* @__PURE__ */ new Set();
  let initialDisplayReported = false;
  let personalizationTimedOut = false;
  let reservedMap = null;
  const filledReserved = /* @__PURE__ */ new Set();
  function assertInitialized(method) {
    if (!config) throw new Error(`Martech needs to be initialized before the \`${method}\` method is called`);
  }
  function whenReady(run) {
    if (bootError) return Promise.reject(bootError);
    const gate = pendingConsent;
    if (booted && outstanding === 0) return run(gate);
    return new Promise((resolve, reject) => {
      outstanding += 1;
      let live = true;
      const entry = {
        fail(err) {
          if (live) {
            live = false;
            outstanding -= 1;
            pending.delete(entry);
            reject(err);
          }
        }
      };
      pending.add(entry);
      const call = () => {
        if (!live) return;
        live = false;
        outstanding -= 1;
        pending.delete(entry);
        try {
          Promise.resolve(run(gate)).then(resolve, reject);
        } catch (e) {
          reject(e);
        }
      };
      call.onDrop = () => entry.fail(new Error("airlock: a call made before the chamber was ready was dropped (the held queue is full)"));
      if (dl) dl.enqueue(call);
      else {
        direct.push(call);
        while (direct.length > MAX_HELD_EVENTS) {
          direct.shift().onDrop();
          say("held-call-overflow", void 0, `held-call queue full (cap ${MAX_HELD_EVENTS}) before the chamber exists: oldest held call dropped`);
        }
      }
    });
  }
  function failQueued(err) {
    bootError = err;
    for (const entry of [...pending]) entry.fail(err);
    direct.length = 0;
  }
  const sendEvent2 = async (payload, gate = null) => {
    if (consentOut) {
      if (gate) await gate;
      if (!granted) {
        say("consent-out-event-dropped", "defaultConsent", 'defaultConsent "out": the event was dropped because no updateUserConsent grant had landed');
        return {};
      }
    }
    return alloy("sendEvent", payload);
  };
  const hook = (payload) => {
    if (config.dataLayer && config.includeDataLayerState && dl) payload.xdm = { ...payload.xdm, ...dl.getStateSnapshot() };
    return true;
  };
  async function sendAnalyticsEvent2(xdmData, dataMapping = {}, configOverrides = {}) {
    assertInitialized("sendAnalyticsEvent");
    console.assert(config.analytics, "Analytics tracking is disabled in the martech config");
    if (!config.analytics) return void 0;
    try {
      return await whenReady((gate) => sendEvent2({ documentUnloading: true, xdm: xdmData, data: dataMapping, edgeConfigOverrides: configOverrides }, gate));
    } catch (err) {
      return handleRejectedPromise(err instanceof Error ? err : new Error(err));
    }
  }
  async function sendDataLayerEvent(xdmData, dataMapping = {}, configOverrides = {}) {
    try {
      return await sendEvent2({ documentUnloading: true, xdm: xdmData, data: dataMapping, edgeConfigOverrides: configOverrides }, pendingConsent);
    } catch (err) {
      return handleRejectedPromise(err instanceof Error ? err : new Error(err));
    }
  }
  function publicSendEvent(payload) {
    return (async () => {
      assertInitialized("sendEvent");
      if (!viewScopesWarned && payload && Array.isArray(payload.decisionScopes) && payload.decisionScopes.includes("__view__") && config.decisionScopes && config.decisionScopes.length) {
        viewScopesWarned = true;
        say("unsupported-option", "decisionScopes", "a page `__view__` scope next to named scopes is decided by the chamber's Alloy; the scopes it sends can differ from live Alloy's");
      }
      return whenReady((gate) => sendEvent2(payload, gate));
    })();
  }
  function reportDisplayedPropositions(propositions) {
    return sendAnalyticsEvent2({
      eventType: "decisioning.propositionDisplay",
      _experience: { decisioning: { propositions, propositionEventType: { display: 1 } } }
    });
  }
  function reportLateDisplayedPropositions(propositionIds) {
    if (!initialDisplayReported) return;
    const newlyDisplayed = (response && response.propositions || []).filter((p) => propositionIds.includes(p.id) && !reportedPropositionIds.has(p.id)).map((p) => ({ id: p.id, scope: p.scope, scopeDetails: p.scopeDetails }));
    if (!newlyDisplayed.length) return;
    newlyDisplayed.forEach((p) => reportedPropositionIds.add(p.id));
    onPageActivation(() => {
      reportDisplayedPropositions(newlyDisplayed).catch(() => {
      });
    });
  }
  async function fillReservedPropositions(propositions) {
    for (const p of propositions) {
      const scope = p.scope;
      const drop = (reason) => {
        domActionPropositionIds.add(p.id);
        safeDiagnose({ level: "warn", kind: "decisions", disposition: "dropped", reason, scope });
      };
      if (filledReserved.has(scope)) {
        drop("the reserved placement is already filled");
        continue;
      }
      const html = htmlOfDecision(p);
      if (!html) {
        drop("the decision for the reserved placement carried no renderable html-content-item");
        continue;
      }
      let handle2;
      try {
        handle2 = await reservedMap[scope];
      } catch (e) {
        drop("the reserved placement handle rejected (the prehide backstop reveals the box)");
        continue;
      }
      filledReserved.add(scope);
      try {
        handle2.fill(html);
      } catch (e) {
        drop("the reserved placement fill threw");
        continue;
      }
      renderedPropositionIds.add(p.id);
    }
  }
  async function applyPropositions() {
    const renderDecisionResponse = await whenReady((gate) => sendEvent2({
      type: "decisioning.propositionFetch",
      renderDecisions: false,
      personalization: { sendDisplayEvent: false, ...config.decisionScopes && config.decisionScopes.length && { decisionScopes: config.decisionScopes } }
    }, gate));
    response = renderDecisionResponse;
    if (!renderDecisionResponse || !renderDecisionResponse.propositions) return [];
    if (personalizationTimedOut) return renderDecisionResponse;
    const all = structuredClone(renderDecisionResponse.propositions);
    const filling = reservedMap ? fillReservedPropositions(all.filter((p) => Object.prototype.hasOwnProperty.call(reservedMap, p.scope))) : null;
    let propositions = all.filter((p) => !(reservedMap && Object.prototype.hasOwnProperty.call(reservedMap, p.scope))).filter((p) => p.items.some((i) => i.schema === DOM_ACTION));
    for (const p of propositions) domActionPropositionIds.add(p.id);
    if (filling) filling.catch(() => {
    });
    let disconnect;
    let isApplying = false;
    let pendingRun = false;
    const run = async () => {
      if (!propositions.length || personalizationTimedOut) {
        if (disconnect) disconnect();
        return;
      }
      if (isApplying) {
        pendingRun = true;
        return;
      }
      isApplying = true;
      try {
        const applied = await whenReady(() => alloy("applyPropositions", { propositions }));
        const newlyRendered = [];
        (applied && applied.propositions || []).forEach((item) => {
          if (item.renderAttempted) {
            renderedPropositionIds.add(item.id);
            newlyRendered.push(item.id);
            propositions = propositions.filter((p) => p.id !== item.id);
          }
        });
        reportLateDisplayedPropositions(newlyRendered);
        if (!propositions.length && disconnect) disconnect();
      } finally {
        isApplying = false;
        if (pendingRun) {
          pendingRun = false;
          runSafe();
        }
      }
    };
    const runSafe = () => run().catch((e) => say("apply-propositions-failed", "applyPropositions", `applying the propositions failed (${String(e && e.message || e)})`));
    disconnect = onDecoratedElement(runSafe);
    if (filling) await filling;
    return renderDecisionResponse;
  }
  function checkAirlockKeys(airlock) {
    if (airlock === void 0) return;
    if (!airlock || typeof airlock !== "object") throw new Error("martechConfig.airlock must be an object with bundleUrl and workerUrl");
    if (airlock.reservedPlacements !== void 0 && (!airlock.reservedPlacements || typeof airlock.reservedPlacements !== "object" || Array.isArray(airlock.reservedPlacements))) {
      throw new Error("martechConfig.airlock.reservedPlacements must be an object mapping a decision scope to its reserved placement handle promise");
    }
    for (const key of Object.keys(airlock)) {
      if (!AIRLOCK_KEYS.has(key)) throw new Error(`martechConfig.airlock.${key} is not allowed: only bundleUrl, workerUrl and reservedPlacements can be set (consent is decided by updateUserConsent, never at boot)`);
    }
  }
  function bootOptions(webSDKConfig, martechConfig, prebooted) {
    const cc = webSDKConfig.clickCollection && typeof webSDKConfig.clickCollection === "object" ? webSDKConfig.clickCollection : null;
    const guard = cc?.eventGroupingEnabled === true;
    const ignoredNested = cc ? Object.keys(cc).filter((k) => !(k === "eventGroupingEnabled" && guard) && !(k === "sessionStorageEnabled" && guard && cc.sessionStorageEnabled === true)) : [];
    for (const key of Object.keys(webSDKConfig)) {
      if (CARRIED_WEBSDK.has(key) || INERT_WEBSDK.has(key)) continue;
      if (key === "clickCollection" && cc) {
        if (!ignoredNested.length && guard) continue;
        if (guard) {
          say("unsupported-option", key, `webSDKConfig.clickCollection.${ignoredNested.join(", ")} cannot be carried by the airlock library and ${ignoredNested.length > 1 ? "are" : "is"} ignored`);
          continue;
        }
      }
      say("unsupported-option", key, `webSDKConfig.${key} cannot be carried by the airlock library and is ignored`);
    }
    if (martechConfig.alloyInstanceName !== void 0 && martechConfig.alloyInstanceName !== "alloy") {
      say("unsupported-option", "alloyInstanceName", "the library has no page global: alloyInstanceName is inert");
    }
    if (martechConfig.dataLayerUrl !== void 0) say("unsupported-option", "dataLayerUrl", "no ACDL file is loaded: dataLayerUrl does not exist");
    if (webSDKConfig.defaultConsent === "in") {
      say("defaultConsent-in-not-honoured", "defaultConsent", 'defaultConsent "in" would grant before any consent call; the boot stays pending');
    }
    const out = { ...martechConfig.airlock || {} };
    for (const key of ["orgId", "edgeDomain", "thirdPartyCookiesEnabled", "clickCollectionEnabled", "targetMigrationEnabled"]) {
      if (webSDKConfig[key] !== void 0) out[key] = webSDKConfig[key];
    }
    if (webSDKConfig.datastreamId !== void 0) out.datastreamId = webSDKConfig.datastreamId;
    if (webSDKConfig.edgeConfigId !== void 0) out.edgeConfigId = webSDKConfig.edgeConfigId;
    if (!prebooted) {
      if (guard) out.clickCollection = { eventGroupingEnabled: true, ...cc.sessionStorageEnabled === true ? { sessionStorageEnabled: true } : {} };
    }
    out.context = Array.isArray(webSDKConfig.context) ? webSDKConfig.context : ["web", "device", "environment"];
    out.onDiagnostic = safeDiagnose;
    out.onDecisions = () => {
    };
    return out;
  }
  function ensureBooted() {
    if (booting) return booting;
    booting = (async () => {
      try {
        if (!theHandle) theHandle = await boot(config.bootOptions);
        assertHandle(theHandle);
        alloy = createLibraryAlloyBridge(theHandle, { onBeforeEventSend: hook, onDiagnostic: safeDiagnose, getContext: () => collectStockContext() });
        await alloy("configure", { context: config.bootOptions.context });
        booted = true;
        if (dl) dl.flushCalls();
        else direct.splice(0).forEach((call) => call());
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        failQueued(error);
        handleRejectedPromise(error);
      }
    })();
    return booting;
  }
  async function initMartech2(webSDKConfig, martechConfig = {}) {
    if (config) throw new Error("Martech is already initialized.");
    if (martechConfig.shouldProcessEvent !== void 0 || webSDKConfig && webSDKConfig.shouldProcessEvent !== void 0) throw shouldProcessEventError();
    const callback = findConfigFunction(webSDKConfig);
    if (callback) throw new Error(functionInConfigMessage(callback));
    if (!webSDKConfig || !webSDKConfig.datastreamId && !webSDKConfig.edgeConfigId) throw new Error('Please set your "datastreamId" for the WebSDK config.');
    if (!webSDKConfig.orgId) throw new Error('Please set your "orgId" for the WebSDK config.');
    checkAirlockKeys(martechConfig.airlock);
    const given = martechConfig.handle || handle;
    if (given) assertHandle(given);
    else if (!martechConfig.airlock || typeof martechConfig.airlock.bundleUrl !== "string") throw new Error("Please set martechConfig.airlock.bundleUrl (or pass martechConfig.handle) so the Alloy chamber can be booted.");
    reservedMap = martechConfig.airlock && martechConfig.airlock.reservedPlacements ? martechConfig.airlock.reservedPlacements : null;
    const next = { ...DEFAULT_CONFIG, ...martechConfig };
    const { airlock, handle: ignored, ...rest } = next;
    config = rest;
    if (given) {
      for (const key of ["edgeDomain", "thirdPartyCookiesEnabled", "clickCollectionEnabled", "targetMigrationEnabled"]) {
        if (webSDKConfig[key] !== void 0) say("unsupported-option", key, `webSDKConfig.${key} is a boot option and the given handle is already booted: it is ignored`);
      }
      if (martechConfig.airlock !== void 0) say("unsupported-option", "airlock", "martechConfig.airlock is ignored when a handle is given");
    }
    config.bootOptions = bootOptions(webSDKConfig, { ...martechConfig, airlock }, !!given);
    consentOut = webSDKConfig.defaultConsent === "out";
    theHandle = given || null;
    if (config.dataLayer) {
      dl = createDataLayer({
        onEvent: (...args) => sendDataLayerEvent(...args),
        diagnose: safeDiagnose
      });
    }
    if (config.personalization) await ensureBooted();
    return void 0;
  }
  function pushToDataLayer2(payload) {
    assertInitialized("pushToDataLayer");
    if (!config.dataLayer || !dl) throw new Error("The data layer is disabled in the martech config");
    dl.push(payload);
  }
  function pushEventToDataLayer2(event, xdm, data, configOverrides) {
    pushToDataLayer2({ event, xdm, data, configOverrides });
  }
  async function updateUserConsent2(consent) {
    assertInitialized("updateUserConsent");
    const object = buildConsentObject(consent);
    const wantsGrant = consent.collect === true;
    const mine = ++consentSeq;
    const result = whenReady(async () => {
      await theHandle.setAdobeConsent(object);
      if (mine === consentSeq) granted = wantsGrant;
      return {};
    });
    const settled = result.then(() => {
    }, () => {
    }).then(() => {
      if (pendingConsent === settled) pendingConsent = null;
    });
    pendingConsent = settled;
    return result;
  }
  function initRumTracking2(sampleRUM, options = {}) {
    if (options.withRumEnhancer) say("unsupported-option", "withRumEnhancer", "the RUM enhancer is a main-thread script and is not loaded by the airlock library");
    if (sampleRUM.always) {
      return (ev, cb) => sampleRUM.always.on(ev, (data) => cb(data));
    }
    return (ev, cb) => document.addEventListener("rum", (event) => {
      const data = event.detail || {};
      if (data.checkpoint !== ev) return;
      cb(data);
    });
  }
  function isPersonalizationEnabled2() {
    return !!(config && config.personalization);
  }
  async function getPersonalizationForView2(viewName) {
    assertInitialized("getPersonalizationForView");
    if (!viewName) throw new Error("The `viewName` parameter needs to be defined");
    return whenReady((gate) => sendEvent2({ renderDecisions: true, xdm: { web: { webPageDetails: { viewName } } } }, gate));
  }
  async function applyPersonalization2(viewName) {
    assertInitialized("applyPersonalization");
    if (!viewName) throw new Error("The `viewName` parameter needs to be defined");
    return whenReady(() => theHandle.applyPropositions({ viewName }));
  }
  async function martechEager2() {
    assertInitialized("martechEager");
    if (config.personalization && config.performanceOptimized) {
      return promiseWithTimeout(applyPropositions(), config.personalizationTimeout).catch(() => {
        personalizationTimedOut = true;
      }).finally(() => {
        onPageActivation(() => {
          const propositions = (response && response.propositions || []).filter((p) => !domActionPropositionIds.has(p.id) || renderedPropositionIds.has(p.id)).map((p) => ({ id: p.id, scope: p.scope, scopeDetails: p.scopeDetails }));
          propositions.forEach((p) => reportedPropositionIds.add(p.id));
          initialDisplayReported = true;
          if (!config.trackPageView && !propositions.length) return;
          sendAnalyticsEvent2({
            eventType: config.trackPageView ? "web.webpagedetails.pageViews" : "decisioning.propositionDisplay",
            ...propositions.length && { _experience: { decisioning: { propositions, propositionEventType: { display: 1 } } } }
          }).catch(() => {
          });
        });
      });
    }
    if (config.personalization) document.body.style.visibility = "hidden";
    return void 0;
  }
  async function martechLazy2() {
    assertInitialized("martechLazy");
    if (config.dataLayer && dl) dl.scanBlocks(document);
    if (!config.personalization) {
      await ensureBooted();
      if (dl) dl.attach({ analytics: config.analytics });
      if (config.trackPageView) {
        onPageActivation(() => {
          sendAnalyticsEvent2({ eventType: "web.webpagedetails.pageViews" }).catch(() => {
          });
        });
      }
      return;
    }
    try {
      await ensureBooted();
    } catch (err) {
      if (!config.performanceOptimized) document.body.style.visibility = null;
      throw err;
    }
    if (dl) dl.attach({ analytics: config.analytics });
    if (!config.performanceOptimized) {
      try {
        response = await promiseWithTimeout(
          whenReady((gate) => sendEvent2({ renderDecisions: true, decisionScopes: [.../* @__PURE__ */ new Set(["__view__", ...config.decisionScopes || []])] }, gate)),
          config.personalizationTimeout
        );
      } catch (err) {
      } finally {
        document.body.style.visibility = null;
      }
      if (config.trackPageView) {
        onPageActivation(() => {
          sendAnalyticsEvent2({ eventType: "web.webpagedetails.pageViews" }).catch(() => {
          });
        });
      }
    }
  }
  async function martechDelayed2() {
    assertInitialized("martechDelayed");
    for (const url of config.launchUrls || []) say("launch-not-loaded", "launchUrls", `${url}: a Launch container is a main-thread script and is not loaded by the airlock library`);
    return [];
  }
  function getAirlockHandle2() {
    if (!theHandle || !booted) throw new Error("getAirlockHandle: the Airlock handle does not exist yet (it is booted by initMartech with personalization on, or by martechLazy with it off)");
    return theHandle;
  }
  function installAdobeDataLayerProxy2(options = {}) {
    assertInitialized("installAdobeDataLayerProxy");
    if (!dl) throw new Error("The data layer is disabled in the martech config");
    const instanceName = options.instanceName === void 0 ? config.dataLayerInstanceName : options.instanceName;
    if (FORBIDDEN_NAMES.includes(instanceName) || instanceName === config.alloyInstanceName) {
      throw new Error(`installAdobeDataLayerProxy: "${String(instanceName)}" would write a global Alloy name`);
    }
    return dl.installAdobeDataLayerProxy({ instanceName });
  }
  return {
    initMartech: initMartech2,
    sendEvent: publicSendEvent,
    sendAnalyticsEvent: sendAnalyticsEvent2,
    pushToDataLayer: pushToDataLayer2,
    pushEventToDataLayer: pushEventToDataLayer2,
    updateUserConsent: updateUserConsent2,
    initRumTracking: initRumTracking2,
    isPersonalizationEnabled: isPersonalizationEnabled2,
    getPersonalizationForView: getPersonalizationForView2,
    applyPersonalization: applyPersonalization2,
    martechEager: martechEager2,
    martechLazy: martechLazy2,
    martechDelayed: martechDelayed2,
    getAirlockHandle: getAirlockHandle2,
    installAdobeDataLayerProxy: installAdobeDataLayerProxy2
  };
}
function assertHandle(h) {
  if (!h || typeof h.setAdobeConsent !== "function") {
    throw new Error("The Airlock handle must provide setAdobeConsent (a bootAlloy handle): the library never calls setConsent");
  }
  for (const method of ["sendEvent", "applyPropositions", "command"]) {
    if (typeof h[method] !== "function") throw new Error(`The Airlock handle must provide ${method} (a bootAlloy handle)`);
  }
}
var defaultInstance = null;
var instance = () => {
  if (!defaultInstance) defaultInstance = createMartech();
  return defaultInstance;
};
var initMartech = (...args) => instance().initMartech(...args);
var sendEvent = (...args) => instance().sendEvent(...args);
var sendAnalyticsEvent = (...args) => instance().sendAnalyticsEvent(...args);
var pushToDataLayer = (...args) => instance().pushToDataLayer(...args);
var pushEventToDataLayer = (...args) => instance().pushEventToDataLayer(...args);
var updateUserConsent = (...args) => instance().updateUserConsent(...args);
var initRumTracking = (...args) => instance().initRumTracking(...args);
var isPersonalizationEnabled = (...args) => instance().isPersonalizationEnabled(...args);
var getPersonalizationForView = (...args) => instance().getPersonalizationForView(...args);
var applyPersonalization = (...args) => instance().applyPersonalization(...args);
var martechEager = (...args) => instance().martechEager(...args);
var martechLazy = (...args) => instance().martechLazy(...args);
var martechDelayed = (...args) => instance().martechDelayed(...args);
var getAirlockHandle = (...args) => instance().getAirlockHandle(...args);
var installAdobeDataLayerProxy = (...args) => instance().installAdobeDataLayerProxy(...args);
export {
  DEFAULT_CONFIG,
  applyPersonalization,
  buildConsentObject,
  createMartech,
  getAirlockHandle,
  getPersonalizationForView,
  initMartech,
  initRumTracking,
  installAdobeDataLayerProxy,
  isPersonalizationEnabled,
  martechDelayed,
  martechEager,
  martechLazy,
  pushEventToDataLayer,
  pushToDataLayer,
  sendAnalyticsEvent,
  sendEvent,
  updateUserConsent
};
