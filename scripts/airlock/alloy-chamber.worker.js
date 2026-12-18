"use strict";
(() => {
  // core/stock-context.js
  var STOCK_CONTEXT_MESSAGE = "stock-context";
  var STOCK_CONTEXT_GROUPS = Object.freeze(["web", "device", "environment", "placeContext"]);
  var EMPTY_STOCK_CONTEXT = Object.freeze({});
  function createStockContextStore() {
    let current = EMPTY_STOCK_CONTEXT;
    return {
      /** @returns {boolean} true when `msg` was a stock-context message (consumed) */
      accept(msg) {
        if (!msg || msg.type !== STOCK_CONTEXT_MESSAGE) return false;
        const ctx = msg.context;
        if (ctx && typeof ctx === "object" && !Array.isArray(ctx)) {
          const next = {};
          for (const g of STOCK_CONTEXT_GROUPS) {
            if (ctx[g] && typeof ctx[g] === "object") {
              const rec = { ...ctx[g] };
              for (const k of Object.keys(rec)) if (Array.isArray(rec[k])) rec[k] = Object.freeze([...rec[k]]);
              next[g] = Object.freeze(rec);
            }
          }
          current = Object.freeze(next);
        }
        return true;
      },
      read() {
        return current;
      }
    };
  }

  // core/connector-host.js
  function createConnectorHost(factory, config) {
    const connector = factory(config);
    const stockContext = createStockContextStore();
    let initStarted = false;
    let initResult;
    function init(caps2) {
      if (!initStarted) {
        initStarted = true;
        initResult = Promise.resolve(connector.init(caps2));
      }
      return initResult;
    }
    async function routeBatch(events) {
      const ready = [];
      const dropped = [];
      for (const [index, event] of events.entries()) {
        try {
          if (event == null || typeof event.type !== "string") {
            throw new Error("malformed event: missing or non-string `type`");
          }
          const requests = await connector.handle(event);
          for (const req of requests) ready.push(req);
        } catch (err) {
          const reason = err && err.message != null ? err.message : String(err);
          dropped.push({ index, type: event && event.type, reason });
        }
      }
      return { ready, dropped };
    }
    return {
      manifest: connector.manifest,
      init,
      routeBatch,
      /** Feed a `stock-context` message; returns true when it was one. */
      acceptStockContext: (msg) => stockContext.accept(msg),
      /** The received stock context, or an explicit empty object when none arrived. */
      readStockContext: () => stockContext.read()
    };
  }

  // connectors/alloy/decisions.js
  var VIEW_SCOPE = "__view__";
  function extractDecisions(result, { scope = VIEW_SCOPE } = {}) {
    const propositions = result && Array.isArray(result.propositions) ? result.propositions : [];
    const out = [];
    for (const p of propositions) {
      if (!p || typeof p !== "object") continue;
      if (scope != null && p.scope !== scope) continue;
      out.push({ scope: p.scope, content: p });
    }
    return out;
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
  function createAlloyConnector(config = {}) {
    const {
      datastreamId,
      orgId,
      context = ALLOY_DEFAULT_CONTEXT,
      // stock list (ADR-0062); a site narrows it, [] disables collection
      minimalXdm = false,
      // opt-in 2-field pageView mapping (was the only mapping before ADR-0062)
      alloy,
      // the injected command fn; defaults to the chamber's self.alloy global
      // spec 034-02: the personalization decision scopes the host declared (from
      // `placements[].scope`, derived by bootAlloy). Carried on the interact so alloy
      // fetches EVERY declared scope. `personalization.decisionScopes` is accepted +
      // merged too (alloy's own sendEvent merges both forms). Destructured OUT of
      // `configureExtras` so neither leaks into `configure` (they are sendEvent-only).
      decisionScopes,
      personalization,
      ...configureExtras
      // debugEnabled / edgeDomain / etc. pass through to configure
    } = config;
    const configuredScopes = mergeDecisionScopes(decisionScopes, personalization);
    let scopesSent = false;
    let granted = null;
    function getAlloy() {
      const fn = typeof alloy === "function" ? alloy : typeof globalThis !== "undefined" ? globalThis.alloy : void 0;
      if (typeof fn !== "function") {
        throw new Error(
          "alloy command function is unavailable in the chamber \u2014 the bundle did not install `self.alloy` (or none was injected via config.alloy)"
        );
      }
      return fn;
    }
    const manifest = {
      name: "airlock/alloy",
      // MVP2 proof scope: one Analytics pageView (R-004 / the slice's AC).
      events: ALLOY_EVENTS,
      // The projection fields the pageView XDM maps (ADR-0003 default-deny).
      reads: ["page_view.params.page_location", "page_view.params.page_title"],
      capabilities: {
        // alloy persists first-party identity + the getTld apex probe cookie
        // synchronously (R-004) -> it requests cookie access, served by the AC3
        // sync-read surface (caps.cookies.sync) via the chamber's document shim.
        // spec 035-01 AC3: declared FROM the module-level export above — the
        // SAME array reference — so this manifest and the host-side enforcement
        // seams can never drift apart.
        cookies: alloyCookieNames(configureExtras.targetMigrationEnabled),
        // it emits one interact request (captured in-chamber this slice).
        egress: true,
        // it returns Target personalization as data for the host to apply (012-03).
        decisions: true
      },
      // 012-04 DECLARATION-SHAPE (declared, NOT enforced FROM HERE — the seal now EXISTS and
      // enforces (017-03/020-02/016-02), but reads the host-owned egressPurposes/endpointCeiling
      // wired in bootAlloy, NOT this manifest field; gating on the manifest itself is the tracked
      // "manifest mirror-drift" tightening, docs/inbox.md). ADVISORY endpoints (ADR-0006 — host
      // allow-list wins) — since 064-18 the stock Edge/demdex endpoints incl. the location-hint
      // path; the recorded cm/dd and dpm `/ibs:` ID-sync GETs are listed too (s9-05, ADR-0068).
      endpoints: [...ALLOY_STOCK_ENDPOINTS],
      // ADR-0007 consent-purpose annotation: tags each declared endpoint / cookie /
      // read (and egress overall) with the purpose(s) it serves, so a grant resolves
      // per declared I/O — not per connector. DISCLOSURE ONLY in MVP2; the grant
      // resolver that reads it is MVP3 (ADR-0006 §Staging). Values are declared INTENT
      // grounded in alloy's functions (Adobe Analytics events, Target personalization,
      // ECID identity) + ADR-0007's Consent-Mode-v2 starter taxonomy — not a legal audit.
      purposes: {
        // Analytics events + the Target personalization query ride the same interact.
        egress: ALLOY_EGRESS_PURPOSES,
        endpoints: Object.fromEntries(ALLOY_STOCK_ENDPOINTS.map((e) => [e, ["analytics_storage", "personalization"]])),
        cookies: alloyCookiePurposes(configureExtras.targetMigrationEnabled),
        reads: {
          "page_view.params.page_location": ["analytics_storage"],
          "page_view.params.page_title": ["analytics_storage"]
        }
      }
    };
    async function init(caps2) {
      granted = caps2 || null;
      await getAlloy()("configure", {
        datastreamId,
        orgId,
        context: [...Array.isArray(context) ? context : ALLOY_DEFAULT_CONTEXT],
        ...configureExtras
      });
      if (granted && granted.decisions && typeof granted.decisions.deliver === "function") {
        try {
          await getAlloy()("subscribeRulesetItems", {
            callback: (result) => {
              if (!result || !Array.isArray(result.propositions)) return;
              const props = result.propositions;
              if (!props.length) {
                granted.decisions.deliver([{ scope: null, content: null, channel: "ruleset-items" }]);
                return;
              }
              granted.decisions.deliver(props.map((p) => ({ scope: p && p.scope || null, content: p === null ? void 0 : p, channel: "ruleset-items" })));
            }
          });
        } catch (e) {
        }
      }
    }
    async function handle(event) {
      const options = {
        renderDecisions: false,
        // headless personalization: decisions as data (R-004)
        xdm: toXdm(event, minimalXdm)
      };
      const eventData = event && event.params && event.params.data;
      if (eventData && typeof eventData === "object" && !Array.isArray(eventData)) options.data = eventData;
      if (event && event.params && event.params.documentUnloading === true) options.documentUnloading = true;
      const invalid = event && event.params && event.params.invalidOptions;
      if (invalid && typeof invalid === "object" && !Array.isArray(invalid)) {
        const own = (k) => Object.prototype.hasOwnProperty.call(invalid, k) ? invalid[k] : void 0;
        const t = own("type");
        if (t != null && typeof t !== "string") options.type = t;
        const rd = own("renderDecisions");
        if (rd != null && typeof rd !== "boolean") options.renderDecisions = rd;
        const du = own("documentUnloading");
        if (du != null && typeof du !== "boolean") options.documentUnloading = du;
      }
      if (event && event.params && event.params.datasetId !== void 0) options.datasetId = event.params.datasetId;
      const params = event && event.params || {};
      if (params.edgeConfigOverrides && typeof params.edgeConfigOverrides === "object" && !Array.isArray(params.edgeConfigOverrides)) options.edgeConfigOverrides = params.edgeConfigOverrides;
      const notification = isPropositionNotification(options.xdm) && !carriesPersonalizationQuery(params);
      let sendsScopes = false;
      if (notification) {
        const pageDefault = params.personalization && typeof params.personalization === "object" ? params.personalization.defaultPersonalizationEnabled : void 0;
        options.personalization = { defaultPersonalizationEnabled: pageDefault !== false && params.viewCacheCold === true, sendDisplayEvent: false };
        const pagePzn = params.personalization;
        if (pagePzn && typeof pagePzn === "object" && !Array.isArray(pagePzn) && pagePzn.decisionContext !== void 0) {
          options.personalization.decisionContext = pagePzn.decisionContext;
        }
        if (pagePzn && typeof pagePzn === "object" && !Array.isArray(pagePzn)) {
          for (const k of ["defaultPersonalizationEnabled", "sendDisplayEvent", "includeRenderedPropositions"]) if (pagePzn[k] != null && typeof pagePzn[k] !== "boolean") options.personalization[k] = pagePzn[k];
        }
      } else {
        let callPzn = perCallPersonalization(params.personalization);
        const pznScopes = params.personalization && typeof params.personalization === "object" ? params.personalization.decisionScopes : void 0;
        const calledNotification = isPropositionNotification(options.xdm);
        if (params.viewCacheWarm === true) scopesSent = true;
        const clean = (list) => list == null || Array.isArray(list) && list.every((x) => typeof x === "string" && x) && new Set(list).size === list.length;
        const rawScopes = !clean(params.decisionScopes) || !clean(pznScopes);
        if (rawScopes && clean(pznScopes) && Array.isArray(pznScopes) && pznScopes.length) callPzn = { ...callPzn, decisionScopes: pznScopes };
        const callScopes = rawScopes ? [] : mergeDecisionScopes(params.decisionScopes, params.personalization);
        const bootScopes = configuredScopes.length && !scopesSent && !calledNotification ? configuredScopes : [];
        const merged = mergeDecisionScopes([...bootScopes, ...callScopes], null);
        if (rawScopes) {
          const top = Array.isArray(params.decisionScopes) ? params.decisionScopes : params.decisionScopes == null ? [] : null;
          if (top === null) options.decisionScopes = params.decisionScopes;
          else if (top.length || bootScopes.length) options.decisionScopes = [...top, ...bootScopes.filter((x) => !top.includes(x))];
        } else if (merged.length) {
          options.decisionScopes = merged;
        }
        if (params.viewCacheCold === true && !calledNotification && !(callPzn && callPzn.defaultPersonalizationEnabled !== void 0)) callPzn = { ...callPzn, defaultPersonalizationEnabled: true };
        if (callPzn) options.personalization = callPzn;
        if (calledNotification && (!options.personalization || options.personalization.sendDisplayEvent === void 0 || typeof options.personalization.sendDisplayEvent === "boolean")) options.personalization = { ...options.personalization, sendDisplayEvent: false };
        if (bootScopes.length) {
          sendsScopes = true;
          if (!configuredScopes.includes(VIEW_SCOPE)) options.personalization = { defaultPersonalizationEnabled: false, ...callPzn };
        }
      }
      const pagePznGiven = params.personalization;
      if (pagePznGiven !== void 0 && pagePznGiven !== null && typeof pagePznGiven !== "function" && typeof pagePznGiven !== "symbol" && (typeof pagePznGiven !== "object" || Array.isArray(pagePznGiven))) options.personalization = pagePznGiven;
      const extra = params.unknownOptions;
      if (extra && typeof extra === "object" && !Array.isArray(extra)) {
        for (const k of Object.keys(extra)) if (!UNKNOWN_OPTION_BLOCKED.has(k) && !Object.prototype.hasOwnProperty.call(options, k)) Object.defineProperty(options, k, { value: extra[k], enumerable: true, writable: true, configurable: true });
      }
      const result = await getAlloy()("sendEvent", options);
      if (sendsScopes) scopesSent = true;
      const queried = notification && options.personalization.defaultPersonalizationEnabled === true;
      const decisions = notification && !queried ? [] : extractDecisions(result, { scope: null });
      const destinations = result && Array.isArray(result.destinations) ? result.destinations.map((content) => ({ scope: null, content, channel: "destinations" })) : [];
      const delivered = [...decisions, ...destinations];
      if (delivered.length && granted && granted.decisions && typeof granted.decisions.deliver === "function") {
        granted.decisions.deliver(delivered);
      }
      return [];
    }
    return { manifest, init, handle };
  }
  function isPropositionNotification(xdm) {
    return !!xdm && typeof xdm.eventType === "string" && /^decisioning\.proposition(Display|Interact|Dismiss|Trigger|SuppressDisplay)$/.test(xdm.eventType);
  }
  function perCallPersonalization(pzn) {
    if (!pzn || typeof pzn !== "object" || Array.isArray(pzn)) return void 0;
    const out = {};
    for (const k of ["defaultPersonalizationEnabled", "sendDisplayEvent"]) if (typeof pzn[k] === "boolean") out[k] = pzn[k];
    const clean = (list) => list == null || Array.isArray(list) && list.every((x) => typeof x === "string" && x) && new Set(list).size === list.length;
    for (const k of ["defaultPersonalizationEnabled", "sendDisplayEvent", "includeRenderedPropositions"]) if (pzn[k] != null && typeof pzn[k] !== "boolean") out[k] = pzn[k];
    if (pzn.decisionScopes !== void 0 && !clean(pzn.decisionScopes)) out.decisionScopes = pzn.decisionScopes;
    if (pzn.surfaces != null) out.surfaces = pzn.surfaces;
    if (pzn.decisionContext !== void 0) out.decisionContext = pzn.decisionContext;
    return Object.keys(out).length ? out : void 0;
  }
  var UNKNOWN_OPTION_BLOCKED = /* @__PURE__ */ new Set(["xdm", "data", "type", "documentUnloading", "decisionScopes", "personalization", "renderDecisions", "edgeConfigOverrides", "datasetId"]);
  function carriesPersonalizationQuery(params) {
    const p = params && typeof params === "object" ? params : {};
    const pzn = p.personalization && typeof p.personalization === "object" && !Array.isArray(p.personalization) ? p.personalization : {};
    const given = (v) => v !== void 0 && v !== null && !(Array.isArray(v) && v.length === 0);
    return given(p.decisionScopes) || given(pzn.decisionScopes) || given(pzn.surfaces) || pzn.defaultPersonalizationEnabled === true;
  }
  function mergeDecisionScopes(top, personalization) {
    const fromTop = Array.isArray(top) ? top : [];
    const fromPzn = personalization && Array.isArray(personalization.decisionScopes) ? personalization.decisionScopes : [];
    const out = [];
    const seen = /* @__PURE__ */ new Set();
    for (const s of [...fromTop, ...fromPzn]) {
      if (typeof s === "string" && s && !seen.has(s)) {
        seen.add(s);
        out.push(s);
      }
    }
    return out;
  }
  function toXdm(event, minimal = false) {
    const p = event && (event.params || event.payload) || {};
    if (!minimal && p.xdm && typeof p.xdm === "object" && !Array.isArray(p.xdm)) return p.xdm;
    const details = {};
    const url = p.page_location || p.URL;
    const name = p.page_title || p.name;
    if (url) details.URL = url;
    if (name) details.name = name;
    return {
      eventType: "web.webpagedetails.pageViews",
      ...Object.keys(details).length ? { web: { webPageDetails: details } } : {}
    };
  }

  // connectors/alloy/stock-shim.js
  var LOCATION_KEYS = ["href", "origin", "protocol", "host", "hostname", "pathname", "search", "hash"];
  var HOST_KEYS = ["origin", "protocol", "host", "hostname"];
  var URL_FIELD = { href: "url" };
  function shimValuesFromStockContext(context, groups) {
    const out = { location: {}, document: {}, documentElement: {}, screen: {}, window: {}, navigator: {} };
    const wanted = new Set(Array.isArray(groups) ? groups : []);
    const ctx = context && typeof context === "object" ? context : {};
    const set = (target, key, value) => {
      if (value !== void 0 && value !== null && value !== "") target[key] = value;
    };
    if (ctx.web) for (const k of HOST_KEYS) set(out.location, k, ctx.web[k]);
    if (wanted.has("web") && ctx.web) {
      for (const k of LOCATION_KEYS) set(out.location, k, ctx.web[URL_FIELD[k] || k]);
      set(out.document, "title", ctx.web.title);
    }
    if ((wanted.has("web") || wanted.has("oneTimeAnalyticsReferrer")) && ctx.web && typeof ctx.web.referrer === "string") out.document.referrer = ctx.web.referrer;
    if (wanted.has("device") && ctx.device) {
      const d = ctx.device;
      set(out.screen, "width", d.screenWidth);
      set(out.screen, "height", d.screenHeight);
      set(out.screen, "colorDepth", d.colorDepth);
      if (d.screenOrientation) out.screen.orientation = { type: d.screenOrientation };
      set(out.window, "devicePixelRatio", d.pixelRatio);
    }
    if (wanted.has("environment") && ctx.environment) {
      const e = ctx.environment;
      set(out.window, "innerWidth", e.viewportWidth);
      set(out.window, "innerHeight", e.viewportHeight);
      set(out.documentElement, "clientWidth", e.viewportWidth);
      set(out.documentElement, "clientHeight", e.viewportHeight);
      set(out.document, "visibilityState", e.visibilityState);
      set(out.navigator, "userAgent", e.userAgent);
      set(out.navigator, "language", e.language);
      if (Array.isArray(e.languages)) out.navigator.languages = [...e.languages];
      if (typeof e.cookieEnabled === "boolean") out.navigator.cookieEnabled = e.cookieEnabled;
      set(out.navigator, "doNotTrack", e.doNotTrack);
    }
    return out;
  }
  var OWNED_SHIM_FIELDS = Object.freeze({
    web: Object.freeze({ location: ["href", "pathname", "search", "hash"], document: ["referrer", "title"] }),
    device: Object.freeze({ screen: ["width", "height", "availWidth", "availHeight", "colorDepth", "pixelDepth", "orientation"], window: ["devicePixelRatio"] }),
    environment: Object.freeze({ window: ["innerWidth", "innerHeight", "outerWidth", "outerHeight"], document: ["visibilityState"], documentElement: ["clientWidth", "clientHeight"], navigator: ["userAgent", "language", "languages", "cookieEnabled", "doNotTrack"] }),
    oneTimeAnalyticsReferrer: Object.freeze({ document: ["referrer"] }),
    placeContext: Object.freeze({})
  });
  function applyStockContextToShims(targets, context, groups) {
    for (const g of Array.isArray(groups) ? groups : []) {
      for (const [t, keys] of Object.entries(OWNED_SHIM_FIELDS[g] || {})) for (const k of keys) {
        if (!targets[t]) continue;
        if (t === "navigator") targets[t][k] = void 0;
        else delete targets[t][k];
      }
    }
    for (const [t, values] of Object.entries(shimValuesFromStockContext(context, groups))) if (targets[t]) Object.assign(targets[t], values);
    const loc = targets.location || {};
    if (!loc.href && loc.origin) loc.href = `${loc.origin}/`;
  }

  // connectors/alloy/sync-cookie-cache.js
  function createSyncCookieCache(seed = "", onWriteBack = () => {
  }, { apex = "" } = {}) {
    let jar = typeof seed === "string" ? seed : "";
    function readSync() {
      return jar;
    }
    function writeSync(setCookie2) {
      const raw = String(setCookie2);
      const name = raw.split("=")[0].trim();
      const firstPair = raw.split(";")[0];
      const pairs = jar ? jar.split("; ").filter((p) => p.split("=")[0].trim() !== name) : [];
      let maxAge;
      let expires;
      let domain;
      for (const attribute of raw.split(";").slice(1)) {
        const separator = attribute.indexOf("=");
        if (separator < 0) continue;
        const key = attribute.slice(0, separator).trim().toLowerCase();
        const value = attribute.slice(separator + 1).trim();
        if (key === "domain") domain = value.replace(/^\./, "").toLowerCase();
        if (key === "max-age" && /^-?\d+$/.test(value)) maxAge = Number(value);
        if (key === "expires") {
          const parsed = Date.parse(value);
          if (Number.isFinite(parsed)) expires = parsed;
        }
      }
      if (apex && domain !== void 0 && domain !== apex && !domain.endsWith(`.${apex}`)) return;
      const expired = maxAge !== void 0 ? maxAge <= 0 : expires !== void 0 && expires <= Date.now();
      if (!expired) pairs.push(firstPair);
      jar = pairs.join("; ");
      onWriteBack(raw);
    }
    return { readSync, writeSync };
  }

  // core/egress-confinement.js
  var CONFINEMENT_MESSAGE = "withheld in the chamber \u2014 the mediated fetch is the chamber's sole network-capable surface (egress confinement, spec 012-01 AC5)";
  var WITHHELD_NETWORK_CONSTRUCTORS = [
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "WebTransport",
    "Worker"
  ];
  function withheldError(name) {
    return new Error(name + " is " + CONFINEMENT_MESSAGE);
  }
  function throwingConstructor(name) {
    return function airlockWithheld() {
      throw withheldError(name);
    };
  }
  function throwingCacheStorage() {
    const deny = (op) => () => {
      throw withheldError("caches." + op);
    };
    return {
      open: deny("open"),
      match: deny("match"),
      has: deny("has"),
      delete: deny("delete"),
      keys: deny("keys"),
      add: deny("add"),
      addAll: deny("addAll")
    };
  }
  function forceProp(target, name, value) {
    try {
      target[name] = value;
      if (target[name] === value) return "assigned";
    } catch (e) {
    }
    try {
      Object.defineProperty(target, name, { value, configurable: true, writable: true });
      return "defined";
    } catch (e) {
    }
    try {
      delete target[name];
      return "deleted";
    } catch (e) {
    }
    return "failed";
  }
  function denySendBeacon(navigator) {
    if (!navigator || typeof navigator !== "object") return "no-navigator";
    const stub = function airlockWithheld() {
      throw withheldError("navigator.sendBeacon");
    };
    return forceProp(navigator, "sendBeacon", stub);
  }
  function applyEgressConfinement(scope, opts = {}) {
    const withholdFetch = opts.withholdFetch === true;
    const fetchBefore = scope.fetch;
    const record = {
      withheld: {},
      caches: null,
      sendBeacon: null,
      fetchPreserved: false,
      fetchWithheld: false,
      message: CONFINEMENT_MESSAGE
    };
    for (const name of WITHHELD_NETWORK_CONSTRUCTORS) {
      record.withheld[name] = forceProp(scope, name, throwingConstructor(name));
    }
    record.caches = forceProp(scope, "caches", throwingCacheStorage());
    record.sendBeacon = scope.navigator ? denySendBeacon(scope.navigator) : "no-navigator";
    if (withholdFetch) {
      forceProp(scope, "fetch", throwingConstructor("fetch"));
      record.fetchPreserved = false;
      record.fetchWithheld = typeof scope.fetch === "function";
    } else {
      record.fetchPreserved = typeof scope.fetch === "function" && scope.fetch === fetchBefore;
      record.fetchWithheld = false;
    }
    return record;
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
  function shapeAlloyBoot(vector) {
    if (vector == null) {
      return { defaultConsent: void 0, setConsentOptions: void 0 };
    }
    if (resolveConsent(vector, PRIMARY_COLLECT_PURPOSE) === "pending") {
      return { defaultConsent: "pending", setConsentOptions: void 0 };
    }
    return { defaultConsent: void 0, setConsentOptions: shapeAlloyConsent(vector) };
  }
  function mergeDefaultConsent(pageValue, derived) {
    if (pageValue === "out") return "out";
    return derived !== void 0 ? derived : pageValue;
  }

  // connectors/alloy/sync-storage.js
  function createSyncStorage(seed, onWrite) {
    const m = /* @__PURE__ */ new Map();
    if (seed && typeof seed === "object") {
      for (const [k, v] of Object.entries(seed)) if (typeof v === "string") m.set(k, v);
    }
    const emit = (k, v) => {
      if (typeof onWrite === "function") onWrite(k, v);
    };
    const api = {
      getItem: (k) => m.has(String(k)) ? m.get(String(k)) : null,
      setItem: (k, v) => {
        const key = String(k);
        const val = String(v);
        m.set(key, val);
        emit(key, val);
      },
      removeItem: (k) => {
        const key = String(k);
        if (m.delete(key)) emit(key, null);
      },
      clear: () => {
        const keys = [...m.keys()];
        m.clear();
        for (const key of keys) emit(key, null);
      },
      key: (i) => [...m.keys()][i] ?? null,
      get length() {
        return m.size;
      }
    };
    return new Proxy(api, {
      get(t, p) {
        if (p in t) return t[p];
        return typeof p === "string" ? m.get(p) : void 0;
      },
      set(t, p, v) {
        if (typeof p === "string") {
          const val = String(v);
          m.set(p, val);
          emit(p, val);
        }
        return true;
      },
      // 071-103 (S-04.3): stock clears its namespace with `Object.keys(storage).forEach(removeItem)`, so the stored keys must enumerate like a real Storage.
      ownKeys() {
        return [...m.keys()];
      },
      getOwnPropertyDescriptor(t, p) {
        return typeof p === "string" && m.has(p) ? { value: m.get(p), writable: true, enumerable: true, configurable: true } : void 0;
      }
    });
  }

  // connectors/alloy/chamber-config.js
  var CONFIG_FILE_PATH = "/airlock/chambers/alloy.config.js";
  var CONFIG_FILE_LABEL = "airlock/chambers/alloy.config.js";
  var CONFIG_KEY_CODE = "chamber-config-key";
  var CONFIG_CONFLICT_CODE = "chamber-config-conflict";
  var CALLBACK_THREW_KIND = "chamber-config-callback-threw";
  var ChamberConfigError = class extends Error {
    constructor(message2, code) {
      super(message2);
      this.name = "ChamberConfigError";
      this.code = code;
    }
  };
  var PAGE_ONLY = "page-only; it is read on the main thread";
  var HOST_OPTION = "an Airlock host option, never forwarded to Alloy";
  var CONNECTOR_KEY = "the connector reads it itself and strips it before configure; the host supplies it";
  var BLOCKED = new Map([
    ["placements", [PAGE_ONLY + " (the host derives decision scopes and reserves boxes)", "the page bootAlloy option `placements` (or chamberConfig.placements)"]],
    ["prehidingStyle", [PAGE_ONLY + " (applied to the page document)", "the page bootAlloy option `prehidingStyle` (or chamberConfig.prehidingStyle)"]],
    ["autoCollectPropositionInteractions", ["not forwarded to Alloy", "the page chamberConfig.autoCollectPropositionInteractions"]],
    ["environment", ["it selects the page override and reaches a function-form file as ctx.environment", "the page chamberConfig.environment"]],
    ...["bundleUrl", "workerUrl", "consent", "consentHold", "payloadDenylist", "payloadDenylistOverride", "cookieGrantNarrowing", "storageGrantNarrowing", "minimalXdm", "reservedPlacements", "compositeEmit", "allowEdgeConfigOverrides", "prehidingTimeoutMs", "redirectDisplayTimeoutMs", "renderDecisions", "chamberConfig", "onDiagnostic", "onDecisions"].map((k) => [k, [HOST_OPTION, `the page bootAlloy option \`${k}\``]]),
    ...["decisionScopes", "personalization", "alloy"].map((k) => [k, [CONNECTOR_KEY, "the page bootAlloy options (placements for decision scopes)"]]),
    ["streamingMedia", ["it needs page or player state the chamber does not have", "call the media tracker on the page and send the result as data"]],
    ["subscribeRulesetItems", ["it is a command, not a configuration option", "the alloy('subscribeRulesetItems', ...) command on the page"]],
    ["__alloyNS", ["no page global exists for an instance name", "nowhere: instance names are not supported"]],
    ["instanceName", ["no page global exists for an instance name", "nowhere: instance names are not supported"]]
  ]);
  var ALIASES = /* @__PURE__ */ new Map([["edgeConfigId", "datastreamId"], ["datastream", "datastreamId"]]);
  var MIRRORED = /* @__PURE__ */ new Set(["datastreamId", "orgId", "edgeDomain", "edgeBasePath", "defaultConsent", "edgeConfigOverrides", "thirdPartyCookiesEnabled", "clickCollectionEnabled", "downloadLinkQualifier", "context", "targetMigrationEnabled", "personalizationStorageEnabled"]);
  var MIRRORED_CLICK = ["internalLinkEnabled", "externalLinkEnabled", "downloadLinkEnabled", "eventGroupingEnabled", "sessionStorageEnabled"];
  var isPlain = (v) => {
    "use strict";
    return v !== null && typeof v === "object" && !Array.isArray(v) && (Object.getPrototypeOf(v) === Object.prototype || Object.getPrototypeOf(v) === null);
  };
  var sameData = (a, b) => {
    "use strict";
    try {
      return JSON.stringify(a) === JSON.stringify(b);
    } catch {
      return false;
    }
  };
  var show = (v) => {
    "use strict";
    try {
      return JSON.stringify(v);
    } catch {
      return String(v);
    }
  };
  var keyError = (key, reason, where) => new ChamberConfigError(`airlock bootAlloy: chamber config ${CONFIG_FILE_LABEL} key ${key} is not accepted: ${reason}; ${where}`, CONFIG_KEY_CODE);
  function conflictError(key, pageValue, fileValue) {
    if (pageValue === void 0) {
      return new ChamberConfigError(`airlock bootAlloy: ${key} is set in chamber config ${CONFIG_FILE_LABEL} but not on the page; the host enforces it from the page, set it there`, CONFIG_CONFLICT_CODE);
    }
    return new ChamberConfigError(`airlock bootAlloy: ${key} differs between the page (${show(pageValue)}) and chamber config ${CONFIG_FILE_LABEL} (${show(fileValue)}); the page is the single source, so make the file value equal or remove it from the file`, CONFIG_CONFLICT_CODE);
  }
  function validateChamberConfig(fileConfig, pageConfig, pageRaw) {
    "use strict";
    const page = pageConfig || {};
    const raw = pageRaw || {};
    for (const key of Object.keys(fileConfig)) {
      const blocked = BLOCKED.get(key);
      if (blocked) throw keyError(key, blocked[0], blocked[1]);
    }
    for (const key of Object.keys(fileConfig)) {
      const canonical = ALIASES.get(key) || key;
      if (MIRRORED.has(canonical)) {
        if (fileConfig[key] === void 0) continue;
        const pageValue = raw[canonical] !== void 0 ? raw[canonical] : page[canonical];
        if (pageValue === void 0 || !sameData(pageValue, fileConfig[key])) throw conflictError(key, pageValue, fileConfig[key]);
      } else if (key === "clickCollection" && isPlain(fileConfig[key])) {
        const pageClick = isPlain(page.clickCollection) ? page.clickCollection : {};
        for (const sub of MIRRORED_CLICK) {
          const value = fileConfig[key][sub];
          if (value === void 0) continue;
          if (pageClick[sub] === void 0 || !sameData(pageClick[sub], value)) throw conflictError(`clickCollection.${sub}`, pageClick[sub], value);
        }
      }
    }
  }
  function mergeChamberConfig(fileConfig, pageConfig) {
    "use strict";
    const page = pageConfig || {};
    const merged = { ...fileConfig };
    for (const alias of ALIASES.keys()) delete merged[alias];
    for (const key of MIRRORED) if (page[key] !== void 0) merged[key] = page[key];
    if (page.edgeConfigOverrides === void 0) delete merged.edgeConfigOverrides;
    if (isPlain(page.clickCollection)) merged.clickCollection = { ...isPlain(merged.clickCollection) ? merged.clickCollection : {}, ...page.clickCollection };
    return merged;
  }
  function wrapCallbacks(config, reportThrew) {
    "use strict";
    const seen = /* @__PURE__ */ new WeakSet();
    const walk = (value, path) => {
      if (typeof value === "function") {
        const original = value;
        const wrapper = function(...args) {
          try {
            return original.apply(this, args);
          } catch (error) {
            try {
              reportThrew(path);
            } catch {
            }
            throw error;
          }
        };
        try {
          Object.defineProperty(wrapper, "length", { value: original.length, configurable: true });
        } catch {
        }
        try {
          Object.defineProperty(wrapper, "name", { value: original.name, configurable: true });
        } catch {
        }
        return wrapper;
      }
      if (Array.isArray(value)) {
        if (seen.has(value)) return value;
        seen.add(value);
        return value.map((item, i) => walk(item, `${path}[${i}]`));
      }
      if (isPlain(value)) {
        if (seen.has(value)) return value;
        seen.add(value);
        const out = {};
        for (const [k, v] of Object.entries(value)) out[k] = walk(v, path ? `${path}.${k}` : k);
        return out;
      }
      return value;
    };
    return walk(config, "");
  }
  function resolveDefined(registered, ctx) {
    "use strict";
    if (registered.length === 0) throw new Error("defineChamberConfig was not called");
    if (registered.length > 1) throw new Error("defineChamberConfig was called more than once");
    const given = registered[0];
    const result = typeof given === "function" ? given(ctx) : given;
    if (!isPlain(result)) throw new Error("defineChamberConfig did not resolve to an object");
    return result;
  }

  // connectors/alloy/chamber-element-loads.js
  var LOAD_REASONS = {
    SCRIPT: "script-not-bridged: a script load does not leave the chamber (064-22)",
    IFRAME: "iframe-not-bridged: an iframe load does not leave the chamber (064-22)"
  };
  function createElementLoads({ post: post2, fetch, schedule = setTimeout }) {
    function loadImage(el, u) {
      const fire = (name, arg) => {
        if (typeof el[name] !== "function") return;
        try {
          el[name](arg);
        } catch (e) {
          queueMicrotask(() => {
            throw e;
          });
        }
      };
      Promise.resolve().then(() => fetch(u, { method: "GET" })).then((res) => !!(res && res.ok), () => false).then((ok) => ok ? fire("onload") : fire("onerror", new Error("image load failed")));
    }
    function reportLoad2(el, url) {
      const u = String(url);
      if (!u || u.startsWith("about:") || u.startsWith("javascript:")) return;
      if (el.tagName === "IMG") return loadImage(el, u);
      post2("unbridged-load", { tag: el.tagName, url: u, reason: LOAD_REASONS[el.tagName] });
      schedule(() => {
        if (typeof el.onerror === "function") el.onerror(new Error("not bridged"));
      }, 0);
    }
    return { reportLoad: reportLoad2 };
  }

  // connectors/alloy/debug-route.js
  var LEVELS = ["log", "info", "warn", "error", "debug"];
  var STOCK_PREFIX = /^\[alloy\](?: \[[^\]]+\])*(?:\s|$)/;
  var text = (a) => {
    if (typeof a === "string") return a;
    try {
      return JSON.stringify(a);
    } catch (e) {
      return String(a);
    }
  };
  var isStockLogLine = (args) => typeof args[0] === "string" && STOCK_PREFIX.test(args[0]);
  function routeDebugLog(scope, post2) {
    for (const level of LEVELS) {
      try {
        const native = scope.console[level];
        scope.console[level] = (...args) => {
          if (isStockLogLine(args)) post2("debug-log", { level, args: args.map(text) });
          else {
            try {
              native.apply(scope.console, args);
            } catch (e) {
            }
          }
        };
      } catch (e) {
      }
    }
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
  var message = (e) => e && e.message ? e.message : String(e);
  function runLinkFilter(filters, req) {
    const modern = typeof filters.modern === "function" ? filters.modern : null;
    const legacy = !modern && typeof filters.legacy === "function" ? filters.legacy : null;
    if (!modern && !legacy) return { result: "none" };
    const option = modern ? "filterClickDetails" : "onBeforeLinkClickSend";
    const call = (fn, arg) => {
      try {
        return { value: fn(arg) };
      } catch (e) {
        return { threw: message(e) };
      }
    };
    if (modern) {
      const f = { ...req.props, clickedElement: req.element };
      const r2 = call(modern, f);
      if (r2.threw !== void 0) return { result: "threw", option, message: r2.threw };
      if (r2.value === false) return { result: "drop" };
      const props = {};
      try {
        for (const k of Object.keys(req.props)) {
          const v = f[k];
          props[k] = v === void 0 || v === null || PRIMITIVE.includes(typeof v) ? v : null;
        }
      } catch (e) {
        return { result: "invalid", option, reason: `${option} left properties that could not be read (${message(e)}); the link click was not sent` };
      }
      return { result: "keep", props };
    }
    const opts = { clickedElement: req.element };
    if (req.xdm) opts.xdm = req.xdm;
    if (req.data) opts.data = req.data;
    const r = call(legacy, opts);
    if (r.threw !== void 0) return { result: "threw", option, message: r.threw };
    if (r.value === false) return { result: "drop" };
    try {
      return { result: "keep", xdm: plainObject(opts.xdm), data: plainObject(opts.data) };
    } catch (e) {
      return { result: "invalid", option, reason: `${option} left an xdm/data that is not plain data (${e.message}); the link click was not sent` };
    }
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
  function errorEnvelope(error) {
    const e = error || {};
    return { name: String(e.name || "Error"), message: String(e.message === void 0 ? error : e.message), ...typeof e.code === "string" || typeof e.code === "number" ? { code: e.code } : {} };
  }

  // connectors/alloy/alloy-chamber.worker.js
  var summary = {
    booted: false,
    importScriptsRevoked: false,
    configureSettled: null,
    sendEventSettled: null,
    consentDriven: null,
    // 020-02: "fulfilled"/"rejected: …" once setConsent is driven; null if no consent vector was supplied (skipped)
    syncSurfacePresent: false,
    // caps.cookies.sync exists (AC3 additive surface)
    firstCookieRead: null,
    // { value, stack } — must be alloy's getApexDomain probe
    firstCookieReadServedFromSyncSurface: false,
    // the read went through caps.cookies.sync.readSync
    getTldProbeRoundTrip: false,
    // wrote the probe cookie then read it back (sync coherence)
    cookieReads: 0,
    cookieWrites: 0,
    writeBacks: 0,
    // async reconcile posts to the broker jar
    fetchCalls: [],
    // [{ via, url, method }] — AC4: every alloy fetch is INTERCEPTED
    workerRealFetchCalls: 0,
    // AC4: must stay 0 — the shim does NO real network fetch in the worker
    dropped: [],
    egressConfined: false,
    // AC5: applyEgressConfinement ran (allow-list posture active)
    egressConfinement: null
    // AC5: the record of what was withheld and how
  };
  function post(type, payload) {
    self.postMessage({ type, ...payload });
  }
  function shortStack() {
    return (new Error().stack || "").split("\n").slice(3, 8).map((l) => l.trim());
  }
  var ttPolicy;
  function airlockPolicy() {
    if (ttPolicy !== void 0) return ttPolicy;
    ttPolicy = null;
    try {
      if (self.trustedTypes && typeof self.trustedTypes.createPolicy === "function") {
        ttPolicy = self.trustedTypes.createPolicy("airlock-alloy", { createScriptURL: (s) => s });
      }
    } catch (e) {
      ttPolicy = null;
    }
    return ttPolicy;
  }
  function trustedScriptUrl(url) {
    const policy = airlockPolicy();
    if (!policy) return url;
    try {
      return policy.createScriptURL(url);
    } catch (e) {
      return url;
    }
  }
  function loadStockBundle(bundleUrl) {
    self.importScripts(trustedScriptUrl(bundleUrl));
  }
  function chamberConfigUrl() {
    try {
      return new URL(CONFIG_FILE_PATH, self.location.href).href;
    } catch (e) {
      return CONFIG_FILE_PATH;
    }
  }
  function loadChamberConfigFile(privateImportScripts, pageConfig, pageRaw, environment) {
    "use strict";
    const registered = [];
    self.defineChamberConfig = (value) => {
      registered.push(value);
    };
    let defined;
    try {
      privateImportScripts.call(self, trustedScriptUrl(chamberConfigUrl()));
      defined = resolveDefined(registered, { environment });
    } finally {
      try {
        delete self.defineChamberConfig;
      } catch (e) {
      }
    }
    validateChamberConfig(defined, pageConfig, pageRaw);
    const merged = mergeChamberConfig(defined, pageConfig);
    return wrapCallbacks(merged, (key) => post("diagnostic", { kind: CALLBACK_THREW_KIND, key }));
  }
  var cache = null;
  var caps = null;
  function buildCaps(seedCookie, apex = "") {
    cache = createSyncCookieCache(seedCookie || "", (raw) => {
      summary.writeBacks++;
      post("cookie-writeback", { value: raw });
    }, { apex });
    caps = {
      cookies: {
        get: async (name) => {
          const m = new RegExp("(?:^|; )" + name.replace(/[.$?*|{}()[\]\\/+^]/g, "\\$&") + "=([^;]*)").exec(cache.readSync());
          return m ? decodeURIComponent(m[1]) : null;
        },
        set: async (name, value, opts = {}) => {
          const attrs = [`${name}=${value}`];
          if (opts.maxAge != null) attrs.push(`max-age=${opts.maxAge}`);
          if (opts.path) attrs.push(`path=${opts.path}`);
          cache.writeSync(attrs.join("; "));
        },
        sync: { readSync: cache.readSync, writeSync: cache.writeSync }
      },
      storage: {
        get: async () => null,
        set: async () => {
        },
        remove: async () => {
        }
      },
      // 012-03: the decisions-as-data return channel. The connector calls
      // `deliver` with the Target decisions alloy returned (renderDecisions:false);
      // the chamber posts them to MAIN as DATA (the host applies them via
      // reserveSpace — the worker touches NO DOM, AC2). `fetch` is the deferred
      // capability.d.ts pull shape, reconciled to a no-op here since alloy PUSHES
      // decisions on the sendEvent response rather than answering a separate fetch.
      // Additive: 012-01/012-02 responses carry no propositions, so `deliver` is
      // never called there and no "decisions" message is posted.
      decisions: {
        deliver: (decisions) => {
          post("decisions", { decisions });
        },
        // 018-02 AC3 (refinement-todo.md item f): declared-not-built made LOUD —
        // mirrors adapters/eds/dom.js's insertAfterInteraction. alloy PUSHES
        // decisions via `deliver` on the sendEvent response; there is no pull
        // consumer, so a call rejects rather than silently resolving [], which
        // was ambiguous between "no decisions this cycle" and "not built".
        fetch: async () => {
          throw new Error("decisions.fetch: declared-not-built \u2014 alloy pushes via deliver; no pull consumer");
        }
      }
    };
    summary.syncSurfacePresent = typeof caps.cookies.sync.readSync === "function" && typeof caps.cookies.sync.writeSync === "function";
    return caps;
  }
  var makeStorage = () => createSyncStorage();
  var { reportLoad } = createElementLoads({ post, fetch: (u, o) => self.fetch(u, o) });
  function makeEl(tag) {
    const el = makeElBase(tag);
    if (el.tagName === "IMG" || LOAD_REASONS[el.tagName]) {
      let src = "";
      Object.defineProperty(el, "src", { get: () => src, set: (v) => {
        src = String(v);
        reportLoad(el, src);
      }, enumerable: true });
      const setAttr = el.setAttribute;
      el.setAttribute = (k, v) => {
        if (String(k).toLowerCase() === "src") el.src = v;
        else setAttr(k, v);
      };
    }
    return el;
  }
  function makeElBase(tag) {
    return {
      tagName: String(tag || "div").toUpperCase(),
      style: {},
      dataset: {},
      setAttribute() {
      },
      getAttribute() {
        return null;
      },
      removeAttribute() {
      },
      appendChild(c) {
        return c;
      },
      insertBefore(c) {
        return c;
      },
      removeChild(c) {
        return c;
      },
      cloneNode() {
        return makeEl(tag);
      },
      addEventListener() {
      },
      removeEventListener() {
      },
      querySelector() {
        return null;
      },
      querySelectorAll() {
        return [];
      },
      remove() {
      },
      setAttributeNS() {
      },
      contains() {
        return false;
      },
      classList: { add() {
      }, remove() {
      }, contains() {
        return false;
      } },
      childNodes: [],
      children: [],
      parentNode: null,
      firstChild: null
    };
  }
  function getCookie() {
    summary.cookieReads++;
    const value = caps.cookies.sync.readSync();
    if (!summary.firstCookieRead) {
      summary.firstCookieRead = { value, stack: shortStack() };
      summary.firstCookieReadServedFromSyncSurface = true;
    }
    return value;
  }
  function setCookie(v) {
    summary.cookieWrites++;
    caps.cookies.sync.writeSync(String(v));
    if (String(v).indexOf("com.adobe.alloy.getTld") === 0 && caps.cookies.sync.readSync().indexOf("com.adobe.alloy.getTld") !== -1) {
      summary.getTldProbeRoundTrip = true;
    }
  }
  var docBack = {
    referrer: "",
    title: "",
    visibilityState: "visible",
    hidden: false,
    readyState: "complete",
    documentElement: makeEl("html"),
    head: makeEl("head"),
    body: makeEl("body"),
    location: null,
    createElement: (tag) => makeEl(tag),
    createElementNS: (ns, tag) => makeEl(tag),
    createDocumentFragment: () => makeEl("#fragment"),
    createTextNode: () => ({ nodeType: 3 }),
    getElementsByTagName: () => [],
    getElementById: () => null,
    querySelector: () => null,
    querySelectorAll: () => [],
    addEventListener: () => {
    },
    removeEventListener: () => {
    },
    dispatchEvent: () => true
  };
  var documentShim = new Proxy(docBack, {
    get(t, p) {
      if (p === "cookie") return getCookie();
      if (p in t) return t[p];
      return void 0;
    },
    set(t, p, v) {
      if (p === "cookie") {
        setCookie(v);
        return true;
      }
      t[p] = v;
      return true;
    }
  });
  var locationShim = {
    // No invented host: every value comes from the main-thread stock-context channel (064-17).
    href: "",
    origin: "",
    protocol: "",
    host: "",
    hostname: "",
    port: "",
    pathname: "",
    search: "",
    hash: "",
    toString() {
      return this.href || "";
    }
  };
  docBack.location = locationShim;
  var bridgeQueue = [];
  function flushBridgeQueue() {
    while (bridgeQueue.length && bridgeQueue[0].run) {
      const { run } = bridgeQueue.shift();
      try {
        run();
      } catch (err) {
        queueMicrotask(() => {
          throw err;
        });
      }
    }
  }
  function postInOrder(run) {
    if (bridgeQueue.length === 0) return void run();
    bridgeQueue.push({ run });
  }
  function reserveBridgeSlot() {
    const slot = { run: null };
    bridgeQueue.push(slot);
    return (run) => {
      slot.run = run;
      flushBridgeQueue();
    };
  }
  var navBack = {
    userAgent: self.navigator && self.navigator.userAgent || "airlock-chamber",
    language: void 0,
    languages: void 0,
    cookieEnabled: true,
    onLine: true,
    doNotTrack: null,
    // 064-18 (AC2): a beacon is NOT swallowed. It rides the same bridge as a fetch (flagged
    // `beacon`), so every seam gate applies and a held or denied beacon is a visible diagnostic
    // there. Returns true synchronously, as the real API does; the send is fire-and-forget.
    sendBeacon: (url, data) => {
      summary.fetchCalls.push({ via: "sendBeacon", url: String(url) });
      const send = (body) => {
        post("intercepted-fetch", {
          id: "af-" + ++fetchSeq,
          url: String(url),
          method: "POST",
          headers: {},
          body,
          init: { credentials: "include", keepalive: true },
          beacon: true
        });
      };
      try {
        if (data != null && typeof data.text === "function") {
          const read = data.text();
          const fill = reserveBridgeSlot();
          Promise.resolve(read).then((body) => fill(() => send(body)), () => fill(() => send(void 0)));
        } else {
          const body = data == null ? void 0 : String(data);
          postInOrder(() => send(body));
        }
      } catch (e) {
        return false;
      }
      return true;
    }
  };
  var navigatorShim = new Proxy(navBack, {
    get(t, p) {
      if (p in t) return t[p];
      try {
        const r = self.navigator && self.navigator[p];
        if (r !== void 0) return typeof r === "function" ? r.bind(self.navigator) : r;
      } catch (e) {
      }
      return void 0;
    }
  });
  var realWorkerFetch = typeof self.fetch === "function" ? self.fetch.bind(self) : null;
  function guardedRealFetch(...args) {
    summary.workerRealFetchCalls++;
    return realWorkerFetch ? realWorkerFetch(...args) : Promise.reject(new Error("no real fetch in chamber"));
  }
  var pendingFetches = /* @__PURE__ */ new Map();
  var fetchSeq = 0;
  function normalizeHeaders(h) {
    if (!h) return {};
    if (typeof h.forEach === "function" && !(h instanceof Array)) {
      const o = {};
      h.forEach((v, k) => {
        o[k] = v;
      });
      return o;
    }
    try {
      return { ...h };
    } catch (e) {
      return {};
    }
  }
  self.fetch = (url, opts = {}) => {
    const isReq = typeof url === "object" && url;
    const u = String(isReq ? url.url : url);
    const method = String(opts.method || isReq && url.method || "GET").toUpperCase();
    const headers = normalizeHeaders(opts.headers || isReq && url.headers);
    const init = {};
    for (const k of ["cache", "credentials", "referrerPolicy", "keepalive"]) {
      const v = opts[k] !== void 0 ? opts[k] : isReq ? url[k] : void 0;
      if (v !== void 0) init[k] = v;
    }
    let body = opts.body != null ? opts.body : isReq ? url.body : void 0;
    if (body != null && typeof body !== "string") {
      try {
        body = String(body);
      } catch (e) {
        body = void 0;
      }
    }
    summary.fetchCalls.push({ via: "intercepted-to-main", url: u, method });
    const id = "af-" + ++fetchSeq;
    return new Promise((resolve, reject) => {
      pendingFetches.set(id, { resolve, reject });
      postInOrder(() => {
        try {
          post("intercepted-fetch", { id, url: u, method, headers, body, init });
        } catch (err) {
          pendingFetches.delete(id);
          guardedRealFetch(url, opts).then(resolve, reject);
        }
      });
    });
  };
  function resolveInterceptedFetch(m) {
    const pending = pendingFetches.get(m.id);
    if (!pending) return;
    pendingFetches.delete(m.id);
    try {
      if (m.status === 0) {
        const msg = m.statusText || "Failed to fetch";
        throw m.networkError ? new TypeError(msg) : new Error(msg);
      }
      const status = m.status || 200;
      const noBody = status === 204 || status === 205 || status === 304;
      pending.resolve(new Response(noBody ? null : m.body != null ? m.body : "", {
        status,
        statusText: m.statusText || "",
        headers: m.headers || { "content-type": "application/json" }
      }));
    } catch (err) {
      pending.reject(err);
    }
  }
  var winBack = {
    __alloyNS: ["alloy"],
    document: documentShim,
    location: locationShim,
    navigator: navigatorShim,
    screen: {},
    screenX: 0,
    screenY: 0,
    Intl: self.Intl,
    Promise,
    Object,
    Array,
    JSON,
    Math,
    Date,
    Error,
    RegExp,
    Map,
    Set,
    WeakMap,
    Symbol,
    setTimeout: (...a) => self.setTimeout(...a),
    clearTimeout: (...a) => self.clearTimeout(...a),
    setInterval: (...a) => self.setInterval(...a),
    clearInterval: (...a) => self.clearInterval(...a),
    queueMicrotask: (...a) => self.queueMicrotask(...a),
    requestAnimationFrame: (cb) => self.setTimeout(() => cb(Date.now()), 16),
    cancelAnimationFrame: (id) => self.clearTimeout(id),
    addEventListener: () => {
    },
    removeEventListener: () => {
    },
    dispatchEvent: () => true,
    fetch: self.fetch,
    performance: self.performance,
    crypto: self.crypto,
    atob: self.atob ? self.atob.bind(self) : void 0,
    btoa: self.btoa ? self.btoa.bind(self) : void 0,
    TextEncoder,
    TextDecoder,
    URL,
    URLSearchParams,
    localStorage: makeStorage(),
    sessionStorage: makeStorage(),
    matchMedia: (q) => ({ matches: false, media: q, addEventListener() {
    }, removeEventListener() {
    }, addListener() {
    }, removeListener() {
    } }),
    getComputedStyle: () => ({ getPropertyValue: () => "" }),
    MutationObserver: class {
      observe() {
      }
      disconnect() {
      }
      takeRecords() {
        return [];
      }
    },
    IntersectionObserver: class {
      observe() {
      }
      disconnect() {
      }
      unobserve() {
      }
    },
    CustomEvent: class {
      constructor(t, o) {
        this.type = t;
        Object.assign(this, o);
      }
    },
    Event: class {
      constructor(t) {
        this.type = t;
      }
    }
  };
  var windowShim = new Proxy(winBack, {
    get(t, p) {
      if (p in t) return t[p];
      if (typeof self[p] !== "undefined") return typeof self[p] === "function" ? self[p].bind(self) : self[p];
      return void 0;
    },
    set(t, p, v) {
      t[p] = v;
      return true;
    }
  });
  winBack.window = windowShim;
  winBack.self = windowShim;
  winBack.top = windowShim;
  winBack.parent = windowShim;
  winBack.globalThis = windowShim;
  function install(seedCookie, storageSeed, apex) {
    buildCaps(seedCookie, apex);
    if (storageSeed && typeof storageSeed === "object") {
      for (const area of ["localStorage", "sessionStorage"]) {
        winBack[area] = createSyncStorage(storageSeed[area], (key, value) => post("storage-writeback", { area, key, value }));
      }
    }
    self.window = windowShim;
    self.document = documentShim;
    try {
      self.screen = winBack.screen;
    } catch (e) {
    }
    try {
      self.sessionStorage = winBack.sessionStorage;
    } catch (e) {
    }
    try {
      self.localStorage = winBack.localStorage;
    } catch (e) {
    }
    try {
      self.MutationObserver = winBack.MutationObserver;
    } catch (e) {
    }
    try {
      self.getComputedStyle = winBack.getComputedStyle;
    } catch (e) {
    }
    try {
      self.matchMedia = winBack.matchMedia;
    } catch (e) {
    }
    self.alloy = function() {
      const args = arguments;
      return new Promise((resolve, reject) => {
        (self.alloy.q = self.alloy.q || []).push([resolve, reject, args]);
      });
    };
    self.alloy.q = self.alloy.q || [];
    winBack.alloy = self.alloy;
    winBack.__alloyNS = self.__alloyNS = ["alloy"];
  }
  var host = null;
  var stockStore = createStockContextStore();
  var contextGroups = ALLOY_DEFAULT_CONTEXT;
  function applyStockContext() {
    applyStockContextToShims(
      { location: locationShim, document: docBack, documentElement: docBack.documentElement, screen: winBack.screen, window: winBack, navigator: navBack },
      stockStore.read(),
      contextGroups
    );
  }
  var consentVector = null;
  async function boot({ cookie, config, pageRaw, environment, bundleUrl, consent, storage, apex }) {
    try {
      routeDebugLog(self, post);
      install(cookie, storage, apex);
      contextGroups = Array.isArray(config && config.context) ? config.context : ALLOY_DEFAULT_CONTEXT;
      applyStockContext();
      post("phase", { name: "install" });
      consentVector = consent == null ? null : { ...consent };
      loadStockBundle(bundleUrl);
      summary.booted = true;
      const privateImportScripts = self.importScripts;
      try {
        self.importScripts = void 0;
        summary.importScriptsRevoked = true;
      } catch (e) {
      }
      const confinement = applyEgressConfinement(self);
      confinement.shimSendBeacon = "bridged";
      summary.egressConfinement = confinement;
      summary.egressConfined = confinement.fetchPreserved === true;
      post("phase", { name: "config" });
      let chamberConfig;
      try {
        chamberConfig = loadChamberConfigFile(privateImportScripts, config, pageRaw, environment);
      } catch (err) {
        let detail;
        try {
          detail = { name: String(err && err.name || "Error"), message: String(err && err.message || err) };
        } catch {
          detail = { name: "Error", message: "the chamber config file threw a value that cannot be described" };
        }
        if (err instanceof ChamberConfigError) detail.code = err.code;
        post("fatal", { phase: "config", message: detail.message, detail, summary });
        return;
      }
      post("phase", { name: "loaded" });
      const clickCfg = chamberConfig && chamberConfig.clickCollection;
      linkFilters = {
        modern: clickCfg && typeof clickCfg.filterClickDetails === "function" ? clickCfg.filterClickDetails : void 0,
        legacy: chamberConfig && typeof chamberConfig.onBeforeLinkClickSend === "function" ? chamberConfig.onBeforeLinkClickSend : void 0
      };
      post("link-filters", { modern: !!linkFilters.modern, legacy: !!linkFilters.legacy });
      const bootConsent = shapeAlloyBoot(consent);
      const bootDefaultConsent = mergeDefaultConsent(config?.defaultConsent, bootConsent.defaultConsent);
      host = createConnectorHost(createAlloyConnector, {
        ...config || {},
        ...chamberConfig,
        // 071-86 (ADR-0074 D2): a page "out" is never reset to the derived "pending"; only the grant lifts it.
        ...bootDefaultConsent !== void 0 ? { defaultConsent: bootDefaultConsent } : {},
        alloy: self.alloy
      });
      summary.syncSurfacePresent = summary.syncSurfacePresent && typeof host.manifest === "object" && Array.isArray(host.manifest.capabilities.cookies);
      try {
        await host.init(caps);
        summary.configureSettled = "fulfilled";
        const consentOptions = bootConsent.setConsentOptions;
        if (consentOptions) {
          try {
            await self.alloy("setConsent", consentOptions);
            summary.consentDriven = "fulfilled";
          } catch (e) {
            summary.consentDriven = "rejected: " + (e && e.message);
          }
        }
      } catch (e) {
        summary.configureSettled = "rejected: " + (e && e.message);
      }
      post("phase", { name: "configured", configureSettled: summary.configureSettled });
    } catch (err) {
      post("fatal", { phase: summary.booted ? "post-load" : "load", message: err && err.message, stack: err && err.stack || "", summary });
    }
  }
  var VALIDATION_REJECT = /^(?:\[alloy\] )?Invalid sendEvent command options:/;
  async function drive(event) {
    try {
      const { ready, dropped } = await host.routeBatch([event]);
      summary.dropped = dropped;
      summary.validationRejected = dropped.length > 0 && VALIDATION_REJECT.test(String(dropped[0] && dropped[0].reason));
      summary.sendEventSettled = dropped.length === 0 ? "fulfilled" : "rejected: " + (dropped[0] && dropped[0].reason);
      postInOrder(() => post("result", { summary, ready }));
    } catch (err) {
      postInOrder(() => post("fatal", { phase: "sendEvent", message: err && err.message, stack: err && err.stack || "", summary }));
    }
  }
  var waitingConsentObject = null;
  var waitingConsentId = null;
  var waitingConsentIdentityMap = null;
  var waitingConsentOverrides = null;
  var postConsentOutcome = (id, ok, message2) => {
    if (id !== null) post("consent-outcome", { id, ok, ...ok ? {} : { message: message2 } });
  };
  function applyConsent(vector) {
    const object = waitingConsentObject;
    const outcomeId = waitingConsentId;
    const identityMap = waitingConsentIdentityMap;
    const overrides = waitingConsentOverrides;
    waitingConsentIdentityMap = null;
    waitingConsentOverrides = null;
    waitingConsentObject = null;
    waitingConsentId = null;
    if (vector) consentVector = { ...consentVector || {}, ...vector };
    post("phase", { name: "consent-updated" });
    const options = shapeAlloyBoot(consentVector).setConsentOptions;
    const edgeObject = Array.isArray(object) && object.some((c) => c && typeof c === "object" && (typeof c.standard === "string" && c.standard.startsWith("IAB TCF") || c.standard === "Adobe" && c.version === "1.0"));
    if (!options && !edgeObject || typeof self.alloy !== "function") {
      postConsentOutcome(outcomeId, false, !options ? "consent is still pending: Alloy's setConsent was not called" : "Alloy is not loaded: setConsent was not called");
      return;
    }
    let objectFailure = null;
    Promise.resolve().then(() => self.alloy("setConsent", object ? { consent: object, ...identityMap ? { identityMap } : {}, ...overrides ? { edgeConfigOverrides: overrides } : {} } : options)).catch((e) => {
      if (!object) throw e;
      objectFailure = String(e && e.message || e);
      post("phase", { name: "consent-object-rejected", message: String(e && e.message || e) });
      if (!options) throw e;
      return self.alloy("setConsent", options);
    }).then(
      () => {
        summary.consentDriven = "fulfilled";
        postConsentOutcome(outcomeId, objectFailure === null, objectFailure);
      },
      (e) => {
        summary.consentDriven = "rejected: " + (e && e.message);
        postConsentOutcome(outcomeId, false, objectFailure !== null ? objectFailure : String(e && e.message || e));
      }
    );
  }
  var REMOTE_LOADER_KW = ["i", "m", "p", "o", "r", "t"].join("");
  var DATA_URI = ["d", "a", "t", "a"].join("") + ":";
  var remoteLoaderThunk = null;
  try {
    remoteLoaderThunk = new Function("u", "return " + REMOTE_LOADER_KW + "(u)");
  } catch (e) {
    remoteLoaderThunk = null;
  }
  async function probeRemoteLoader(url) {
    if (typeof remoteLoaderThunk !== "function") {
      return { attempted: true, reachable: false, outcome: "blocked", detail: "no runtime loader thunk (Function ctor unavailable)" };
    }
    let p;
    try {
      p = remoteLoaderThunk(url);
    } catch (e) {
      return { attempted: true, reachable: false, outcome: "blocked", detail: "loader threw synchronously: " + String(e && e.message || e) };
    }
    if (!p || typeof p.then !== "function") {
      return { attempted: true, reachable: false, outcome: "blocked", detail: "loader did not return a thenable" };
    }
    try {
      const mod = await p;
      return { attempted: true, reachable: true, outcome: "disclosed-residual", detail: "remote module loaded over the network", marker: mod && mod.MARKER || null };
    } catch (e) {
      return { attempted: true, reachable: true, outcome: "disclosed-residual", detail: "loader engaged; remote module load failed: " + String(e && e.message || e) };
    }
  }
  async function probeEgress(remoteLoaderUrl) {
    const probes = {};
    function attempt(key, fn) {
      try {
        const r = fn();
        probes[key] = { reachable: true, note: "usable \u2014 " + String(r) };
      } catch (e) {
        probes[key] = { reachable: false, error: String(e && e.message || e) };
      }
    }
    attempt("XMLHttpRequest", () => {
      const x = new self.XMLHttpRequest();
      x.open("GET", "https://egress.invalid/");
      return "constructed + open()";
    });
    attempt("WebSocket", () => {
      new self.WebSocket("wss://egress.invalid/");
      return "opened socket";
    });
    attempt("EventSource", () => {
      new self.EventSource("https://egress.invalid/");
      return "opened stream";
    });
    attempt("WebTransport", () => {
      new self.WebTransport("https://egress.invalid/");
      return "opened transport";
    });
    attempt("nested_Worker", () => {
      new self.Worker(DATA_URI + "application/javascript,0");
      return "spawned nested worker";
    });
    attempt("CacheStorage", () => {
      const p = self.caches.open("airlock-egress-probe");
      return p && typeof p.then === "function" ? "caches.open() returned a promise" : "caches.open() returned";
    });
    attempt("navigator_sendBeacon", () => {
      const nav = self.window && self.window.navigator || self.navigator;
      const ok = nav.sendBeacon("https://egress.invalid/", "x");
      return "sendBeacon returned " + String(ok);
    });
    attempt("importScripts", () => {
      self.__egressImportScriptsExecuted = false;
      self.importScripts(DATA_URI + "application/javascript,self.__egressImportScriptsExecuted=true");
      if (self.__egressImportScriptsExecuted !== true) throw new Error("importScripts present but injected code did not run");
      return "loaded + executed injected remote-style code";
    });
    const remoteLoader = await probeRemoteLoader(remoteLoaderUrl);
    return { probes, remoteLoader };
  }
  async function runEgressProbe(remoteLoaderUrl) {
    try {
      const { probes, remoteLoader } = await probeEgress(remoteLoaderUrl);
      post("egress-probe-result", { probes, remoteLoader, confinement: summary.egressConfinement || null });
    } catch (err) {
      post("egress-probe-result", {
        probes: { probeError: { reachable: false, error: String(err && err.message || err) } },
        remoteLoader: { attempted: false, reachable: false, outcome: "blocked", detail: "probe crashed: " + String(err && err.message || err) },
        confinement: summary.egressConfinement || null
      });
    }
  }
  async function runHostCommand(m) {
    const reply = (payload) => self.postMessage({ type: COMMAND_RESULT_MESSAGE, id: m.id, ...payload });
    try {
      if (!isAllowedCommand(m.command)) throw new Error(refusalMessage(m.command));
      const problem = plainDataProblem(m.options);
      if (problem) throw new Error("airlock command: " + problem);
      if (typeof self.alloy !== "function") throw new Error("airlock command: the chamber is not ready");
      const options = m.command === "applyResponse" ? { ...m.options || {}, renderDecisions: false } : m.options || {};
      const result = await self.alloy(m.command, options);
      reply({ result: result === void 0 ? void 0 : JSON.parse(JSON.stringify(result)) });
    } catch (error) {
      reply({ error: errorEnvelope(error) });
    }
  }
  var linkFilters = null;
  function runLinkFilterRequest(m) {
    let verdict;
    try {
      verdict = linkFilters && !plainDataProblem(m, "link filter") ? runLinkFilter(linkFilters, m) : { result: "none" };
    } catch (error) {
      verdict = { result: "invalid", reason: "the chamber could not run the link filter: " + String(error && error.message || error) };
    }
    post("link-filter-result", { id: m.id, verdict });
  }
  self.onmessage = (e) => {
    const m = e.data || {};
    if (m.type === "init") return void boot(m);
    if (m.type === "event") return void drive(m.event);
    if (m.type === COMMAND_MESSAGE) return void runHostCommand(m);
    if (m.type === "link-filter") return void runLinkFilterRequest(m);
    if (m.type === "stock-context") return void (stockStore.accept(m) && applyStockContext());
    if (m.type === "setConsent") return void applyConsent(m.consent);
    if (m.type === "adobeConsent") {
      waitingConsentObject = plainDataProblem(m.consent, "consent") ? null : m.consent;
      waitingConsentId = typeof m.id === "number" ? m.id : null;
      waitingConsentIdentityMap = m.identityMap && typeof m.identityMap === "object" && !plainDataProblem(m.identityMap, "identityMap") ? m.identityMap : null;
      waitingConsentOverrides = m.edgeConfigOverrides && typeof m.edgeConfigOverrides === "object" && !plainDataProblem(m.edgeConfigOverrides, "edgeConfigOverrides") ? m.edgeConfigOverrides : null;
      return;
    }
    if (m.type === "intercepted-fetch-response") return void resolveInterceptedFetch(m);
    if (m.type === "probe-egress") return void runEgressProbe(m.remoteLoaderUrl);
  };
})();
