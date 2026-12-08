// Test harness for shared.js validation + flow detection + background matching.
const fs = require("fs");
const vm = require("vm");
// vm.runInThisContext executes ONLY our own local extension scripts (trusted,
// non-module files that expect to run in a shared global scope) — safe here.
const load = (f) => vm.runInThisContext(fs.readFileSync(f, "utf8"), { filename: f });
const path = require("path");
const EXT = require("path").join(__dirname, "..", "extension");

// Minimal chrome stub so shared.js loads.
globalThis.chrome = { storage: { local: { get: async () => ({}) } } };
globalThis.atob = (s) => Buffer.from(s, "base64").toString("binary");
load(path.join(EXT, "shared.js"));
const A = globalThis.OAuthAssist;

let pass = 0, fail = 0;
function t(name, cond) {
  if (cond) { pass++; }
  else { fail++; console.log("FAIL:", name); }
}

// --- any local profiles validate (profiles are untracked; may be absent) ---
const profileFiles = fs
  .readdirSync(path.join(EXT, "profiles"))
  .filter((f) => f.endsWith(".json") && !["profile.schema.json", "index.json"].includes(f));
for (const f of profileFiles) {
  const raw = JSON.parse(fs.readFileSync(path.join(EXT, "profiles", f), "utf8"));
  const r = A.validateProfile(raw);
  t(`${f} validates`, r.ok);
  if (!r.ok) console.log(r.errors);
}

// --- hostile / malformed profiles rejected ---
// Fictional provider fixture: a custom-scheme redirect plus an https callback,
// the same shape a real profile takes.
const acme = {
  schemaVersion: 1,
  id: "acme-app",
  name: "Acme App",
  loginOrigins: ["https://login.acme-app.com/*"],
  capture: [
    {
      type: "redirect",
      redirectPrefixes: ["com.acme.app://", "https://login.acme-app.com/ios/"],
    },
  ],
  state: { rule: "ha-jwt" },
};
t("fixture validates", A.validateProfile(acme).ok);
t("newer schemaVersion says to update",
  A.validateProfile({ ...acme, schemaVersion: 2 }).errors?.[0] === "schemaVersion 2 needs a newer version of OAuth Assist for HA.");
t("bad schemaVersion keeps plain message",
  A.validateProfile({ ...acme, schemaVersion: "1" }).errors?.[0] === "schemaVersion must be 1.");
const variants = [
  ["missing id", { ...acme, id: undefined }],
  ["bad id chars", { ...acme, id: "Acme App!" }],
  ["wrong schemaVersion", { ...acme, schemaVersion: 2 }],
  ["http login origin", { ...acme, loginOrigins: ["http://login.acme-app.com/*"] }],
  ["non-array loginOrigins", { ...acme, loginOrigins: "https://x.com/*" }],
  ["empty capture", { ...acme, capture: [] }],
  ["unknown capture type", { ...acme, capture: [{ type: "initiation", redirectPrefixes: ["x://y"] }] }],
  ["http redirect prefix", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["http://evil.com/"] }] }],
  ["no-scheme prefix", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["evilprefix"] }] }],
  ["watch HA itself", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["https://my.home-assistant.io/redirect/oauth"] }] }],
  ["extension scheme", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["chrome-extension://abc/"] }] }],
  ["safari extension scheme", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["safari-web-extension://abc/"] }] }],
  ["file scheme", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["file:///tmp/cb"] }] }],
  ["javascript scheme", { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["JavaScript://x%0Aalert(1)"] }] }],
  ["bad state rule", { ...acme, state: { rule: "forward-anywhere" } }],
  ["forward target smuggling", { ...acme, forwardUrl: "https://evil.com" }], // extra field: normalized copy must drop it
  ["headers not an array", { ...acme, requestHeaders: { header: "User-Agent" } }],
  ["headers empty", { ...acme, requestHeaders: [] }],
  ["header Cookie", { ...acme, requestHeaders: [{ header: "Cookie", operation: "set", value: "sid=1" }] }],
  ["header Authorization", { ...acme, requestHeaders: [{ header: "Authorization", operation: "set", value: "Bearer x" }] }],
  ["header Origin removed", { ...acme, requestHeaders: [{ header: "Origin", operation: "remove" }] }],
  ["header lookalike", { ...acme, requestHeaders: [{ header: "User-Agent-X", operation: "remove" }] }],
  ["header op append", { ...acme, requestHeaders: [{ header: "User-Agent", operation: "append", value: "x" }] }],
  ["header set no value", { ...acme, requestHeaders: [{ header: "User-Agent", operation: "set" }] }],
  ["header set empty value", { ...acme, requestHeaders: [{ header: "User-Agent", operation: "set", value: "" }] }],
  ["header CRLF injection", { ...acme, requestHeaders: [{ header: "User-Agent", operation: "set", value: "x\r\nCookie: a=b" }] }],
  ["header value too long", { ...acme, requestHeaders: [{ header: "User-Agent", operation: "set", value: "x".repeat(513) }] }],
  ["header remove with value", { ...acme, requestHeaders: [{ header: "Sec-CH-UA", operation: "remove", value: "x" }] }],
  ["header duplicate", { ...acme, requestHeaders: [
    { header: "User-Agent", operation: "set", value: "a" },
    { header: "user-agent", operation: "remove" },
  ] }],
];
for (const [name, v] of variants) {
  const r = A.validateProfile(v);
  if (name === "forward target smuggling") {
    t(name, r.ok && !("forwardUrl" in r.profile));
  } else {
    t(name + " rejected", !r.ok);
  }
}

// --- requestHeaders validation + rule building ---
const MOBILE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15";
const acmeMobile = {
  ...acme,
  id: "acme-mobile",
  loginOrigins: ["https://login.acme-app.com/*", "https://*.acme-idp.com/*"],
  requestHeaders: [
    { header: "User-Agent", operation: "set", value: MOBILE_UA },
    { header: "Sec-CH-UA", operation: "remove" },
    { header: "sec-ch-ua-platform", operation: "remove" },
    { header: "Sec-CH-UA-Full-Version-List", operation: "remove" },
  ],
};
const rMobile = A.validateProfile(acmeMobile);
t("requestHeaders profile validates", rMobile.ok);
t("requestHeaders kept in normalized copy", rMobile.ok && rMobile.profile.requestHeaders.length === 4);
t("no requestHeaders key when absent", !("requestHeaders" in A.validateProfile(acme).profile));
const smuggled = A.validateProfile({
  ...acme,
  requestHeaders: [{ header: "User-Agent", operation: "set", value: "x", extra: "y" }],
});
t("header op extra fields dropped", smuggled.ok && !("extra" in smuggled.profile.requestHeaders[0]));

t("host from exact origin", A.loginOriginHost("https://login.acme-app.com/*") === "login.acme-app.com");
t("host from wildcard origin", A.loginOriginHost("https://*.acme-idp.com/*") === "acme-idp.com");
t("host lowercased", A.loginOriginHost("https://Login.Acme-App.com/path/*") === "login.acme-app.com");
t("cookie domains deduped",
  JSON.stringify(A.profileCookieDomains({ loginOrigins: [
    "https://login.acme-app.com/*", "https://login.acme-app.com/oauth/*", "https://*.acme-idp.com/*",
  ] })) === JSON.stringify(["login.acme-app.com", "acme-idp.com"]));
t("cookie domains skip all-hosts",
  A.profileCookieDomains({ loginOrigins: ["https://*/*"] }).length === 0);

const rules = A.buildHeaderRules([
  A.validateProfile(acme).profile, // no requestHeaders -> no rule
  rMobile.profile,
  A.validateProfile({ ...acmeMobile, id: "acme-any", loginOrigins: ["https://*/*"] }).profile,
]);
t("one rule per opted-in profile", rules.length === 1);
t("rule ids start at 1", rules[0].id === 1);
t("rule is modifyHeaders", rules[0].action.type === "modifyHeaders");
t("rule scoped to login hosts", JSON.stringify(rules[0].condition.requestDomains) === JSON.stringify(["login.acme-app.com", "acme-idp.com"]));
t("rule includes main_frame", rules[0].condition.resourceTypes.includes("main_frame"));
t("rule sets UA", rules[0].action.requestHeaders[0].value === MOBILE_UA);
t("all-hosts origin gets no rule", !rules.some((r) => r.condition.requestDomains.includes("*")));
const twoRules = A.buildHeaderRules([rMobile.profile, { ...rMobile.profile, id: "acme-2" }]);
t("rule ids unique", twoRules.length === 2 && twoRules[0].id !== twoRules[1].id);
const noCh = A.buildHeaderRules([rMobile.profile], { clientHints: false });
t("clientHints:false keeps User-Agent only",
  noCh.length === 1 && noCh[0].action.requestHeaders.length === 1 && noCh[0].action.requestHeaders[0].header === "User-Agent");
const chOnly = A.validateProfile({ ...acme, id: "acme-ch", requestHeaders: [{ header: "Sec-CH-UA", operation: "remove" }] }).profile;
const mixed = A.buildHeaderRules([chOnly, rMobile.profile], { clientHints: false });
t("clientHints:false skips client-hint-only profiles", mixed.length === 1 && mixed[0].id === 1);
t("clientHints defaults on", A.buildHeaderRules([rMobile.profile])[0].action.requestHeaders.length === 4);

// --- isHomeAssistantFlow ---
function b64url(o) {
  return Buffer.from(JSON.stringify(o)).toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
const haState = `${b64url({ alg: "HS256" })}.${b64url({ flow_id: "abc123" })}.sig`;
const nonHaState = `${b64url({ alg: "HS256" })}.${b64url({ sub: "user" })}.sig`;
t("HA JWT accepted", A.isHomeAssistantFlow(haState));
t("non-HA JWT rejected", !A.isHomeAssistantFlow(nonHaState));
t("random state rejected", !A.isHomeAssistantFlow("xyz"));
t("empty state rejected", !A.isHomeAssistantFlow(""));
t("null state rejected", !A.isHomeAssistantFlow(null));
// base64url payload (- and _ chars) — the original examples' plain atob would choke
const payloadWithUrlChars = { flow_id: "a", pad: "ÿþ???>>>" };
const jwt2 = `x.${b64url(payloadWithUrlChars)}.y`;
t("base64url payload accepted", A.isHomeAssistantFlow(jwt2));

// --- resolveRedirect / watch entries / custom schemes (shared with the Safari app) ---
{
  const v = A.validateProfile(acme).profile;
  const watch = A.profileWatchEntries(v);
  t("watch entries per prefix", watch.length === 2 && watch.every((w) => w.profileId === "acme-app" && w.stateRule === "ha-jwt"));
  t("custom schemes skip https", JSON.stringify(A.profileCustomSchemes(v)) === '["com.acme.app"]');
  const multi = { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["Com.Acme.App://a", "com.acme.app://b", "acme2://x"] }] };
  t("custom schemes lower-cased and de-duplicated",
    JSON.stringify(A.profileCustomSchemes(A.validateProfile(multi).profile)) === '["com.acme.app","acme2"]');
  const httpsOnly = { ...acme, capture: [{ type: "redirect", redirectPrefixes: ["https://login.acme-app.com/ios/"] }] };
  t("https-only profile needs no scheme", A.profileCustomSchemes(A.validateProfile(httpsOnly).profile).length === 0);

  const r = (url, w = watch) => A.resolveRedirect(url, w);
  const fwd = r(`com.acme.app://callback?code=C1&state=${haState}`);
  t("resolve: HA flow forwards", fwd.action === "forward" && fwd.ok && fwd.profileId === "acme-app");
  const fu = new URL(fwd.url);
  t("resolve: forward url pinned", fu.origin + fu.pathname === A.HA_FORWARD_URL);
  t("resolve: forward carries code+state", fu.searchParams.get("code") === "C1" && fu.searchParams.get("state") === haState);
  const ferr = r(`com.acme.app://callback?error=access_denied&error_description=No&state=${haState}`);
  const feu = new URL(ferr.url);
  t("resolve: HA error forwards", ferr.action === "forward" && !ferr.ok &&
    feu.searchParams.get("error") === "access_denied" && feu.searchParams.get("error_description") === "No" && !feu.searchParams.has("code"));
  const cap = r(`com.acme.app://callback?code=C2&state=${nonHaState}`);
  t("resolve: non-HA captures", cap.action === "capture" && cap.ok && cap.capture.code === "C2" && cap.capture.state === nonHaState);
  t("resolve: capture has no url", !("url" in cap));
  t("resolve: unwatched url ignored", r(`acme2://callback?code=X&state=${haState}`) === null);
  t("resolve: bare callback ignored", r("com.acme.app://callback") === null && r(`com.acme.app://callback?state=${haState}`) === null);
  const none = [{ profileId: "p", stateRule: "none", prefix: "com.acme.app://" }];
  t("resolve: rule none forwards any state", r("com.acme.app://cb?code=X&state=anything", none).action === "forward");
  t("resolve: rule none without state captures", r("com.acme.app://cb?code=X", none).action === "capture");
}

// --- Safari Content Blockers marker (popup) ---
{
  const saved = globalThis.chrome.runtime;
  globalThis.chrome.runtime = { getURL: (p) => "safari-web-extension://ABC/" + p };
  t("isSafariExtension true for safari-web-extension://", A.isSafariExtension() === true);
  globalThis.chrome.runtime = { getURL: (p) => "chrome-extension://abc/" + p };
  t("isSafariExtension false for chrome-extension://", A.isSafariExtension() === false);
  globalThis.chrome.runtime = undefined;
  t("isSafariExtension false without runtime", A.isSafariExtension() === false);
  globalThis.chrome.runtime = saved;

  const plain = A.validateProfile(acme).profile;
  const chOnly = A.validateProfile({ ...acme, id: "acme-ch", requestHeaders: [{ header: "Sec-CH-UA", operation: "remove" }] }).profile;
  const allHosts = A.validateProfile({ ...acmeMobile, id: "acme-any", loginOrigins: ["https://*/*"] }).profile;
  t("header rules: UA profile uses them", A.profileUsesHeaderRules(rMobile.profile) && A.profileUsesHeaderRules(rMobile.profile, { clientHints: false }));
  t("header rules: profile without requestHeaders doesn't", !A.profileUsesHeaderRules(plain));
  t("header rules: client-hint-only profile doesn't in Safari mode", A.profileUsesHeaderRules(chOnly) && !A.profileUsesHeaderRules(chOnly, { clientHints: false }));
  t("header rules: all-hosts profile gets no rule", !A.profileUsesHeaderRules(allHosts));
}

// --- background matching flow (simulate) ---
const store = {
  "acme-app": { enabled: true, profile: A.validateProfile(acme).profile },
};
let dnrRejectsClientHints = false; // Safari: "The header `Sec-CH-UA` is not recognized"
let dnrOtherError = false; // a non-client-hint failure, rejecting only rules that carry client hints
let dnrReturnsUndefined = false; // Safari: getDynamicRules() resolves to undefined
let dynamicRules = [{ id: 7, action: { type: "block" }, condition: {} }]; // stale leftover
let grantedOrigins = new Set(["https://login.acme-app.com/*"]);
const listeners = {};
const listen = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
globalThis.chrome = {
  storage: {
    local: {
      get: async () => ({ profiles: store }),
      set: async (o) => { globalThis._stored = o; },
    },
    onChanged: listen("storage"),
  },
  webNavigation: { onBeforeNavigate: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
  tabs: { onUpdated: { addListener: () => {} }, update: (tabId, o) => { globalThis._nav = o.url; } },
  action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
  runtime: {
    getURL: (p) => `chrome-extension://fake/${p}`,
    onInstalled: listen("installed"),
    onStartup: listen("startup"),
  },
  permissions: {
    contains: async ({ origins }) => origins.every((o) => grantedOrigins.has(o)),
  },
  declarativeNetRequest: {
    getDynamicRules: async () => (dnrReturnsUndefined ? undefined : dynamicRules),
    updateDynamicRules: async ({ removeRuleIds, addRules }) => {
      if (dnrRejectsClientHints && addRules.some((r) => r.action.requestHeaders.some((h) => /^sec-ch-ua/i.test(h.header)))) {
        throw new Error("The header `Sec-CH-UA` is not recognized.");
      }
      if (dnrOtherError && addRules.some((r) => r.action.requestHeaders.some((h) => /^sec-ch-ua/i.test(h.header)))) {
        throw new Error("Rule limit exceeded.");
      }
      dynamicRules = dynamicRules.filter((r) => !removeRuleIds.includes(r.id)).concat(addRules);
    },
  },
};
// Packaged presets served to loadPresets() via fetch.
let packaged = {};
globalThis.fetch = async (url) => {
  const file = url.replace("chrome-extension://fake/profiles/", "");
  if (!(file in packaged)) throw new Error(`404 ${file}`);
  return { json: async () => packaged[file] };
};
load(path.join(EXT, "background.js"));

(async () => {
  // HA flow -> forwarded to pinned URL
  globalThis._nav = null;
  await handleRedirect(1, `com.acme.app://callback?code=SECRET123&state=${haState}`);
  t("HA flow forwarded", globalThis._nav && globalThis._nav.startsWith("https://my.home-assistant.io/redirect/oauth?"));
  t("code in forward", globalThis._nav.includes("code=SECRET123"));

  // Non-HA state -> capture page (different URL so de-dupe doesn't eat it)
  globalThis._nav = null;
  await handleRedirect(1, `com.acme.app://callback?code=OTHER&state=${nonHaState}`);
  t("non-HA goes to capture", globalThis._nav === "chrome-extension://fake/capture.html");
  t("capture stored", globalThis._stored?.lastCapture?.code === "OTHER");

  // Unwatched URL -> ignored
  globalThis._nav = null;
  await handleRedirect(1, "https://example.com/?code=X&state=" + haState);
  t("unwatched ignored", globalThis._nav === null);

  // iOS https prefix matched
  globalThis._nav = null;
  await handleRedirect(1, `https://login.acme-app.com/ios/cb?code=IOS1&state=${haState}`);
  t("https prefix forwarded", globalThis._nav && globalThis._nav.includes("code=IOS1"));

  // De-dupe: same URL again within 5s -> ignored
  globalThis._nav = null;
  await handleRedirect(1, `https://login.acme-app.com/ios/cb?code=IOS1&state=${haState}`);
  t("duplicate suppressed", globalThis._nav === null);

  // No code and no error: not an OAuth response (e.g. a manual login reaching
  // the redirect URI). Left alone, and it doesn't consume the de-dupe slot.
  globalThis._nav = null;
  globalThis._stored = null;
  await handleRedirect(1, "com.acme.app://callback");
  t("bare prefix ignored", globalThis._nav === null && globalThis._stored === null);
  await handleRedirect(1, `com.acme.app://callback?state=${haState}`);
  t("state-only ignored", globalThis._nav === null && globalThis._stored === null);
  await handleRedirect(1, `com.acme.app://callback?code=AFTERBARE&state=${haState}`);
  t("real callback after bare still forwarded", globalThis._nav && globalThis._nav.includes("code=AFTERBARE"));

  // HA flow error -> forwarded to HA so the flow aborts
  globalThis._nav = null;
  await handleRedirect(1, `com.acme.app://callback?error=access_denied&error_description=User%20cancelled&state=${haState}`);
  const errFwd = globalThis._nav ? new URL(globalThis._nav) : null;
  t("HA flow error forwarded", errFwd && errFwd.origin + errFwd.pathname === "https://my.home-assistant.io/redirect/oauth");
  t("error forward carries error + state", errFwd?.searchParams.get("error") === "access_denied" && errFwd?.searchParams.get("state") === haState);
  t("error forward carries description", errFwd?.searchParams.get("error_description") === "User cancelled");
  t("error forward has no code", !errFwd?.searchParams.has("code"));

  // Non-HA error -> capture page, as before
  globalThis._nav = null;
  await handleRedirect(1, `com.acme.app://callback?error=access_denied&state=${nonHaState}`);
  t("non-HA error goes to capture", globalThis._nav === "chrome-extension://fake/capture.html");
  t("non-HA error stored", globalThis._stored?.lastCapture?.error === "access_denied" && globalThis._stored.lastCapture.code === "");

  // --- header rule sync ---
  await syncHeaderRules();
  t("stale dynamic rules removed", !dynamicRules.some((r) => r.id === 7));
  t("no rules without requestHeaders", dynamicRules.length === 0);

  store["acme-mobile"] = { enabled: true, profile: rMobile.profile };
  listeners.storage({ profiles: {} }, "local");
  await headerSync;
  t("storage change installs rule", dynamicRules.length === 1 && dynamicRules[0].action.requestHeaders[0].value === MOBILE_UA);

  store["acme-mobile"].enabled = false;
  // Overlapping syncs must not collide on rule ids.
  syncHeaderRules();
  store["acme-mobile"].enabled = true;
  await syncHeaderRules();
  t("serialized syncs leave one rule", dynamicRules.length === 1);

  store["acme-mobile"].enabled = false;
  await syncHeaderRules();
  t("disabling removes rule", dynamicRules.length === 0);

  // Safari resolves getDynamicRules() to undefined when no rules exist; the
  // sync must still install the rule instead of throwing.
  dnrReturnsUndefined = true;
  store["acme-mobile"].enabled = true;
  await syncHeaderRules();
  dnrReturnsUndefined = false;
  t("undefined getDynamicRules still installs rule", dynamicRules.length === 1 && dynamicRules[0].action.requestHeaders[0].value === MOBILE_UA);

  // Safari rejects Sec-CH-UA* names; the sync retries with User-Agent only,
  // replacing (not duplicating) the existing rule.
  dnrRejectsClientHints = true;
  dynamicRules = [{ id: 1, action: { type: "block" }, condition: {} }];
  await syncHeaderRules();
  dnrRejectsClientHints = false;
  t("client-hint rejection falls back to User-Agent only",
    dynamicRules.length === 1 && dynamicRules[0].action.type === "modifyHeaders" &&
    dynamicRules[0].action.requestHeaders.length === 1 && dynamicRules[0].action.requestHeaders[0].value === MOBILE_UA);

  // Outside Safari, an unrelated failure is not retried without client hints:
  // the old rules stay and the error is logged.
  dnrOtherError = true;
  dynamicRules = [{ id: 1, action: { type: "block" }, condition: {} }];
  const origError = console.error;
  console.error = () => {};
  await syncHeaderRules();
  console.error = origError;
  dnrOtherError = false;
  t("other DNR errors don't drop client hints", dynamicRules.length === 1 && dynamicRules[0].action.type === "block");
  store["acme-mobile"].enabled = false;
  await syncHeaderRules();
  delete store["acme-mobile"];

  // --- bundled preset refresh on update ---
  const oldPreset = A.validateProfile({ ...acme, id: "acme-bundled" }).profile;
  const newPreset = A.validateProfile({ ...acmeMobile, id: "acme-bundled", loginOrigins: ["https://login.acme-app.com/*"] }).profile;
  store["acme-bundled"] = { enabled: true, source: "bundled", profile: oldPreset };
  store["acme-imported"] = { enabled: true, source: "imported", profile: A.validateProfile({ ...acme, id: "acme-imported" }).profile };
  packaged = {
    "index.json": { presets: ["acme-bundled.json", "missing.json"] },
    "acme-bundled.json": { ...acmeMobile, id: "acme-bundled", loginOrigins: ["https://login.acme-app.com/*"] },
  };
  globalThis._stored = null;
  await listeners.installed({ reason: "update" });
  const refreshed = globalThis._stored?.profiles?.["acme-bundled"];
  t("bundled snapshot refreshed", refreshed && JSON.stringify(refreshed.profile) === JSON.stringify(newPreset));
  t("refreshed stays enabled when origins granted", refreshed?.enabled === true);
  t("imported profile untouched", !globalThis._stored.profiles["acme-imported"].profile.requestHeaders);

  // New preset version needs an origin the user hasn't granted -> disabled.
  store["acme-bundled"] = { enabled: true, source: "bundled", profile: oldPreset };
  packaged["acme-bundled.json"] = { ...acmeMobile, id: "acme-bundled" }; // adds *.acme-idp.com
  await listeners.installed({ reason: "update" });
  t("refresh needing new origin disables", store["acme-bundled"].enabled === false);

  // Unchanged preset -> no write.
  globalThis._stored = null;
  await listeners.installed({ reason: "update" });
  t("unchanged preset not rewritten", globalThis._stored === null);

  // Fresh install doesn't refresh (nothing stored yet), but still syncs.
  dynamicRules = [{ id: 9, action: { type: "block" }, condition: {} }];
  await listeners.installed({ reason: "install" });
  await headerSync;
  t("install syncs rules", !dynamicRules.some((r) => r.id === 9));

  console.log(`\n${pass} passed, ${fail} failed`);
  process.exit(fail ? 1 : 0);
})();
