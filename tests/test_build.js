// Tests for scripts/build.js: zip writer, CRC, manifest swap + drift check.
const path = require("path");
const zlib = require("zlib");
const B = require(path.join(__dirname, "..", "scripts", "build.js"));

let pass = 0, fail = 0;
function t(name, cond) {
  if (cond) { pass++; }
  else { fail++; console.log("FAIL:", name); }
}
function throws(fn) {
  try { fn(); return false; } catch (e) { return true; }
}

// --- crc32 (standard check value) ---
t("crc32 check value", B.crc32(Buffer.from("123456789")) === 0xcbf43926);
t("crc32 empty", B.crc32(Buffer.alloc(0)) === 0);
if (zlib.crc32) {
  const buf = Buffer.from("OAuth Assist for HA ".repeat(100));
  t("crc32 matches zlib", B.crc32(buf) === zlib.crc32(buf));
}

// --- manifests ---
const base = {
  manifest_version: 3,
  name: "OAuth Assist for HA",
  version: "0.1.0",
  permissions: ["webNavigation", "tabs", "storage"],
};
const chromeM = { ...base, background: { service_worker: "background.js" } };
const firefoxM = {
  ...base,
  background: { scripts: ["shared.js", "background.js"] },
  browser_specific_settings: { gecko: { id: "x@y" } },
};
const files = (c, f) => ({
  "manifest.json": Buffer.from(JSON.stringify(c)),
  "manifest.firefox.json": Buffer.from(JSON.stringify(f)),
  "shared.js": Buffer.from("// shared"),
});
t("matching manifests pass", B.checkManifests(files(chromeM, firefoxM)) === "0.1.0");
t("version drift rejected", throws(() => B.checkManifests(files(chromeM, { ...firefoxM, version: "0.1.2" }))));
t("permission drift rejected", throws(() =>
  B.checkManifests(files(chromeM, { ...firefoxM, permissions: ["tabs"] }))));
t("missing firefox manifest rejected", throws(() =>
  B.checkManifests({ "manifest.json": Buffer.from(JSON.stringify(chromeM)) })));
t("shared.js must load first in firefox", throws(() =>
  B.checkManifests(files(chromeM, { ...firefoxM, background: { scripts: ["background.js", "shared.js"] } }))));
t("bad version rejected", throws(() =>
  B.checkManifests(files({ ...chromeM, version: "v1" }, { ...firefoxM, version: "v1" }))));
const desc = (n) => "x".repeat(n);
t("132-char description passes", !throws(() =>
  B.checkManifests(files({ ...chromeM, description: desc(132) }, { ...firefoxM, description: desc(132) }))));
t("133-char description rejected", throws(() =>
  B.checkManifests(files({ ...chromeM, description: desc(133) }, { ...firefoxM, description: desc(133) }))));

const fx = B.packageFiles(files(chromeM, firefoxM), "firefox");
t("firefox gets firefox manifest", JSON.parse(fx["manifest.json"]).background.scripts);
t("firefox drops manifest.firefox.json", !("manifest.firefox.json" in fx));
const cr = B.packageFiles(files(chromeM, firefoxM), "chrome");
t("chrome keeps chrome manifest", JSON.parse(cr["manifest.json"]).background.service_worker);
t("chrome drops manifest.firefox.json", !("manifest.firefox.json" in cr));

// --- zip: deterministic, order-independent, readable ---
const a = B.zip({ "b.txt": Buffer.from("two"), "a/x.txt": Buffer.from("one") });
const b = B.zip({ "a/x.txt": Buffer.from("one"), "b.txt": Buffer.from("two") });
t("zip deterministic + order independent", a.equals(b));

// Walk the central directory back out and check each entry.
function readZip(buf) {
  const end = buf.length - 22;
  t("end-of-central-dir signature", buf.readUInt32LE(end) === 0x06054b50);
  const count = buf.readUInt16LE(end + 10);
  let p = buf.readUInt32LE(end + 16);
  const out = {};
  for (let i = 0; i < count; i++) {
    const nameLen = buf.readUInt16LE(p + 28);
    const name = buf.slice(p + 46, p + 46 + nameLen).toString("utf8");
    const crc = buf.readUInt32LE(p + 16);
    const size = buf.readUInt32LE(p + 20);
    const local = buf.readUInt32LE(p + 42);
    const localNameLen = buf.readUInt16LE(local + 26);
    const data = buf.slice(local + 30 + localNameLen, local + 30 + localNameLen + size);
    t(`crc ok for ${name}`, B.crc32(data) === crc);
    out[name] = data.toString("utf8");
    p += 46 + nameLen;
  }
  return out;
}
const entries = readZip(a);
t("zip round-trips", entries["a/x.txt"] === "one" && entries["b.txt"] === "two");
t("zip entries sorted", JSON.stringify(Object.keys(entries)) === JSON.stringify(["a/x.txt", "b.txt"]));

// --- private-data check (scripts/check-private.js) ---
// Samples that the rules forbid are assembled at runtime so this file itself
// stays clean under the tracked-files scan below.
const P = require(path.join(__dirname, "..", "scripts", "check-private.js"));
const rules = (file, text, id) => P.checkFile(file, Buffer.from(text), id).map((f) => f.rule);
const has = (file, text, rule, id) => rules(file, text, id).includes(rule);
const PBX = "safari/X.xcodeproj/project.pbxproj";
const TEAM = "AB12CD" + "34EF";

t("xcuserdata path rejected", has("safari/X.xcodeproj/xcuserdata/me.xcuserdatad/a.plist", "", "xcuserdata"));
t("workspace xcuserstate rejected",
  has("safari/X.xcodeproj/project.xcworkspace/xcuserdata/me.xcuserdatad/UserInterfaceState.xcuserstate", "", "xcuserstate"));
t("Local.xcconfig rejected", has("safari/Local.xcconfig", "", "local-xcconfig"));
t("DerivedData rejected", has("safari/DerivedData/x", "", "derived-data"));
t("path rules apply to binary files", has("safari/xcuserdata/a", "\0bin", "xcuserdata"));

t("team id in pbxproj rejected", has(PBX, `\t\tDEVELOPMENT_TEAM = ${TEAM};`, "development-team"));
t("quoted team id rejected", has(PBX, `DEVELOPMENT_TEAM = "${TEAM}";`, "development-team"));
t("sdk-scoped team id rejected", has(PBX, `"DEVELOPMENT_TEAM[sdk=macosx*]" = ${TEAM};`, "development-team"));
t("TargetAttributes team id rejected", has(PBX, `DevelopmentTeam = ${TEAM};`, "development-team"));
t("team id in tracked xcconfig rejected", has("safari/Base.xcconfig", `DEVELOPMENT_TEAM = ${TEAM}`, "development-team"));
t("empty team allowed", rules(PBX, 'DEVELOPMENT_TEAM = "";').length === 0);
t("team via variable allowed", rules(PBX, "DEVELOPMENT_TEAM = $(DEVELOPMENT_TEAM);").length === 0);
t("named certificate rejected",
  has(PBX, 'CODE_SIGN_IDENTITY = "Apple Development: A ' + 'Person (XYZ)";', "signing-certificate"));
t("generic certificate allowed", rules(PBX, '"CODE_SIGN_IDENTITY[sdk=macosx*]" = "Apple Development";').length === 0);
t("provisioning profile rejected", has(PBX, 'PROVISIONING_PROFILE_SPECIFIER = "My Profile";', "provisioning-profile"));
t("empty provisioning profile allowed", rules(PBX, 'PROVISIONING_PROFILE_SPECIFIER = "";').length === 0);

// Xcode 27+ writes project.xcproj with JSON-style "KEY": "value" settings.
const XCP = "safari/App/App.xcodeproj/project.xcproj";
t("xcproj team id rejected", has(XCP, `        "DEVELOPMENT_TEAM": "${TEAM}",`, "development-team"));
t("xcproj sdk-scoped team id rejected", has(XCP, `"DEVELOPMENT_TEAM[sdk=iphoneos*]": "${TEAM}",`, "development-team"));
t("xcproj legacy-team-id rejected", has(XCP, `"legacy-team-id": "${TEAM}",`, "development-team"));
t("xcproj empty team allowed", rules(XCP, '"DEVELOPMENT_TEAM": "",').length === 0);
t("xcproj team via variable allowed", rules(XCP, '"DEVELOPMENT_TEAM": "$(DEVELOPMENT_TEAM)",').length === 0);
t("xcproj object ids are not team ids", rules(XCP, '"id": "EF80622B30C7B7C100813DC2",').length === 0);
t("xcproj named certificate rejected",
  has(XCP, '"CODE_SIGN_IDENTITY": "Apple Development: A ' + 'Person (XYZ)",', "signing-certificate"));
t("xcproj generic certificate allowed", rules(XCP, '"CODE_SIGN_IDENTITY": "Apple Development",').length === 0);
t("xcproj provisioning profile rejected", has(XCP, '"PROVISIONING_PROFILE_SPECIFIER": "My Profile",', "provisioning-profile"));
t("xcproj empty provisioning profile allowed", rules(XCP, '"PROVISIONING_PROFILE_SPECIFIER": "",').length === 0);

// Values from safari/Local.xcconfig are blocked verbatim, in every file.
const LOCAL = `// signing\nDEVELOPMENT_TEAM = ${TEAM}\nBUNDLE_ID_PREFIX = io.github.someone\nEMPTY =\nX = $(Y)\nZ = com.example\n`;
const secrets = P.localSigningValues(LOCAL);
t("Local.xcconfig values parsed", secrets.length === 2 && secrets.includes(TEAM) && secrets.includes("io.github.someone"));
t("local team id rejected in any key", P.checkFile(XCP, Buffer.from(`"some-future-key": "${TEAM}"`), [], secrets)
  .some((f) => f.rule === "local-signing"));
t("local bundle prefix rejected outside Xcode files", P.checkFile("README.md", Buffer.from("io.github.someone.app"), [], secrets)
  .some((f) => f.rule === "local-signing"));
t("no Local.xcconfig, no values", P.localSigningValues("").length === 0);

const HEADER = "//\n//  AppDelegate.swift\n//\n//  " + "Created by A Person on 2/18/26.\n//\n";
t("Xcode name header rejected", has("safari/App/AppDelegate.swift", HEADER, "file-header"));
t("Xcode copyright header rejected", has("safari/App/A.swift", "//  " + "Copyright © 2026 A Person.", "copyright-header"));
t("Xcode-only rules skip other files", rules("README.md", "Created by" + " someone; DEVELOPMENT_TEAM = " + TEAM).length === 0);
t("local username rejected in Xcode files", has("safari/App/A.swift", "// by someuser", "local-identity", ["someuser"]));
t("local identity is case-insensitive", has("safari/App/A.swift", "// A Person", "local-identity", ["a person"]));
t("local identity ignored outside Xcode files", !has("LICENSE", "A Person", "local-identity", ["a person"]));

t("home path rejected anywhere", has("docs/x.md", "see /" + "Users/alice/project", "home-path"));
t("zero-width space rejected", has("safari/App/Info.plist", "<string>com" + String.fromCharCode(0x200b) + ".acme</string>", "hidden-character"));
t("bidi control rejected", has("extension/x.js", "a" + String.fromCharCode(0x202e) + "b", "hidden-character"));
t("leading BOM allowed", !has("extension/x.json", String.fromCharCode(0xfeff) + "{}", "hidden-character"));
t("plain file passes", rules("safari/App/A.swift", "import SafariServices\n").length === 0);

// --- Safari source package (release asset linked from the README) ---
{
  let safari = null;
  try { safari = B.readSafariSource("HEAD"); } catch (_) {}
  if (safari) {
    const names = Object.keys(safari);
    const rel = names.map((n) => n.replace(/^oauth-assist-for-ha-safari\//, ""));
    t("safari package: one top-level folder", names.every((n) => n.startsWith("oauth-assist-for-ha-safari/")));
    t("safari package: has the Xcode project", rel.includes("safari/OAuth Assist for HA.xcodeproj/project.xcproj"));
    t("safari package: has the scheme script and shared.js", rel.includes("scripts/safari-schemes.js") && rel.includes("extension/shared.js"));
    t("safari package: has README, LICENSE, PRIVACY", ["README.md", "LICENSE", "PRIVACY.md"].every((x) => rel.includes(x)));
    t("safari package: nothing outside the allowed paths",
      rel.every((r) => B.SAFARI_PATHS.some((p) => (p.endsWith("/") ? r.startsWith(p) : r === p))));
    t("safari package: no local signing config", !rel.some((r) => /Local\.xcconfig$|xcuserdata/.test(r)));
    t("safari package: zip is deterministic", B.zip(safari).equals(B.zip(B.readSafariSource("HEAD"))));
  }
}

// --- Safari scheme registration (scripts/safari-schemes.js) ---
{
  const os = require("os");
  const fs = require("fs");
  const S = require(path.join(__dirname, "..", "scripts", "safari-schemes.js"));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "oaa-schemes-"));
  const write = (name, obj) => fs.writeFileSync(path.join(dir, name), typeof obj === "string" ? obj : JSON.stringify(obj));
  const profile = (id, prefixes) => ({
    schemaVersion: 1, id, name: id, loginOrigins: ["https://login.acme-app.com/*"],
    capture: [{ type: "redirect", redirectPrefixes: prefixes }], state: { rule: "ha-jwt" },
  });
  write("acme.json", profile("acme-app", ["com.acme.app://cb", "https://login.acme-app.com/ios/"]));
  write("acme2.json", profile("acme-two", ["Com.Acme.App://other", "acme2://cb"]));
  write("https-only.json", profile("acme-web", ["https://login.acme-app.com/web/"]));
  write("broken.json", "{ not json");
  write("invalid.json", profile("acme-bad", ["http://insecure.example/"]));
  write("index.json", { presets: ["acme.json"] });
  write("profile.schema.json", { title: "schema" });
  const { schemes, skipped } = S.collectSchemes(dir);
  t("schemes: custom only, de-duplicated, sorted", JSON.stringify(schemes) === JSON.stringify(["acme2", "com.acme.app"]));
  t("schemes: invalid and unparsable profiles skipped",
    JSON.stringify(skipped.map((x) => x.file)) === JSON.stringify(["broken.json", "invalid.json"]));
  t("schemes: missing dir is empty", S.collectSchemes(path.join(dir, "nope")).schemes.length === 0);
  const types = S.urlTypes(schemes);
  t("schemes: one Viewer URL type", types.length === 1 && types[0].CFBundleTypeRole === "Viewer" && types[0].CFBundleURLSchemes === schemes);

  // The Xcode build step runs this file under osascript (JavaScript for
  // Automation), which only exists on macOS; CI on Linux covers the shared
  // logic above.
  if (process.platform === "darwin") {
    const { execFileSync } = require("child_process");
    const script = path.join(__dirname, "..", "scripts", "safari-schemes.js");
    const shared = path.join(__dirname, "..", "extension", "shared.js");
    const src = path.join(dir, "Source.plist");
    fs.writeFileSync(src, '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>KeepMe</key><string>yes</string></dict></plist>\n');
    const osa = (profiles, out) => execFileSync("osascript", ["-l", "JavaScript", script, shared, profiles, src, out], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const asJson = (p) => JSON.parse(execFileSync("plutil", ["-convert", "json", "-o", "-", p], { encoding: "utf8" }));
    const out = path.join(dir, "out", "Info.plist");
    const log = osa(dir, out);
    const plist = asJson(out);
    t("osascript: registers the same schemes as Node", JSON.stringify(plist.CFBundleURLTypes?.[0]?.CFBundleURLSchemes) === JSON.stringify(schemes));
    t("osascript: keeps the source plist's other keys", plist.KeepMe === "yes");
    t("osascript: warns about skipped profiles", /warning: profile broken\.json skipped/.test(log) && /warning: profile invalid\.json skipped/.test(log));
    const before = fs.statSync(out).mtimeMs;
    const log2 = osa(dir, out);
    t("osascript: unchanged output isn't rewritten", fs.statSync(out).mtimeMs === before && /Info\.plist unchanged/.test(log2));
    fs.writeFileSync(path.join(dir, "acme3.json"), JSON.stringify(profile("acme-three", ["acme3://cb"])));
    osa(dir, out);
    t("osascript: a profile change rewrites it", asJson(out).CFBundleURLTypes[0].CFBundleURLSchemes.includes("acme3"));
    fs.rmSync(path.join(dir, "acme3.json"));
    const empty = path.join(dir, "none");
    fs.mkdirSync(empty);
    const out2 = path.join(dir, "out2", "Info.plist");
    osa(empty, out2);
    t("osascript: no custom-scheme profiles, no URL types", !("CFBundleURLTypes" in asJson(out2)));
  }
  fs.rmSync(dir, { recursive: true, force: true });
}

// The Safari app pins the forward host independently of shared.js; keep them equal.
{
  const fs = require("fs");
  const swift = fs.readFileSync(path.join(__dirname, "..", "safari", "Shared (App)", "RedirectHandler.swift"), "utf8");
  const shared = fs.readFileSync(path.join(__dirname, "..", "extension", "shared.js"), "utf8");
  const pinned = (swift.match(/static let forwardHost = "([^"]+)"/) || [])[1];
  const forward = (shared.match(/const HA_FORWARD_URL = "([^"]+)"/) || [])[1];
  t("Safari app forward host matches HA_FORWARD_URL", Boolean(pinned) && Boolean(forward) && new URL(forward).host === pinned);
}

// The repository itself must be clean. Skipped outside a git checkout.
let tracked = null;
try { tracked = P.trackedFiles(); } catch (_) {}
if (tracked) {
  const found = P.scan(tracked, []);
  for (const f of found) console.log(`  private data: ${f.file}${f.line ? `:${f.line}` : ""} [${f.rule}]`);
  t("tracked files contain no private data", found.length === 0);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
