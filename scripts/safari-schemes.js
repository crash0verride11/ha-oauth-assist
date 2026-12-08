#!/usr/bin/env node
// Safari build step: claims the custom URL schemes of the local profiles for
// the Safari app.
//
// Safari aborts a navigation to a scheme no app has claimed ("the address is
// invalid") before any extension event fires, so custom-scheme redirects
// (com.acme.app://...) only reach us if the app registers the scheme; Safari
// then hands the URL to the app. https callbacks still reach the extension and
// are not registered.
//
// Run by an Xcode script phase on the app targets:
//   node scripts/safari-schemes.js <tracked Info.plist> <generated Info.plist>
// It copies the tracked plist and adds CFBundleURLTypes to the copy, which the
// target uses as INFOPLIST_FILE (declaring it as the phase's output makes
// Xcode run the phase first). Profiles in extension/profiles/ are gitignored,
// so real provider schemes never land in a tracked file.
"use strict";

const { execFileSync } = require("child_process");
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const ROOT = path.join(__dirname, "..");
const PROFILES = path.join(ROOT, "extension", "profiles");
const NOT_PROFILES = ["profile.schema.json", "index.json"];

function loadShared() {
  const ctx = vm.createContext({ URL, atob });
  const file = path.join(ROOT, "extension", "shared.js");
  vm.runInContext(fs.readFileSync(file, "utf8"), ctx, { filename: file });
  return ctx.OAuthAssist;
}

// Returns { schemes, skipped }: the sorted, de-duplicated custom schemes of
// every valid profile, and the files that failed validation.
function collectSchemes(dir = PROFILES, OA = loadShared()) {
  const schemes = new Set();
  const skipped = [];
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).sort() : [];
  for (const f of files) {
    if (!f.endsWith(".json") || NOT_PROFILES.includes(f)) continue;
    let result;
    try {
      result = OA.validateProfile(JSON.parse(fs.readFileSync(path.join(dir, f), "utf8")));
    } catch (e) {
      result = { ok: false, errors: [e.message] };
    }
    if (!result.ok) {
      skipped.push({ file: f, errors: result.errors });
      continue;
    }
    for (const s of OA.profileCustomSchemes(result.profile)) schemes.add(s);
  }
  return { schemes: [...schemes].sort(), skipped };
}

function urlTypes(schemes) {
  return [{ CFBundleURLName: "oauth-assist.redirect", CFBundleTypeRole: "Viewer", CFBundleURLSchemes: schemes }];
}

function main() {
  const [source, plist] = process.argv.slice(2);
  if (!source || !plist || !fs.existsSync(source)) {
    console.error(`error: safari-schemes: usage: safari-schemes.js <source Info.plist> <output Info.plist> (source: ${source})`);
    process.exit(1);
  }
  fs.mkdirSync(path.dirname(plist), { recursive: true });
  execFileSync("plutil", ["-convert", "xml1", "-o", plist, source]);
  const { schemes, skipped } = collectSchemes();
  // "warning:" lines show up in Xcode's issue navigator.
  for (const s of skipped) console.log(`warning: profile ${s.file} skipped: ${s.errors.join("; ")}`);
  if (schemes.length === 0) {
    try { execFileSync("plutil", ["-remove", "CFBundleURLTypes", plist], { stdio: "ignore" }); } catch (_) {}
    console.log("safari-schemes: no custom-scheme profiles; nothing registered");
    return;
  }
  execFileSync("plutil", ["-replace", "CFBundleURLTypes", "-json", JSON.stringify(urlTypes(schemes)), plist]);
  console.log(`safari-schemes: registered ${schemes.length} scheme(s)`);
}

if (require.main === module) main();

module.exports = { collectSchemes, urlTypes, loadShared };
