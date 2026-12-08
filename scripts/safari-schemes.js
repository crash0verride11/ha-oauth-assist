// Safari build step: claims the custom URL schemes of the local profiles for
// the Safari app.
//
// Safari aborts a navigation to a scheme no app has claimed ("the address is
// invalid") before any extension event fires, so custom-scheme redirects
// (com.acme.app://...) only reach us if the app registers the scheme; Safari
// then hands the URL to the app. https callbacks still reach the extension and
// are not registered.
//
// Runs under macOS's built-in JavaScript for Automation, so building needs
// nothing beyond Xcode. An Xcode script phase on the app targets calls:
//
//   osascript -l JavaScript scripts/safari-schemes.js \
//     <shared.js> <profiles dir> <tracked Info.plist> <generated Info.plist>
//
// It copies the tracked plist and adds CFBundleURLTypes to the copy, which the
// target uses as INFOPLIST_FILE (declaring it as the phase's output makes
// Xcode run the phase first). Profiles in extension/profiles/ are gitignored,
// so real provider schemes never land in a tracked file.
//
// The same file also loads under Node, which the tests use: the profile logic
// below is environment-neutral, and only the small I/O wrappers differ.

const NOT_PROFILES = ["profile.schema.json", "index.json"];

// entries: [{ file, text }]; OA: shared.js's OAuthAssist export. Returns the
// sorted, de-duplicated custom schemes of every valid profile, and the files
// that failed to parse or validate.
function schemesFromProfiles(entries, OA) {
  const schemes = new Set();
  const skipped = [];
  for (const { file, text } of [...entries].sort((a, b) => (a.file < b.file ? -1 : 1))) {
    if (!file.endsWith(".json") || NOT_PROFILES.includes(file)) continue;
    let result;
    try {
      result = OA.validateProfile(JSON.parse(text));
    } catch (e) {
      result = { ok: false, errors: [String(e.message)] };
    }
    if (!result.ok) {
      skipped.push({ file, errors: result.errors });
      continue;
    }
    for (const s of OA.profileCustomSchemes(result.profile)) schemes.add(s);
  }
  return { schemes: [...schemes].sort(), skipped };
}

function urlTypes(schemes) {
  return [{ CFBundleURLName: "oauth-assist.redirect", CFBundleTypeRole: "Viewer", CFBundleURLSchemes: schemes }];
}

// --- osascript (JavaScript for Automation): the Xcode build step ----------

// osascript calls run() with the command-line arguments; Node never does.
function run(argv) {
  ObjC.import("Foundation");
  const [sharedJs, profilesDir, source, output] = argv;
  if (!output) throw new Error("usage: safari-schemes.js <shared.js> <profiles dir> <source Info.plist> <output Info.plist>");

  const readText = (p) => {
    const s = $.NSString.stringWithContentsOfFileEncodingError(p, $.NSUTF8StringEncoding, null);
    if (s.isNil()) throw new Error(`cannot read ${p}`);
    return s.js;
  };
  // Indirect eval: shared.js's declarations become globals, as in a browser.
  (0, eval)(readText(sharedJs));
  const OA = globalThis.OAuthAssist;

  const fm = $.NSFileManager.defaultManager;
  const names = fm.fileExistsAtPath(profilesDir)
    ? ObjC.deepUnwrap(fm.contentsOfDirectoryAtPathError(profilesDir, null)) || []
    : [];
  const entries = names
    .filter((f) => f.endsWith(".json") && !NOT_PROFILES.includes(f))
    .map((file) => ({ file, text: readText(`${profilesDir}/${file}`) }));
  const { schemes, skipped } = schemesFromProfiles(entries, OA);

  const plist = $.NSMutableDictionary.dictionaryWithContentsOfFile(source);
  if (plist.isNil()) throw new Error(`cannot read ${source}`);
  if (schemes.length) plist.setObjectForKey($(urlTypes(schemes)), "CFBundleURLTypes");
  else plist.removeObjectForKey("CFBundleURLTypes");
  // Leave the output alone when nothing changed, so its timestamp only moves
  // when the schemes do. (This phase runs on every build: profiles are
  // whatever the folder holds, and Xcode's dependency analysis can't see a
  // profile's contents change. Debug builds re-sign the app every time
  // regardless; that is Xcode's doing, not this file's.)
  const current = $.NSDictionary.dictionaryWithContentsOfFile(output);
  const unchanged = !current.isNil() && current.isEqualToDictionary(plist);
  if (!unchanged) {
    const dir = $(output).stringByDeletingLastPathComponent;
    fm.createDirectoryAtPathWithIntermediateDirectoriesAttributesError(dir, true, $(), null);
    if (!plist.writeToFileAtomically(output, true)) throw new Error(`cannot write ${output}`);
  }

  // "warning:" lines show up in Xcode's issue navigator.
  const lines = skipped.map((s) => `warning: profile ${s.file} skipped: ${s.errors.join("; ")}`);
  lines.push((schemes.length
    ? `safari-schemes: registered ${schemes.length} scheme(s)`
    : "safari-schemes: no custom-scheme profiles; nothing registered") +
    (unchanged ? " (Info.plist unchanged)" : ""));
  return lines.join("\n");
}

// --- Node: tests --------------------------------------------------------------

if (typeof module !== "undefined" && module.exports) {
  const fs = require("fs");
  const path = require("path");
  const vm = require("vm");
  const ROOT = path.join(__dirname, "..");
  const PROFILES = path.join(ROOT, "extension", "profiles");

  const loadShared = () => {
    const ctx = vm.createContext({ URL, atob });
    const file = path.join(ROOT, "extension", "shared.js");
    vm.runInContext(fs.readFileSync(file, "utf8"), ctx, { filename: file });
    return ctx.OAuthAssist;
  };

  const collectSchemes = (dir = PROFILES, OA = loadShared()) => {
    const files = fs.existsSync(dir) ? fs.readdirSync(dir) : [];
    const entries = files
      .filter((f) => f.endsWith(".json") && !NOT_PROFILES.includes(f))
      .map((file) => ({ file, text: fs.readFileSync(path.join(dir, file), "utf8") }));
    return schemesFromProfiles(entries, OA);
  };

  module.exports = { schemesFromProfiles, collectSchemes, urlTypes, loadShared };
}
