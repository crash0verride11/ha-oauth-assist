#!/usr/bin/env node
// Blocks commits that carry personal or machine-specific data. Xcode writes
// this into project files silently: the macOS username (xcuserdata), the
// account's full name (file headers), and the signing team (project.pbxproj,
// whenever a team is picked in Signing & Capabilities).
//
//   node scripts/check-private.js            # staged files (the pre-commit hook)
//   node scripts/check-private.js --tracked  # every tracked file (tests / CI)
//
// Enable the hook once per clone:  git config core.hooksPath .githooks
"use strict";

const { execFileSync } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

const ROOT = path.join(__dirname, "..");

// Files whose content Xcode generates or templates. Content rules below that
// are Xcode-specific only run on these, so prose elsewhere can't trip them.
const XCODE_FILE = /(^|\/)safari\/|\.(pbxproj|xcconfig|xcscheme|xcworkspacedata|plist|entitlements|storyboard|xib|swift|m|h)$/;

const PATH_RULES = [
  { id: "xcuserdata", re: /(^|\/)xcuserdata\//, msg: "per-user Xcode state (folder is named after your macOS user)" },
  { id: "xcuserstate", re: /\.xcuserstate$/, msg: "per-user Xcode window state" },
  { id: "local-xcconfig", re: /(^|\/)Local\.xcconfig$/, msg: "local signing config; must stay untracked" },
  { id: "derived-data", re: /(^|\/)DerivedData\//, msg: "Xcode build output" },
];

const CONTENT_RULES = [
  {
    id: "development-team",
    xcode: true,
    // Apple team IDs are 10 uppercase alphanumerics. Any key naming a team
    // counts: DEVELOPMENT_TEAM (pbxproj, xcconfig, and the JSON-style
    // project.xcproj of Xcode 27+), DevelopmentTeam, legacy-team-id. Empty
    // values and $(VARIABLE) references are fine.
    re: /[\w-]*(TEAM|Team|team)[\w-]*(\[[^\]]*\])?"?\s*[:=]\s*"?[A-Z0-9]{10}\b/,
    msg: "signing team ID; set it in safari/Local.xcconfig instead of Signing & Capabilities",
  },
  {
    id: "signing-certificate",
    xcode: true,
    re: /\bCODE_SIGN_IDENTITY(\[[^\]]*\])?"?\s*[:=]\s*"[^"]*:[^"]*"/,
    msg: "specific signing certificate (contains your name); use \"Apple Development\"",
  },
  {
    id: "provisioning-profile",
    xcode: true,
    re: /\bPROVISIONING_PROFILE(_SPECIFIER)?(\[[^\]]*\])?"?\s*[:=]\s*"?[^";\s]+/,
    msg: "provisioning profile; leave empty and use automatic signing",
  },
  { id: "file-header", xcode: true, re: /^\s*\/\/\s*Created by\b/, msg: "Xcode file header with your name" },
  { id: "copyright-header", xcode: true, re: /^\s*\/\/\s*Copyright ©/, msg: "Xcode file header with your name" },
  { id: "home-path", xcode: false, re: /\/(Users|home)\/[A-Za-z0-9._-]+\//, msg: "absolute path into a home directory" },
  {
    id: "hidden-character",
    xcode: false,
    // Zero-width and bidi-control characters; invisible in editors and diffs.
    re: /[\u200B-\u200D\u2060\u202A-\u202E\u2066-\u2069]|(?!^)\uFEFF/,
    msg: "invisible zero-width or bidi-control character",
  },
];

// The local machine's identity, so a header or path the generic rules miss
// is still caught. Hook only: CI runs as a different user.
function localIdentity() {
  const ids = new Set();
  try { ids.add(os.userInfo().username); } catch (_) {}
  if (process.platform === "darwin") {
    try { ids.add(execFileSync("id", ["-F"], { encoding: "utf8" }).trim()); } catch (_) {}
  }
  return [...ids].filter((s) => s.length >= 4 && !/^(runner|root|user|admin)$/i.test(s));
}

// Values from the gitignored safari/Local.xcconfig (team ID, bundle id
// prefix). These are blocked verbatim in every file, so the check does not
// depend on knowing how a given Xcode version spells its keys.
function localSigningValues(text) {
  if (text === undefined) {
    const p = path.join(ROOT, "safari", "Local.xcconfig");
    text = fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
  }
  const values = [];
  for (const line of text.split("\n")) {
    const m = line.replace(/\/\/.*$/, "").match(/^\s*([A-Z_]+)\s*=\s*(\S+)\s*$/);
    if (m && m[2].length >= 4 && !m[2].startsWith("$(") && !/example/i.test(m[2])) values.push(m[2]);
  }
  return values;
}

function isBinary(buf) {
  return buf.subarray(0, 8000).includes(0);
}

function checkFile(file, buf, identity = [], secrets = []) {
  const found = [];
  for (const r of PATH_RULES) if (r.re.test(file)) found.push({ file, line: 0, rule: r.id, msg: r.msg });
  if (!buf || isBinary(buf)) return found;
  const xcode = XCODE_FILE.test(file);
  const lines = buf.toString("utf8").split("\n");
  lines.forEach((text, i) => {
    for (const r of CONTENT_RULES) {
      if (r.xcode && !xcode) continue;
      if (r.re.test(text)) found.push({ file, line: i + 1, rule: r.id, msg: r.msg });
    }
    for (const s of secrets) {
      if (text.includes(s)) found.push({ file, line: i + 1, rule: "local-signing", msg: "a value from your safari/Local.xcconfig" });
    }
    if (xcode) {
      for (const id of identity) {
        if (text.toLowerCase().includes(id.toLowerCase())) {
          found.push({ file, line: i + 1, rule: "local-identity", msg: "your macOS username or full name" });
        }
      }
    }
  });
  return found;
}

function git(args) {
  return execFileSync("git", args, { cwd: ROOT, maxBuffer: 1 << 28 });
}

function stagedFiles() {
  const out = git(["diff", "--cached", "--name-only", "-z", "--diff-filter=ACMR"]).toString("utf8");
  return out.split("\0").filter(Boolean).map((file) => ({ file, buf: git(["show", `:${file}`]) }));
}

function trackedFiles() {
  const out = git(["ls-files", "-z"]).toString("utf8");
  return out.split("\0").filter(Boolean).map((file) => {
    const p = path.join(ROOT, file);
    return { file, buf: fs.existsSync(p) ? fs.readFileSync(p) : null };
  });
}

function scan(files, identity, secrets) {
  return files.flatMap(({ file, buf }) => checkFile(file, buf, identity, secrets));
}

// Matched text is never printed: it may be the very thing being protected,
// and CI logs are public.
function report(found) {
  for (const f of found) console.error(`  ${f.file}${f.line ? `:${f.line}` : ""}  [${f.rule}] ${f.msg}`);
}

function main() {
  const tracked = process.argv.includes("--tracked");
  const found = tracked ? scan(trackedFiles(), [], []) : scan(stagedFiles(), localIdentity(), localSigningValues());
  if (found.length === 0) return;
  console.error(`check-private: ${found.length} problem(s) in ${tracked ? "tracked" : "staged"} files:`);
  report(found);
  if (!tracked) {
    console.error("\nFix the files, or unstage them with: git restore --staged <file>");
    console.error("Signing team: put DEVELOPMENT_TEAM in safari/Local.xcconfig (gitignored).");
  }
  process.exit(1);
}

if (require.main === module) main();

module.exports = { checkFile, scan, trackedFiles, localSigningValues, PATH_RULES, CONTENT_RULES, XCODE_FILE };
