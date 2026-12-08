# Contributing

Plain JavaScript, Manifest V3, no framework, bundler or dependencies. You
need Node and git, and nothing else.

## Repository layout

- [extension/](extension/): the extension itself. Load this directory
  unpacked for development.
- [extension/profiles/](extension/profiles/): the
  [profile schema](extension/profiles/profile.schema.json). Provider profiles
  themselves are not part of this repository; users import them.
- [scripts/build.js](scripts/build.js): reproducible store packages (see
  [Packaging](#packaging)).
- [safari/](safari/): Xcode wrapper for Safari (see [Safari](#safari-work-in-progress)).
- [tests/](tests/): Node-based tests.

## Running it locally

1. Chrome / Edge: `chrome://extensions` → enable Developer mode → *Load
   unpacked* → select [extension/](extension/).
2. Firefox: Chrome MV3 requires `background.service_worker` and Firefox MV3
   requires `background.scripts`, and each rejects the other's key. Copy the
   `extension/` folder, replace its `manifest.json` with
   [manifest.firefox.json](extension/manifest.firefox.json), then
   `about:debugging` → *Load Temporary Add-on*.
3. Import a profile on the options page, enable it, and start the
   integration's login from Home Assistant.

### Safari (work in progress)

[safari/](safari/) is an Xcode project (Xcode 27+) that wraps
[extension/](extension/) by reference, so there is one copy of the
extension code. It is a local, manual build; there is no Safari release yet.

1. Copy `safari/Local.xcconfig.example` to `safari/Local.xcconfig` and set
   your `DEVELOPMENT_TEAM` and `BUNDLE_ID_PREFIX`. The file is gitignored;
   [safari/Base.xcconfig](safari/Base.xcconfig) includes it for every target.
   Don't pick a team under *Signing & Capabilities*: Xcode writes it into
   the project file and the pre-commit hook rejects the commit.
2. Open `safari/OAuth Assist for HA.xcodeproj` and run the macOS (or iOS)
   scheme, or `xcodebuild -project "safari/OAuth Assist for HA.xcodeproj"
   -scheme "OAuth Assist for HA (macOS)" -derivedDataPath /tmp/oaa build`.
3. Safari → Settings → Extensions → enable *OAuth Assist for HA*. Safari
   disables it again whenever the native bundle changes.

Local profiles in `extension/profiles/` (including `index.json`) are bundled
into the build as presets.

**Custom-scheme redirects go through the app, not the extension.** Safari
aborts a navigation to a scheme no app has claimed ("the address is
invalid") before any extension event fires. So the app targets' *Register
Redirect URL Schemes* phase runs
[scripts/safari-schemes.js](scripts/safari-schemes.js) under macOS's
built-in JavaScript for Automation (`osascript -l JavaScript`, so the build
needs nothing beyond Xcode). It validates the local profiles with
`shared.js` and writes a generated `Info.plist` (the tracked one plus
`CFBundleURLTypes` for every non-https redirect prefix). Safari then hands
those URLs to the app, which runs the bundled `shared.js` (`resolveRedirect`,
the same code the extension uses) in a hidden web view. A Home Assistant flow
opens the pinned forward URL; anything else shows the extension's
`capture.html` in an app window. https callbacks are not registered and still
go through the extension. Notes:

- Rebuild after adding or changing a profile.
- Every valid local profile is registered. The options page's enable switch
  doesn't affect which schemes the app claims.
- If another installed app claims the same scheme (on iOS, the provider's own
  app), the OS chooses which one opens. Uninstall the provider's app, or test
  on a device without it.
- Build and run only the macOS scheme on a Mac. Running the iOS app on the
  Mac ("Designed for iPad") at the same time registers a second extension
  with the same identity: Safari lists it twice, and its extension storage
  can break ("Failed to open extension storage database because of an
  invalid schema version").

**Request-header rules (`requestHeaders`) in Safari** need more than the
extension's own permission. All of these were needed in testing (Safari 27.2):

- **Content Blockers must be on for the login site.** Safari only lets you
  add a site while it is open: open the provider's login page, then turn
  Content Blockers on for it from the address bar's page menu, or in Safari
  Settings → Websites → Content Blockers under *Currently Open Websites*. A
  site set before is listed under *Configured Websites*; if it's off there,
  remove it (it then follows "When visiting other websites") or reopen the
  page and set it again. Safari runs extension
  `declarativeNetRequest` rules on its content-blocker engine, so with
  content blockers off the rule is silently skipped and the IdP sees
  Safari's real User-Agent, typically answering `access_denied`
  ([WebKit bug 303800](https://bugs.webkit.org/show_bug.cgi?id=303800)).
  This holds even with no content-blocker extensions installed, and also for
  View → Reload Without Content Blockers.
- **Website access must be Allow** for the login site (Safari Settings →
  Extensions → OAuth Assist for HA), not just the granted optional host
  permission.
- **Use a normal window.** Rules may not apply in a private window when
  Safari was opened with a normal one, or the reverse
  ([WebKit bug 303118](https://bugs.webkit.org/show_bug.cgi?id=303118)).
- Safari before the fix for
  [WebKit bug 290922](https://bugs.webkit.org/show_bug.cgi?id=290922)
  rejects `Sec-CH-UA*` header names, and with them the whole rule. The
  extension then retries without its client-hint operations (Safari never
  sends client hints), so the User-Agent change still applies.

To check whether header rules apply at all, open the extension's background
console (Develop → Web Extension Background Content), add a rule that sets
`User-Agent` for `httpbin.org` (`main_frame`), and load
`https://httpbin.org/headers`.

## Tests

```sh
node tests/test_shared.js   # profile validation and the capture/forward logic
node tests/test_build.js    # the packager
```

`test_shared.js` also validates any local profiles in `extension/profiles/`,
so a stale local profile can fail the suite.

## Keeping personal data out of commits

Xcode quietly writes personal data into project files: your macOS username
(`xcuserdata/`), your full name (`// Created by …` file headers), and your
signing team ID (`project.pbxproj`, as soon as a team is picked under
*Signing & Capabilities*). Enable the pre-commit hook once per clone:

```sh
git config core.hooksPath .githooks
```

It runs [scripts/check-private.js](scripts/check-private.js) on the staged
version of each file and blocks the commit if it finds any of these, a
specific signing certificate or provisioning profile, a `/Users/<name>/`
path, invisible zero-width or bidi-control characters, or (in Xcode files)
your own username or full name. `test_build.js` runs the same rules over
every tracked file, so CI catches anything committed without the hook, but
by then it has already been pushed. The hook is the real protection.

Put your signing team in the gitignored `safari/Local.xcconfig`
(`DEVELOPMENT_TEAM = …`), not in Xcode's Signing UI. Xcode's built-in
source control may not run git hooks, so commit from a terminal.

[CI](.github/workflows/ci.yml) runs on every pushed commit and pull request:
the tests above, a JavaScript syntax check, JSON parsing of the manifests
and schema, a package build, and `web-ext lint` (Mozilla's add-on linter,
the same checks Firefox Add-ons runs on upload) against the built Firefox
package. To run the linter locally:

```sh
node scripts/build.js
mkdir -p /tmp/oaa-lint && unzip -oq dist/*-firefox.zip -d /tmp/oaa-lint
npx web-ext lint --source-dir /tmp/oaa-lint
```

## How it works

The background worker listens to `webNavigation.onBeforeNavigate` /
`onErrorOccurred` (custom schemes surface in one or the other depending on
browser) and `tabs.onUpdated` (for IdPs that reach the callback via
`history.pushState`). A navigation matching an enabled profile's redirect
prefix is parsed for `code`, `error` and `state`; a URL with neither `code`
nor `error` isn't an OAuth response and is left alone. Home Assistant flows
are rewritten to the pinned redirect service (errors too, so the flow aborts
right away instead of timing out); everything else goes to the local capture
page.
Captured values pass through `chrome.storage`, never through page URLs.

Profiles with `requestHeaders` become `declarativeNetRequest` dynamic rules,
rebuilt whenever the enabled profiles change. The extension uses
`declarativeNetRequestWithHostAccess`, so a rule has no effect on any host
whose permission the user hasn't granted.

Enabling a profile stores a copy of it. On extension update, copies of bundled
presets are refreshed from the packaged versions. If a new version needs a
login site the user hasn't granted, it is switched off until they enable it
again. Re-importing an imported profile replaces it and switches it off, so
enabling it asks for consent to the new version.

A packaged build may ship presets via `profiles/index.json`; the store builds
ship none.

## Packaging

```sh
node scripts/build.js [git-ref]   # default: HEAD
```

This writes `dist/oauth-assist-for-ha-<version>-chrome.zip` and
`-firefox.zip`, plus `dist/oauth-assist-for-ha-safari.zip`, and prints
their SHA-256 hashes. The Safari zip is the source a user needs to build the
Safari app (`extension/`, `safari/`, `scripts/safari-schemes.js`, and the
README, license and privacy policy) in one top-level folder. Its name has no
version because the README links to
`releases/latest/download/oauth-assist-for-ha-safari.zip`.

- **Built from git, not the working directory.** Only files committed under
  `extension/` at the given ref are packaged. Uncommitted edits and
  untracked files (such as locally loaded profiles) are never included.
- **Reproducible.** Entries are sorted, stored uncompressed, and stamped with
  a fixed date. Rebuilding the same commit on any machine gives the same
  bytes, so you can check a store package against its tag by comparing the
  printed hashes.
- **One manifest per browser.** The Firefox package ships
  `manifest.firefox.json` as its `manifest.json`. The build fails if the two
  manifests differ in anything other than `background` and
  `browser_specific_settings`, so bump `version` in both.

## Releasing

Bump `version` in both manifests, commit to `main`, then tag that commit
and push the tag:

```sh
git tag v0.1.0 && git push origin v0.1.0
```

Release tags are protected: once pushed, a `v*` tag can't be moved or
deleted. Tag only a commit that is already on `main`.

The [release workflow](.github/workflows/release.yml) runs CI (tests and
lint), checks that the tagged commit is on `main` and that the tag matches
the manifest version, builds both packages, and
publishes a GitHub release with the zips and their SHA-256 hashes. Uploading
to the Chrome Web Store and Firefox Add-ons is done by hand from those zips.

## Icons

Icon source files live in `design/`, which is not committed. Keep them
outside `extension/`, since everything committed there is packaged. The
manifests reference 16, 32, 48, 96 and 128 px PNGs in `extension/icons/`.

## Roadmap

1. Link the reproducible build ([Packaging](#packaging)) from the store
   listings.
2. Phase 2: an `initiation` capture step type for providers whose flow needs
   an extra handoff before the final redirect.
