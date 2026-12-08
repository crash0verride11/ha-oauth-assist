// Handles OAuth redirects that Safari hands to the app.
//
// Safari aborts navigations to custom URL schemes before the extension sees
// them, so the app claims the profiles' custom schemes (registered at build
// time by scripts/safari-schemes.js) and Safari opens the app with the URL.
//
// The decision is NOT reimplemented here. extension/shared.js is bundled into
// the app and run in a hidden WKWebView (which, unlike a bare JSContext, has
// URL and atob): validateProfile, profileWatchEntries and resolveRedirect are
// the exact code the extension runs, and the forward URL is built from
// HA_FORWARD_URL there.

import WebKit
#if os(iOS)
import UIKit
#elseif os(macOS)
import Cocoa
#endif

@MainActor
final class RedirectHandler {
    static let shared = RedirectHandler()

    /// Presents the extension's capture page for a non-Home Assistant capture.
    var presentCapture: ((CaptureViewController) -> Void)?

    private var resolverView: WKWebView?
    /// The last redirect URL, kept for duplicate suppression only. It carries
    /// the authorization code, so it is dropped after the window below rather
    /// than kept until the next redirect (PRIVACY.md: a captured code stays in
    /// memory only while its capture window is open).
    private var lastHandled: (url: URL, token: UUID)?
    private static let duplicateWindowNanoseconds: UInt64 = 5_000_000_000

    func handle(_ url: URL) {
        // Safari can deliver the same URL more than once (e.g. a retried navigation).
        if lastHandled?.url == url { return }
        // The token ties the clear-up to this entry: an older timer must not
        // clear a newer entry for the same URL (A, B, A within the window).
        let token = UUID()
        lastHandled = (url, token)
        Task {
            try? await Task.sleep(nanoseconds: Self.duplicateWindowNanoseconds)
            if lastHandled?.token == token { lastHandled = nil }
        }

        Task {
            do {
                guard let result = try await resolve(url) else {
                    passOn(url)
                    return
                }
                act(on: result)
            } catch {
                NSLog("OAuth Assist: could not resolve redirect: %@", String(describing: error))
            }
        }
    }

    // MARK: - Resolution via shared.js

    private func resolve(_ url: URL) async throws -> [String: Any]? {
        guard let sharedURL = Bundle.main.url(forResource: "shared", withExtension: "js") else {
            throw HandlerError.missingResource("shared.js")
        }
        let shared = try String(contentsOf: sharedURL, encoding: .utf8)

        let webView = resolverView ?? WKWebView(frame: .zero)
        resolverView = webView

        // shared.js's declarations become locals of this async function body.
        let body = shared + """

        const watch = [];
        for (const raw of profiles) {
          const v = validateProfile(raw);
          if (v.ok) watch.push(...profileWatchEntries(v.profile));
        }
        const result = resolveRedirect(url, watch);
        return result ? { ...result, forwardBase: HA_FORWARD_URL } : null;
        """
        let value = try await webView.callAsyncJavaScript(
            body,
            arguments: ["url": url.absoluteString, "profiles": bundledProfiles()],
            contentWorld: .defaultClient
        )
        return value as? [String: Any]
    }

    /// The same profiles the build registered schemes for.
    private func bundledProfiles() -> [Any] {
        guard let dir = Bundle.main.resourceURL?.appendingPathComponent("profiles"),
              let files = try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
        else { return [] }
        return files
            .filter { $0.pathExtension == "json" && !["profile.schema.json", "index.json"].contains($0.lastPathComponent) }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }
            .compactMap { try? JSONSerialization.jsonObject(with: Data(contentsOf: $0)) }
    }

    // MARK: - Acting on the result

    private func act(on result: [String: Any]) {
        switch result["action"] as? String {
        case "forward":
            // Belt and braces: only ever open the pinned forward URL. The host
            // check is independent of shared.js, which also supplies `base`.
            guard let base = result["forwardBase"] as? String,
                  let target = result["url"] as? String,
                  target.hasPrefix(base + "?"),
                  let url = URL(string: target),
                  url.scheme == "https",
                  url.host == Self.forwardHost
            else { return }
            #if os(iOS)
            UIApplication.shared.open(url)
            #elseif os(macOS)
            NSWorkspace.shared.open(url)
            #endif
        case "capture":
            var capture = result["capture"] as? [String: Any] ?? [:]
            capture["profileId"] = result["profileId"]
            capture["time"] = Date().timeIntervalSince1970 * 1000
            presentCapture?(CaptureViewController(capture: capture))
        default:
            break
        }
    }

    #if os(macOS)
    /// True for any build of this app. The file name is checked first: every
    /// build is "OAuth Assist for HA.app", and reading it needs no file
    /// access. That matters because this app is sandboxed and can't read
    /// other apps' bundles outside system locations, such as an Xcode build in
    /// ~/Library/Developer, so Bundle(url:) returns nil for exactly the copy
    /// most likely to be registered. The bundle id
    /// (`<BUNDLE_ID_PREFIX>.oauth-assist`, see Base.xcconfig) is the second
    /// signal, for copies that were renamed.
    private static func isOAuthAssistBuild(_ appURL: URL) -> Bool {
        if appURL.standardizedFileURL == Bundle.main.bundleURL.standardizedFileURL { return true }
        if appURL.lastPathComponent == Bundle.main.bundleURL.lastPathComponent { return true }
        let id = Bundle(url: appURL)?.bundleIdentifier ?? ""
        return id == Bundle.main.bundleIdentifier || id.hasSuffix(".oauth-assist")
    }
    #endif

    /// Host of shared.js's HA_FORWARD_URL, pinned here as a second check.
    private static let forwardHost = "my.home-assistant.io"

    /// The app claims whole schemes, but profiles watch narrower prefixes. A
    /// URL on a claimed scheme that no profile matches belongs to some other
    /// app (e.g. a shared scheme like `msauth`), so hand it on rather than
    /// swallowing it.
    ///
    /// Other builds of this app claim the same schemes (Xcode's build, older
    /// builds, other bundle-id prefixes) and would only hand the URL back, so
    /// every app whose bundle id ends in `.oauth-assist` is skipped, not just
    /// this copy.
    private func passOn(_ url: URL) {
        #if os(macOS)
        let other = NSWorkspace.shared.urlsForApplications(toOpen: url)
            .first { !Self.isOAuthAssistBuild($0) }
        if let other {
            NSWorkspace.shared.open([url], withApplicationAt: other, configuration: NSWorkspace.OpenConfiguration())
            return
        }
        #endif
        NSLog("OAuth Assist: ignored a %@: URL that matches no profile", url.scheme ?? "")
    }

    enum HandlerError: Error {
        case missingResource(String)
    }
}
