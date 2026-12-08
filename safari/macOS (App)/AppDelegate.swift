import Cocoa

@main
class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {

    private var captureWindows: [NSWindow] = []

    func applicationWillFinishLaunching(_ notification: Notification) {
        // Set before launch completes: a redirect can be what launched the app.
        RedirectHandler.shared.presentCapture = { [weak self] controller in
            guard let self else { return }
            let window = NSWindow(contentViewController: controller)
            window.title = "OAuth Assist for HA"
            window.isReleasedWhenClosed = false
            window.delegate = self
            window.center()
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            self.captureWindows.append(window)
        }
    }

    // Drop a capture window, and the code its controller holds, as soon as it
    // closes rather than when the app quits.
    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow else { return }
        captureWindows.removeAll { $0 === window }
    }

    // Custom-scheme redirects Safari hands over (schemes registered at build
    // time by scripts/safari-schemes.js).
    func application(_ application: NSApplication, open urls: [URL]) {
        urls.forEach { RedirectHandler.shared.handle($0) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }

}
