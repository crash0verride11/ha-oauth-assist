import Cocoa

@main
class AppDelegate: NSObject, NSApplicationDelegate {

    private var captureWindows: [NSWindow] = []

    func applicationWillFinishLaunching(_ notification: Notification) {
        // Set before launch completes: a redirect can be what launched the app.
        RedirectHandler.shared.presentCapture = { [weak self] controller in
            let window = NSWindow(contentViewController: controller)
            window.title = "OAuth Assist for HA"
            window.isReleasedWhenClosed = false
            window.center()
            window.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            self?.captureWindows.append(window)
        }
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
