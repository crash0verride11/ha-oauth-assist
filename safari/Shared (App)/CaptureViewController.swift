// Shows the extension's own capture.html for a redirect that wasn't forwarded
// to Home Assistant. capture.js reads chrome.storage.local.get("lastCapture");
// here that call is answered from memory, so the capture never touches disk.

import WebKit
#if os(iOS)
import UIKit
#elseif os(macOS)
import Cocoa
#endif

final class CaptureViewController: PlatformViewController, WKScriptMessageHandler {
    private let capture: [String: Any]

    init(capture: [String: Any]) {
        self.capture = capture
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    override func loadView() {
        let config = WKWebViewConfiguration()
        let controller = config.userContentController

        let json = (try? JSONSerialization.data(withJSONObject: capture))
            .flatMap { String(data: $0, encoding: .utf8) } ?? "null"
        // Stand-ins for the two extension/browser APIs capture.js uses. The
        // clipboard goes through the app: file:// pages may not get
        // navigator.clipboard.
        let shim = """
        (() => {
          const lastCapture = \(json);
          window.chrome = { storage: { local: { get: async () => ({ lastCapture }) } } };
          Object.defineProperty(navigator, "clipboard", {
            value: { writeText: async (text) => window.webkit.messageHandlers.copy.postMessage(String(text)) },
          });
        })();
        """
        controller.addUserScript(WKUserScript(source: shim, injectionTime: .atDocumentStart, forMainFrameOnly: true))
        controller.add(WeakMessageHandler(self), name: "copy")

        let webView = WKWebView(frame: .zero, configuration: config)
        if let page = Bundle.main.url(forResource: "capture", withExtension: "html"),
           let root = Bundle.main.resourceURL {
            webView.loadFileURL(page, allowingReadAccessTo: root)
        }
        view = webView
        #if os(macOS)
        preferredContentSize = NSSize(width: 560, height: 640)
        #endif
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "copy", let text = message.body as? String else { return }
        #if os(iOS)
        UIPasteboard.general.string = text
        #elseif os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #endif
    }
}

// WKUserContentController retains its handlers; this breaks the
// controller -> handler -> view controller -> web view -> controller cycle.
private final class WeakMessageHandler: NSObject, WKScriptMessageHandler {
    weak var target: WKScriptMessageHandler?
    init(_ target: WKScriptMessageHandler) { self.target = target }
    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        target?.userContentController(userContentController, didReceive: message)
    }
}
