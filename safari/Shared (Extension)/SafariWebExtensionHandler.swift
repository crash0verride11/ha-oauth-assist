import SafariServices

// Required principal class of the Safari web extension. The extension never
// messages its app (the manifest has no nativeMessaging permission), so any
// request is answered empty and its contents are never logged.
class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {

    func beginRequest(with context: NSExtensionContext) {
        context.completeRequest(returningItems: [], completionHandler: nil)
    }

}
