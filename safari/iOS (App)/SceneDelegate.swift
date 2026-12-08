import UIKit

class SceneDelegate: UIResponder, UIWindowSceneDelegate {

    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let _ = (scene as? UIWindowScene) else { return }
        RedirectHandler.shared.presentCapture = { [weak self] controller in
            guard let root = self?.window?.rootViewController else { return }
            // Replace an earlier capture sheet: UIKit won't present over one
            // that is still up, and the new capture supersedes it.
            if root.presentedViewController != nil {
                root.dismiss(animated: false) { root.present(controller, animated: true) }
            } else {
                root.present(controller, animated: true)
            }
        }
        // A redirect can be what launched the app.
        connectionOptions.urlContexts.forEach { RedirectHandler.shared.handle($0.url) }
    }

    // Custom-scheme redirects Safari hands over (schemes registered at build
    // time by scripts/safari-schemes.js).
    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        URLContexts.forEach { RedirectHandler.shared.handle($0.url) }
    }

}
