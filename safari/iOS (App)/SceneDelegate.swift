import UIKit

class SceneDelegate: UIResponder, UIWindowSceneDelegate {

    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        guard let _ = (scene as? UIWindowScene) else { return }
        RedirectHandler.shared.presentCapture = { [weak self] controller in
            self?.window?.rootViewController?.present(controller, animated: true)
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
