# OAuth Assist for HA

A browser extension for Chrome, Edge, Firefox and Safari that finishes the
sign-in for Home Assistant integrations whose login was built for a phone app.

Some cloud services only accept logins that return to their mobile app. When
you sign in from a desktop browser for Home Assistant, the last step goes to
an app address (something like `com.acme.app://callback?code=…`) that the
browser can't open, and the login stalls. This extension catches that last
step and passes the sign-in code to Home Assistant through
[My Home Assistant](https://my.home-assistant.io), which sends it on to your
own Home Assistant instance.

One extension covers any number of services. Each service is described by a
small **provider profile**, usually published by the integration that needs
it, so supporting a new service doesn't need a new version of the extension.

## Install

- **Chrome / Edge:** [Chrome Web Store](https://chromewebstore.google.com/detail/oauth-assist-for-ha/mdoleppdlojmeeogmmocmjnkemecaofh).
  In Edge, allow extensions from other stores when prompted.
- **Firefox:** [Firefox Add-ons](https://addons.mozilla.org/en-US/firefox/addon/oauth-assist-for-ha/)
  (desktop, Firefox 140 or later).
- **Safari (Mac):** you build it yourself with Xcode; there are no plans
  for an App Store version. See [Safari (Mac)](#safari-mac).

## Set up

1. Get the provider profile (a `.json` file) from your integration's
   documentation or repository.
2. Open the extension's options page (*Manage providers…* in the toolbar
   popup) and import the file under *Import a provider profile*.
3. Click *Enable* on the provider and accept the browser's permission prompt.
   It asks for access to that provider's login site only.
4. Start the integration's login from Home Assistant as usual.

When the login finishes, the tab moves on to Home Assistant by itself and the
integration continues setting up.

### Updating a provider profile

To install a newer version of a profile, import the new file the same way.
It replaces the existing provider with the same id, and the options page
says *Updated* instead of *Imported*. The provider is switched off during the
update, so click *Enable* again and accept the permission prompt. The new
version may need access to different sites or make different changes, so the
extension asks again.

Providers built into the extension update with the extension itself and
can't be replaced by importing a file.

## Safari (Mac)

The Safari version is a small Mac app that carries the extension, and you
build it yourself with Xcode. There are no plans to publish it in the App
Store:

- **It has to be built for your providers.** For a provider whose login
  ends on an app address (like `com.acme.app://…`), the app must claim that
  address, and Safari only lets an app claim addresses that are fixed when
  it's built (see [why](#why-safari-needs-the-app)). An App Store build
  couldn't pick up a profile you import later, so it would only work for
  providers whose login ends on a regular `https://` address.
- **The cost doesn't fit the use.** Publishing requires the paid Apple
  Developer Program, a yearly fee, for a build that would cover a much
  narrower range of providers: the ones where the extension adds the least
  value.

You need:

- A Mac with **Xcode 27 or later** (free from the Mac App Store)
- An **Apple Developer Account (free)** signed in to Xcode (Xcode → Settings
  → Accounts). A free account is enough; you don't need to join the paid
  developer program.

Only the Mac version is supported for now.

### Build and install

1. **Get the source.** Download
   [oauth-assist-for-ha-safari.zip](https://github.com/crash0verride11/ha-oauth-assist/releases/latest/download/oauth-assist-for-ha-safari.zip)
   from the latest release and unzip it, or clone this repository. The
   steps below refer to folders inside it.
2. **Add your provider profiles.** Copy each provider profile (`.json`) into
   the `extension/profiles/` folder. A provider whose login ends on an app
   address (like `com.acme.app://…`) only works in Safari if its profile is
   in this folder when you build. See [why](#why-safari-needs-the-app).
3. **Find your team ID.** In Terminal, run:

   ```sh
   security find-certificate -c "Apple Development" -p | openssl x509 -noout -subject -nameopt multiline | grep organizationalUnitName
   ```

   The 10-character value is your team ID. If the command finds nothing,
   open Xcode → Settings → Accounts, select your account, click *Manage
   Certificates…*, and add an *Apple Development* certificate first.
4. **Set up signing.** In the `safari/` folder, copy `Local.xcconfig.example`
   to `Local.xcconfig` and fill in both values:

   ```
   DEVELOPMENT_TEAM = <your team ID>
   BUNDLE_ID_PREFIX = io.github.<your-github-username>
   ```

   The prefix can be any reverse-DNS name you control; it just has to be
   unique to you. `Local.xcconfig` stays on your Mac (it's excluded from
   git). Don't pick a team in Xcode's *Signing & Capabilities* tab instead:
   that writes your team into the project file.
5. **Build.** Quit Safari. Open `safari/OAuth Assist for HA.xcodeproj`,
   choose the **OAuth Assist for HA (macOS)** scheme with *My Mac* as the
   destination, and click Run (⌘R). Build only the macOS scheme; running the
   iOS one on your Mac installs a second copy of the extension that confuses
   Safari.
6. **Turn the extension on.** Open Safari → Settings → Extensions and check
   *OAuth Assist for HA*. Then run the app again from Xcode: its window
   should say the extension is on.
7. **Add your providers.** Follow [Set up](#set-up): import the same profile
   files on the *Manage providers…* page and enable them. When Safari asks
   about website access, allow the provider's login site. You can check it
   later in Safari → Settings → Extensions → OAuth Assist for HA.
8. **Turn on Content Blockers for flagged providers.** In the toolbar popup,
   a provider marked ⚠ changes the browser's User-Agent on its login site
   (some providers reject desktop browsers). Safari only applies that change
   when Content Blockers are on for the site. Open the provider's login
   page, then turn Content Blockers on for it from the address bar, or in
   Safari → Settings → Websites → Content Blockers under *Currently Open
   Websites*. A site you set before is listed under *Configured Websites*;
   if it's off there, remove it and set it again from the open page.
9. **Sign in.** Start the integration's login from Home Assistant. For a
   provider that ends on an app address, Safari asks whether to open *OAuth
   Assist for HA*: allow it. The login then continues to Home Assistant, or
   the app shows the captured code if it can't be forwarded.

After adding or changing a provider profile, copy it into
`extension/profiles/` and build again. Safari may switch the extension off
after a rebuild; turn it back on in Safari → Settings → Extensions.

### Why Safari needs the app

Safari stops a page from opening an app address that no app has claimed,
before any extension can see it ("Safari can't open the page because the
address is invalid"). So the Safari version's app claims the app addresses
of the profiles in `extension/profiles/` when you build it. Safari then
hands those addresses to the app, which runs the same code as the extension
and sends the code to Home Assistant. Providers whose login ends on a
regular `https://` address are handled by the extension itself.

Two things follow from this:

- **For app addresses, the build decides, not the *Enable* switch.** The app
  handles every valid profile that was in `extension/profiles/` when you
  built it, whether or not the provider is enabled in the extension. To turn
  such a provider off in Safari, remove its profile from the folder and
  build again. A profile you import on the *Manage providers…* page only
  covers app addresses after you copy it into the folder and rebuild.
- **The app claims the whole scheme.** For `com.acme.app://callback` it
  claims every `com.acme.app://…` address. Addresses that match none of your
  profiles are passed on to another app that handles the scheme, if there
  is one. If the provider's own app is also installed on this Mac (for
  example an iPhone app on Apple silicon), macOS picks one of the two, and a
  login in that app may end up in OAuth Assist instead.

### If it doesn't work in Safari

| What you see | Cause | What to do |
| --- | --- | --- |
| "Safari can't open the page because the address is invalid" | The provider's profile wasn't in `extension/profiles/` when you built, or doesn't validate (check Xcode's build warnings) | Copy a valid profile there and build again |
| The provider answers `access_denied` or "An error has occurred" | Safari didn't apply the profile's User-Agent | Turn Content Blockers on for the login site (step 8), set the extension's access to the site to *Allow*, and use a normal (not private) window |
| The extension isn't listed in Safari → Settings → Extensions | Safari doesn't know about the app yet | Run the app from Xcode again. If it still isn't listed, turn on Safari → Settings → Advanced → *Show features for web developers*, then allow unsigned extensions in the *Developer* tab |
| The extension is listed twice | The iOS scheme was run on this Mac | Delete the iOS build from Xcode's build products and build only the macOS scheme |

## If the code isn't sent automatically

The extension forwards a code only when it can tell the login was started by
Home Assistant. If it can't, it shows a page with the captured code instead,
so you can copy it yourself. The same page shows the provider's error message
if the login failed.

If a provider keeps signing you in to the wrong account, or a login gets
stuck, click *Clear cookies* next to that provider in the toolbar popup and
try again. This signs you out of that provider's login site only. The browser
asks for permission the first time you use it.

## Privacy and safety

- **Codes only go to Home Assistant.** A captured code is only ever sent to
  `my.home-assistant.io/redirect/oauth`, Home Assistant's official redirect
  service. This is built into the extension: no profile or setting can change
  it.
- **No access until you enable a provider.** The extension starts with no
  access to any website. Enabling a provider grants access to that
  provider's login site only.
- **Nothing is collected.** No analytics and no tracking. The extension
  doesn't contact the developer or anyone else, and stores only your
  enabled providers and the most recent captured code, on your device.
- **Narrow browser tweaks.** Some login sites reject desktop browsers. A
  profile can make the browser identify itself as a phone on that login site
  only. It can't touch cookies, passwords or any other site, and the options
  page lists the change before you enable the provider.

See the [privacy policy](PRIVACY.md) for details.

## For integration developers: provider profiles

A profile is a JSON file that says what the extension should watch for one
provider:

```json
{
  "schemaVersion": 1,
  "id": "acme-app",
  "name": "Acme App",
  "loginOrigins": ["https://login.acme-app.com/*"],
  "capture": [
    {
      "type": "redirect",
      "redirectPrefixes": ["com.acme.app://", "https://login.acme-app.com/ios/"]
    }
  ],
  "state": { "rule": "ha-jwt" }
}
```

- `id`: a stable identifier for the profile. Keep it the same across
  versions. Importing a file whose `id` is already installed replaces that
  profile. A changed `id` installs a second profile next to the old one.
- `loginOrigins`: https match patterns for the provider's login pages.
  Enabling the profile asks the user for access to these.
- `capture[].redirectPrefixes`: URL prefixes to intercept, such as the mobile
  app's custom scheme and/or an https callback prefix. `http://`, browser
  extension and local schemes (`file:`, `data:`, `javascript:`, …), and
  `my.home-assistant.io` itself are rejected.
- `state.rule`: `"ha-jwt"` (default) forwards only when the OAuth `state` is
  a Home Assistant flow token. `"none"` forwards whenever `code` and `state`
  are present.
- `capture` is a list so that more step types can be added later. Schema v1
  supports only `"redirect"`.
- `requestHeaders` (optional): header changes for requests to the
  `loginOrigins` hosts, for identity providers that reject desktop browsers:

  ```json
  "requestHeaders": [
    { "header": "User-Agent", "operation": "set",
      "value": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Mobile/15E148 Safari/604.1" },
    { "header": "Sec-CH-UA", "operation": "remove" },
    { "header": "Sec-CH-UA-Mobile", "operation": "remove" },
    { "header": "Sec-CH-UA-Platform", "operation": "remove" }
  ]
  ```

  Only `User-Agent` and `Sec-CH-UA` / `Sec-CH-UA-*` may be changed, with
  `set` or `remove`. Because the values live in the profile, a provider
  change needs only a profile update. This changes request headers only;
  page JavaScript still sees the real `navigator.userAgent`.

The full format is in the
[profile schema](extension/profiles/profile.schema.json). Publish your
profile alongside your integration and link it from your setup instructions.

## Verifying a store build

Store packages are built reproducibly from the tagged source. Each
[GitHub release](https://github.com/crash0verride11/ha-oauth-assist/releases)
lists the SHA-256 of its zips, and rebuilding the tag gives the same bytes.
See [CONTRIBUTING.md](CONTRIBUTING.md#packaging) for how.

## Contributing

Development setup, tests, packaging and releases are covered in
[CONTRIBUTING.md](CONTRIBUTING.md).

## License

See [LICENSE](LICENSE).
