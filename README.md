# OAuth Assist for HA

A browser extension for Chrome, Edge and Firefox that finishes the sign-in for
Home Assistant integrations whose login was built for a phone app.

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
  app's custom scheme and/or an https callback prefix. `http://` prefixes and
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
