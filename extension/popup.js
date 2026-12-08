/**
 * OAuth Assist for HA - popup
 *
 * Shows which provider profiles are active, each with a button that clears
 * that provider's login cookies (useful to force a fresh login). The
 * "cookies" permission is optional and only requested when the user clicks
 * one of those buttons.
 */

// Note: no destructuring into top-level const here — shared.js's function
// declarations live in the same global scope as this classic script, so
// `const loadProfileStore = …` would be a duplicate-identifier SyntaxError.
const OA = globalThis.OAuthAssist;

const activeEl = document.getElementById("active");
const cookieHelpEl = document.getElementById("cookie-help");
const cbHelpEl = document.getElementById("cb-help");

// Safari only applies request-header rules with Content Blockers on for the
// site (WebKit bug 303800). Flag the providers that rely on them there.
const SAFARI = OA.isSafariExtension();
const WARNING_SIGN = String.fromCharCode(0x26a0);
const CB_LABEL = "Needs Safari Content Blockers turned on for this provider's login site";
const cookieStatusEl = document.getElementById("cookie-status");

async function activeProfiles() {
  const store = await OA.loadProfileStore();
  return Object.values(store).filter((e) => e.enabled);
}

async function render() {
  const enabled = await activeProfiles();
  activeEl.textContent = "";
  if (!enabled.length) {
    const none = document.createElement("span");
    none.className = "none";
    none.textContent = "No providers active yet — open “Manage providers” to enable one.";
    activeEl.append(none);
    cookieHelpEl.hidden = true;
    cbHelpEl.hidden = true;
    return;
  }
  const heading = document.createElement("div");
  heading.className = "heading";
  heading.textContent = `Active providers (${enabled.length})`;
  activeEl.append(heading);
  const ul = document.createElement("ul");
  let anyNeedsContentBlockers = false;
  for (const e of enabled) {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.className = "name";
    name.textContent = e.profile.name;
    name.title = e.profile.name;
    li.append(name);

    const actions = document.createElement("span");
    actions.className = "actions";
    // Safari installs header rules without client hints (it rejects them),
    // so judge with the same options.
    if (SAFARI && OA.profileUsesHeaderRules(e.profile, { clientHints: false })) {
      anyNeedsContentBlockers = true;
      const marker = document.createElement("span");
      marker.className = "cb-marker";
      marker.textContent = WARNING_SIGN;
      marker.title = CB_LABEL;
      marker.setAttribute("role", "img");
      marker.setAttribute("aria-label", CB_LABEL);
      actions.append(marker);
    }

    const domains = OA.profileCookieDomains(e.profile);
    if (domains.length) {
      const btn = document.createElement("button");
      btn.className = "clear";
      btn.textContent = "Clear cookies";
      btn.setAttribute("aria-label", `Clear login cookies for ${e.profile.name}`);
      btn.addEventListener("click", () => clearCookies(btn, e.profile.name, domains));
      actions.append(btn);
    }
    if (actions.childElementCount) li.append(actions);
    ul.append(li);
  }
  activeEl.append(ul);
  cbHelpEl.hidden = !anyNeedsContentBlockers;
  cookieHelpEl.hidden = false;
}

document.getElementById("open-options").addEventListener("click", () => {
  chrome.runtime.openOptionsPage();
});

/**
 * Clears cookies for one provider's login domains (and their subdomains).
 *
 * permissions.request() is the first call, before any await: Firefox only
 * honours it while the click's user gesture is still active.
 */
async function clearCookies(btn, providerName, domains) {
  const granted = await chrome.permissions.request({ permissions: ["cookies"] });
  if (!granted) {
    cookieStatusEl.textContent = "Cookie permission declined.";
    return;
  }

  btn.disabled = true;
  cookieStatusEl.textContent = `Clearing ${providerName}…`;
  try {
    const all = (
      await Promise.all(domains.map((domain) => chrome.cookies.getAll({ domain })))
    ).flat();

    if (!all.length) {
      cookieStatusEl.textContent = `No login cookies found for ${providerName}.`;
      return;
    }

    await Promise.all(
      all.map((cookie) =>
        chrome.cookies.remove({
          url:
            "http" +
            (cookie.secure ? "s" : "") +
            "://" +
            cookie.domain.replace(/^\./, "") +
            cookie.path,
          name: cookie.name,
          storeId: cookie.storeId,
        }),
      ),
    );
    cookieStatusEl.textContent =
      `Cleared ${all.length} cookie${all.length !== 1 ? "s" : ""} for ${providerName}. ` +
      "Ready for a fresh login.";
  } catch (err) {
    cookieStatusEl.textContent = `Couldn't clear cookies for ${providerName}: ${err.message}`;
  } finally {
    btn.disabled = false;
  }
}

render();
