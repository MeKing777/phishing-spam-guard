/* MAIN-world guard: stop known ad windows and deceptive script-opened pop-ups. */
(() => {
  if (window.__alerterPopupGuardInstalled) return;
  window.__alerterPopupGuardInstalled = true;

  const adHosts = new Set([
    "doubleclick.net", "googleadservices.com", "googlesyndication.com", "adnxs.com",
    "ag.lockywinder.com", "js.braxybanty.com", "tryembed.us.cc",
    "adsrvr.org", "taboola.com", "outbrain.com", "criteo.com", "adform.net",
    "adroll.com", "revcontent.com", "zedo.com", "popads.net", "popcash.net",
    "propellerads.com", "adcash.com", "trafficjunky.net", "exoclick.com",
    "hilltopads.net", "adsterra.com", "smartadserver.com", "advertising.com",
  ]);
  const siteScope = globalThis.AlerterSiteScope;
  let adProtectionEnabled = true;
  let popupProtectionEnabled = true;
  let lastPressTarget = null;
  let lastPressAt = 0;

  function reportBlockedPopup(url) {
    const detail = { url: String(url === undefined ? "" : url).slice(0, 2048) };
    window.dispatchEvent(new CustomEvent("alerter:popup-blocked", { detail }));
  }

  for (const type of ["pointerdown", "mousedown", "touchstart", "keydown"]) {
    window.addEventListener(type, (event) => {
      if (!event.isTrusted) return;
      lastPressTarget = event.target;
      lastPressAt = Date.now();
    }, true);
  }

  function siteOf(host) {
    return siteScope.siteOf(host);
  }

  function isOtherSite(value) {
    try {
      const target = new URL(String(value), location.href);
      if (!/^https?:$/.test(target.protocol)) return false;
      return siteOf(target.hostname.toLowerCase()) !== siteOf(location.hostname.toLowerCase());
    } catch { return false; }
  }

  function isNormalWebDestination(value) {
    if (value === undefined || value === null || !String(value).trim()) return false;
    try { return /^https?:$/.test(new URL(String(value), location.href).protocol); }
    catch { return false; }
  }

  function pressedLinkMatches(value) {
    if (!lastPressAt || Date.now() - lastPressAt > 1000) return false;
    const target = lastPressTarget;
    const link = target && target.closest && target.closest("a[href], area[href]");
    if (!link) return false;
    try {
      const linkUrl = new URL(link.href, location.href);
      const popupUrl = new URL(String(value), location.href);
      return /^https?:$/.test(linkUrl.protocol) && linkUrl.origin === popupUrl.origin;
    } catch { return false; }
  }

  window.addEventListener("alerter:set-ad-protection", (event) => {
    adProtectionEnabled = event.detail === true;
  });
  window.addEventListener("alerter:set-popup-protection", (event) => {
    popupProtectionEnabled = event.detail === true;
  });

  function isAdDestination(value) {
    if (typeof value !== "string" || !value.trim()) return false;
    try {
      const host = new URL(value, location.href).hostname.toLowerCase().replace(/\.$/, "");
      let candidate = host;
      while (candidate.includes(".")) {
        if (adHosts.has(candidate)) return true;
        candidate = candidate.slice(candidate.indexOf(".") + 1);
      }
    } catch {}
    return false;
  }

  const nativeOpen = window.open;
  window.open = function alerterGuardedOpen(url, target, features) {
    if (adProtectionEnabled && isAdDestination(url)) {
      try {
        const host = new URL(url, location.href).hostname.toLowerCase();
        window.dispatchEvent(new CustomEvent("alerter:ad-popup-blocked", { detail: { host } }));
      } catch {}
      return null;
    }
    const userAction = !!(navigator.userActivation && navigator.userActivation.isActive);
    if (popupProtectionEnabled && (!isNormalWebDestination(url) || !userAction || (isOtherSite(url) && !pressedLinkMatches(url)))) {
      try { reportBlockedPopup(url); } catch {}
      return null;
    }
    return Reflect.apply(nativeOpen, this, arguments);
  };
})();
