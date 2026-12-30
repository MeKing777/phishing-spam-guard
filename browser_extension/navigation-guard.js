/* Track deliberate page gestures for the background cross-site redirect guard. */
(() => {
  if (window.__alerterNavigationGuardInstalled) return;
  window.__alerterNavigationGuardInstalled = true;

  function pressedLink(event) {
    const path = typeof event.composedPath === "function" ? event.composedPath() : [event.target];
    for (const node of path) {
      if (!(node instanceof Element)) continue;
      const link = node.closest("a[href], area[href]");
      if (link) return true;
    }
    return false;
  }

  function reportGesture(event) {
    if (!event.isTrusted) return;
    try {
      chrome.runtime.sendMessage({ type: "navigation-gesture", isLink: pressedLink(event) }).catch(() => {});
    } catch {}
  }

  function reportBlockedPopup(event) {
    let url = "";
    try {
      const raw = String(event.detail?.url || "");
      const parsed = raw ? new URL(raw, location.href) : null;
      if (parsed && /^https?:$/.test(parsed.protocol)) url = parsed.href;
    } catch {}
    try {
      chrome.runtime.sendMessage({ type: "record-blocked-popup", url }).catch(() => {});
    } catch {}
  }

  function reportBlockedAdPopup() {
    try {
      chrome.runtime.sendMessage({ type: "record-activity", kind: "ad_popups_blocked" }).catch(() => {});
    } catch {}
  }

  window.addEventListener("pointerdown", reportGesture, true);
  window.addEventListener("click", reportGesture, true);
  window.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") reportGesture(event);
  }, true);
  window.addEventListener("alerter:popup-blocked", reportBlockedPopup, true);
  window.addEventListener("alerter:ad-popup-blocked", reportBlockedAdPopup, true);
})();
