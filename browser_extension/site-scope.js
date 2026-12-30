/* Shared same-site grouping for popup and redirect checks. Common hosted suffixes are listed locally. */
(() => {
  if (globalThis.AlerterSiteScope) return;

  const SECOND_LEVEL = new Set(["co", "com", "org", "net", "gov", "edu", "ac"]);
  const PRIVATE_SUFFIXES = new Set([
    "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "firebaseapp.com",
    "fly.dev", "github.io", "gitlab.io", "glitch.me", "herokuapp.com", "netlify.app",
    "onrender.com", "pages.dev", "replit.app", "replit.dev", "vercel.app", "web.app",
    "wixsite.com", "wordpress.com", "workers.dev",
  ]);

  function siteOf(host) {
    const normalized = String(host || "").toLowerCase().replace(/\.$/, "");
    const parts = normalized.split(".");
    if (normalized.startsWith("[") || /^\d+(?:\.\d+){3}$/.test(normalized) || parts.length < 2) return normalized;
    for (const suffix of PRIVATE_SUFFIXES) {
      if (normalized.endsWith(`.${suffix}`)) {
        const tenant = parts[parts.length - suffix.split(".").length - 1];
        return tenant ? `${tenant}.${suffix}` : suffix;
      }
    }
    if (parts.length >= 3 && SECOND_LEVEL.has(parts[parts.length - 2]) && parts[parts.length - 1].length === 2) {
      return parts.slice(-3).join(".");
    }
    return parts.slice(-2).join(".");
  }

  globalThis.AlerterSiteScope = Object.freeze({ siteOf });
})();
