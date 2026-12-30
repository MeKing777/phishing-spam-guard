/* Background side of the optional click-redirect and script pop-up guard. */
const REDIRECT_WINDOW_MS = 1500;
const siteScope = self.AlerterSiteScope;
const ACTIVITY_KEY = "alerterActivitySummaryV1";
const ACTIVITY_RETENTION_DAYS = 90;
const ACTIVITY_TYPES = new Set([
  "emails_scanned", "phishing_emails_flagged", "spam_emails_flagged", "high_risk_emails",
  "urls_scanned", "risky_urls_flagged", "ad_slots_hidden", "ad_popups_blocked",
  "deceptive_popups_blocked", "redirects_reversed", "user_overrides",
  "site_visits", "risky_sites_flagged", "phishing_sites_flagged", "risky_links_found",
  "phishing_links_found", "overlays_hidden", "overlays_restored",
]);
const SITE_ACTIVITY_TYPES = new Set([
  "site_visits", "ad_slots_hidden", "ad_popups_blocked", "deceptive_popups_blocked",
  "redirects_reversed", "user_overrides", "risky_sites_flagged", "phishing_sites_flagged",
  "risky_links_found", "phishing_links_found", "overlays_hidden", "overlays_restored",
]);
const navigationMemory = new Map();
let navigationQueue = Promise.resolve();
let activityQueue = Promise.resolve();

function emptyActivitySummary() {
  return { version: 2, days: {}, lifetime: {}, sites: {}, updated_at: "" };
}

function activityDay(date) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
}

function activitySite(value) {
  try {
    const parsed = new URL(String(value || ""));
    if (!/^https?:$/.test(parsed.protocol)) return "";
    return siteScope.siteOf(parsed.hostname);
  } catch { return ""; }
}

function recordActivityBatch(counts = {}, siteValue = "") {
  const entries = Object.entries(counts)
    .filter(([kind]) => ACTIVITY_TYPES.has(kind))
    .map(([kind, count]) => [kind, Math.max(1, Math.min(10000, Math.floor(Number(count) || 1)))]);
  if (!entries.length) return Promise.resolve(false);
  const site = activitySite(siteValue);
  const run = activityQueue.then(async () => {
    const values = await chrome.storage.local.get({ [ACTIVITY_KEY]: emptyActivitySummary() });
    const summary = values[ACTIVITY_KEY] && typeof values[ACTIVITY_KEY] === "object"
      ? values[ACTIVITY_KEY]
      : emptyActivitySummary();
    const now = new Date();
    const today = activityDay(now);
    summary.version = 2;
    summary.days = summary.days && typeof summary.days === "object" ? summary.days : {};
    summary.lifetime = summary.lifetime && typeof summary.lifetime === "object" ? summary.lifetime : {};
    const daily = summary.days[today] && typeof summary.days[today] === "object" ? summary.days[today] : {};
    for (const [kind, amount] of entries) {
      daily[kind] = Math.min(1000000000, (Number(daily[kind]) || 0) + amount);
      summary.lifetime[kind] = Math.min(1000000000, (Number(summary.lifetime[kind]) || 0) + amount);
    }
    summary.days[today] = daily;
    const cutoffDate = new Date(now);
    cutoffDate.setDate(cutoffDate.getDate() - ACTIVITY_RETENTION_DAYS + 1);
    const cutoff = activityDay(cutoffDate);
    for (const day of Object.keys(summary.days)) if (day < cutoff) delete summary.days[day];
    summary.sites = summary.sites && typeof summary.sites === "object" ? summary.sites : {};
    if (site) {
      const siteSummary = summary.sites[site] && typeof summary.sites[site] === "object"
        ? summary.sites[site]
        : { last_seen: "", days: {} };
      siteSummary.days = siteSummary.days && typeof siteSummary.days === "object" ? siteSummary.days : {};
      const siteDaily = siteSummary.days[today] && typeof siteSummary.days[today] === "object"
        ? siteSummary.days[today]
        : {};
      for (const [kind, amount] of entries) {
        if (SITE_ACTIVITY_TYPES.has(kind)) siteDaily[kind] = Math.min(1000000000, (Number(siteDaily[kind]) || 0) + amount);
      }
      if (Object.keys(siteDaily).length) siteSummary.days[today] = siteDaily;
      siteSummary.last_seen = new Date().toISOString();
      for (const day of Object.keys(siteSummary.days)) if (day < cutoff) delete siteSummary.days[day];
      summary.sites[site] = siteSummary;
    }
    for (const [host, siteSummary] of Object.entries(summary.sites)) {
      siteSummary.days = siteSummary.days && typeof siteSummary.days === "object" ? siteSummary.days : {};
      for (const day of Object.keys(siteSummary.days)) if (day < cutoff) delete siteSummary.days[day];
      if (!Object.keys(siteSummary.days).length) delete summary.sites[host];
    }
    const siteHosts = Object.keys(summary.sites).sort((left, right) =>
      String(summary.sites[right]?.last_seen || "").localeCompare(String(summary.sites[left]?.last_seen || "")));
    for (const host of siteHosts.slice(300)) delete summary.sites[host];
    summary.updated_at = new Date().toISOString();
    await chrome.storage.local.set({ [ACTIVITY_KEY]: summary });
    try {
      if (typeof self.AlerterLocalActivitySink === "function") {
        Promise.resolve(self.AlerterLocalActivitySink(Object.fromEntries(entries), site)).catch(() => {});
      }
    } catch {}
    return true;
  });
  activityQueue = run.catch(() => {});
  return run;
}

function recordActivity(kind, count = 1, site = "") {
  return recordActivityBatch({ [kind]: count }, site);
}

function recordAnalysisActivity(type, result, pageUrl = "") {
  if (type === "analyze-email") {
    const counts = { emails_scanned: 1 };
    const category = String(result?.category || "").toLowerCase();
    if (category.includes("phishing")) counts.phishing_emails_flagged = 1;
    if (category.includes("spam")) counts.spam_emails_flagged = 1;
    if (result?.risk_level === "High") counts.high_risk_emails = 1;
    const links = Array.isArray(result?.urls) ? result.urls : [];
    if (links.length) counts.urls_scanned = links.length;
    const risky = links.filter((item) => item?.risk_level === "High" || item?.risk_level === "Review").length;
    if (risky) counts.risky_urls_flagged = risky;
    void recordActivityBatch(counts).catch(() => {});
    return;
  }
  const urls = Array.isArray(result) ? result : result ? [result] : [];
  if (type === "analyze-url" && urls.length) {
    const item = urls[0];
    const counts = { urls_scanned: 1 };
    const risky = item?.risk_level === "High" || item?.risk_level === "Review";
    const phishingListMatch = !!item?.threat_intel;
    if (risky) { counts.risky_urls_flagged = 1; counts.risky_sites_flagged = 1; }
    if (phishingListMatch) counts.phishing_sites_flagged = 1;
    void recordActivityBatch(counts, pageUrl || (item?.host ? `https://${item.host}` : "")).catch(() => {});
    return;
  }
  if (type === "analyze-links" && urls.length) {
    const risky = urls.filter((item) => item?.risk_level === "High" || item?.risk_level === "Review");
    const phishing = risky.filter((item) => !!item?.threat_intel || (Array.isArray(item?.signals) && item.signals.some((signal) => /phishing/i.test(String(signal)))));
    const counts = { urls_scanned: urls.length };
    if (risky.length) { counts.risky_urls_flagged = risky.length; counts.risky_links_found = risky.length; }
    if (phishing.length) counts.phishing_links_found = phishing.length;
    void recordActivityBatch(counts, pageUrl).catch(() => {});
  }
}

if (chrome.webNavigation?.onCommitted) {
  chrome.webNavigation.onCommitted.addListener((details) => {
    if (details.frameId !== 0) return;
    const site = activitySite(details.url);
    if (site) void recordActivity("site_visits", 1, details.url).catch(() => {});
  });
}

function siteOf(host) {
  return siteScope.siteOf(host);
}

function siteOfUrl(value) {
  try { return siteOf(new URL(value).hostname); } catch { return ""; }
}

function safeHttpUrl(value) {
  try {
    const candidate = String(value);
    if (candidate.length > 8192) return null;
    const url = new URL(candidate);
    return /^https?:$/.test(url.protocol) ? url.href : null;
  } catch { return null; }
}

function blankNavigationTab() {
  return { lastClickAt: 0, lastPage: "", allowOnce: "", allowOnceAt: 0, restoring: "", blocked: [], blockedPopups: [] };
}

function navigationStorage() {
  return chrome.storage.session || chrome.storage.local;
}

function withNavigationTabs(fn) {
  const run = navigationQueue.then(async () => {
    const storage = navigationStorage();
    const { navigationTabs = {} } = await storage.get({ navigationTabs: {} });
    const result = await fn(navigationTabs);
    await storage.set({ navigationTabs });
    return result;
  });
  navigationQueue = run.catch(() => {});
  return run;
}

async function getPopupProtection() {
  const settings = await chrome.storage.local.get({ popupProtection: true });
  return settings.popupProtection !== false;
}

function broadcastPopupProtection(enabled) {
  try {
    chrome.tabs.query({}, (tabs) => {
      if (chrome.runtime.lastError) return;
      for (const tab of tabs || []) {
        if (tab.id === undefined) continue;
        chrome.tabs.sendMessage(tab.id, { type: "popup-protection-state", enabled }, () => {
          void chrome.runtime.lastError;
        });
      }
    });
  } catch {}
}

async function handleMainNavigation(details) {
  if (details.frameId !== 0 || !safeHttpUrl(details.url)) return;
  const enabled = await getPopupProtection();
  const outcome = await withNavigationTabs((tabs) => {
    const key = String(details.tabId);
    const tab = tabs[key] || (tabs[key] = blankNavigationTab());
    const cached = navigationMemory.get(details.tabId);
    if (cached) Object.assign(tab, cached);
    const now = Date.now();

    if (tab.restoring && tab.restoring === details.url) {
      tab.restoring = "";
      tab.allowOnce = "";
      tab.allowOnceAt = 0;
      navigationMemory.set(details.tabId, { ...tab });
      return { keepBadge: true };
    }

    if (tab.allowOnce && tab.allowOnce === details.url && now - (tab.allowOnceAt || 0) <= 10000) {
      tab.allowOnce = "";
      tab.allowOnceAt = 0;
      tab.lastClickAt = 0;
      tab.lastPage = "";
      navigationMemory.set(details.tabId, { ...tab });
      return { keepBadge: true };
    }
    if (tab.allowOnce && now - (tab.allowOnceAt || 0) > 10000) {
      tab.allowOnce = "";
      tab.allowOnceAt = 0;
    }

    const clickedAway = enabled && !!tab.lastPage && tab.allowOnce !== details.url &&
      details.url !== tab.lastPage && now - tab.lastClickAt <= REDIRECT_WINDOW_MS &&
      siteOfUrl(details.url) !== siteOfUrl(tab.lastPage);
    if (clickedAway) {
      tab.blocked = [{ url: details.url, at: now, noticePending: true }, ...(tab.blocked || [])].slice(0, 10);
      tab.lastClickAt = 0;
      tab.restoring = tab.lastPage;
      navigationMemory.set(details.tabId, { ...tab });
      return { restore: tab.lastPage };
    }

    // Keep a recent non-link gesture through same-site hops so a redirect chain
    // cannot erase it before the chain reaches its external destination.
    if (!tab.lastPage || now - tab.lastClickAt > REDIRECT_WINDOW_MS ||
        siteOfUrl(details.url) !== siteOfUrl(tab.lastPage)) {
      tab.lastClickAt = 0;
      tab.lastPage = "";
    }
    navigationMemory.set(details.tabId, { ...tab });
    return {};
  });

  if (outcome.restore) {
    try {
      await chrome.tabs.update(details.tabId, { url: outcome.restore });
      void recordActivity("redirects_reversed", 1, outcome.restore).catch(() => {});
      await chrome.action.setBadgeBackgroundColor({ tabId: details.tabId, color: "#c62828" });
      await chrome.action.setBadgeText({ tabId: details.tabId, text: "!" });
    } catch {}
  } else if (!outcome.keepBadge) {
    chrome.action.setBadgeText({ tabId: details.tabId, text: "" }).catch(() => {});
  }
}

if (chrome.webNavigation?.onBeforeNavigate) {
  chrome.webNavigation.onBeforeNavigate.addListener((details) => {
    handleMainNavigation(details).catch(() => {});
  });
}

chrome.tabs.onRemoved.addListener((tabId) => {
  navigationMemory.delete(tabId);
  withNavigationTabs((tabs) => { delete tabs[String(tabId)]; }).catch(() => {});
});

if (!chrome.storage.session) {
  chrome.runtime.onStartup.addListener(() => chrome.storage.local.remove("navigationTabs"));
}

function handleNavigationGuardMessage(message, sender, sendResponse) {
  if (message?.type === "navigation-gesture") {
    if (!sender.tab || !Number.isInteger(sender.tab.id)) return false;
    const page = safeHttpUrl(sender.tab.url);
    if (!page) return false;
    const tabId = sender.tab.id;
    withNavigationTabs((tabs) => {
      const key = String(tabId);
      const state = {
        ...blankNavigationTab(),
        ...(tabs[key] || {}),
        ...(navigationMemory.get(tabId) || {}),
      };
      state.lastClickAt = message.isLink === true ? 0 : Date.now();
      state.lastPage = page;
      tabs[key] = state;
      navigationMemory.set(tabId, { ...state });
    }).catch(() => {});
    return false;
  }

  if (message?.type === "popup-protection-status") {
    getPopupProtection()
      .then((enabled) => sendResponse({ ok: true, enabled }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not read pop-up protection status." }));
    return true;
  }

  if (message?.type === "get-activity-summary") {
    activityQueue.then(() => chrome.storage.local.get({ [ACTIVITY_KEY]: emptyActivitySummary() }))
      .then((values) => sendResponse({ ok: true, summary: values[ACTIVITY_KEY] || emptyActivitySummary() }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not read activity totals." }));
    return true;
  }

  if (message?.type === "clear-activity-summary") {
    const run = activityQueue.then(() => chrome.storage.local.remove(ACTIVITY_KEY));
    activityQueue = run.catch(() => {});
    run
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not clear activity totals." }));
    return true;
  }

  if (message?.type === "record-activity") {
    const kind = String(message.kind || "");
    if (!ACTIVITY_TYPES.has(kind)) return false;
    recordActivity(kind, message.count, sender?.tab?.url || "")
      .then(() => sendResponse({ ok: true }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not record this activity." }));
    return true;
  }

  if (message?.type === "set-popup-protection") {
    const enabled = message.enabled === true;
    chrome.storage.local.set({ popupProtection: enabled })
      .then(() => withNavigationTabs((tabs) => {
        for (const key of Object.keys(tabs)) delete tabs[key];
      }))
      .then(() => {
        navigationMemory.clear();
        broadcastPopupProtection(enabled);
        sendResponse({ ok: true, enabled });
      })
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not update pop-up protection." }));
    return true;
  }

  if (message?.type === "redirect-guard-state") {
    Promise.all([
      getPopupProtection(),
      withNavigationTabs((tabs) => {
        const tabId = sender.tab?.id;
        if (!Number.isInteger(tabId)) return null;
        const key = String(tabId);
        const tab = tabs[key] || (tabs[key] = blankNavigationTab());
        const blocked = (tab.blocked || []).find((item) => item.noticePending && Date.now() - item.at < 60000);
        if (blocked) blocked.noticePending = false;
        navigationMemory.set(tabId, { ...tab });
        return blocked ? { url: blocked.url, at: blocked.at } : null;
      }),
    ])
      .then(([enabled, blocked]) => sendResponse({ ok: true, enabled, blocked }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not read redirect status." }));
    return true;
  }

  if (message?.type === "allow-blocked-navigation") {
    const url = safeHttpUrl(message.url);
    const tabId = sender.tab?.id;
    if (!url || !Number.isInteger(tabId)) return false;
    withNavigationTabs((tabs) => {
      const tab = tabs[String(tabId)];
      const recent = (tab?.blocked || []).some((item) => item.url === url && Date.now() - item.at < 60000);
      if (!recent) return false;
      tab.allowOnce = url;
      tab.allowOnceAt = Date.now();
      tab.restoring = "";
      navigationMemory.set(tabId, { ...tab });
      return true;
    })
      .then((allowed) => allowed
        ? chrome.tabs.update(tabId, { url }).then(() => {
          void recordActivity("user_overrides", 1, sender.tab?.url || "").catch(() => {});
          sendResponse({ ok: true });
        })
        : sendResponse({ ok: false, error: "That blocked destination is no longer available." }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not open that destination." }));
    return true;
  }

  if (message?.type === "open-blocked-popup") {
    const url = safeHttpUrl(message.url);
    const tabId = sender.tab?.id;
    if (!url || !Number.isInteger(tabId)) return false;
    getPopupProtection()
      .then((enabled) => enabled ? withNavigationTabs((tabs) => {
        const tab = tabs[String(tabId)];
        const now = Date.now();
        const index = (tab?.blockedPopups || []).findIndex((item) => item.url === url && now - item.at < 60000);
        if (index < 0) return false;
        tab.blockedPopups.splice(index, 1);
        navigationMemory.set(tabId, { ...tab });
        return true;
      }) : false)
      .then(async (allowed) => {
        if (!allowed) {
          sendResponse({ ok: false, error: "That blocked pop-up is no longer available." });
          return;
        }
        try {
          const tab = await chrome.tabs.create({ url, active: true });
          if (tab?.id) void recordActivity("user_overrides", 1, sender.tab?.url || "").catch(() => {});
          sendResponse({ ok: !!tab?.id });
        } catch (error) {
          sendResponse({ ok: false, error: error.message || "Could not open that destination." });
        }
      })
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not open that destination." }));
    return true;
  }

  if (message?.type === "popup-guard-state") {
    const tabId = sender.tab?.id;
    if (!Number.isInteger(tabId)) return false;
    Promise.all([
      getPopupProtection(),
      withNavigationTabs((tabs) => {
        const tab = tabs[String(tabId)];
        const now = Date.now();
        const blocked = (tab?.blockedPopups || []).filter((item) => item.noticePending && now - item.at < 60000);
        for (const item of blocked) item.noticePending = false;
        if (tab) navigationMemory.set(tabId, { ...tab });
        return blocked.map(({ url, at }) => ({ url, at }));
      }),
    ])
      .then(([enabled, blocked]) => sendResponse({ ok: true, enabled, blocked: enabled ? blocked : [] }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not read blocked pop-ups." }));
    return true;
  }

  if (message?.type === "record-blocked-popup") {
    const rawUrl = String(message.url || "");
    const url = rawUrl ? safeHttpUrl(rawUrl) : "";
    const tabId = sender.tab?.id;
    if ((rawUrl && !url) || !Number.isInteger(tabId)) return false;
    getPopupProtection()
      .then((enabled) => enabled ? withNavigationTabs((tabs) => {
        const tab = tabs[String(tabId)] || (tabs[String(tabId)] = blankNavigationTab());
        const now = Date.now();
        const duplicate = (tab.blockedPopups || []).some((item) => item.url === url && now - item.at < 300);
        tab.blockedPopups = [{ url, at: now, noticePending: true }, ...(tab.blockedPopups || []).filter((item) => item.url !== url && now - item.at < 60000)].slice(0, 10);
        navigationMemory.set(tabId, { ...tab });
        if (!duplicate) void recordActivity("deceptive_popups_blocked", 1, sender.tab?.url || "").catch(() => {});
        return true;
      }) : false)
      .then((recorded) => sendResponse({ ok: recorded === true }))
      .catch((error) => sendResponse({ ok: false, error: error.message || "Could not record the blocked pop-up." }));
    return true;
  }

  return undefined;
}
