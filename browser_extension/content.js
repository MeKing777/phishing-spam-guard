(() => {
  if (window.__alerterLoaded) return;
  window.__alerterLoaded = true;

  const ratings = new Map();
  const seen = new Set();
  let checking = false;
  let linkTimer;
  let pageScanTimer;
  let emailTimer;
  let checkedPageUrl = "";
  let lastEmailFingerprint = "";
  let notifiedHigh = false;
  let scanningInbox = false;
  let inboxRescanPending = false;
  let linkBadge;
  let emailBadge;
  const inboxFingerprints = new Map();
  const inboxResults = new Map();
  const inboxPreviewRows = new Map();
  const notifiedInboxEmails = new Set();
  let adProtectionEnabled = false;
  let popupProtectionEnabled = true;
  const hiddenAdSlots = new WeakSet();
  const adSlotSelector = `
    [data-ad-slot],[data-adunit],[data-ad-container],[data-advertisement],
    [data-google-query-id],ins.adsbygoogle,.adsbygoogle,.ad-slot,.ad-banner,
    .advertisement-banner,.sponsored-ad,[id^="google_ads_iframe"],
    [id^="div-gpt-ad"],[aria-label="Advertisement" i],[aria-label="Sponsored" i],
    [id*="ad-slot" i],[class*="ad-slot" i],[id*="ad-container" i],[class*="ad-container" i],
    [id*="advertisement" i],[class*="advertisement" i],[aria-label*="advertisement" i],
    iframe[src*="doubleclick.net" i],iframe[src*="googlesyndication.com" i],
    iframe[src*="adnxs.com" i],iframe[src*="taboola.com" i],
    iframe[src*="outbrain.com" i],iframe[src*="criteo.com" i]`;
  const adCosmeticStyleText = `${adSlotSelector}{
      display:none!important;visibility:hidden!important;pointer-events:none!important
    }`;

  function countRecognizedAdSlots(root = document, includeDescendants = true) {
    if (!adProtectionEnabled) return;
    const candidates = [];
    try {
      if (root instanceof Element && root.matches(adSlotSelector)) candidates.push(root);
      if (includeDescendants && root.querySelectorAll) candidates.push(...root.querySelectorAll(adSlotSelector));
    } catch { return; }
    let count = 0;
    for (const element of candidates) {
      if (hiddenAdSlots.has(element)) continue;
      let nested = false;
      for (let parent = element.parentElement; parent; parent = parent.parentElement) {
        if (parent.matches(adSlotSelector)) { nested = true; break; }
      }
      if (nested) continue;
      hiddenAdSlots.add(element);
      count += 1;
    }
    if (count) {
      chrome.runtime.sendMessage({ type: "record-activity", kind: "ad_slots_hidden", count }).catch(() => {});
    }
  }

  function setAdProtection(enabled) {
    adProtectionEnabled = enabled === true;
    const existing = document.getElementById("__alerterAdCosmetics");
    if (adProtectionEnabled && !existing) {
      const style = document.createElement("style");
      style.id = "__alerterAdCosmetics";
      style.textContent = adCosmeticStyleText;
      (document.head || document.documentElement)?.append(style);
    } else if (!adProtectionEnabled) {
      existing?.remove();
    }
    if (adProtectionEnabled) countRecognizedAdSlots();
    window.dispatchEvent(new CustomEvent("alerter:set-ad-protection", { detail: adProtectionEnabled }));
  }

  function loadAdProtectionState() {
    chrome.runtime.sendMessage({ type: "ad-blocker-status" })
      .then((response) => { if (response?.ok) setAdProtection(response.enabled); })
      .catch(() => setAdProtection(false));
  }

  function setPopupProtection(enabled) {
    popupProtectionEnabled = enabled === true;
    window.dispatchEvent(new CustomEvent("alerter:set-popup-protection", { detail: popupProtectionEnabled }));
  }

  function loadPopupProtectionState() {
    chrome.runtime.sendMessage({ type: "popup-protection-status" })
      .then((response) => { if (response?.ok) setPopupProtection(response.enabled); })
      .catch(() => {});
  }

  function loadRedirectGuardStatus() {
    if (window !== window.top) return;
    chrome.runtime.sendMessage({ type: "redirect-guard-state" })
      .then((response) => {
        const blocked = response?.blocked;
        if (!response?.ok || !response.enabled || !blocked?.url || window.__alerterRedirectNoticeAt === blocked.at) return;
        window.__alerterRedirectNoticeAt = blocked.at;
        let destination = "another website";
        try { destination = new URL(blocked.url).origin; } catch {}
        const card = showNotice(
          "link",
          "Stopped a click redirect",
          `A non-link click tried to send this page to ${destination}.`,
          ["The page was returned to its previous address."],
          [
            { label: "Stay here", run: () => removeBadge("link") },
            { label: "Open once", primary: true, run: async () => {
              const result = await chrome.runtime.sendMessage({ type: "allow-blocked-navigation", url: blocked.url });
              if (result?.ok) removeBadge("link");
              else showNotice("link", "Could not open that destination", result?.error || "Try again from the extension panel.");
            } },
          ],
          "high",
        );
        card.setAttribute("role", "alertdialog");
      })
      .catch(() => {});
  }

  function makeBadge(kind) {
    const host = document.createElement("div");
    host.style.cssText = kind === "email"
      ? "all:initial;position:fixed;z-index:2147483647;right:12px;bottom:12px"
      : "all:initial;position:fixed;z-index:2147483647;top:12px;right:12px";
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      *{box-sizing:border-box;font-family:system-ui,-apple-system,Segoe UI,sans-serif}
      .card{width:min(360px,calc(100vw - 24px));padding:13px 14px;border:1px solid #111;border-radius:13px;background:#fff;color:#111;box-shadow:0 10px 38px #15223830}
      .card.high{border-color:#c62828;background:#fff0f0;color:#111}
      .card.review{border-color:#d4a900;background:#fff4bd;color:#111}
      .card.safe{border-color:#27834a;background:#eff9f1;color:#111}
      .row{display:flex;align-items:flex-start;gap:10px}.copy{min-width:0;flex:1}.title{font-size:13px;font-weight:750;line-height:1.35}.detail{margin-top:4px;font-size:11px;line-height:1.5;overflow-wrap:anywhere}
      .actions{display:flex;gap:8px;margin-top:10px}.actions button{border:1px solid #111;border-radius:8px;padding:7px 10px;background:white;color:#111;font-size:11px;font-weight:700;cursor:pointer}.actions .primary{border-color:#111;background:#111;color:white}.dismiss{border:0;background:transparent;color:inherit;font-size:18px;line-height:1;cursor:pointer}
      ul{margin:7px 0 0;padding-left:17px;font-size:11px;line-height:1.45}
    `;
    const card = document.createElement("section");
    card.className = "card";
    card.setAttribute("role", "status");
    shadow.append(style, card);
    document.documentElement.append(host);
    if (kind === "email") emailBadge = { host, card };
    else linkBadge = { host, card };
    return { host, card };
  }

  function removeBadge(kind) {
    const badge = kind === "email" ? emailBadge : linkBadge;
    badge?.host.remove();
    if (kind === "email") emailBadge = null;
    else linkBadge = null;
  }

  function showNotice(kind, title, detail, signals = [], actions = [], tone = "") {
    const { card } = kind === "email" ? (emailBadge || makeBadge("email")) : (linkBadge || makeBadge("link"));
    card.className = `card ${tone || (kind === "email" ? "email" : "high")}`;
    card.replaceChildren();
    const row = document.createElement("div");
    row.className = "row";
    const copy = document.createElement("div");
    copy.className = "copy";
    const heading = document.createElement("div");
    heading.className = "title";
    heading.textContent = title;
    copy.append(heading);
    if (detail) {
      const body = document.createElement("div");
      body.className = "detail";
      body.textContent = detail;
      copy.append(body);
    }
    if (signals.length) {
      const list = document.createElement("ul");
      for (const signal of signals.slice(0, 4)) {
        const item = document.createElement("li");
        item.textContent = signal;
        list.append(item);
      }
      copy.append(list);
    }
    row.append(copy);
    const close = document.createElement("button");
    close.className = "dismiss";
    close.type = "button";
    close.setAttribute("aria-label", "Dismiss security notice");
    close.textContent = "×";
    close.addEventListener("click", () => removeBadge(kind));
    row.append(close);
    card.append(row);
    if (actions.length) {
      const bar = document.createElement("div");
      bar.className = "actions";
      for (const action of actions) {
        const button = document.createElement("button");
        button.type = "button";
        button.className = action.primary ? "primary" : "";
        button.textContent = action.label;
        button.addEventListener("click", action.run);
        bar.append(button);
      }
      card.append(bar);
    }
    return card;
  }

  function notifyThreat(title, message) {
    try {
      chrome.runtime.sendMessage({ type: "notify-threat", title, message }, () => {
        void chrome.runtime.lastError;
      });
    } catch {}
  }

  async function scanCurrentPage() {
    const url = location.href;
    if (!/^https?:$/.test(location.protocol) || checkedPageUrl === url) return;
    checkedPageUrl = url;
    try {
      const response = await chrome.runtime.sendMessage({ type: "analyze-url", url });
      if (!response?.ok) throw new Error(response?.error || "Alerter could not check this website.");
      if (location.href !== url) return;
      const result = response.result;
      if (!result || result.risk_level === "Low") return;
      const highRisk = result.risk_level === "High";
      showNotice(
        "link",
        result.threat_intel
          ? "This domain appears on an active phishing list"
          : highRisk ? "This website has high-risk warning signs" : "Review this website",
        `${result.host || location.hostname} · ${result.risk_score}/100`,
        result.signals || [],
        [],
        highRisk ? "high" : "review",
      );
      if (highRisk) notifyThreat("Alerter flagged this website", `The current page ${result.host || location.hostname} has high-risk warning signs.`);
    } catch (error) {
      console.warn("Alerter website scan skipped:", error.message);
    }
  }

  function schedulePageScan() {
    clearTimeout(pageScanTimer);
    pageScanTimer = setTimeout(() => void scanCurrentPage(), 500);
  }

  function queuePageLinks(root = document) {
    const anchors = [];
    if (root instanceof HTMLAnchorElement && root.hasAttribute("href")) anchors.push(root);
    if (root.querySelectorAll) anchors.push(...root.querySelectorAll("a[href]"));
    for (const anchor of anchors) {
      try {
        const href = new URL(anchor.href, location.href);
        if (!/^https?:$/.test(href.protocol) || seen.has(href.href)) continue;
        seen.add(href.href);
      } catch {}
    }
    clearTimeout(linkTimer);
    linkTimer = setTimeout(scanLinks, 350);
  }

  async function scanLinks() {
    if (checking) return;
    const links = [...document.querySelectorAll("a[href]")].filter((a) => {
      try { return seen.has(new URL(a.href, location.href).href) && !ratings.has(a.href); }
      catch { return false; }
    });
    const unique = [...new Set(links.map((a) => a.href))].filter((href) => !ratings.has(href));
    if (!unique.length) return;
    checking = true;
    try {
      for (let start = 0; start < unique.length; start += 80) {
        const response = await chrome.runtime.sendMessage({ type: "analyze-links", urls: unique.slice(start, start + 80) });
        if (!response?.ok) throw new Error(response?.error || "Alerter could not check these links.");
        for (const result of response.result || []) ratings.set(result.url, result);
      }
      for (const anchor of document.querySelectorAll("a[href]")) {
        if (anchor.dataset.guardUrl !== anchor.href) {
          delete anchor.dataset.guardRisk;
          if (/^(?:Alerter|Guard):/.test(anchor.title || "")) anchor.removeAttribute("title");
          anchor.dataset.guardUrl = anchor.href;
        }
        const result = ratings.get(anchor.href);
        if (!result) continue;
        if (result.risk_level === "High" || result.risk_level === "Review") {
          anchor.dataset.guardRisk = result.risk_level.toLowerCase();
          anchor.title = `Alerter: ${result.risk_level} risk (${result.risk_score}/100). ${(result.signals || []).slice(0, 2).join("; ")}`;
        }
      }
      const highResults = [...new Map(unique.map((url) => ratings.get(url)).filter((item) => item?.risk_level === "High").map((item) => [item.url, item])).values()];
      if (highResults.length && !notifiedHigh) {
        notifiedHigh = true;
        showNotice("link", "Suspicious link highlighted", `${highResults.length} high-risk link destination${highResults.length === 1 ? " was" : "s were"} found. Alerter will warn before opening them.`, highResults.slice(0, 3).map((item) => `${item.host} · ${item.risk_score}/100`));
        notifyThreat("Alerter found a risky link", `A high-risk link was found on ${location.hostname}. Review the warning before opening it.`);
      }
      if (!document.getElementById("__phishingSpamGuardStyles")) {
        const style = document.createElement("style");
        style.id = "__phishingSpamGuardStyles";
        style.textContent = 'a[data-guard-risk="high"]{outline:2px solid #c43b43!important;outline-offset:2px!important;background:#fff0f0!important;border-radius:3px!important}a[data-guard-risk="review"]{outline:2px solid #b76e00!important;outline-offset:2px!important;background:#fff7e7!important;border-radius:3px!important}';
        (document.head || document.documentElement).append(style);
      }
    } catch (error) {
      if (!window.__guardServiceNoticeShown) {
        window.__guardServiceNoticeShown = true;
        showNotice("link", "Alerter could not check this page", "Open the extension and try the scan again.");
      }
      console.warn("Alerter:", error.message);
    } finally { checking = false; }
  }

  function highRiskClick(event) {
    const anchor = event.composedPath().find((node) => node instanceof HTMLAnchorElement);
    if (!anchor) return;
    const rawHref = anchor.getAttribute("href") || "";
    const unsafeScheme = rawHref.match(/^\s*(javascript|data|vbscript):/i)?.[1]?.toLowerCase();
    if (unsafeScheme) {
      event.preventDefault();
      event.stopImmediatePropagation();
      showNotice(
        "link",
        "Blocked an unsafe embedded link",
        "This link does not lead to a normal website address.",
        [`The link uses the ${unsafeScheme}: scheme.`],
        [],
        "high",
      );
      return;
    }
    const result = ratings.get(anchor.href);
    if (!result || !["High", "Review"].includes(result.risk_level)) return;
    event.preventDefault();
    event.stopImmediatePropagation();
    const highRisk = result.risk_level === "High";
    const card = showNotice(
      "link",
      result.threat_intel ? "This domain appears on an active phishing list" : highRisk ? "This link has danger signs" : "Review this indirect or suspicious link",
      `${result.host} · ${result.risk_score}/100`,
      result.signals || [],
      [
      { label: "Stay here", run: () => removeBadge("link") },
      { label: "Open anyway", primary: true, run: () => { const href = anchor.href; const newTab = anchor.target === "_blank"; removeBadge("link"); if (newTab) window.open(href, "_blank", "noopener"); else location.assign(href); } },
      ],
      highRisk ? "high" : "review",
    );
    card.setAttribute("role", "alertdialog");
  }

  function extractOpenEmail() {
    const host = location.hostname.toLowerCase();
    const gmail = host === "mail.google.com";
    const outlook = ["outlook.live.com", "outlook.office.com", "outlook.office365.com"].includes(host);
    if (!gmail && !outlook) return { supported: false };
    const visible = (element) => {
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility !== "hidden";
    };
    const candidates = (gmail
      ? [...document.querySelectorAll(".a3s")]
      : [...document.querySelectorAll('[aria-label*="Message body"],[data-testid*="messageBody"],.ReadingPaneContents,[role="document"],article')])
      .filter(visible).filter((element) => { const text = (element.innerText || "").trim(); return text.length >= 20 && text.length <= 30000; });
    const node = candidates.at(-1);
    const selected = (window.getSelection?.().toString() || "").trim();
    const body = (selected || node?.innerText || "").trim().slice(0, 20000);
    if (!body) return { supported: true, found: false };
    const senderNodes = gmail ? [...document.querySelectorAll("span.gD[email]")] : [...document.querySelectorAll('[data-testid*="sender"]')];
    const senderNode = senderNodes.filter(visible).at(-1);
    const scope = node || document;
    const messageScope = node?.closest(gmail ? ".adn" : "article,[role='document'],[data-testid*='message']") || node?.parentElement || node;
    const attachmentNames = new Set();
    const attachmentPattern = /[^\s"'<>/\\]+\.(?:ade|adp|app|bat|cab|cmd|com|cpl|docm|dotm|exe|hta|htm|html|img|iso|jar|js|jse|lnk|msi|pptm|ps1|scr|vbe|vbs|wsf|wsh|xlam|xlsm|xltm)\b/ig;
    for (const element of messageScope?.querySelectorAll?.(".aV3,.aV2,[download],[data-testid*='attachment'],[aria-label*='attachment' i]") || []) {
      if (!visible(element)) continue;
      const label = [element.getAttribute("download"), element.getAttribute("aria-label"), element.getAttribute("title"), element.innerText]
        .filter(Boolean).join(" ").slice(0, 500);
      for (const match of label.matchAll(attachmentPattern)) attachmentNames.add(match[0]);
    }
    return {
      supported: true, found: true,
      subject: (document.querySelector("h2.hP")?.innerText || document.querySelector('[role="heading"][aria-level="2"]')?.innerText || "").trim().slice(0, 250),
      sender: senderNode?.getAttribute("email") || senderNode?.getAttribute("title") || "",
      sender_name: (senderNode?.innerText || "").trim().slice(0, 120),
      body,
      attachment_names: [...attachmentNames].slice(0, 20),
      link_pairs: [...(scope.querySelectorAll?.("a[href]") || [])].slice(0, 60).map((a) => ({ href: a.href, text: (a.innerText || a.getAttribute("aria-label") || "").trim().slice(0, 160) })),
    };
  }

  function extractVisibleGmailPreviews() {
    if (location.hostname.toLowerCase() !== "mail.google.com") return [];
    const isVisible = (element) => {
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility !== "hidden";
    };
    return [...document.querySelectorAll("tr.zA")]
      .filter((row) => {
        if (!isVisible(row)) return false;
        const rect = row.getBoundingClientRect();
        return rect.bottom > 0 && rect.top < window.innerHeight;
      })
      .map((row, index) => {
        const senderNode = row.querySelector("[email]");
        const subjectNode = row.querySelector(".bog") || row.querySelector(".y6 span");
        const snippetNode = row.querySelector(".y2");
        const sender = (senderNode?.getAttribute("email") || "").trim().slice(0, 320);
        const senderName = (row.querySelector(".yW")?.innerText || senderNode?.innerText || "").trim().slice(0, 120);
        const subject = (subjectNode?.innerText || "").trim().slice(0, 250);
        const body = (snippetNode?.innerText || "").trim().slice(0, 700);
        if (!sender && !subject && !body) return null;
        const previewId = row.getAttribute("data-legacy-thread-id") || row.querySelector('a[href*="#"]')?.getAttribute("href") || `visible-${index}`;
        row.dataset.alerterPreviewId = previewId;
        inboxPreviewRows.set(previewId, row);
        return {
          subject,
          sender,
          sender_name: senderName,
          body,
          link_pairs: [],
          preview_only: true,
          preview_id: previewId,
        };
      })
      .filter(Boolean);
  }

  function extractVisibleOutlookPreviews() {
    if (!["outlook.live.com", "outlook.office.com", "outlook.office365.com"].includes(location.hostname.toLowerCase())) return [];
    const isVisible = (element) => {
      const rect = element.getBoundingClientRect();
      const style = getComputedStyle(element);
      return rect.width > 0 && rect.height > 0 && style.display !== "none" && style.visibility !== "hidden"
        && rect.bottom > 0 && rect.top < window.innerHeight;
    };
    const options = [...document.querySelectorAll('[role="option"]')].filter(isVisible);
    const rows = options.length
      ? options
      : [...document.querySelectorAll('[role="listitem"],[role="row"]')].filter(isVisible);
    return rows.map((row, index) => {
      const text = (row.innerText || "").trim();
      if (text.length < 20 || text.length > 2500) return null;
      const senderNode = row.querySelector("[email]") || row.querySelector('[data-testid*="sender"]') || row.querySelector('[title*="@"]');
      const subjectNode = row.querySelector('[data-testid*="subject"]') || row.querySelector('[role="heading"]');
      const sender = (senderNode?.getAttribute("email") || senderNode?.getAttribute("title") || senderNode?.innerText || "").trim().slice(0, 320);
      const subject = (subjectNode?.innerText || text.split("\n").find((line) => line.trim()) || "").trim().slice(0, 250);
      const previewId = row.getAttribute("data-convid") || row.getAttribute("data-itemid")
        || row.id || row.querySelector("a[href]")?.getAttribute("href") || `visible-${index}`;
      row.dataset.alerterPreviewId = previewId;
      inboxPreviewRows.set(previewId, row);
      return {
        subject,
        sender,
        sender_name: senderNode?.innerText?.trim().slice(0, 120) || "",
        body: text.slice(0, 700),
        link_pairs: [],
        preview_only: true,
        preview_id: previewId,
      };
    }).filter(Boolean);
  }

  function highlightInboxPreview(email, result) {
    const row = inboxPreviewRows.get(email.preview_id)
      || [...document.querySelectorAll("tr.zA")].find((item) => item.dataset.alerterPreviewId === email.preview_id);
    if (!row) return;
    const level = String(result.risk_level || "").toLowerCase();
    const verdict = level === "high" ? "danger" : level === "review" ? "review" : "clear";
    row.dataset.alerterRisk = verdict;
    row.title = `Alerter: ${level === "high" ? "Danger" : level === "review" ? "Review" : "No obvious issue"} (${result.risk_score}/100). ${(result.signals || []).slice(0, 2).join("; ")}`;
    let badge = row.querySelector(".alerter-email-verdict");
    if (!badge) {
      badge = document.createElement("span");
      badge.className = "alerter-email-verdict";
      badge.setAttribute("aria-label", "Alerter email scan result");
      const subject = row.querySelector(".bog") || row.querySelector(".y6 span") || row.querySelector(".y6") || row.firstElementChild;
      subject?.insertBefore(badge, subject.firstChild);
    }
    badge.textContent = verdict === "danger" ? "DANGER" : verdict === "review" ? "REVIEW" : "NO OBVIOUS ISSUE";
    badge.dataset.verdict = verdict;
    if (!document.getElementById("__alerterInboxStyles")) {
      const style = document.createElement("style");
      style.id = "__alerterInboxStyles";
      style.textContent = '[data-alerter-risk="danger"]{box-shadow:inset 4px 0 #c62828!important;background:#fff2f2!important}[data-alerter-risk="review"]{box-shadow:inset 4px 0 #d4a900!important;background:#fff9d9!important}[data-alerter-risk="clear"]{box-shadow:inset 4px 0 #27834a!important;background:#f1faf3!important}.alerter-email-verdict{display:inline-block;margin:0 7px 2px 0;padding:2px 6px;border:1px solid #111;border-radius:999px;background:#fff;color:#111;font:700 9px/1.35 system-ui,sans-serif;vertical-align:middle}.alerter-email-verdict[data-verdict="danger"]{border-color:#c62828;background:#c62828;color:#fff}.alerter-email-verdict[data-verdict="review"]{border-color:#d4a900;background:#ffe66d;color:#111}.alerter-email-verdict[data-verdict="clear"]{border-color:#27834a;background:#27834a;color:#fff}';
      (document.head || document.documentElement).append(style);
    }
  }

  function summarizeVisibleEmailPreviews(previews) {
    const checked = previews.map((email) => inboxResults.get(email.preview_id)).filter(Boolean);
    if (!checked.length) return;
    const danger = checked.filter((result) => result.risk_level === "High").length;
    const review = checked.filter((result) => result.risk_level === "Review").length;
    const clear = checked.length - danger - review;
    const tone = danger ? "high" : review ? "review" : "safe";
    const subject = danger ? "Dangerous-looking email preview found" : review ? "Some email previews need review" : "No obvious issues in visible email previews";
    const detail = `${checked.length} visible email${checked.length === 1 ? "" : "s"} checked · ${clear} green · ${review} yellow · ${danger} red. Only visible previews are checked; open a message for its full scan.`;
    showNotice("email", subject, detail, [], [], tone);
  }

  function extractVisibleMailPreviews() {
    return location.hostname.toLowerCase() === "mail.google.com"
      ? extractVisibleGmailPreviews()
      : extractVisibleOutlookPreviews();
  }

  async function scanVisibleMailPreviews(showSummary = true) {
    if (scanningInbox) {
      inboxRescanPending = true;
      return;
    }
    const previews = extractVisibleMailPreviews();
    if (!previews.length) return;
    for (const email of previews) {
      const previousResult = inboxResults.get(email.preview_id);
      if (previousResult) highlightInboxPreview(email, previousResult);
    }
    const pending = previews.filter((email) => {
      const fingerprint = `${email.subject}|${email.sender}|${email.body}`;
      return inboxFingerprints.get(email.preview_id) !== fingerprint;
    });
    if (!pending.length) {
      if (showSummary) summarizeVisibleEmailPreviews(previews);
      return;
    }
    scanningInbox = true;
    try {
      const newHighRisk = [];
      for (let start = 0; start < pending.length; start += 8) {
        const checked = await Promise.all(pending.slice(start, start + 8).map(async (email) => {
          const response = await chrome.runtime.sendMessage({ type: "analyze-email", email });
          if (!response?.ok) throw new Error(response?.error || "Alerter could not check this message.");
          const fingerprint = `${email.subject}|${email.sender}|${email.body}`;
          inboxFingerprints.set(email.preview_id, fingerprint);
          inboxResults.set(email.preview_id, response.result);
          highlightInboxPreview(email, response.result);
          return { email, result: response.result };
        }));
        newHighRisk.push(...checked.filter(({ email, result }) =>
          result.risk_level === "High" && !notifiedInboxEmails.has(email.preview_id)));
      }
      for (const { email } of newHighRisk) notifiedInboxEmails.add(email.preview_id);
      if (newHighRisk.length) {
        notifyThreat("Alerter flagged an email preview", "A visible email preview shows phishing or spam warning signs. Open the message and scan it for a full report.");
      }
      if (showSummary) summarizeVisibleEmailPreviews(previews);
    } catch (error) {
      console.warn("Alerter email preview scan skipped:", error.message);
      showNotice("email", "Alerter could not scan these emails", "Check that Alerter is enabled, then reload your mail page. Messages without a result are not marked as safe.", [], [], "review");
    } finally {
      scanningInbox = false;
      if (inboxRescanPending) {
        inboxRescanPending = false;
        setTimeout(() => void scanVisibleMailPreviews(), 250);
      }
    }
  }

  async function scanOpenEmail(showFailure = false) {
    const email = extractOpenEmail();
    if (!email.supported || !email.found) {
      if (showFailure) showNotice("email", "Open a message first", "Open one email in Gmail or Outlook, then scan it again.");
      return { ok: false, error: "Open a message in Gmail or Outlook first." };
    }
    const fingerprint = `${location.pathname}|${email.subject}|${email.sender}|${email.body}`;
    if (!showFailure && fingerprint === lastEmailFingerprint) return { ok: true, skipped: true };
    const response = await chrome.runtime.sendMessage({ type: "analyze-email", email });
    if (!response?.ok) {
      if (showFailure) showNotice("email", "Alerter could not check this message", response?.error || "Try the scan again.");
      return { ok: false, error: response?.error || "Email check failed" };
    }
    lastEmailFingerprint = fingerprint;
    const result = response.result;
    const summary = `${result.risk_level} risk · ${result.risk_score}/100 · ${result.category}`;
    const tone = result.risk_level === "High" ? "high" : result.risk_level === "Low" ? "safe" : "review";
    showNotice("email", "Email scan complete", summary, result.signals || [], [], tone);
    if (result.risk_level === "High") {
      notifyThreat("Alerter flagged an email", "The open message shows phishing or spam warning signs. Open Alerter to review the reasons.");
    }
    return { ok: true, result };
  }

  function scheduleEmailScan(delay = 1300) {
    const host = location.hostname.toLowerCase();
    if (!["mail.google.com", "outlook.live.com", "outlook.office.com", "outlook.office365.com"].includes(host)) return;
    clearTimeout(emailTimer);
    emailTimer = setTimeout(() => {
      const openMessage = extractOpenEmail().found;
      void scanVisibleMailPreviews(!openMessage);
      if (openMessage) {
        void scanOpenEmail(false).catch((error) => console.warn("Email scan skipped:", error.message));
      }
    }, delay);
  }

  function installMailScanStatus() {
    if (!["mail.google.com", "outlook.live.com", "outlook.office.com", "outlook.office365.com"].includes(location.hostname.toLowerCase())) return;
    const bannerId = "__alerter-auto-scan-status";
    if (document.getElementById(bannerId)) return;
    const banner = document.createElement("div");
    banner.id = bannerId;
    banner.setAttribute("role", "status");
    banner.textContent = "Alerter is automatically checking visible mail…";
    banner.style.cssText = "position:fixed;z-index:2147483646;top:8px;left:50%;transform:translateX(-50%);padding:7px 12px;border:1px solid #111;border-radius:8px;background:#fff;color:#111;font:600 12px system-ui,sans-serif;box-shadow:0 2px 12px #0003;pointer-events:none";
    (document.body || document.documentElement).append(banner);
    setTimeout(() => banner.remove(), 5000);
  }

  const siteOverlayRulesKey = "alerterSiteOverlayRules";
  let activeSiteOverlaySelectors = [];

  function looksLikeSecurityChallenge(element) {
    const text = String(element?.innerText || element?.textContent || "").slice(0, 8000).toLowerCase();
    if (/captcha|recaptcha|hcaptcha|turnstile|i['’]?m not a robot|verify (?:that )?you are human|checking the security of (?:your )?connection|security check|human verification|verify you are not a bot/.test(text)) return true;
    const frames = [];
    if (element instanceof HTMLIFrameElement) frames.push(element);
    if (element?.querySelectorAll) frames.push(...element.querySelectorAll("iframe[src]"));
    return frames.some((frame) => /recaptcha|hcaptcha|challenges\.cloudflare\.com|turnstile/i.test(frame.src || ""));
  }

  function uniqueSelectorFor(element) {
    if (!(element instanceof Element)) return null;
    const segments = [];
    for (let node = element, depth = 0; node && node !== document.documentElement && depth < 7; node = node.parentElement, depth += 1) {
      let segment = node.localName;
      if (node.id) {
        segment += `#${CSS.escape(node.id)}`;
      } else {
        const classes = [...node.classList].filter(Boolean).slice(0, 3);
        if (classes.length) segment += classes.map((name) => `.${CSS.escape(name)}`).join("");
        const siblings = node.parentElement
          ? [...node.parentElement.children].filter((sibling) => sibling.localName === node.localName)
          : [];
        if (siblings.length > 1) segment += `:nth-of-type(${siblings.indexOf(node) + 1})`;
      }
      segments.unshift(segment);
      const selector = segments.join(" > ");
      try {
        const matches = document.querySelectorAll(selector);
        if (matches.length === 1 && matches[0] === element) return selector;
      } catch {}
      if (node.id) break;
    }
    return null;
  }

  async function saveSiteOverlayRule(selector) {
    const host = location.hostname.toLowerCase();
    const saved = await chrome.storage.local.get(siteOverlayRulesKey);
    const rules = { ...(saved?.[siteOverlayRulesKey] || {}) };
    const current = Array.isArray(rules[host]) ? rules[host] : [];
    if (current.includes(selector)) return false;
    if (current.length >= 20) throw new Error("This site already has 20 saved overlay rules. Clear some from the Alerter popup first.");
    rules[host] = [...current, selector];
    await chrome.storage.local.set({ [siteOverlayRulesKey]: rules });
    return true;
  }

  async function removeSiteOverlayRule(selector) {
    const host = location.hostname.toLowerCase();
    const saved = await chrome.storage.local.get(siteOverlayRulesKey);
    const rules = { ...(saved?.[siteOverlayRulesKey] || {}) };
    const current = Array.isArray(rules[host]) ? rules[host] : [];
    rules[host] = current.filter((item) => item !== selector);
    if (!rules[host].length) delete rules[host];
    await chrome.storage.local.set({ [siteOverlayRulesKey]: rules });
  }

  function setSiteOverlayRuleStyle(selectors) {
    activeSiteOverlaySelectors = [...new Set(selectors.filter((selector) => typeof selector === "string" && selector.length <= 1000))];
    let style = document.getElementById("__alerterSiteOverlayRules");
    if (!activeSiteOverlaySelectors.length) {
      style?.remove();
      return;
    }
    if (!style) {
      style = document.createElement("style");
      style.id = "__alerterSiteOverlayRules";
      (document.head || document.documentElement)?.append(style);
    }
    style.textContent = activeSiteOverlaySelectors.map((selector) => `${selector}{display:none!important;visibility:hidden!important;pointer-events:none!important}`).join("\n");
  }

  async function loadSiteOverlayRules() {
    if (window !== window.top) return;
    try {
      const saved = await chrome.storage.local.get(siteOverlayRulesKey);
      const rules = saved?.[siteOverlayRulesKey]?.[location.hostname.toLowerCase()];
      if (!Array.isArray(rules) || !rules.length) {
        setSiteOverlayRuleStyle([]);
        return;
      }
      const safeSelectors = [];
      let hiddenCount = 0;
      let skippedChallenges = 0;
      for (const selector of rules) {
        if (typeof selector !== "string" || selector.length > 1000) continue;
        try {
          const matches = [...document.querySelectorAll(selector)];
          if (matches.some(looksLikeSecurityChallenge)) {
            skippedChallenges += 1;
            continue;
          }
          safeSelectors.push(selector);
          hiddenCount += matches.length;
        } catch {}
      }
      setSiteOverlayRuleStyle(safeSelectors);
      if (hiddenCount) chrome.runtime.sendMessage({ type: "record-activity", kind: "overlays_hidden", count: hiddenCount }).catch(() => {});
      if (skippedChallenges && !window.__alerterSkippedChallengeRuleNotice) {
        window.__alerterSkippedChallengeRuleNotice = true;
        showNotice("link", "Saved block paused for a security check", "A saved site rule matched a CAPTCHA or verification panel, so Alerter left it visible.", [], [], "review");
      }
    } catch {}
  }

  function overlayCandidateFrom(target) {
    let node = target instanceof Element ? target : null;
    const viewportArea = Math.max(1, window.innerWidth * window.innerHeight);
    for (let depth = 0; node && depth < 12 && node !== document.body && node !== document.documentElement; depth += 1, node = node.parentElement) {
      if (node.id?.startsWith("__alerter")) return null;
      const isDialog = node.getAttribute("role") === "dialog" || node.getAttribute("aria-modal") === "true";
      const rect = node.getBoundingClientRect();
      const area = Math.max(0, rect.width) * Math.max(0, rect.height);
      if (!isDialog && area < viewportArea * 0.08) continue;
      const style = getComputedStyle(node);
      if (isDialog
        || style.position === "fixed" || ((style.position === "absolute" || style.position === "sticky") && Number(style.zIndex) > 5)) {
        return node;
      }
    }
    return null;
  }

  function startOverlayPicker() {
    if (window !== window.top) return false;
    if (document.getElementById("__alerter-overlay-picker")) return true;
    const banner = document.createElement("div");
    banner.id = "__alerter-overlay-picker";
    banner.setAttribute("role", "dialog");
    banner.setAttribute("aria-label", "Choose an overlay to hide");
    banner.style.cssText = "position:fixed;z-index:2147483647;top:12px;left:50%;transform:translateX(-50%);display:flex;align-items:center;gap:8px;max-width:calc(100vw - 24px);padding:10px 12px;border:2px solid #111;border-radius:10px;background:#fff4bd;color:#111;font:700 12px/1.35 system-ui,sans-serif;box-shadow:0 4px 18px #0005";
    const label = document.createElement("span");
    label.textContent = "Click an overlay to select it · Esc to cancel";
    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.textContent = "Cancel";
    cancel.style.cssText = "padding:5px 9px;border:1px solid #111;border-radius:7px;background:#fff;color:#111;font:700 11px system-ui,sans-serif;cursor:pointer";
    const hideOnce = document.createElement("button");
    hideOnce.type = "button";
    hideOnce.textContent = "Hide once";
    hideOnce.hidden = true;
    hideOnce.style.cssText = "padding:5px 9px;border:1px solid #111;border-radius:7px;background:#fff;color:#111;font:700 11px system-ui,sans-serif;cursor:pointer";
    const saveRule = document.createElement("button");
    saveRule.type = "button";
    saveRule.textContent = "Save for this site";
    saveRule.hidden = true;
    saveRule.style.cssText = "padding:5px 9px;border:1px solid #111;border-radius:7px;background:#27834a;color:#fff;font:700 11px system-ui,sans-serif;cursor:pointer";
    banner.append(label, hideOnce, saveRule, cancel);
    (document.body || document.documentElement).append(banner);

    let highlighted = null;
    let previousOutline = "";
    let chosen = null;
    let originalStyle = null;
    let chosenIsChallenge = false;
    let chosenSelector = null;
    const clearHighlight = () => {
      if (highlighted) highlighted.style.outline = previousOutline;
      highlighted = null;
    };
    const stop = () => {
      clearHighlight();
      banner.remove();
      document.removeEventListener("mousemove", onMove, true);
      document.removeEventListener("click", onClick, true);
      document.removeEventListener("keydown", onKey, true);
    };
    const onMove = (event) => {
      if (chosen) return;
      if (banner.contains(event.target)) return;
      const next = overlayCandidateFrom(event.target);
      if (next === highlighted) return;
      clearHighlight();
      if (!next) return;
      highlighted = next;
      previousOutline = next.style.outline;
      next.style.outline = "3px solid #e43f4f";
    };
    const onClick = (event) => {
      if (banner.contains(event.target)) return;
      if (chosen) return;
      const target = overlayCandidateFrom(event.target);
      if (!target) {
        label.textContent = "Couldn’t identify an overlay there; try its outer panel or press Esc";
        return;
      }
      event.preventDefault();
      event.stopImmediatePropagation();
      clearHighlight();
      chosen = target;
      originalStyle = target.getAttribute("style");
      chosenIsChallenge = looksLikeSecurityChallenge(target);
      chosenSelector = uniqueSelectorFor(target);
      hideOnce.hidden = false;
      saveRule.hidden = false;
      saveRule.disabled = chosenIsChallenge || !chosenSelector;
      label.textContent = chosenIsChallenge
        ? "Security verification detected. Hide once only; saving an ad rule is disabled."
        : !chosenSelector
          ? "Can hide once, but this element has no stable unique selector to save."
          : "Selected. Hide once or save this exact element for this host.";
    };
    const onKey = (event) => { if (event.key === "Escape") stop(); };
    const finishHide = (savedForSite) => {
      if (!chosen) return;
      const target = chosen;
      const styleBefore = originalStyle;
      const selector = chosenSelector;
      stop();
      if (savedForSite && selector) {
        setSiteOverlayRuleStyle([...activeSiteOverlaySelectors, selector]);
      } else {
        target.style.setProperty("display", "none", "important");
      }
      chrome.runtime.sendMessage({ type: "record-activity", kind: "overlays_hidden" }).catch(() => {});
      const explanation = chosenIsChallenge
        ? "This looks like a site verification panel. Hiding it only covers the panel; it does not complete the check."
        : savedForSite
          ? `Alerter will hide this matching element on future visits to ${location.hostname}. Clear saved site rules from the extension popup. If the site changes, review the rule.`
          : "This hide lasts until the page reloads.";
      const noticeCard = showNotice(
        "link",
        savedForSite ? "Site-specific block saved" : "Overlay hidden on this page",
        explanation,
        [],
        [{ label: "Undo", primary: true, run: () => {
          if (savedForSite && selector) {
            void removeSiteOverlayRule(selector).then(() => loadSiteOverlayRules()).catch(() => {});
          } else if (styleBefore === null) target.removeAttribute("style");
          else target.setAttribute("style", styleBefore);
          chrome.runtime.sendMessage({ type: "record-activity", kind: "overlays_restored" }).catch(() => {});
          removeBadge("link");
        } }],
        "review",
      );
      noticeCard.setAttribute("role", "status");
    };
    hideOnce.addEventListener("click", () => finishHide(false));
    saveRule.addEventListener("click", async () => {
      if (!chosenSelector || chosenIsChallenge) return;
      saveRule.disabled = true;
      try {
        await saveSiteOverlayRule(chosenSelector);
        finishHide(true);
      } catch (error) {
        saveRule.disabled = false;
        label.textContent = error.message || "Could not save a rule for this site.";
      }
    });
    cancel.addEventListener("click", stop);
    document.addEventListener("mousemove", onMove, true);
    document.addEventListener("click", onClick, true);
    document.addEventListener("keydown", onKey, true);
    return true;
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message?.type === "clear-site-overlay-rules") {
      setSiteOverlayRuleStyle([]);
      sendResponse({ ok: true });
      return false;
    }
    if (message?.type === "ad-protection-state") {
      setAdProtection(message.enabled === true);
      sendResponse({ ok: true });
      return false;
    }
    if (message?.type === "popup-protection-state") {
      setPopupProtection(message.enabled === true);
      sendResponse({ ok: true });
      return false;
    }
    if (message?.type === "pick-page-overlay") {
      sendResponse({ ok: startOverlayPicker() });
      return false;
    }
    if (message?.type !== "scan-email-now") return false;
    const email = extractOpenEmail();
    if (email.found) {
      sendResponse({ ...email, inbox_emails: [] });
      return false;
    }
    sendResponse({ ...email, inbox_emails: extractVisibleMailPreviews() });
    return false;
  });

  document.addEventListener("click", highRiskClick, true);
  window.addEventListener("alerter:ad-popup-blocked", (event) => {
    if (!adProtectionEnabled || window.__alerterAdPopupNoticeAt > Date.now() - 3000) return;
    window.__alerterAdPopupNoticeAt = Date.now();
    const host = String(event.detail?.host || "an ad network").slice(0, 120);
    showNotice("link", "Blocked a known ad pop-up", `Alerter stopped a new window aimed at ${host}.`, [], [], "review");
  });
  async function showBlockedPopupNotice(rawUrl, alreadyRecorded = false) {
    if (!popupProtectionEnabled || window.__alerterPopupNoticeAt > Date.now() - 3000) return;
    window.__alerterPopupNoticeAt = Date.now();
    rawUrl = String(rawUrl || "").slice(0, 2048);
    let url = "";
    let destination = "a new window";
    try {
      if (rawUrl) {
        const parsed = new URL(rawUrl, location.href);
        if (/^https?:$/.test(parsed.protocol)) {
          url = parsed.href;
          destination = parsed.origin || destination;
        }
      }
    } catch {}
    let recorded = alreadyRecorded;
    if (!recorded) {
      try {
        const response = await chrome.runtime.sendMessage({ type: "record-blocked-popup", url });
        recorded = response?.ok === true;
      } catch {}
    }
    const actions = [{ label: "Dismiss", run: () => removeBadge("link") }];
    if (url && recorded) {
      actions.push({ label: "Open once", primary: true, run: async () => {
        const result = await chrome.runtime.sendMessage({ type: "open-blocked-popup", url });
        if (result?.ok) removeBadge("link");
        else showNotice("link", "Could not open that destination", result?.error || "Try again from the extension panel.");
      } });
    }
    const card = showNotice("link", "Blocked a script pop-up", `A page tried to open ${destination} without a clear link click.`, [], actions, "review");
    card.setAttribute("role", "alertdialog");
  }
  function loadPopupGuardStatus() {
    if (window !== window.top) return;
    chrome.runtime.sendMessage({ type: "popup-guard-state" })
      .then((response) => {
        if (!response?.ok) return;
        setPopupProtection(response.enabled);
        const blocked = (response.blocked || [])[0];
        if (response.enabled && blocked) void showBlockedPopupNotice(blocked.url, true);
      })
      .catch(() => {});
  }
  window.addEventListener("alerter:popup-blocked", (event) => {
    void showBlockedPopupNotice(event.detail?.url);
  });
  loadAdProtectionState();
  void loadSiteOverlayRules();
  loadPopupProtectionState();
  loadPopupGuardStatus();
  loadRedirectGuardStatus();
  window.addEventListener("scroll", () => scheduleEmailScan(350), { capture: true, passive: true });
  queuePageLinks();
  schedulePageScan();
  installMailScanStatus();
  scheduleEmailScan();
  const observer = new MutationObserver((records) => {
    let pageContentChanged = false;
    for (const record of records) {
      if (record.type === "attributes") {
        if (record.attributeName === "href") {
          queuePageLinks(record.target);
          pageContentChanged = true;
        }
        countRecognizedAdSlots(record.target, false);
        continue;
      }
      pageContentChanged = true;
      for (const node of record.addedNodes || []) if (node.nodeType === 1) {
        queuePageLinks(node);
        countRecognizedAdSlots(node);
      }
    }
    if (pageContentChanged) {
      schedulePageScan();
      installMailScanStatus();
      scheduleEmailScan();
    }
  });
  if (document.documentElement) observer.observe(document.documentElement, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ["href", "class", "id", "aria-label", "src", "data-ad-slot", "data-adunit", "data-ad-container", "data-advertisement", "data-google-query-id"],
  });
  window.addEventListener("popstate", schedulePageScan);
  window.addEventListener("hashchange", schedulePageScan);
})();
