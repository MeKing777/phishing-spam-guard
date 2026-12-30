const metricDefinitions = [
  ["emails_scanned", "Emails scanned", "Visible messages scanned; repeat scans count again.", "✉️", true],
  ["phishing_emails_flagged", "Phishing findings", "Each scan classified as phishing; repeat scans count again.", "🎣", true],
  ["risky_urls_flagged", "Risky URLs flagged", "URLs rated Review or High risk.", "⚠️", true],
  ["ad_slots_hidden", "Ad slots hidden", "Recognized ad-like page elements hidden by Alerter.", "◩", true],
  ["spam_emails_flagged", "Spam findings", "Each scan classified as spam; repeat scans count again.", "📨", false],
  ["high_risk_emails", "High-risk emails", "High-risk results across all categories.", "🔴", false],
  ["urls_scanned", "Links and pages checked", "Includes links checked inside scanned email.", "🔗", false],
  ["ad_popups_blocked", "Known ad pop-ups stopped", "Script pop-ups sent to a known ad network.", "🚫", false],
  ["deceptive_popups_blocked", "Script pop-ups stopped", "Pop-ups blocked without a clear link action.", "🪟", false],
  ["redirects_reversed", "Click redirects reversed", "Cross-site page jumps reversed after non-link clicks.", "↩️", false],
  ["user_overrides", "Open once choices", "Destinations you chose to open after a warning.", "↗️", false],
];

let summary = { days: {}, lifetime: {} };
let selectedRange = "7";

function localDay(date) {
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
}

function countValue(value) {
  return Math.max(0, Number.isFinite(Number(value)) ? Math.floor(Number(value)) : 0);
}

function totalsForRange() {
  if (selectedRange === "all") return summary.lifetime || {};
  const days = Number(selectedRange);
  const cutoff = new Date();
  cutoff.setDate(cutoff.getDate() - Math.max(0, days - 1));
  const cutoffKey = localDay(cutoff);
  const todayKey = localDay(new Date());
  const totals = {};
  for (const [day, counts] of Object.entries(summary.days || {})) {
    if (day < cutoffKey || day > todayKey || !counts || typeof counts !== "object") continue;
    for (const [key, value] of Object.entries(counts)) totals[key] = (totals[key] || 0) + countValue(value);
  }
  return totals;
}

function renderMetrics() {
  const totals = totalsForRange();
  const primaryContainer = document.getElementById("key-metrics");
  const secondaryContainer = document.getElementById("more-metrics");
  primaryContainer.replaceChildren();
  secondaryContainer.replaceChildren();
  for (const [key, label, note, icon, primary] of metricDefinitions) {
    const card = document.createElement("article");
    card.className = `card ${primary ? "primary" : "secondary"} ${key.includes("phishing") || key.includes("risky") ? "risk" : ""}`;
    const top = document.createElement("div");
    top.className = "card-top";
    const badge = document.createElement("span");
    badge.className = "card-icon";
    badge.setAttribute("aria-hidden", "true");
    badge.textContent = icon;
    const title = document.createElement("div");
    title.className = "card-label";
    title.textContent = label;
    top.append(badge, title);
    const value = document.createElement("div");
    value.className = "card-value";
    value.textContent = countValue(totals[key]).toLocaleString();
    const description = document.createElement("div");
    description.className = "card-note";
    description.textContent = note;
    card.append(top, value, description);
    (primary ? primaryContainer : secondaryContainer).append(card);
  }
  const unavailable = document.createElement("article");
  unavailable.className = "card secondary";
  unavailable.innerHTML = '<div class="card-top"><span class="card-icon" aria-hidden="true">📡</span><div class="card-label">Network ad requests</div></div><div class="card-value">—</div><div class="card-note">Exact per-request block totals aren’t exposed to packaged extensions.</div>';
  const emailActions = document.createElement("article");
  emailActions.className = "card secondary";
  emailActions.innerHTML = '<div class="card-top"><span class="card-icon" aria-hidden="true">📥</span><div class="card-label">Emails automatically blocked</div></div><div class="card-value">0</div><div class="card-note">Alerter flags email; it moves messages only when you choose.</div>';
  secondaryContainer.append(unavailable, emailActions);
  document.getElementById("range-label").textContent = selectedRange === "all" ? "· all time" : `· last ${selectedRange} days`;
}

function renderChart() {
  const chart = document.getElementById("chart");
  chart.replaceChildren();
  const rows = [];
  for (let offset = 13; offset >= 0; offset -= 1) {
    const date = new Date();
    date.setHours(12, 0, 0, 0);
    date.setDate(date.getDate() - offset);
    const key = localDay(date);
    const values = summary.days?.[key] || {};
    rows.push({ date, scanned: countValue(values.emails_scanned), flagged: countValue(values.phishing_emails_flagged) });
  }
  const max = Math.max(1, ...rows.map((row) => row.scanned));
  if (!rows.some((row) => row.scanned || row.flagged)) {
    const empty = document.createElement("div");
    empty.className = "empty-chart";
    empty.textContent = "No email checks recorded yet. Open Gmail or Outlook and scan visible messages to start the timeline.";
    chart.append(empty);
    return;
  }
  for (const row of rows) {
    const line = document.createElement("div");
    line.className = "chart-row";
    const label = document.createElement("div");
    label.className = "chart-day";
    label.textContent = row.date.toLocaleDateString(undefined, { month: "short", day: "numeric" });
    const bars = document.createElement("div");
    bars.className = "bars";
    for (const [value, risk] of [[row.scanned, false], [row.flagged, true]]) {
      const track = document.createElement("div");
      track.className = "bar-track";
      const fill = document.createElement("div");
      fill.className = `bar-fill ${risk ? "risk" : ""}`;
      fill.style.width = `${value ? Math.max(2, Math.round((value / max) * 100)) : 0}%`;
      track.append(fill);
      bars.append(track);
    }
    const count = document.createElement("div");
    count.className = "chart-count";
    count.textContent = row.scanned.toLocaleString();
    line.append(label, bars, count);
    chart.append(line);
  }
}

function renderSites() {
  const container = document.getElementById("site-list");
  container.replaceChildren();
  const cutoff = new Date();
  cutoff.setDate(cutoff.getDate() - (selectedRange === "all" ? 89 : Number(selectedRange) - 1));
  const cutoffKey = localDay(cutoff);
  const todayKey = localDay(new Date());
  const rows = [];
  for (const [host, site] of Object.entries(summary.sites || {})) {
    const counts = {};
    for (const [day, daily] of Object.entries(site?.days || {})) {
      if (day < cutoffKey || day > todayKey || !daily || typeof daily !== "object") continue;
      for (const [kind, count] of Object.entries(daily)) counts[kind] = (counts[kind] || 0) + countValue(count);
    }
    if (Object.keys(counts).length) rows.push({ host, counts, lastSeen: String(site.last_seen || "") });
  }
  rows.sort((left, right) => right.lastSeen.localeCompare(left.lastSeen));
  const filter = String(document.getElementById("site-filter")?.value || "").trim().toLowerCase();
  const visibleRows = filter ? rows.filter((row) => row.host.toLowerCase().includes(filter)) : rows;
  if (!visibleRows.length) {
    const empty = document.createElement("div");
    empty.className = "site-empty";
    empty.textContent = filter ? "No recent site matches that domain." : "No site activity recorded yet. Keep Alerter enabled while browsing to start the local domain history.";
    container.append(empty);
    return;
  }
  for (const row of visibleRows) {
    const card = document.createElement("article");
    card.className = "site-card";
    const head = document.createElement("div");
    head.className = "site-head";
    const host = document.createElement("div");
    host.className = "site-host";
    host.textContent = row.host;
    const seen = document.createElement("div");
    seen.className = "site-seen";
    seen.textContent = row.lastSeen ? `Last seen ${new Date(row.lastSeen).toLocaleString()}` : "Seen recently";
    head.append(host, seen);
    const events = document.createElement("div");
    events.className = "site-events";
    const chips = [
      ["site_visits", "visits", ""],
      ["ad_slots_hidden", "ad slots hidden", "ad"],
      ["ad_popups_blocked", "known ad pop-ups stopped", "ad"],
      ["risky_links_found", "risky links found on this page", "risk"],
      ["phishing_links_found", "links flagged as phishing on page", "risk"],
      ["phishing_sites_flagged", "this domain matched phishing list", "risk"],
      ["risky_sites_flagged", "risky page check", "risk"],
      ["overlays_hidden", "overlay hide actions", ""],
      ["overlays_restored", "overlay undos", ""],
    ];
    for (const [kind, label, tone] of chips) {
      const amount = countValue(row.counts[kind]);
      if (!amount) continue;
      const chip = document.createElement("span");
      chip.className = `site-event ${tone}`;
      chip.textContent = `${amount.toLocaleString()} ${label}`;
      events.append(chip);
    }
    card.append(head, events);
    container.append(card);
  }
}

document.getElementById("site-filter").addEventListener("input", renderSites);

function statusCard(name, value, help, active = null) {
  const card = document.createElement("article");
  card.className = "status-card";
  const label = document.createElement("div");
  label.className = "status-name";
  label.textContent = name;
  const state = document.createElement("div");
  state.className = `status-value ${active === null ? "" : `pill ${active ? "on" : ""}`}`;
  state.textContent = value;
  const description = document.createElement("div");
  description.className = "status-help";
  description.textContent = help;
  card.append(label, state, description);
  return card;
}

async function renderStatuses() {
  const container = document.getElementById("statuses");
  container.replaceChildren();
  const [ads, popups] = await Promise.all([
    chrome.runtime.sendMessage({ type: "ad-blocker-status" }).catch(() => null),
    chrome.runtime.sendMessage({ type: "popup-protection-status" }).catch(() => null),
  ]);
  container.append(
    statusCard("Known ad and tracker rules", ads?.ok ? ads.enabled ? "On" : "Off" : "Unavailable", "Network rules, common ad assets, and known ad pop-ups.", ads?.ok ? ads.enabled : null),
    statusCard("Pop-up and redirect protection", popups?.ok ? popups.enabled ? "On" : "Off" : "Unavailable", "Script pop-ups and quick cross-site redirects from non-link clicks.", popups?.ok ? popups.enabled : null),
    statusCard("Network block totals", "Not reported", "Browser APIs do not provide reliable per-request totals to packaged extensions."),
  );
}

async function refresh() {
  const response = await chrome.runtime.sendMessage({ type: "get-activity-summary" });
  if (!response?.ok) throw new Error(response?.error || "Could not load the local activity totals.");
  summary = response.summary || { days: {}, lifetime: {} };
  renderMetrics();
  renderSites();
  renderChart();
  await renderStatuses();
  const updated = summary.updated_at ? new Date(summary.updated_at).toLocaleString() : "No activity recorded yet";
  document.getElementById("updated").textContent = `Stored locally · last updated ${updated}`;
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local" || !changes.alerterActivitySummaryV1) return;
  summary = changes.alerterActivitySummaryV1.newValue || { days: {}, lifetime: {} };
  renderMetrics();
  renderSites();
  renderChart();
  const updated = summary.updated_at ? new Date(summary.updated_at).toLocaleString() : "No activity recorded yet";
  document.getElementById("updated").textContent = `Stored locally · last updated ${updated}`;
});

window.addEventListener("focus", () => { void refresh().catch(() => {}); });

for (const button of document.querySelectorAll("[data-range]")) {
  button.addEventListener("click", () => {
    selectedRange = button.dataset.range;
    for (const option of document.querySelectorAll("[data-range]")) option.setAttribute("aria-pressed", String(option === button));
    renderMetrics();
    renderSites();
  });
}

document.getElementById("clear").addEventListener("click", async () => {
  if (!window.confirm("Clear the activity totals and site history stored by Alerter in this browser?")) return;
  const response = await chrome.runtime.sendMessage({ type: "clear-activity-summary" });
  if (!response?.ok) {
    document.getElementById("updated").textContent = response?.error || "Could not clear the totals.";
    return;
  }
  await refresh();
});

void refresh().catch((error) => {
  document.getElementById("updated").textContent = error.message || "Activity totals are unavailable.";
});
