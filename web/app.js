"use strict";

const $ = (id) => document.getElementById(id);
const state = { current: null, history: [] };

const featureLabels = {
  url_length: "URL length", hostname_length: "Hostname length", path_length: "Path length",
  query_length: "Query length", domain_length: "Domain length", tld_length: "TLD length",
  digit_count: "Digits", digit_ratio: "Digit ratio", hostname_digit_ratio: "Hostname digit ratio",
  letter_ratio: "Letter ratio", dot_count: "Dots", hyphen_count: "Hyphens",
  underscore_count: "Underscores", slash_count: "Slashes", at_count: "@ symbols",
  question_count: "Question marks", equals_count: "Equals signs", ampersand_count: "Ampersands",
  percent_count: "Percent signs", subdomain_count: "Subdomains", path_depth: "Path depth",
  query_param_count: "Query parameters", encoded_char_count: "Encoded characters",
  max_token_length: "Longest token", hostname_entropy: "Hostname entropy", url_entropy: "URL entropy",
  is_ip: "IP hostname", uses_https: "Uses HTTPS", has_explicit_port: "Explicit port",
  has_userinfo: "Userinfo syntax", is_shortener: "URL shortener", has_punycode: "Punycode",
  suspicious_keyword_count: "Suspicious words", double_slash_in_path: "Double slash in path"
};

// Axes shown on the URL-shape radar chart: [feature key, short label, value considered "high"]
const radarAxes = [
  ["url_length", "Length", 140],
  ["subdomain_count", "Subdomains", 4],
  ["path_depth", "Path depth", 7],
  ["digit_ratio", "Digit ratio", 1],
  ["hostname_entropy", "Entropy", 4.5],
  ["suspicious_keyword_count", "Suspicious words", 4]
];

function setLoading(loading) {
  $("scanButton").disabled = loading;
  $("scanButton").classList.toggle("loading", loading);
  $("urlInput").disabled = loading;
  $("formMessage").textContent = loading ? "Analyzing the link…" : "";
}

function formatTime(value) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(value));
}

function percent(value) { return `${Math.round(value * 100)}%`; }
function friendly(value) { return String(value).replaceAll("_", " "); }

function setPill(id, text, kind = "good") {
  const pill = $(id);
  pill.textContent = text;
  pill.className = `status-pill ${kind === "good" ? "" : kind}`.trim();
}

function addIndicator(container, title, description, danger) {
  const item = document.createElement("div");
  item.className = `indicator${danger ? " danger" : ""}`;
  const mark = document.createElement("span");
  mark.className = "indicator-mark";
  mark.textContent = danger ? "!" : "✓";
  const copy = document.createElement("div");
  const heading = document.createElement("strong");
  heading.textContent = title;
  const text = document.createElement("p");
  text.textContent = description;
  copy.append(heading, text);
  item.append(mark, copy);
  container.append(item);
}

function addDetail(container, label, value) {
  const row = document.createElement("div");
  const term = document.createElement("dt");
  const detail = document.createElement("dd");
  term.textContent = label;
  detail.textContent = value ?? "None";
  row.append(term, detail);
  container.append(row);
}

/* ---------- SVG risk gauge ---------- */
function renderGauge(score, danger) {
  const svg = $("gaugeSvg");
  const size = 140, cx = 70, cy = 70, r = 58;
  const trackColor = "rgba(228,233,246,.10)";
  const riskColor = danger ? "#ff6b5e" : "#74a7ff";
  const circumference = 2 * Math.PI * r;
  const offset = circumference * (1 - score / 100);
  const ticks = [];
  for (let i = 0; i < 40; i++) {
    const angle = (i / 40) * 2 * Math.PI - Math.PI / 2;
    const inner = r + 8, outer = r + 13;
    const x1 = cx + inner * Math.cos(angle), y1 = cy + inner * Math.sin(angle);
    const x2 = cx + outer * Math.cos(angle), y2 = cy + outer * Math.sin(angle);
    const lit = i / 40 <= score / 100;
    ticks.push(`<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${lit ? riskColor : trackColor}" stroke-width="1.6" stroke-linecap="round"/>`);
  }
  svg.innerHTML = `
    <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${trackColor}" stroke-width="9"/>
    <circle cx="${cx}" cy="${cy}" r="${r}" fill="none" stroke="${riskColor}" stroke-width="9"
      stroke-linecap="round" stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"
      transform="rotate(-90 ${cx} ${cy})" style="transition: stroke-dashoffset .8s ease, stroke .3s ease"/>
    <g>${ticks.join("")}</g>
  `;
  svg.setAttribute("viewBox", `0 0 ${size} ${size}`);
}

/* ---------- SVG feature radar chart ---------- */
function normalizeFeature(key, value, max) {
  const num = Number(value) || 0;
  return Math.max(0, Math.min(1, num / max));
}

function renderRadar(features) {
  const svg = $("featureRadar");
  const legend = $("radarLegend");
  legend.replaceChildren();

  const cx = 150, cy = 145, r = 105;
  const n = radarAxes.length;
  const angleFor = (i) => (i / n) * 2 * Math.PI - Math.PI / 2;

  const rings = [0.25, 0.5, 0.75, 1].map((frac) => {
    const pts = radarAxes.map((_, i) => {
      const a = angleFor(i);
      return `${(cx + r * frac * Math.cos(a)).toFixed(1)},${(cy + r * frac * Math.sin(a)).toFixed(1)}`;
    }).join(" ");
    return `<polygon points="${pts}" fill="none" stroke="rgba(228,233,246,.10)" stroke-width="1"/>`;
  }).join("");

  const spokes = radarAxes.map((_, i) => {
    const a = angleFor(i);
    const x = cx + r * Math.cos(a), y = cy + r * Math.sin(a);
    return `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="rgba(228,233,246,.10)" stroke-width="1"/>`;
  }).join("");

  const values = radarAxes.map(([key, , max]) => normalizeFeature(key, features[key], max));
  const dataPoints = values.map((v, i) => {
    const a = angleFor(i);
    const x = cx + r * v * Math.cos(a), y = cy + r * v * Math.sin(a);
    return { x, y };
  });
  const dataPath = dataPoints.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const dots = dataPoints.map((p, i) => `<circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="3.5" fill="#74a7ff"><title>${radarAxes[i][1]}: ${features[radarAxes[i][0]]}</title></circle>`).join("");

  const labels = radarAxes.map(([key, label], i) => {
    const a = angleFor(i);
    const lx = cx + (r + 24) * Math.cos(a), ly = cy + (r + 24) * Math.sin(a);
    const anchor = Math.cos(a) > 0.3 ? "start" : Math.cos(a) < -0.3 ? "end" : "middle";
    return `<text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#98a4bd" font-size="11" font-family="IBM Plex Mono, monospace" text-anchor="${anchor}" dominant-baseline="middle">${label}</text>`;
  }).join("");

  svg.innerHTML = `${rings}${spokes}
    <polygon points="${dataPath}" fill="rgba(116,167,255,.18)" stroke="#74a7ff" stroke-width="2" stroke-linejoin="round"/>
    ${dots}${labels}`;

  radarAxes.forEach(([key, label, max]) => {
    const li = document.createElement("li");
    const name = document.createElement("span");
    name.textContent = label;
    const val = document.createElement("strong");
    const raw = features[key];
    val.textContent = Number.isInteger(raw) ? String(raw) : Number(raw ?? 0).toFixed(2);
    li.append(name, val);
    legend.append(li);
  });
}

/* ---------- SVG session history chart ---------- */
function renderHistoryChart() {
  const svg = $("historyChart");
  if (!svg) return;
  const items = [...state.history].reverse();
  if (items.length === 0) { svg.innerHTML = ""; return; }
  const width = 640, height = 120, padding = 16;
  const step = (width - padding * 2) / Math.max(items.length, 1);
  const barWidth = Math.min(46, step * 0.5);

  const bars = items.map((item, i) => {
    const score = Math.round(item.malicious_probability * 100);
    const barHeight = Math.max(4, ((height - padding * 2) * score) / 100);
    const x = padding + step * i + (step - barWidth) / 2;
    const y = height - padding - barHeight;
    const color = item.verdict === "malicious" ? "#ff6b5e" : "#74a7ff";
    return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barWidth.toFixed(1)}" height="${barHeight.toFixed(1)}" rx="4" fill="${color}" opacity="${i === items.length - 1 ? 1 : 0.55}"><title>${item.normalized_url}: ${score}/100</title></rect>`;
  }).join("");

  const baseline = `<line x1="${padding}" y1="${height - padding}" x2="${width - padding}" y2="${height - padding}" stroke="rgba(228,233,246,.14)" stroke-width="1"/>`;
  svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
  svg.innerHTML = `${baseline}${bars}`;
}

function renderReport(data) {
  state.current = data;
  const malicious = data.verdict === "malicious";
  const score = Math.round(data.malicious_probability * 100);

  $("reportUrl").textContent = data.normalized_url;
  $("reportId").textContent = data.scan_id;
  $("reportTime").textContent = formatTime(data.scanned_at);
  $("riskScore").textContent = score;
  $("verdictCard").classList.toggle("danger", malicious);
  renderGauge(score, malicious);
  $("verdictLabel").textContent = `${data.risk_level} risk`;
  $("verdictHeadline").textContent = malicious ? "This link looks dangerous" : "No major threats detected";
  $("verdictSummary").textContent = data.summary;
  $("confidenceValue").textContent = percent(data.confidence);

  if (data.blacklist.matched) {
    setPill("blacklistPill", "Match found", "bad");
    $("blacklistDescription").textContent = `Matched the ${friendly(data.blacklist.source)} ${friendly(data.blacklist.match_type)} list.`;
  } else {
    setPill("blacklistPill", "No match");
    $("blacklistDescription").textContent = "The URL was not found in the configured local threat lists.";
  }

  setPill("modelPill", malicious ? "Risk detected" : "Passed", malicious ? "bad" : "good");
  $("modelDescription").textContent = `Lexical model risk score: ${score}/100. Engine version ${data.model.version}.`;

  const intel = data.blacklist.urlhaus_status;
  const feedCount = Number(data.blacklist.urlhaus_feed_count || 0);
  if (intel === "checked") {
    setPill("intelPill", "Checked");
    $("intelDescription").textContent = "URLhaus community intelligence was checked successfully.";
  } else if (feedCount > 0) {
    setPill("intelPill", "Current feed");
    $("intelDescription").textContent = `${feedCount.toLocaleString()} URLhaus malware indicators are loaded locally for private matching.`;
  } else if (intel === "unavailable") {
    setPill("intelPill", "Unavailable", "neutral");
    $("intelDescription").textContent = "Community intelligence could not be reached; local analysis still completed.";
  } else {
    setPill("intelPill", "Optional", "neutral");
    $("intelDescription").textContent = "Remote community lookup is disabled to keep submitted URLs private.";
  }

  const indicators = $("indicatorList");
  indicators.replaceChildren();
  data.reasons.forEach((reason) => {
    const isClear = reason.startsWith("No strong");
    addIndicator(indicators, isClear ? "No prominent warning signs" : "Risk signal", reason, !isClear);
  });

  const details = $("detailList");
  details.replaceChildren();
  addDetail(details, "Hostname", data.url_details.hostname);
  addDetail(details, "Connection", data.url_details.scheme.toUpperCase());
  addDetail(details, "Port", data.url_details.port || "Default");
  addDetail(details, "Path", data.url_details.path || "/");
  addDetail(details, "Parameters", data.url_details.query_parameters);
  addDetail(details, "Total length", `${data.url_details.url_length} characters`);

  renderRadar(data.features);

  const grid = $("featureGrid");
  grid.replaceChildren();
  Object.entries(data.features).forEach(([name, value]) => {
    const item = document.createElement("div");
    item.className = "feature-item";
    const label = document.createElement("span");
    const number = document.createElement("strong");
    label.textContent = featureLabels[name] || friendly(name);
    number.textContent = Number.isInteger(value) ? String(value) : Number(value).toFixed(3);
    item.append(label, number);
    grid.append(item);
  });

  $("scanner").classList.add("hidden");
  $("report").classList.remove("hidden");
  $("report").scrollIntoView({ behavior: "smooth", block: "start" });
  addHistory(data);
}

function addHistory(data) {
  state.history = [data, ...state.history.filter((item) => item.scan_id !== data.scan_id)].slice(0, 8);
  const list = $("recentList");
  list.replaceChildren();
  state.history.forEach((item) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "recent-item";
    const verdict = document.createElement("span");
    verdict.className = `recent-verdict ${item.verdict}`;
    verdict.textContent = item.verdict;
    const url = document.createElement("span");
    url.className = "recent-url";
    url.textContent = item.normalized_url;
    const score = document.createElement("span");
    score.className = "recent-score";
    score.textContent = `${Math.round(item.malicious_probability * 100)}/100 risk`;
    button.append(verdict, url, score);
    button.addEventListener("click", () => renderReport(item));
    list.append(button);
  });
  renderHistoryChart();
  $("recentSection").classList.remove("hidden");
}

async function scanUrl(url) {
  setLoading(true);
  try {
    const response = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    const payload = await response.json();
    if (!response.ok) {
      const message = typeof payload.detail === "string" ? payload.detail : "The web address could not be analyzed.";
      throw new Error(message);
    }
    renderReport(payload);
  } catch (error) {
    $("formMessage").textContent = error instanceof Error ? error.message : "The scan failed. Please try again.";
  } finally {
    setLoading(false);
  }
}

function copySummary() {
  if (!state.current) return;
  const data = state.current;
  const text = [
    "TRUSTWHO? URL REPORT",
    `URL: ${data.normalized_url}`,
    `Verdict: ${data.verdict.toUpperCase()} (${data.risk_level} risk)`,
    `Risk score: ${Math.round(data.malicious_probability * 100)}/100`,
    `Confidence: ${percent(data.confidence)}`,
    `Reasons: ${data.reasons.join("; ")}`,
    `Report: ${data.scan_id} · ${formatTime(data.scanned_at)}`,
    "Note: An automated safe result is not a guarantee."
  ].join("\n");
  navigator.clipboard.writeText(text).then(() => {
    $("copyButton").textContent = "Copied";
    window.setTimeout(() => { $("copyButton").textContent = "Copy summary"; }, 1600);
  }).catch(() => { $("copyButton").textContent = "Copy failed"; });
}

$("scanForm").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = $("urlInput").value.trim();
  if (!value) {
    $("formMessage").textContent = "Paste a web address first.";
    $("urlInput").focus();
    return;
  }
  scanUrl(value);
});

document.querySelectorAll(".example-button").forEach((button) => {
  button.addEventListener("click", () => {
    $("urlInput").value = button.dataset.url;
    scanUrl(button.dataset.url);
  });
});

$("newScanButton").addEventListener("click", () => {
  $("report").classList.add("hidden");
  $("scanner").classList.remove("hidden");
  $("urlInput").value = "";
  $("scanner").scrollIntoView({ behavior: "smooth" });
  window.setTimeout(() => $("urlInput").focus(), 300);
});
$("copyButton").addEventListener("click", copySummary);
$("printButton").addEventListener("click", () => window.print());

fetch("/health").then((response) => response.json()).then((health) => {
  const healthy = health.status === "ok";
  document.querySelector(".status-dot").classList.toggle("online", healthy);
  $("systemStatus").textContent = healthy ? "Protection is ready" : "Protection is running in limited mode";
}).catch(() => { $("systemStatus").textContent = "Service unavailable"; });
