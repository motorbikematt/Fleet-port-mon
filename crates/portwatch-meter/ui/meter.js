"use strict";
// Renders /meter/summary and /meter/runs. All text goes through textContent (job names come
// from client headers).
const $ = (id) => document.getElementById(id);
const fmtInt = (n) => Number(n || 0).toLocaleString("en-US");
const fmtUsd = (n) => "$" + Number(n || 0).toFixed(n >= 10 ? 2 : 3);
// Local time, readable: "Today 9:39 AM", or "Thu, Dec 10, 3:05 PM" for older rows.
const fmtTime = (s) => {
  const d = new Date(s * 1000);
  const now = new Date();
  const time = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (d.toDateString() === now.toDateString()) return "Today " + time;
  const opts = { weekday: "short", month: "short", day: "numeric", hour: "numeric", minute: "2-digit" };
  if (d.getFullYear() !== now.getFullYear()) opts.year = "numeric";
  return d.toLocaleString([], opts);
};

function el(tag, text) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  return e;
}

function fillTable(table, headers, rows) {
  table.replaceChildren();
  const tr = el("tr");
  headers.forEach((h) => tr.appendChild(el("th", h)));
  table.appendChild(tr);
  rows.forEach((r) => {
    const row = el("tr");
    r.forEach((c) => row.appendChild(el("td", c)));
    table.appendChild(row);
  });
}

function rollupTable(table, list, tiers) {
  const tierKeys = Object.keys(tiers);
  const headers = ["key", "requests", "tokens", "GPU time"].concat(tierKeys.map((t) => tiers[t]), ["electricity"]);
  const rows = list.map((g) =>
    [g.key || "(none)", fmtInt(g.requests), fmtInt(g.totalTokens), (g.elapsedMs / 1000).toFixed(1) + " s"]
      .concat(tierKeys.map((t) => fmtUsd(g.equivalents[t] && g.equivalents[t].standardUsd)), [fmtUsd(g.electricityUsd)])
  );
  fillTable(table, headers, rows);
}

async function getJson(path) {
  const r = await fetch(path, { cache: "no-store" });
  if (!r.ok) throw new Error(path + " -> HTTP " + r.status);
  return r.json();
}

async function load() {
  try {
    const mode = $("mode").value;
    const [s, runs] = await Promise.all([getJson("/meter/summary?mode=" + mode), getJson("/meter/runs?limit=50")]);
    const L = s.lifetime;
    const cards = [["requests", fmtInt(L.requests)], ["total tokens", fmtInt(L.totalTokens)],
      ["prompt / completion", fmtInt(L.promptTokens) + " / " + fmtInt(L.completionTokens)],
      ["GPU time", (L.elapsedMs / 3600000).toFixed(2) + " h"], ["electricity", fmtUsd(L.electricityUsd)]];
    Object.keys(s.tiers).forEach((t) => {
      const e = L.equivalents[t] || {};
      cards.push([s.tiers[t] + " (std / batch)", fmtUsd(e.standardUsd) + " / " + fmtUsd(e.batchUsd)]);
    });
    $("cards").replaceChildren(...cards.map(([k, v]) => { const c = el("div"); c.className = "card"; c.appendChild(el("span", k)); c.appendChild(el("b", v)); return c; }));
    rollupTable($("byJob"), s.byJob, s.tiers);
    rollupTable($("byDevice"), s.byDevice, s.tiers);
    rollupTable($("byModel"), s.byModel, s.tiers);
    rollupTable($("byBuild"), s.byBuild, s.tiers);
    fillTable($("runs"), ["time", "device", "job", "model", "tokens (p/c)", "tok/s", "finish"],
      runs.runs.map((r) => [fmtTime(r.ts), r.device, r.job || "", r.model,
        fmtInt(r.promptTokens) + " / " + fmtInt(r.completionTokens),
        r.predictedTps ? r.predictedTps.toFixed(1) : "", r.finishReason || ""]));
    $("status").textContent = "updated " + new Date().toLocaleTimeString() + " - " + s.mode + " rates, GPU " +
      s.electricity.gpuWatts + " W @ $" + s.electricity.usdPerKwh + "/kWh";
  } catch (e) {
    $("status").textContent = "error: " + e.message;
  }
}

$("mode").addEventListener("change", load);
load();
setInterval(load, 30000);
