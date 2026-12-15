"use strict";

// Everything shown from the scan (file names, code, function names) is
// attacker-controlled text, so it is only ever written with textContent.

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
};

const ui = {
  drop: $("drop"), input: $("file"), choose: $("choose"), sample: $("sample"), limit: $("limit"),
  picked: $("picked"), pickedName: $("picked-name"), pickedSize: $("picked-size"),
  remove: $("remove"), scan: $("scan"), error: $("error"),
  progress: $("progress"), pTitle: $("progress-title"), pCount: $("progress-count"),
  bar: $("bar"), barFill: $("bar-fill"), feed: $("feed"),
  results: $("results"), rTitle: $("results-title"), rSub: $("summary-sub"),
  incomplete: $("incomplete"), kinds: $("kinds"), findings: $("findings"), clean: $("clean"),
  download: $("download"), again: $("again"), model: $("model"),
};

const state = { file: null, maxBytes: 200000, timer: null, result: null, polling: 0 };

const fmtSize = (n) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`);
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

function ranges(nums) {
  const out = [];
  let start = nums[0], prev = nums[0];
  for (const n of [...nums.slice(1), null]) {
    if (n === null || n !== prev + 1) {
      out.push(start === prev ? `${start}` : `${start}–${prev}`);
      start = n;
    }
    prev = n;
  }
  return out.join(", ");
}

function showError(msg) {
  ui.error.textContent = msg;
  ui.error.hidden = !msg;
}

function show(view) {  // idle | picked | scanning | results
  $("upload").hidden = view === "scanning" || view === "results";
  ui.drop.hidden = view !== "idle";
  ui.picked.hidden = view !== "picked";
  ui.progress.hidden = view !== "scanning";
  ui.results.hidden = view !== "results";
}

// ---- choosing a file -------------------------------------------------------

function setFile(file) {
  showError("");
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".py")) return showError("Please choose a Python file (.py).");
  if (file.size === 0) return showError("That file is empty.");
  if (file.size > state.maxBytes) return showError(`That file is ${fmtSize(file.size)}; the limit is ${fmtSize(state.maxBytes)}.`);
  state.file = file;
  ui.pickedName.textContent = file.name;
  ui.pickedSize.textContent = fmtSize(file.size);
  show("picked");
  ui.scan.focus();
}

function reset() {
  clearTimeout(state.timer);
  state.polling++;           // invalidates any poll loop still in flight
  state.file = null;
  state.result = null;
  ui.input.value = "";
  showError("");
  show("idle");
}

ui.choose.addEventListener("click", () => ui.input.click());
ui.input.addEventListener("change", () => setFile(ui.input.files[0]));
ui.remove.addEventListener("click", reset);
ui.again.addEventListener("click", reset);

ui.sample.addEventListener("click", async () => {
  try {
    const r = await fetch("/api/sample");
    if (!r.ok) throw new Error();
    setFile(new File([await r.text()], "vulnerable.py", { type: "text/x-python" }));
  } catch {
    showError("Could not load the sample file.");
  }
});

["dragenter", "dragover"].forEach((t) => ui.drop.addEventListener(t, (e) => { e.preventDefault(); ui.drop.classList.add("over"); }));
["dragleave", "drop"].forEach((t) => ui.drop.addEventListener(t, (e) => { e.preventDefault(); ui.drop.classList.remove("over"); }));
ui.drop.addEventListener("drop", (e) => setFile(e.dataTransfer.files[0]));
window.addEventListener("dragover", (e) => e.preventDefault());   // a missed drop must not navigate away
window.addEventListener("drop", (e) => e.preventDefault());

// ---- scanning ----------------------------------------------------------------

ui.scan.addEventListener("click", async () => {
  if (!state.file) return;
  showError("");
  ui.scan.disabled = true;
  try {
    const body = new FormData();
    body.append("file", state.file, state.file.name);
    const r = await fetch("/api/scan", { method: "POST", body });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.detail || `The server answered ${r.status}.`);
    startProgress(data.job_id, data.total);
  } catch (e) {
    showError(e.message || "Could not reach the server.");
  } finally {
    ui.scan.disabled = false;
  }
});

function startProgress(jobId, total) {
  ui.feed.replaceChildren();
  ui.pTitle.textContent = "Starting the review";
  ui.pCount.textContent = `0 / ${total}`;
  setBar(0, true);
  show("scanning");
  const token = ++state.polling;
  poll(jobId, token, 0);
}

function setBar(pct, waiting) {
  ui.bar.classList.toggle("waiting", waiting);
  ui.bar.setAttribute("aria-valuenow", String(Math.round(pct)));
  ui.barFill.style.width = waiting ? "" : `${pct}%`;
}

async function poll(jobId, token, failures) {
  if (token !== state.polling) return;
  let job;
  try {
    const r = await fetch(`/api/jobs/${jobId}`);
    if (r.status === 404) throw Object.assign(new Error("This scan expired. Please upload the file again."), { fatal: true });
    if (!r.ok) throw new Error();
    job = await r.json();
  } catch (e) {
    if (e.fatal || failures >= 5) {
      show("picked");
      return showError(e.fatal ? e.message : "Lost contact with the server.");
    }
    state.timer = setTimeout(() => poll(jobId, token, failures + 1), 1500);
    return;
  }
  if (token !== state.polling) return;

  renderProgress(job);
  if (job.status === "done") return renderResults(job.result);
  if (job.status === "error") {
    show("picked");
    return showError(job.error || "The scan failed.");
  }
  state.timer = setTimeout(() => poll(jobId, token, 0), 1000);
}

const LOG_RX = /^\[(\d+)\/(\d+)\] (.+?) \(lines (\d+)-(\d+)\) -> (.+?)\s+\[(\d+)s\]$/;

function renderProgress(job) {
  if (job.status === "queued") {
    ui.pTitle.textContent = job.queued_ahead ? `Waiting in the queue (${job.queued_ahead} ahead)` : "Waiting to start";
    setBar(0, true);
  } else if (job.done === 0) {
    ui.pTitle.textContent = "Reading the file and reviewing functions";
    setBar(0, true);
  } else {
    ui.pTitle.textContent = `Reviewed ${job.done} of ${plural(job.total, "function", "functions")}`;
    setBar((job.done / job.total) * 100, false);
  }
  ui.pCount.textContent = `${job.done} / ${job.total}`;

  const rows = [];
  for (const line of job.log) {
    const m = LOG_RX.exec(line);
    if (!m) continue;
    const [, , , name, a, b, outcome] = m;
    const li = el("li");
    const hit = outcome !== "clean" && !outcome.startsWith("ERROR");
    li.append(el("span", "dot" + (hit ? " hit" : outcome.startsWith("ERROR") ? " err" : "")),
              el("span", "fn", `${name}  lines ${a}–${b}`),
              el("span", "out", outcome.replace(/@\[[^\]]*\]/g, "")));
    rows.push(li);
  }
  ui.feed.replaceChildren(...rows.reverse());
}

// ---- results -----------------------------------------------------------------

function renderResults(result) {
  state.result = result;
  const n = result.findings.length;
  ui.rTitle.className = "summary-title " + (n ? "bad" : "good");
  ui.rTitle.textContent = n ? `${plural(n, "vulnerability", "vulnerabilities")} found` : "No vulnerabilities found";
  ui.rSub.textContent = `${result.file} · ${plural(result.functions_reviewed, "function", "functions")} reviewed in ${Math.round(result.stats.seconds)}s`;

  ui.incomplete.hidden = result.errors.length === 0;
  if (result.errors.length) {
    const names = result.errors.map((e) => e.function).join(", ");
    ui.incomplete.textContent = `${plural(result.errors.length, "function", "functions")} could not be reviewed (${names}), so this list may be missing bugs.`;
    if (result.hint) ui.incomplete.textContent += ` ${result.hint}`;
  }

  const counts = new Map();
  for (const f of result.findings) counts.set(f.label, (counts.get(f.label) || 0) + 1);
  ui.kinds.replaceChildren(...[...counts].map(([label, c]) => {
    const li = el("li", "", label);
    li.append(el("b", "", String(c)));
    return li;
  }));

  ui.findings.replaceChildren(...result.findings.map(findingCard));
  ui.clean.hidden = n !== 0 || result.errors.length > 0;
  show("results");
  ui.rTitle.setAttribute("tabindex", "-1");
  ui.rTitle.focus({ preventScroll: false });
}

function findingCard(f) {
  const li = el("li", "finding");
  const head = el("div", "finding-head");

  const top = el("div", "finding-top");
  top.append(el("h3", "finding-title", f.label));
  if (f.cwe) top.append(el("span", "cwe", f.cwe));
  head.append(top);

  const where = el("p", "where");
  where.append(document.createTextNode(`${f.line_numbers.length > 1 ? "Lines" : "Line"} ${ranges(f.line_numbers)} in `),
               el("code", "", f.function));
  head.append(where, el("p", "what", capitalise(f.description) + "."));

  const code = el("div", "code");
  code.setAttribute("role", "region");
  code.setAttribute("aria-label", `Code for ${f.label}`);
  code.tabIndex = 0;
  for (const c of f.code) {
    const row = el("div", "row");
    row.append(el("span", "n", String(c.line)), el("span", "t", c.text));
    code.append(row);
  }
  li.append(head, code);
  return li;
}

const capitalise = (s) => s.charAt(0).toUpperCase() + s.slice(1);

ui.download.addEventListener("click", () => {
  if (!state.result) return;
  const blob = new Blob([JSON.stringify(state.result, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${state.result.file.replace(/\.py$/i, "")}.vulnscan.json`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
});

// ---- boot --------------------------------------------------------------------

fetch("/api/info").then((r) => r.json()).then((info) => {
  state.maxBytes = info.max_bytes;
  ui.limit.textContent = `.py up to ${Math.round(info.max_bytes / 1000)} KB`;
  ui.model.textContent = info.model;
  if (!info.api_key_configured) showError("The server has no OpenRouter API key configured, so scans will fail.");
}).catch(() => { ui.model.textContent = "a language model"; });

show("idle");
