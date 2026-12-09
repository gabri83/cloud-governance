"use strict";
const $ = (id) => document.getElementById(id);
let mode = "paste";
let currentInput = null;
let analysis = null;
let selected = null;
let applied = false;
let fixedArchive = null;
let resultsBusy = false;
const severities = ["critical", "high", "medium", "low"];
const providerNames = { auto: "Auto-detect", aws: "AWS", azure: "Azure", google: "Google Cloud" };
const showError = (error) => { $("error").textContent = error.message || String(error); $("error").hidden = false; };
function chooseMode(next) {
  mode = next;
  document.querySelectorAll("[data-mode]").forEach((tab) => {
    const active = tab.dataset.mode === mode;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    $(tab.dataset.mode + "-panel").hidden = !active;
  });
}
document.querySelectorAll("[data-mode]").forEach((tab) => {
  tab.addEventListener("click", () => chooseMode(tab.dataset.mode));
  tab.addEventListener("keydown", (e) => {
    const tabs = [...document.querySelectorAll("[data-mode]")];
    if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
    e.preventDefault();
    let index = tabs.indexOf(tab);
    if (e.key === "Home") index = 0;
    else if (e.key === "End") index = tabs.length - 1;
    else index = (index + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length;
    chooseMode(tabs[index].dataset.mode);
    tabs[index].focus();
  });
});
async function request(path, input) {
  const response = await fetch(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input) });
  if (!response.ok) throw new Error(await response.text());
  return response;
}
async function readFiles(files) {
  if (!files.length || files.length > 100) throw new Error("Choose between 1 and 100 .tf files.");
  if ([...files].some((f) => !f.name.endsWith(".tf") || f.size > 1048576) || [...files].reduce((n, f) => n + f.size, 0) > 4194304) throw new Error("Use .tf files under 1 MiB each and 4 MiB total.");
  return Promise.all([...files].map(async (f) => ({ name: f.webkitRelativePath || f.name, code: await f.text() })));
}
$("files").addEventListener("change", () => { $("file-list").textContent = [...$("files").files].map((f) => f.name).join(", "); });
$("policy-file").addEventListener("change", async () => {
  try { const file = $("policy-file").files[0]; if (!file) return; if (file.size > 65536) throw new Error("Policy must be under 64 KiB."); $("policy").value = await file.text(); } catch (e) { showError(e); }
});
$("demo").addEventListener("change", async () => {
  if (!$("demo").value) return;
  try {
    const response = await fetch("/api/samples/" + $("demo").value);
    if (!response.ok) throw new Error("Demo could not be loaded. Paste Terraform code or upload files instead.");
    $("source").value = await response.text();
    chooseMode("paste");
  } catch (e) { showError(e); }
});
$("scan").addEventListener("click", async () => {
  $("error").hidden = true;
  $("scan").disabled = true;
  $("scan").textContent = "Scanning…";
  $("status").textContent = "Parsing HCL and checking AWS governance rules…";
  try {
    let input = { policy: $("policy").value, provider: $("scan-provider").value };
    if (mode === "paste") { if (!$("source").value.trim()) throw new Error("Paste Terraform code before scanning."); input.code = $("source").value; }
    if (mode === "upload") input.files = await readFiles($("files").files);
    if (mode === "repo") { if (!$("repository").value.trim()) throw new Error("Enter a public GitHub repository URL."); input.repository = $("repository").value.trim(); }
    await analyzeInput(input);
  } catch (e) { showError(e); $("status").textContent = "Scan not completed. Correct the input and try again."; }
  finally { $("scan").disabled = false; $("scan").textContent = "Scan Terraform →"; }
});
async function analyzeInput(input) {
    if (resultsBusy) throw new Error("Wait for the current scan, fixes or pull request operation to finish.");
    resultsBusy = true;
    try {
    const result = await (await request("/api/analyze", input)).json();
    currentInput = input;
    // Imported sources are returned to support line navigation and exact fix review.
    if (result.originalFiles) currentInput = { files: result.originalFiles, policy: input.policy, provider: input.provider || "auto" };
    analysis = result;
    selected = null;
    applied = false;
    fixedArchive = null;
    $("download").textContent = "Apply all fixes ↓";
    $("code-title").textContent = "Source";
    $("scan-provider").value = currentInput.provider;
    $("search").value = "";
    $("severity").value = "";
    $("pr-result").replaceChildren();
    $("results").hidden = false;
    $("new-scan").hidden = false;
    $("input-panel").hidden = true;
    $("status").textContent = `Scan complete. ${result.findings.length} findings. No Terraform was executed.`;
    renderSummary();
    $("fix-panel").hidden = true;
    renderFindings();
    if (result.findings.length) selectFinding(result.findings[0]);
    else renderCode((currentInput.files || [{ name: "main.tf", code: currentInput.code }])[0], 0);
    } finally { resultsBusy = false; }
}
function renderSummary() {
    const summary = applied ? analysis.afterSummary : analysis.summary;
    $("score").textContent = summary.score ?? "Not assessed";
    $("score").classList.toggle("unassessed-score", summary.score == null);
    $("score-unit").hidden = summary.score == null;
    $("compliance").textContent = summary.tagCompliance ?? "N/A";
    $("compliance-unit").hidden = summary.tagCompliance == null;
    const detected = summary.providers.map((provider) => providerNames[provider] || provider).join(", ") || "no cloud resource declarations";
    const scope = `${providerNames[summary.selectedProvider]} · detected: ${detected} · ${summary.assessed}/${summary.resources} resources assessed`;
    const scoreChange = applied
      ? `score ${analysis.summary.score ?? "not assessed"} → ${summary.score == null ? "not assessed" : summary.score + "/100"}`
      : `proposed score after fixes: ${analysis.afterSummary.score == null ? "not assessed" : analysis.afterSummary.score + "/100"}`;
    $("scope").textContent = `${applied ? "Rechecked fixed source · " : ""}${scope} · ${scoreChange}`;
    $("coverage-panel").hidden = summary.unassessed.length === 0;
    $("coverage-title").textContent = `Not assessed (${summary.unassessed.length})`;
    $("unassessed-resources").replaceChildren(...summary.unassessed.map((resource) => {
      const item = document.createElement("li");
      const name = document.createElement("code"); name.textContent = resource.resource;
      item.append(name, document.createTextNode(` · ${resource.file} · ${resource.reason}`));
      return item;
    }));
    $("download").disabled = summary.assessed === 0 && analysis.findings.length === 0;
    $("severity-counts").replaceChildren();
    severities.forEach((severity) => { const item = document.createElement("span"); item.className = severity; const count = document.createElement("b"); count.textContent = summary.severity[severity]; item.append(count, document.createTextNode(severity)); $("severity-counts").append(item); });
    const resolved = analysis.findings.filter((f) => f.resolved).length;
    $("finding-title").textContent = applied ? `Findings (${analysis.remaining.length} open · ${resolved} resolved)` : `Findings (${analysis.findings.length})`;
}
function displayedFindings() {
  if (!applied) return analysis.findings;
  const known = new Set(analysis.findings.map((f) => f.signature));
  return [...analysis.findings, ...analysis.remaining.filter((f) => !known.has(f.signature))];
}
function findingLine(f) { return applied ? f.appliedLine || analysis.remaining.find((r) => r.signature === f.signature)?.line || 0 : f.line; }
function visibleFindings() {
  const search = $("search").value.toLowerCase();
  const filter = $("severity").value;
  return displayedFindings().filter((f) => (!filter || (filter === "resolved" ? applied && f.resolved : (!applied || !f.resolved) && f.severity === filter)) && `${f.file} ${f.resource} ${f.rule} ${f.message}`.toLowerCase().includes(search));
}
function renderFindings() {
  const rows = $("findings");
  rows.replaceChildren();
  const findings = visibleFindings();
  let group = "";
  findings.forEach((f) => {
    const next = f.file + " · " + f.resource;
    if (next !== group) { const row = rows.insertRow(); row.className = "file-group"; const cell = row.insertCell(); cell.colSpan = 3; cell.textContent = next; group = next; }
    const row = rows.insertRow();
    row.className = [selected === f.signature ? "selected" : "", applied && f.resolved ? "resolved" : ""].join(" ");
    const badge = document.createElement("span"); badge.className = "badge " + (applied && f.resolved ? "passed" : f.severity); badge.textContent = applied && f.resolved ? "Resolved" : f.severity; row.insertCell().append(badge);
    const button = document.createElement("button"); button.className = "finding-button"; button.textContent = f.message; button.addEventListener("click", () => selectFinding(f));
    const rule = document.createElement("span"); rule.className = "resource-name"; rule.textContent = f.rule;
    row.insertCell().append(button, rule); row.insertCell().textContent = findingLine(f) || "—";
  });
  $("no-findings").hidden = findings.length > 0;
  const summary = applied ? analysis.afterSummary : analysis.summary;
  $("no-findings").className = summary.coverage === "assessed" ? "passed" : "medium";
  $("no-findings").textContent = analysis.findings.length ? "No findings match these filters."
    : summary.coverage === "not_assessed" ? "Not assessed. No supported resource checks apply to this selection."
    : summary.coverage === "partial" ? "No findings in the assessed scope. Other resources remain Not assessed; see coverage details."
    : "Passed. No issues found by the enabled rules.";
}
function renderCode(file, line) {
  $("code").replaceChildren();
  if (!file) return;
  $("source-location").textContent = `${file.name}${line ? ":" + line : ""}`;
  const lines = file.code.split("\n");
  const start = lines.length > 2000 ? Math.max(0, line - 80) : 0;
  const end = lines.length > 2000 ? Math.min(lines.length, start + 160) : lines.length;
  for (let i = start; i < end; i++) {
    const span = document.createElement("span"); span.className = "code-line" + (i + 1 === line ? " highlight" : "");
    const number = document.createElement("span"); number.className = "number"; number.textContent = i + 1;
    span.append(number, document.createTextNode(lines[i])); $("code").append(span);
  }
  const highlighted = $("code").querySelector(".highlight");
  if (highlighted) $("code").scrollTop = Math.max(0, highlighted.offsetTop - $("code").offsetTop - 100);
}
function selectFinding(f) {
  selected = f.signature;
  renderFindings();
  const files = applied ? analysis.files : currentInput.files || [{ name: "main.tf", code: currentInput.code || "" }];
  renderCode(files.find((file) => file.name === f.file) || { name: f.file, code: f.before || "" }, findingLine(f));
  $("fix-panel").hidden = false;
  $("fix-title").textContent = (applied && f.resolved ? "Resolved · " : applied ? "Still requires review · " : "Proposed fix · ") + f.resource;
  $("fix-rule").textContent = f.rule;
  $("fix-message").textContent = f.message;
  $("fix-note").hidden = !f.manual;
  $("fix-note").textContent = f.manual || "";
  $("before").textContent = f.before;
  $("after").textContent = f.after;
}
["search", "severity"].forEach((id) => $(id).addEventListener("input", () => { if (analysis) renderFindings(); }));
function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a"); link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
$("download").addEventListener("click", async () => {
  if (resultsBusy) { showError(new Error("Wait for the current results operation to finish.")); return; }
  resultsBusy = true;
  $("download").disabled = true;
  $("new-scan").disabled = true;
  $("error").hidden = true;
  try {
    if (!applied) {
      const payload = await (await request("/api/apply-fixes", currentInput)).json();
      const bytes = Uint8Array.from(atob(payload.archive), (char) => char.charCodeAt(0));
      fixedArchive = new Blob([bytes], { type: "application/zip" });
      analysis = payload.result;
      applied = true;
      $("search").value = "";
      $("severity").value = "";
      $("code-title").textContent = "Fixed source";
      $("download").textContent = "Download fixed files ↓";
      renderSummary();
      renderFindings();
      const finding = displayedFindings().find((f) => f.signature === selected) || displayedFindings()[0];
      if (finding) selectFinding(finding);
      else renderCode(analysis.files[0], 0);
    }
    download(fixedArchive, "governance-fixes.zip");
    const resolved = analysis.findings.filter((f) => f.resolved).length;
    $("status").textContent = `${resolved} findings verified resolved; ${analysis.remaining.length} still need review or approved inputs. Scores reflect the rechecked fixed source. Files downloaded; no cloud changes applied.`;
  } catch (e) { showError(e); }
  finally { resultsBusy = false; $("download").disabled = false; $("new-scan").disabled = false; }
});
$("new-scan").addEventListener("click", () => { $("input-panel").hidden = false; $("results").hidden = true; $("new-scan").hidden = true; $("error").hidden = true; $("status").textContent = ""; $("source").focus(); });
fetch("/api/config").then((response) => {
  if (!response.ok) throw new Error("Server configuration unavailable.");
  return response.json();
}).then((config) => {
  $("create-pr").disabled = !config.githubConfigured;
  $("pr-config").textContent = config.githubConfigured ? "GitHub is configured on the server. Review proposed changes and unresolved findings before opening a draft PR." : "PR creation is disabled. Set GITHUB_TOKEN in the server environment with Contents and Pull requests write permissions. Never enter a token here.";
}).catch((error) => { $("pr-config").textContent = error.message; });
$("create-pr").addEventListener("click", async () => {
  $("error").hidden = true;
  if (!$("pr-repository").value.trim()) { showError(new Error("Enter the target GitHub repository URL.")); return; }
  if (resultsBusy) { showError(new Error("Wait for the current results operation to finish.")); return; }
  resultsBusy = true;
  $("create-pr").disabled = true;
  $("new-scan").disabled = true;
  $("pr-result").textContent = "Verifying the target revision and creating a review branch…";
  try {
    const result = await (await request("/api/pull-request", { source: currentInput, repository: $("pr-repository").value.trim() })).json();
    const link = document.createElement("a"); link.href = result.url; link.target = "_blank"; link.rel = "noopener noreferrer"; link.textContent = "Open draft pull request";
    $("pr-result").replaceChildren(link, document.createTextNode(` · score ${result.before}/100 → ${result.after}/100`));
  } catch (error) { showError(error); $("pr-result").textContent = "The pull request was not confirmed. Check the error before retrying."; }
  finally { resultsBusy = false; $("create-pr").disabled = false; $("new-scan").disabled = false; }
});
$("workflow").addEventListener("click", async () => {
  $("workflow").disabled = true;
  try {
    const response = await request("/api/workflow", { repository: $("checker-repo").value.trim(), ref: $("checker-ref").value.trim(), policy: currentInput.policy, provider: currentInput.provider });
    download(await response.blob(), "cloud-governance.yml");
    $("status").textContent = "Workflow downloaded. Publish the checker revision, then add this file under .github/workflows/ in the Terraform repository.";
  } catch (error) { showError(error); }
  finally { $("workflow").disabled = false; }
});
