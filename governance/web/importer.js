"use strict";
let importerReady = false;
let providerRevision = 0;
let currentImport = null;
let importTimer = null;
const importError = (error) => { $("import-error").textContent = error.message || String(error); $("import-error").hidden = false; };
async function importRead(path) {
  const response = await fetch(path);
  if (!response.ok) throw new Error(await response.text());
  return response;
}
function chooseWorkspace(name) {
  const importing = name === "importer";
  $("scanner-workspace").hidden = importing;
  $("importer-workspace").hidden = !importing;
  $("workspace-name").textContent = importing ? "Terraformer imports" : "Terraform scanner";
  $("workspace-kind").textContent = importing ? "Cloud to Terraform" : "HCL v2 parser";
  document.querySelectorAll("[data-workspace]").forEach((button) => {
    if (button.dataset.workspace === name) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  });
  if (importing && !importerReady) loadImporter();
}
document.querySelectorAll("[data-workspace]").forEach((button) => button.addEventListener("click", () => chooseWorkspace(button.dataset.workspace)));
async function loadImporter() {
  importerReady = true;
  try {
    const config = await (await importRead("/api/terraformer")).json();
    $("importer-setup").textContent = config.message;
    $("importer-connection").textContent = config.configured ? `${config.providers.length} available providers` : "Setup required";
    if (!config.configured) return;
    $("import-provider").replaceChildren(...config.providers.map((provider) => new Option(provider.name, provider.name)));
    if (config.providers.some((provider) => provider.name === "aws")) $("import-provider").value = "aws";
    await loadProvider();
  } catch (error) { importerReady = false; $("importer-connection").textContent = "Connection unavailable"; importError(error); }
}
async function loadProvider() {
  const revision = ++providerRevision;
  $("import-fields").disabled = true;
  $("import-error").hidden = true;
  $("import-resources").replaceChildren();
  $("provider-options").replaceChildren();
  try {
    const info = await (await importRead("/api/terraformer/provider?name=" + encodeURIComponent($("import-provider").value))).json();
    if (revision !== providerRevision) return;
    $("import-resources").replaceChildren(...info.resources.map((resource) => new Option(resource, resource)));
    info.options.forEach((name) => {
      const label = document.createElement("label");
      label.htmlFor = "scope-" + name;
      label.textContent = name.replaceAll("-", " ").replaceAll("_", " ");
      const input = document.createElement("input");
      input.id = label.htmlFor;
      input.dataset.scopeOption = name;
      input.placeholder = name === "regions" ? "eu-west-1,us-east-1" : name === "profile" ? "default" : "Use the server default";
      input.maxLength = 500;
      input.autocomplete = "off";
      input.required = info.requiredOptions?.includes(name) || false;
      if (input.required) { label.textContent += " (required)"; input.placeholder = name === "projects" ? "my-cloud-project" : "Required provider scope"; }
      $("provider-options").append(label, input);
    });
    $("import-fields").disabled = currentImport?.status === "running";
    $("run-import").disabled = false;
  } catch (error) { importError(error); $("import-provider").disabled = false; $("import-fields").disabled = false; $("run-import").disabled = true; }
}
$("import-provider").addEventListener("change", () => { $("run-import").disabled = false; loadProvider(); });
function renderImport(job) {
  currentImport = job;
  $("import-job").hidden = false;
  $("import-job-title").textContent = (job.operation === "plan" ? "Import plan" : "Infrastructure import") + " · " + job.provider;
  $("import-job-state").textContent = job.status;
  $("import-job-state").className = job.status === "succeeded" ? "passed" : job.status === "failed" ? "high" : "";
  $("import-status").textContent = job.message;
  $("import-fields").disabled = job.status === "running";
  $("cancel-import").hidden = job.status !== "running";
  $("download-import").hidden = job.status !== "succeeded" || !job.artifacts?.length;
  $("execute-plan").hidden = !job.canImportPlan;
  $("scan-import").hidden = job.status !== "succeeded" || !["aws", "azure", "google"].includes(job.provider) || !job.artifacts.some((file) => file.name.endsWith(".tf"));
  $("import-artifacts").replaceChildren(...(job.artifacts || []).map((file) => {
    const item = document.createElement("li");
    const name = document.createElement("code"); name.textContent = file.name;
    const size = document.createElement("span"); size.textContent = `${(file.size / 1024).toFixed(1)} KiB`;
    item.append(name, size); return item;
  }));
}
async function refreshImport(id) {
  clearTimeout(importTimer);
  try {
    const job = await (await importRead("/api/terraformer/jobs/" + id)).json();
    if (currentImport?.id !== id) return;
    renderImport(job);
    $("import-error").hidden = true;
    if (job.status === "running") importTimer = setTimeout(() => refreshImport(id), 1200);
  } catch (error) { importError(error); }
}
async function beginImport(path, input) {
  $("import-error").hidden = true;
  $("import-fields").disabled = true;
  $("execute-plan").disabled = true;
  try {
    const job = await (await request(path, input)).json();
    clearTimeout(importTimer);
    renderImport(job);
    $("import-job").scrollIntoView({ block: "nearest" });
    importTimer = setTimeout(() => refreshImport(job.id), 700);
  } catch (error) { importError(error); $("import-fields").disabled = currentImport?.status === "running"; }
  finally { $("execute-plan").disabled = false; }
}
$("import-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const resources = [...$("import-resources").selectedOptions].map((option) => option.value);
  if (!resources.length || resources.length > 50) { importError(new Error("Select between 1 and 50 resource types.")); return; }
  const options = {};
  document.querySelectorAll("[data-scope-option]").forEach((input) => { if (input.value.trim()) options[input.dataset.scopeOption] = input.value.trim(); });
  beginImport("/api/terraformer/jobs", {
    operation: $("import-operation").value, provider: $("import-provider").value, resources,
    excludes: $("import-excludes").value.split(",").map((value) => value.trim()).filter(Boolean),
    filters: $("import-filters").value.split("\n").map((value) => value.trim()).filter(Boolean),
    options, connect: $("import-connect").checked, compact: $("import-compact").checked, noSort: $("import-no-sort").checked
  });
});
$("refresh-import").addEventListener("click", () => { if (currentImport) refreshImport(currentImport.id); });
$("cancel-import").addEventListener("click", async () => {
  $("cancel-import").disabled = true;
  try { await request("/api/terraformer/jobs/" + currentImport.id + "/cancel", {}); await refreshImport(currentImport.id); }
  catch (error) { importError(error); }
  finally { $("cancel-import").disabled = false; }
});
$("execute-plan").addEventListener("click", () => beginImport("/api/terraformer/jobs/" + currentImport.id + "/import", {}));
$("download-import").addEventListener("click", async () => {
  $("download-import").disabled = true;
  try { download(await (await importRead("/api/terraformer/jobs/" + currentImport.id + "/download")).blob(), "terraformer-output.zip"); }
  catch (error) { importError(error); }
  finally { $("download-import").disabled = false; }
});
$("scan-import").addEventListener("click", async () => {
  const job = currentImport;
  $("scan-import").disabled = true;
  try {
    const files = await (await importRead("/api/terraformer/jobs/" + job.id + "/source")).json();
    await analyzeInput({ files, policy: $("policy").value, provider: job.provider });
    chooseWorkspace("scanner");
    $("results").scrollIntoView({ block: "start" });
  } catch (error) { importError(error); }
  finally { $("scan-import").disabled = false; }
});
