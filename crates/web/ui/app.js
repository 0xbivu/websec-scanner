const form = document.querySelector("#scan-form");
const start = document.querySelector("#start");
const stop = document.querySelector("#stop");
const jumpReport = document.querySelector("#jump-report");
const log = document.querySelector("#log");
const statusLine = document.querySelector("#status");
const counters = document.querySelector("#counters");
const historyRows = document.querySelector("#history-rows");
const reportPanel = document.querySelector("#report");
const checkFilter = document.querySelector("#check-filter");
const pathFilter = document.querySelector("#endpoint-filter");
const checkLabels = { finding: "Finding", clear: "No indicator", skipped: "Skipped", observed: "Observed" };
const validationLabels = {
  inspected: "Evidence inspected", limited: "Limited evidence", failed: "Evidence unavailable", stopped: "Evidence review stopped",
};

let currentScan = "";
let eventStream;
let activeReport;

function updateMode() {
  const mode = form.elements.mode.value;
  document.querySelector("#capture-input").hidden = mode !== "capture";
  document.querySelector("#openapi-input").hidden = mode !== "openapi";
  form.elements.capture.required = mode === "capture";
  form.elements.openapi.required = mode === "openapi";
  form.elements.endpointSource.disabled = mode === "openapi";
  form.elements.allowInternal.disabled = mode !== "live";
}

form.elements.mode.addEventListener("change", updateMode);
updateMode();

async function request(path, options) {
  const response = await fetch(path, { cache: "no-store", ...options });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(result.error ?? ("Request failed (" + response.status + ")."));
  }
  return result;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  start.disabled = true;
  statusLine.textContent = "Starting audit…";

  try {
    const file = form.elements.endpointSource.disabled ? null : form.elements.endpointSource.files[0];
    if (file && file.size > 256 * 1024) {
      throw new Error("Endpoint source files must be 256 KiB or smaller.");
    }
    const capture = form.elements.mode.value === "capture" ? form.elements.capture.files[0] : null;
    if (capture && capture.size > 2 * 1024 * 1024) {
      throw new Error("HAR files must be 2 MiB or smaller.");
    }
    const openapi = form.elements.mode.value === "openapi" ? form.elements.openapi.files[0] : null;
    if (openapi && openapi.size > 2 * 1024 * 1024) {
      throw new Error("OpenAPI files must be 2 MiB or smaller.");
    }
    const result = await request("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        target: form.elements.target.value,
        target_port: form.elements.targetPort.valueAsNumber || null,
        authorized: form.elements.authorized.checked,
        allow_internal: form.elements.allowInternal.checked,
        capture: capture ? await capture.text() : null,
        openapi: openapi ? await openapi.text() : null,
        source: file ? {
          kind: file.name.toLowerCase().endsWith(".txt") ? "paths" : "source",
          text: await file.text(),
        } : null,
      }),
    });
    await openScan(result.id);
  } catch (error) {
    statusLine.textContent = error.message;
  } finally {
    start.disabled = false;
  }
});

historyRows.addEventListener("click", (event) => {
  const link = event.target.closest("a[data-scan-id]");
  if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
  event.preventDefault();
  openScan(link.dataset.scanId, true).catch(showError);
});

checkFilter.addEventListener("change", renderChecks);
pathFilter.addEventListener("input", renderEndpoints);

document.querySelector("#endpoints").addEventListener("click", (event) => {
  const button = event.target.closest("button[data-path]");
  if (!button || !activeReport) return;
  const base = new URL(activeReport.response?.url ?? activeReport.target);
  const target = new URL(button.dataset.path, base);
  if (target.origin !== base.origin) return;
  form.elements.target.value = target.href;
  form.elements.targetPort.value = "";
  form.elements.mode.value = "live";
  updateMode();
  form.elements.target.focus();
});

stop.addEventListener("click", async () => {
  stop.disabled = true;
  const id = currentScan;
  try {
    statusLine.textContent = "Stopping audit…";
    await request("/api/scans/" + encodeURIComponent(id) + "/stop", { method: "POST" });
  } catch (error) {
    if (currentScan === id) {
      showError(error);
      stop.disabled = false;
    }
  }
});

jumpReport.addEventListener("click", (event) => {
  event.preventDefault();
  reportPanel.scrollIntoView();
});

async function refreshHistory() {
  const scans = await request("/api/scans");
  historyRows.replaceChildren();
  document.querySelector("#saved-reports").hidden = scans.length === 0;
  document.querySelector("#saved-reports-title").textContent = "Saved reports (" + scans.length + ")";
  for (const scan of scans) {
    const row = historyRows.insertRow();
    const status = validationLabels[scan.validation_status] ?? scan.status;
    for (const value of [scan.target, scan.method ?? "—", status, scan.findings ?? "—",
      scan.finished_at ? new Date(scan.finished_at).toLocaleString() : "—"]) {
      row.insertCell().textContent = value;
    }
    const link = document.createElement("a");
    link.href = "#" + encodeURIComponent(scan.id);
    link.dataset.scanId = scan.id;
    link.textContent = scan.status === "running" ? "Open log" : "Open report";
    link.setAttribute("aria-label", link.textContent + " for " + scan.target);
    if (scan.id === currentScan) link.setAttribute("aria-current", "true");
    row.insertCell().append(link);
  }
}

async function openScan(id, focusReport = false) {
  eventStream?.close();
  currentScan = id;
  activeReport = null;
  checkFilter.value = "all";
  pathFilter.value = "";
  const path = "/api/scans/" + encodeURIComponent(id);
  log.replaceChildren();
  counters.hidden = true;
  reportPanel.hidden = true;
  jumpReport.hidden = true;
  stop.disabled = true;
  statusLine.textContent = "Loading audit…";

  const detail = await request(path);
  if (currentScan !== id) return;
  history.replaceState(null, "", "#" + encodeURIComponent(id));
  if (detail.report) {
    renderReport(id, detail.report);
    if (focusReport) document.querySelector("#report-title").focus();
  } else {
    stop.disabled = false;
    if (focusReport) log.focus();
  }
  refreshHistory().catch(console.error);

  const events = new EventSource(path + "/events");
  eventStream = events;
  events.onopen = () => {
    if (currentScan === id && !detail.report) statusLine.textContent = "Audit running";
  };
  events.onmessage = (event) => {
    if (currentScan === id) appendEvent(event);
  };
  events.addEventListener("complete", async (event) => {
    events.close();
    if (currentScan !== id) return;
    stop.disabled = true;
    appendEvent(event);
    try {
      const finished = await request(path);
      if (currentScan === id) renderReport(id, finished.report);
      await refreshHistory();
    } catch (error) {
      if (currentScan === id) showError(error);
    }
  });
  events.onerror = () => {
    if (currentScan !== id || detail.report) return;
    statusLine.textContent = events.readyState === EventSource.CLOSED
      ? "The log stream closed. Open the audit from Saved reports to see its report."
      : "Reconnecting to the log…";
  };
}

function appendEvent(event) {
  const entry = JSON.parse(event.data);
  const line = document.createElement("div");
  line.className = entry.level;
  line.textContent = "[" + new Date(entry.ts).toLocaleTimeString() + "] [" + entry.phase
    + "] [" + entry.level + "] " + entry.message;
  log.append(line);
  log.scrollTop = log.scrollHeight;
  counters.textContent = "Requests attempted " + entry.data.requests_sent
    + " · Findings " + entry.data.findings;
  counters.hidden = false;
}

function renderReport(id, report) {
  activeReport = report;
  statusLine.textContent = report.stopped ? "Audit stopped" : report.error ? "Audit ended with an error" : "Report ready";
  const captured = report.captured ?? [];
  const isCapture = report.method === "HAR review";
  const status = isCapture ? captured.length + " captured responses" : report.status ? "HTTP " + report.status : "No HTTP response";
  const operations = report.api_contract?.operations ?? [];
  const scopeStatus = report.api_contract ? operations.length + " declared API operations" : status;
  document.querySelector("#report-summary").textContent =
    report.method + " " + report.target + " · " + scopeStatus + " · "
    + (report.timings ? milliseconds(report.timings.total_us) : report.elapsed_ms + " ms")
    + (report.error ? " · " + report.error : "");
  for (const link of document.querySelectorAll("#downloads a")) {
    link.href = "/api/scans/" + encodeURIComponent(id) + "/report." + link.dataset.format;
  }

  const findings = document.querySelector("#findings");
  findings.replaceChildren();
  const severityCounts = new Map();
  for (const finding of report.findings) {
    severityCounts.set(finding.severity, (severityCounts.get(finding.severity) ?? 0) + 1);
    const row = document.createElement("details");
    const title = document.createElement("summary");
    title.textContent = finding.severity.toUpperCase() + " · " + finding.title;
    row.append(title);
    for (const value of [
      "Confidence " + finding.confidence + "/100 (" + finding.confidence_label + ") · "
        + finding.owasp + " · " + finding.cwe,
      "Evidence · " + finding.evidence,
      "Remediation · " + finding.remediation,
      ...(finding.url ? ["Response · " + finding.url] : []),
    ]) {
      const line = document.createElement("p");
      line.textContent = value;
      row.append(line);
    }
    findings.append(row);
  }
  document.querySelector("#findings-summary").textContent = report.findings.length
    ? Array.from(severityCounts, ([label, count]) => count + " " + label).join(" · ")
    : (report.error ? "Findings unavailable for this response." : "No findings from the checks run.");

  const checks = report.checks ?? [];
  const skipped = checks.filter((check) => check.status === "skipped").length;
  const observed = checks.filter((check) => check.status === "observed");
  const technologies = observed.filter((check) => check.id.startsWith("tech.") && check.id !== "tech.stack");
  const controls = observed.filter((check) => check.id.startsWith("controls."));
  const protocols = checks.filter((check) => check.id.startsWith("format.") || check.id.startsWith("auth."));
  document.querySelector("#check-summary").textContent = checks.length
    ? (checks.length - skipped) + " evaluated · " + skipped + " skipped"
    : "This report was saved before per-check results were available.";
  renderChecks();
  renderValidation(report);
  document.querySelector("#technology-summary").textContent = technologies.length
    ? "Technology hints come from observed headers and markup. Product versions are unverified."
    : (report.api_contract ? "An OpenAPI contract provides operation declarations. Use a live response or HAR to look for technology evidence."
      : "No known technology clues matched the available evidence.");
  document.querySelector("#technology-table").hidden = technologies.length === 0;
  fillTable("#technology-rows", technologies.map((check) => {
    const pages = captured.filter((entry) => entry.checks.some((row) => row.id === check.id && row.status === "observed"))
      .map((entry) => entry.url);
    return [check.title, check.category ?? "Unclassified", check.detail,
      [...new Set(pages)].join(", ") || report.response?.url || report.target];
  }));
  document.querySelector("#protocol-summary").textContent = protocols.length
    ? "Format declarations and redacted token metadata from the inspected evidence."
    : "This report has no format or authentication observations.";
  fillTable("#protocol-rows", protocols.map((check) => [check.title, checkLabels[check.status], check.detail]));
  document.querySelector("#observations").hidden = controls.length === 0;
  fillTable("#observation-rows", controls.map((check) => [check.title, check.detail]));

  renderEndpoints();

  const forms = report.endpoints.forms ?? [];
  const formCount = report.endpoints.forms_total ?? forms.length;
  document.querySelector("#form-summary").textContent = formCount + " forms observed"
    + (forms.length < formCount ? " · first " + forms.length + " shown" : "");
  fillTable("#forms", forms.map((form) => [
    form.method,
    form.action ?? "Other origin or unresolved action",
    form.fields.join(", ") || "—",
    [form.password && "Password field", form.uploads_files && "File input", form.token_hint && "Visible token hint"]
      .filter(Boolean).join(" · ") || "—",
  ]));

  const response = report.response;
  document.querySelector("#response").textContent = response
    ? response.url + " · " + (response.content_type || "Unspecified content type")
      + " · " + response.body_bytes + " bytes analyzed. " + response.body_note
    : "No detailed response metadata is available.";
  document.querySelector("#response-headers").hidden = !response?.header_names.length;
  document.querySelector("#headers").textContent = response?.header_names.join(", ") ?? "";
  const requests = document.querySelector("#requests");
  requests.replaceChildren();
  for (const request of report.requests ?? []) {
    const row = document.createElement("li");
    row.textContent = request.method + " " + request.url + " · "
      + (request.status ? "HTTP " + request.status : "No HTTP response")
      + (request.elapsed_us == null ? "" : " · " + milliseconds(request.elapsed_us) + (request.status ? " to response headers" : " to error"))
      + " · " + new Date(request.started_at).toLocaleTimeString();
    requests.append(row);
  }
  document.querySelector("#capture-report").hidden = !isCapture;
  document.querySelector("#capture-summary").textContent = captured.length + " in-scope responses reviewed"
    + (report.capture_truncated ? " · capped at 30 distinct responses" : "");
  const captureRows = document.querySelector("#captured-responses");
  captureRows.replaceChildren();
  for (const response of captured) {
    const details = document.createElement("details");
    const title = document.createElement("summary");
    title.textContent = response.method + " " + response.url + " · HTTP " + response.status
      + (response.recorded_ms == null ? "" : " · " + response.recorded_ms.toFixed(1) + " ms recorded");
    details.append(title);
    const body = document.createElement("p");
    body.textContent = response.body_note;
    details.append(body);
    const rows = document.createElement("ul");
    for (const check of response.checks) {
      const row = document.createElement("li");
      row.textContent = checkLabels[check.status] + " · " + check.title + " · " + check.detail;
      rows.append(row);
    }
    details.append(rows);
    captureRows.append(details);
  }
  document.querySelector("#api-contract").hidden = !report.api_contract;
  document.querySelector("#operation-summary").textContent = operations.length + " operations reviewed"
    + (report.api_contract?.truncated ? " · capped at 250 inline operations" : "");
  fillTable("#api-operations", operations.map((operation) => [
    operation.method, operation.path, operation.authentication, operation.undefined_schemes,
  ]));
  reportPanel.hidden = false;
  jumpReport.hidden = false;
}

function milliseconds(microseconds) {
  return (microseconds / 1000).toFixed(microseconds < 1000 ? 3 : 1) + " ms";
}

function renderValidation(report) {
  const validation = report.validation;
  document.querySelector("#validation-summary").textContent = validation
    ? validationLabels[validation.status] + " · " + report.requests_sent + " request attempts · "
      + validation.responses + " responses inspected · " + validation.parsed_bodies + " HTML or JSON bodies parsed · "
      + validation.evaluated + " checks evaluated · " + validation.skipped + " skipped"
    : "This report predates the evidence summary and timing breakdown.";
  const reasons = document.querySelector("#validation-reasons");
  reasons.replaceChildren();
  for (const reason of validation?.reasons ?? []) {
    const row = document.createElement("li");
    row.textContent = reason;
    reasons.append(row);
  }
  const times = document.querySelector("#timings");
  times.replaceChildren();
  if (report.timings) {
    const timing = report.timings;
    for (const [name, value] of [["Connect and response headers", timing.fetch_us],
      ["Read and parse body", timing.body_us], ["Analyze evidence", timing.analysis_us],
      ["Validate coverage", timing.validation_us], ["Total audit time", timing.total_us]]) {
      if (value == null) continue;
      const label = document.createElement("dt");
      const duration = document.createElement("dd");
      label.textContent = name;
      duration.textContent = milliseconds(value);
      times.append(label, duration);
    }
  }
}

function renderChecks() {
  const checks = activeReport?.checks ?? [];
  const selected = checkFilter.value;
  fillTable("#checks", checks.filter((check) => selected === "all" || check.status === selected)
    .map((check) => [check.title + " (" + check.id + ")", checkLabels[check.status], check.detail]));
}

function renderEndpoints() {
  const endpoints = document.querySelector("#endpoints");
  endpoints.replaceChildren();
  if (!activeReport) return;
  const inventory = activeReport.endpoints;
  const query = pathFilter.value.trim().toLowerCase();
  const paths = inventory.paths.filter((path) => path.toLowerCase().includes(query));
  document.querySelector("#endpoint-search").hidden = inventory.paths.length === 0;
  document.querySelector("#inventory-summary").textContent =
    paths.length + " of " + inventory.paths.length + " same-origin paths shown"
    + (inventory.truncated ? " · capped at 500 paths" : "");
  for (const path of paths) {
    const row = document.createElement("li");
    const label = document.createElement("code");
    const button = document.createElement("button");
    label.textContent = path;
    button.type = "button";
    button.dataset.path = path;
    button.textContent = "Use as next target";
    button.setAttribute("aria-label", "Use " + path + " as next target");
    row.append(label, button);
    endpoints.append(row);
  }
}

function fillTable(selector, records) {
  const body = document.querySelector(selector);
  body.replaceChildren();
  for (const record of records) {
    const row = body.insertRow();
    for (const value of record) row.insertCell().textContent = value;
  }
}

function showError(error) {
  statusLine.textContent = error.message;
}

const savedScan = location.hash.slice(1);
if (savedScan) openScan(savedScan).catch(showError);
else refreshHistory().catch(showError);
