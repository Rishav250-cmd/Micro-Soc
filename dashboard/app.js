/* Render the dashboard using only the API data layer. */
(function (window, document) {
  "use strict";

  const elements = {
    total: document.getElementById("total-count"),
    open: document.getElementById("open-count"),
    pending: document.getElementById("pending-count"),
    executed: document.getElementById("executed-count"),
    failed: document.getElementById("failed-count"),
    highCritical: document.getElementById("high-critical-count"),
    threatPercent: document.getElementById("tl"),
    threatRing: document.getElementById("rg"),
    dotMatrix: document.getElementById("dm"),
    severityBar: document.getElementById("sg"),
    severityLegend: document.getElementById("sl"),
    eventsTotal: document.getElementById("events-total"),
    showingCount: document.getElementById("showing-count"),
    incidentsBody: document.getElementById("incidents-body"),
    attackFilter: document.getElementById("filter-attack"),
    severityFilter: document.getElementById("filter-severity"),
    statusFilter: document.getElementById("filter-status"),
    sourceFilter: document.getElementById("filter-source"),
    ipFilter: document.getElementById("filter-ip"),
    clearFilters: document.getElementById("clear-filters"),
    approvalsTotal: document.getElementById("approvals-total"),
    approvalList: document.getElementById("approval-list"),
    pageError: document.getElementById("page-error"),
    connectionStatus: document.getElementById("connection-status"),
    mlStatusChip: document.getElementById("ml-status-chip"),
    dataMode: document.getElementById("data-mode"),
    detailDialog: document.getElementById("incident-dialog"),
    detailTitle: document.getElementById("detail-title"),
    detailFields: document.getElementById("detail-fields"),
    investigationSummary: document.getElementById("investigation-summary"),
    investigationModel: document.getElementById("investigation-model"),
    investigationSourceNote: document.getElementById("investigation-source-note"),
    detailClose: document.getElementById("detail-close"),
    autoRefresh: document.getElementById("auto-refresh-toggle"),
    lastUpdated: document.getElementById("last-updated"),
  };

  const LABELS = {
    sqli: "SQL injection",
    xss: "XSS",
    brute_force: "Brute force",
    traffic_spike: "Traffic spike",
    low: "Low",
    medium: "Medium",
    high: "High",
    critical: "Critical",
    not_required: "Not required",
    pending_approval: "Pending approval",
    executed: "Executed",
    failed: "Failed",
    open: "Open",
    closed: "Closed",
    approved: "Approved",
    rejected: "Rejected",
    pending: "Pending",
    alert: "Alert",
    rate_limit: "Rate limit",
    block_ip: "Block IP",
    rule: "Rules",
    ml: "LSTM",
  };

  const SEVERITY_KEYS = {
    low: "low",
    medium: "med",
    high: "high",
    critical: "crit",
  };

  const APPROVAL_KEYS = {
    pending: "med",
    approved: "low",
    rejected: "crit",
    not_required: "neutral",
  };

  const STATUS_KEYS = {
    open: "med",
    pending_approval: "high",
    executed: "low",
    failed: "crit",
    closed: "neutral",
  };

  const ATTACK_TYPES = [
    ["sqli", "SQLi", "low"],
    ["xss", "XSS", "med"],
    ["brute_force", "Brute force", "high"],
    ["traffic_spike", "Traffic spike", "crit"],
  ];

  const SEVERITIES = [
    ["low", "Low", "low"],
    ["medium", "Medium", "med"],
    ["high", "High", "high"],
    ["critical", "Critical", "crit"],
  ];

  const RING_CIRCUMFERENCE = 2 * Math.PI * 50;

  let allIncidents = [];
  let refreshTimer = null;
  let isLoading = false;
  let reloadRequested = false;
  let lastRenderedRows = null;
  let lastRenderedStats = null;
  let currentPending = [];
  let lastRenderedPending = null;
  const approvalMessages = new Map();
  const approvalsInFlight = new Set();

  function readable(value) {
    if (value === null || value === undefined || value === "") return "—";
    const text = String(value);
    return LABELS[text] || text.replaceAll("_", " ");
  }

  function applyToneVars(element, key) {
    if (!key || key === "neutral") {
      element.style.setProperty("--c", "var(--line)");
      element.style.setProperty("--t", "var(--mu)");
      return;
    }
    element.style.setProperty("--c", `var(--c-${key})`);
    element.style.setProperty("--t", `var(--t-${key})`);
  }

  function makeCell(value, className) {
    const cell = document.createElement("td");
    cell.textContent = value;
    if (className) cell.className = className;
    return cell;
  }

  function makeChip(value, keyMap) {
    const chip = document.createElement("span");
    chip.className = "ch";
    const key = keyMap[String(value).toLowerCase()] || "neutral";
    applyToneVars(chip, key);
    chip.textContent = readable(value);
    return chip;
  }

  function formatTime(value) {
    const date = parseApiTime(value);
    if (Number.isNaN(date.getTime())) return "—";
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      timeZone: "Asia/Kolkata",
    }).format(date);
  }

  function parseApiTime(value) {
    if (typeof value !== "string") return new Date(value);
    // SQLite stores naive datetimes as UTC. Treat them as UTC before rendering
    // so the table, sorting, and header clock consistently use India time.
    const hasZone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(value);
    return new Date(hasZone ? value : `${value}Z`);
  }

  function renderCounters(incidents, stats) {
    const byStatus = stats.by_status || {};
    const bySeverity = stats.by_severity || {};
    const bySource = stats.by_source || {};
    const total = Object.values(byStatus).reduce((sum, count) => sum + count, 0);
    const highCritical = (bySeverity.high || 0) + (bySeverity.critical || 0);

    elements.total.textContent = total;
    elements.open.textContent = byStatus.open || 0;
    elements.pending.textContent = byStatus.pending_approval || 0;
    elements.executed.textContent = byStatus.executed || 0;
    elements.failed.textContent = byStatus.failed || 0;
    elements.highCritical.textContent = highCritical;
    elements.eventsTotal.textContent = `${incidents.length} events`;

    const pct = total > 0 ? Math.round((highCritical / total) * 100) : 0;
    elements.threatPercent.textContent = `${pct}%`;
    const filled = (RING_CIRCUMFERENCE * pct) / 100;
    elements.threatRing.setAttribute("stroke-dasharray", `${filled} ${RING_CIRCUMFERENCE}`);
  }

  function renderCharts(stats) {
    const attacks = stats.by_attack_type || {};
    const severities = stats.by_severity || {};

    const attackCounts = ATTACK_TYPES.map(([key]) => attacks[key] || 0);
    const maxDots = Math.max(...attackCounts, 10) + 2;

    elements.dotMatrix.replaceChildren();
    ATTACK_TYPES.forEach(([key, label, tone], idx) => {
      const count = attackCounts[idx];
      const col = document.createElement("div");
      col.className = "dc";

      const dotsWrap = document.createElement("div");
      dotsWrap.className = "d";
      dotsWrap.style.setProperty("--c", `var(--t-${tone})`);

      for (let i = 0; i < maxDots; i += 1) {
        const dot = document.createElement("i");
        if (i < count) dot.className = "f";
        dotsWrap.appendChild(dot);
      }

      const num = document.createElement("b");
      num.textContent = count;

      const text = document.createTextNode(label);
      col.append(dotsWrap, num, text);
      elements.dotMatrix.appendChild(col);
    });

    elements.severityBar.replaceChildren();
    elements.severityLegend.replaceChildren();

    SEVERITIES.forEach(([key, label, tone]) => {
      const count = severities[key] || 0;

      const seg = document.createElement("div");
      seg.style.flex = String(count);
      applyToneVars(seg, tone);
      seg.textContent = count;
      elements.severityBar.appendChild(seg);

      const leg = document.createElement("div");
      applyToneVars(leg, tone);
      const dot = document.createElement("i");
      const val = document.createElement("b");
      val.textContent = count;
      leg.append(dot, document.createTextNode(label), val);
      elements.severityLegend.appendChild(leg);
    });
  }

  function openDetails(incident) {
    elements.detailTitle.textContent = incident.code || "Incident details";
    elements.detailFields.replaceChildren();

    const fields = [
      ["code", incident.code],
      ["ip", incident.ip],
      ["attack_type", incident.attack_type],
      ["severity", incident.severity],
      ["score", incident.score],
      ["action", incident.action],
      ["approval", incident.approval],
      ["status", incident.status],
      ["verified", incident.verified],
      ["created_at", formatTime(incident.created_at)],
      ["ml_score", incident.ml_score],
      ["ml_label", incident.ml_label],
      ["source", incident.source],
    ];
    fields.forEach(([field, value]) => {
      const label = document.createElement("dt");
      label.textContent = field.replaceAll("_", " ");
      const detail = document.createElement("dd");
      detail.textContent = field === "approval"
        ? approvalLabel(incident)
        : value === null || value === undefined
        ? "—"
        : field === "source" ? readable(value) : String(value);
      elements.detailFields.append(label, detail);
    });

    if (incident.action_result && typeof incident.action_result === "object") {
      const label = document.createElement("dt");
      label.textContent = "action result";
      const detail = document.createElement("dd");
      detail.textContent = incident.action_result.message || incident.action_result.status || "—";
      elements.detailFields.append(label, detail);
    }

    renderInvestigation(incident);
    if (incident.detection_id && !window.MicroSOCAPI.USE_FAKE_DATA) {
      window.MicroSOCAPI.getDetection(incident.detection_id)
        .then((detection) => {
          if (detection && elements.detailTitle.textContent === incident.code) renderInvestigation(incident, detection);
        })
        .catch((error) => {
          console.warn("Detection explanation is unavailable:", error);
          if (elements.detailTitle.textContent === incident.code) renderInvestigation(incident);
        });
    }

    if (typeof elements.detailDialog.showModal === "function") {
      elements.detailDialog.showModal();
    } else {
      elements.detailDialog.setAttribute("open", "");
    }
  }

  function renderInvestigation(incident, detection = null) {
    const source = detection?.source || incident.source || "rule";
    const label = detection?.ml_label ?? incident.ml_label;
    const score = detection?.ml_score ?? incident.ml_score;
    const reason = detection?.reason || incident.reason || incident.action_reason;

    elements.investigationSummary.textContent = reason || "No classifier reason was returned for this detection.";
    elements.investigationModel.textContent = label !== null && label !== undefined
      ? source === "rule"
        ? `LSTM shadow output: ${readable(label)} · predicted-class score ${score === null || score === undefined ? "unavailable" : Number(score).toFixed(4)}`
        : `LSTM output: ${readable(label)} · anomaly score (1 − P(normal)) ${score === null || score === undefined ? "unavailable" : Number(score).toFixed(4)}`
      : "LSTM output is unavailable for this incident.";
    elements.investigationSourceNote.textContent = source === "ml"
      ? "Detected by Varish's LSTM model."
      : String(reason || "").startsWith("Backend fallback rule:")
        ? "Detected by backend rules because the ML service was unavailable."
        : "Detected by Varish's ML rule engine.";
    elements.investigationSourceNote.className = `investigation-source-note source-note-${source}`;
  }

  function renderIncidents(incidents) {
    elements.incidentsBody.replaceChildren();

    if (incidents.length === 0) {
      const emptyRow = document.createElement("tr");
      const emptyCell = document.createElement("td");
      emptyCell.colSpan = 9;
      emptyCell.className = "empty";
      emptyCell.textContent = "No incidents match these filters.";
      emptyRow.appendChild(emptyCell);
      elements.incidentsBody.appendChild(emptyRow);
      return;
    }

    incidents.forEach((incident) => {
      const row = document.createElement("tr");
      row.tabIndex = 0;
      row.setAttribute("aria-label", `Open details for ${incident.code}`);
      row.setAttribute("aria-haspopup", "dialog");
      row.addEventListener("click", () => openDetails(incident));
      row.addEventListener("keydown", (event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          openDetails(incident);
        }
      });

      const scoreNum = Number(incident.score) || 0;
      const scoreCell = document.createElement("td");
      const scoreWrap = document.createElement("span");
      scoreWrap.className = "sc";
      const barTrack = document.createElement("i");
      const barFill = document.createElement("b");
      barFill.style.width = `${Math.max(0, Math.min(100, scoreNum * 100))}%`;
      barTrack.appendChild(barFill);
      scoreWrap.append(document.createTextNode(scoreNum.toFixed(2)), barTrack);
      scoreCell.appendChild(scoreWrap);

      const severityCell = document.createElement("td");
      severityCell.appendChild(makeChip(incident.severity, SEVERITY_KEYS));

      const approvalCell = document.createElement("td");
      approvalCell.appendChild(makeChip(incident.approval, APPROVAL_KEYS));

      const statusCell = document.createElement("td");
      statusCell.appendChild(makeChip(incident.status, STATUS_KEYS));

      row.append(
        makeCell(formatTime(incident.created_at), "m"),
        makeCell(incident.code, "code"),
        makeCell(incident.ip, "m"),
        makeCell(readable(incident.attack_type)),
        severityCell,
        scoreCell,
        makeCell(readable(incident.action)),
        approvalCell,
        statusCell
      );
      elements.incidentsBody.appendChild(row);
    });
  }

  function applyFilters() {
    const attackType = elements.attackFilter.value;
    const severity = elements.severityFilter.value;
    const status = elements.statusFilter.value;
    const source = elements.sourceFilter.value;
    const ipSearch = elements.ipFilter.value.trim().toLowerCase();

    const filtered = allIncidents
      .filter((incident) => attackType === "all" || incident.attack_type === attackType)
      .filter((incident) => severity === "all" || incident.severity === severity)
      .filter((incident) => status === "all" || incident.status === status)
      .filter((incident) => source === "all" || (incident.source || "rule") === source)
      .filter((incident) => !ipSearch || String(incident.ip).toLowerCase().includes(ipSearch))
      .sort((left, right) => parseApiTime(right.created_at) - parseApiTime(left.created_at));

    elements.showingCount.textContent = `Showing ${filtered.length} of ${allIncidents.length}`;
    renderIncidents(filtered);
  }

  function renderApprovals(pending) {
    currentPending = pending;
    const pendingKey = JSON.stringify({
      pending,
      messages: Array.from(approvalMessages.entries()),
      inFlight: Array.from(approvalsInFlight),
    });
    if (pendingKey === lastRenderedPending) return;
    lastRenderedPending = pendingKey;
    elements.approvalList.replaceChildren();
    const pendingCodes = new Set(pending.map((item) => item.code));
    if (pending.length === 0 && approvalMessages.size === 0) {
      const empty = document.createElement("div");
      empty.className = "empty";
      empty.textContent = "Queue is clear.";
      elements.approvalList.appendChild(empty);
      return;
    }

    pending.forEach((item) => {
      const card = document.createElement("article");
      card.className = "q";

      const top = document.createElement("div");
      top.className = "a";
      const code = document.createElement("span");
      code.textContent = item.code;
      top.append(code, makeChip(item.severity, SEVERITY_KEYS));

      const ip = document.createElement("div");
      ip.className = "ip";
      ip.textContent = item.ip;

      const pa = document.createElement("div");
      pa.className = "pa";
      pa.textContent = "Proposed action";

      const pr = document.createElement("div");
      pr.className = "pr";
      pr.textContent = `${readable(item.action)} Requested`;

      const reason = document.createElement("p");
      reason.textContent = item.reason || "No action reason provided.";

      const buttons = document.createElement("div");
      buttons.className = "btns";
      const approve = document.createElement("button");
      approve.type = "button";
      approve.className = "ok";
      approve.disabled = true;
      approve.textContent = "Approve";
      const reject = document.createElement("button");
      reject.type = "button";
      reject.textContent = "Reject";
      buttons.append(approve, reject);

      card.append(top, ip, pa, pr, reason, buttons);
      elements.approvalList.appendChild(card);
    });

    approvalMessages.forEach((message, code) => {
      if (pendingCodes.has(code)) return;
      const notice = document.createElement("article");
      notice.className = "approval-card approval-result-card";
      const title = document.createElement("strong");
      title.textContent = code;
      notice.append(title, makeApprovalMessage(message));
      elements.approvalList.appendChild(notice);
    });
  }

  function makeApprovalMessage(message) {
    const status = document.createElement("p");
    status.className = `approval-result approval-result-${message.type}`;
    status.setAttribute("role", message.type === "error" ? "alert" : "status");
    status.textContent = message.text;
    return status;
  }

  function rememberApprovalMessage(code, text, type) {
    approvalMessages.delete(code);
    approvalMessages.set(code, { text, type });
    while (approvalMessages.size > 8) approvalMessages.delete(approvalMessages.keys().next().value);
    renderApprovals(currentPending);
  }

  async function refreshAfterAction() {
    if (isLoading) {
      reloadRequested = true;
      return;
    }
    await loadDashboard();
  }

  async function decideApproval(item, decision) {
    if (approvalsInFlight.has(item.code)) return;
    approvalsInFlight.add(item.code);
    rememberApprovalMessage(item.code, `${decision === "approved" ? "Approving" : "Rejecting"}…`, "pending");
    try {
      const result = await window.MicroSOCAPI.postApproval(item.code, decision);
      const outcome = result && result.approval_status ? result.approval_status : decision;
      const failed = result && result.status === "failed";
      rememberApprovalMessage(
        item.code,
        failed ? `Approval ${outcome}, but the response action failed.` : `Approval ${outcome}.`,
        failed ? "error" : "success",
      );
    } catch (error) {
      rememberApprovalMessage(item.code, error.message || "Approval request failed.", "error");
    } finally {
      approvalsInFlight.delete(item.code);
      renderApprovals(currentPending);
      await refreshAfterAction();
    }
  }

  async function sendTestLog(event) {
    event.preventDefault();
    const form = elements.testLogForm;
    const button = form.querySelector('button[type="submit"]');
    const values = new FormData(form);
    const log = {
      time: new Date().toISOString(),
      ip: String(values.get("ip")).trim(),
      method: "GET",
      url: String(values.get("url")).trim(),
      status: Number(values.get("status")),
      payload: String(values.get("payload") || "").trim(),
      label: "unknown",
    };

    button.disabled = true;
    elements.testLogMessage.hidden = false;
    elements.testLogMessage.className = "test-log-message test-log-pending";
    elements.testLogMessage.textContent = "Sending log…";
    try {
      const result = await window.MicroSOCAPI.postLog(log);
      const eventId = result && Array.isArray(result.ids) ? result.ids[0] : null;
      elements.testLogMessage.className = "test-log-message test-log-success";
      elements.testLogMessage.textContent = eventId
        ? `Log accepted as event ${eventId}. A row appears here if it triggers a detection.`
        : "Log accepted. Refreshing incidents…";
      if (eventId) {
        // Render the accepted log immediately; classification completes later.
        await loadDashboard();
      } else {
        await refreshAfterAction();
      }
    } catch (error) {
      elements.testLogMessage.className = "test-log-message test-log-error";
      elements.testLogMessage.textContent = error.message || "Could not send test log.";
    } finally {
      button.disabled = false;
    }
  }

  async function loadDashboard() {
    if (isLoading) {
      reloadRequested = true;
      return;
    }
    isLoading = true;
    elements.dataMode.textContent = window.MicroSOCAPI.USE_FAKE_DATA ? "OFFLINE DEMO" : "LIVE API";
    try {
      const [incidents, stats, pending] = await Promise.all([
        window.MicroSOCAPI.getIncidents(),
        window.MicroSOCAPI.getStats(),
        window.MicroSOCAPI.getPending(),
      ]);
      if (!Array.isArray(incidents) || !Array.isArray(pending)) {
        throw new Error("Backend returned an unexpected incident or approval list.");
      }
      let mlStatus = null;
      try {
        mlStatus = await window.MicroSOCAPI.getMlStatus();
      } catch (error) {
        // Keep incident data visible if an older backend lacks /ml/status.
        console.warn("ML status is unavailable:", error);
      }
      allIncidents = incidents;
      renderCounters(incidents, stats);
      const statsKey = JSON.stringify(stats);
      if (statsKey !== lastRenderedStats) {
        renderCharts(stats);
        lastRenderedStats = statsKey;
      }
      applyFilters();
      renderApprovals(pending);
      elements.approvalsTotal.textContent = pending.length;
      const istTime = new Intl.DateTimeFormat(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        timeZone: "Asia/Kolkata",
      }).format(new Date());
      elements.lastUpdated.textContent = `Updated ${istTime} IST`;
      elements.pageError.hidden = true;
      elements.connectionStatus.className = window.MicroSOCAPI.USE_FAKE_DATA
        ? "connection-indicator connection-demo"
        : "connection-indicator connection-live";
      elements.connectionStatus.lastElementChild.textContent = window.MicroSOCAPI.USE_FAKE_DATA ? "Offline demo" : "Live";
      const mlOnline = Boolean(mlStatus && mlStatus.enabled && mlStatus.reachable);
      elements.mlStatusChip.className = `ml-status-chip ${mlOnline ? "ml-online" : "ml-offline"}`;
      elements.mlStatusChip.textContent = mlOnline ? "ML online" : "ML offline (rules only)";
      if (!window.MicroSOCAPI.USE_FAKE_DATA && mlStatus && mlStatus.enabled && !mlStatus.reachable) {
        elements.dataMode.textContent = "LIVE API · ML OFFLINE";
      } else if (!window.MicroSOCAPI.USE_FAKE_DATA && !mlStatus) {
        elements.dataMode.textContent = "LIVE API · ML STATUS UNAVAILABLE";
      }
    } catch (error) {
      elements.connectionStatus.className = "connection-indicator connection-offline";
      elements.connectionStatus.lastElementChild.textContent = "Backend offline";
      elements.mlStatusChip.className = "ml-status-chip ml-offline";
      elements.mlStatusChip.textContent = "ML offline (rules only)";
      elements.dataMode.textContent = "BACKEND OFFLINE";
      elements.pageError.hidden = false;
      elements.pageError.textContent = error.message || "Dashboard data could not be loaded.";
    } finally {
      isLoading = false;
      if (reloadRequested) {
        reloadRequested = false;
        window.setTimeout(loadDashboard, 0);
      }
    }
  }

  function updateRefreshTimer() {
    if (refreshTimer !== null) {
      window.clearInterval(refreshTimer);
      refreshTimer = null;
    }
    if (elements.autoRefresh.checked) {
      // Start a fixed cadence independent of request completion time. If one
      // poll is still running, loadDashboard queues one follow-up refresh.
      refreshTimer = window.setInterval(loadDashboard, 5000);
    }
  }

  [elements.attackFilter, elements.severityFilter, elements.statusFilter, elements.sourceFilter].forEach((filter) => {
    filter.addEventListener("change", applyFilters);
  });
  elements.ipFilter.addEventListener("input", applyFilters);
  elements.clearFilters.addEventListener("click", () => {
    elements.attackFilter.value = "all";
    elements.severityFilter.value = "all";
    elements.statusFilter.value = "all";
    elements.sourceFilter.value = "all";
    elements.ipFilter.value = "";
    applyFilters();
  });
  elements.detailClose.addEventListener("click", () => {
    if (typeof elements.detailDialog.close === "function") {
      elements.detailDialog.close();
    } else {
      elements.detailDialog.removeAttribute("open");
    }
  });
  elements.detailDialog.addEventListener("click", (event) => {
    if (event.target === elements.detailDialog) {
      if (typeof elements.detailDialog.close === "function") {
        elements.detailDialog.close();
      } else {
        elements.detailDialog.removeAttribute("open");
      }
    }
  });
  elements.autoRefresh.addEventListener("change", updateRefreshTimer);
  elements.testLogForm.addEventListener("submit", sendTestLog);

  loadDashboard();
  updateRefreshTimer();
})(window, document);
