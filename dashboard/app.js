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
    ruleCount: document.getElementById("rule-count"),
    mlCount: document.getElementById("ml-count"),
    averageMlScore: document.getElementById("average-ml-score"),
    threatRingLabel: document.getElementById("threat-ring-label"),
    threatRingFill: document.getElementById("threat-ring-fill"),
    eventsTotal: document.getElementById("events-total"),
    eventFeedList: document.getElementById("event-feed-list"),
    eventFeedUpdated: document.getElementById("event-feed-updated"),
    showingCount: document.getElementById("showing-count"),
    incidentsBody: document.getElementById("incidents-body"),
    testLogForm: document.getElementById("test-log-form"),
    testLogMessage: document.getElementById("test-log-message"),
    tableMessage: document.getElementById("table-message"),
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
    attackChart: document.getElementById("attack-chart"),
    attackChartFallback: document.getElementById("attack-chart-fallback"),
    severityChart: document.getElementById("severity-chart"),
    severityChartFallback: document.getElementById("severity-chart-fallback"),
    sourceChart: document.getElementById("source-chart"),
    sourceChartFallback: document.getElementById("source-chart-fallback"),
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

  let allIncidents = [];
  let allLogs = [];
  let attackChartInstance = null;
  let severityChartInstance = null;
  let sourceChartInstance = null;
  let refreshTimer = null;
  let isLoading = false;
  let reloadRequested = false;
  let lastRenderedRows = null;
  let lastRenderedStats = null;
  let currentPending = [];
  const approvalMessages = new Map();
  const approvalsInFlight = new Set();

  function readable(value) {
    if (value === null || value === undefined || value === "") return "—";
    const text = String(value);
    return LABELS[text] || text.replaceAll("_", " ");
  }

  function approvalLabel(incident) {
    if (incident.approval === "not_required" && incident.status === "open" && !incident.action) {
      return "Not reviewed";
    }
    return readable(incident.approval);
  }

  function makeCell(value, className) {
    const cell = document.createElement("td");
    cell.textContent = value;
    if (className) cell.className = className;
    return cell;
  }

  function makePill(value, kind) {
    const pill = document.createElement("span");
    pill.className = `pill ${kind}-${String(value).toLowerCase().replaceAll("_", "-")}`;
    pill.textContent = readable(value);
    return pill;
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

  function renderCounters(incidents, stats, logCount) {
    const byStatus = stats.by_status || {};
    const bySeverity = stats.by_severity || {};
    const bySource = stats.by_source || {};
    const total = Object.values(byStatus).reduce((sum, count) => sum + count, 0);
    elements.total.textContent = total;
    elements.open.textContent = byStatus.open || 0;
    elements.pending.textContent = byStatus.pending_approval || 0;
    elements.executed.textContent = byStatus.executed || 0;
    elements.failed.textContent = byStatus.failed || 0;
    const highCritical = (bySeverity.high || 0) + (bySeverity.critical || 0);
    elements.highCritical.textContent = highCritical;
    const threatPercent = total ? Math.round((highCritical / total) * 100) : 0;
    elements.threatRingLabel.textContent = `${threatPercent}%`;
    elements.threatRingFill.setAttribute("stroke-dashoffset", String(100 - threatPercent));
    elements.ruleCount.textContent = bySource.rule || 0;
    elements.mlCount.textContent = bySource.ml || 0;
    const averageMlScore = stats.avg_ml_score;
    elements.averageMlScore.textContent = averageMlScore === null || averageMlScore === undefined
      ? "—"
      : Number(averageMlScore).toFixed(4);
    elements.eventsTotal.textContent = `${logCount} logs · ${incidents.length} incidents`;
  }

  function renderEventFeed(logs, incidents) {
    elements.eventFeedList.replaceChildren();
    if (!logs.length) {
      const empty = document.createElement("li");
      empty.className = "event-feed-empty";
      empty.textContent = "No recent log events.";
      elements.eventFeedList.appendChild(empty);
    }

    const incidentByEvent = new Map(incidents.map((incident) => [Number(incident.event_id), incident]));
    logs.forEach((log) => {
      const row = document.createElement("li");
      row.className = "event-feed-item";

      const meta = document.createElement("span");
      meta.className = "event-feed-meta";
      const id = document.createElement("strong");
      id.textContent = `Event ${log.id}`;
      const timeIp = document.createElement("span");
      timeIp.textContent = `${formatTime(log.time)} · ${log.ip}`;
      meta.append(id, timeIp);

      const request = document.createElement("span");
      request.className = "event-feed-request";
      request.title = `${log.method} ${log.url}`;
      request.textContent = `${log.method} ${log.url} · HTTP ${log.status}`;

      const result = document.createElement("span");
      result.className = "event-feed-result";
      const incident = incidentByEvent.get(Number(log.id));
      if (log.blocked) result.textContent = "Blocked before classification";
      else if (log.rate_limited) result.textContent = "Rate limited before classification";
      else if (incident) result.textContent = `Detected ${readable(incident.attack_type)} · ${readable(incident.source || "rule")}`;
      else if (Date.now() - parseApiTime(log.time).getTime() < 10000) result.textContent = "Classification pending";
      else result.textContent = "Saved · no incident detected";

      row.append(meta, request, result);
      elements.eventFeedList.appendChild(row);
    });

    const updated = new Intl.DateTimeFormat(undefined, {
      hour: "2-digit", minute: "2-digit", second: "2-digit", timeZone: "Asia/Kolkata",
    }).format(new Date());
    elements.eventFeedUpdated.textContent = `Checked ${updated} IST`;
  }

  function countSummary(counts, labels) {
    return labels.map(([key, label]) => `${label}: ${counts[key] || 0}`).join(" · ");
  }

  function showChartFallback(canvas, fallback, text) {
    canvas.hidden = true;
    fallback.hidden = false;
    fallback.textContent = text;
  }

  function showChart(canvas, fallback, config) {
    canvas.hidden = false;
    fallback.hidden = true;
    try {
      return new window.Chart(canvas, config);
    } catch (error) {
      canvas.hidden = true;
      fallback.hidden = false;
      return null;
    }
  }

  function renderCharts(stats) {
    const attacks = stats.by_attack_type || {};
    const severities = stats.by_severity || {};
    const sources = stats.by_source || {};
    const attackLabels = [
      ["sqli", "SQL injection"],
      ["xss", "XSS"],
      ["brute_force", "Brute force"],
      ["traffic_spike", "Traffic spike"],
    ];
    const severityLabels = [
      ["low", "Low"],
      ["medium", "Medium"],
      ["high", "High"],
      ["critical", "Critical"],
    ];

    if (attackChartInstance) attackChartInstance.destroy();
    if (severityChartInstance) severityChartInstance.destroy();
    if (sourceChartInstance) sourceChartInstance.destroy();
    attackChartInstance = null;
    severityChartInstance = null;
    sourceChartInstance = null;

    if (typeof window.Chart !== "function") {
      showChartFallback(
        elements.attackChart,
        elements.attackChartFallback,
        `Chart.js is unavailable. ${countSummary(attacks, attackLabels)}.`,
      );
      showChartFallback(
        elements.severityChart,
        elements.severityChartFallback,
        `Chart.js is unavailable. ${countSummary(severities, severityLabels)}.`,
      );
      showChartFallback(
        elements.sourceChart,
        elements.sourceChartFallback,
        `Chart.js is unavailable. ${countSummary(sources, [["rule", "Rules"], ["ml", "LSTM"]])}.`,
      );
      return;
    }

    const theme = window.getComputedStyle(document.documentElement);
    const textColor = theme.getPropertyValue("--muted").trim() || "#7b786f";
    const gridColor = theme.getPropertyValue("--line").trim() || "#ecebe6";
    const cardColor = theme.getPropertyValue("--card").trim() || "#ffffff";
    attackChartInstance = showChart(elements.attackChart, elements.attackChartFallback, {
      type: "bar",
      data: {
        labels: attackLabels.map(([, label]) => label),
        datasets: [{
          label: "Incidents",
          data: attackLabels.map(([key]) => attacks[key] || 0),
          backgroundColor: ["#72a9ff", "#b39bff", "#55d6df", "#f4bd5e"],
          borderRadius: 5,
          maxBarThickness: 42,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: { color: textColor }, grid: { display: false } },
          y: {
            beginAtZero: true,
            ticks: { color: textColor, precision: 0 },
            grid: { color: gridColor },
          },
        },
      },
    });
    if (!attackChartInstance) {
      elements.attackChartFallback.textContent = `Chart unavailable. ${countSummary(attacks, attackLabels)}.`;
    }

    severityChartInstance = showChart(elements.severityChart, elements.severityChartFallback, {
      type: "doughnut",
      data: {
        labels: severityLabels.map(([, label]) => label),
        datasets: [{
          data: severityLabels.map(([key]) => severities[key] || 0),
          backgroundColor: ["#5dd6a0", "#f4d35e", "#fb923c", "#ff7585"],
          borderColor: cardColor,
          borderWidth: 3,
          hoverOffset: 5,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "66%",
        plugins: {
          legend: {
            position: "bottom",
            labels: { color: textColor, usePointStyle: true, boxWidth: 8, padding: 18 },
          },
        },
      },
    });
    if (!severityChartInstance) {
      elements.severityChartFallback.textContent = `Chart unavailable. ${countSummary(severities, severityLabels)}.`;
    }

    sourceChartInstance = showChart(elements.sourceChart, elements.sourceChartFallback, {
      type: "doughnut",
      data: {
        labels: ["Rules", "LSTM"],
        datasets: [{
          data: [sources.rule || 0, sources.ml || 0],
          backgroundColor: ["#72a9ff", "#b39bff"],
          borderColor: cardColor,
          borderWidth: 3,
          hoverOffset: 5,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: "66%",
        plugins: {
          legend: {
            position: "bottom",
            labels: { color: textColor, usePointStyle: true, boxWidth: 8, padding: 18 },
          },
        },
      },
    });
    if (!sourceChartInstance) {
      elements.sourceChartFallback.textContent = `Chart unavailable. ${countSummary(sources, [["rule", "Rules"], ["ml", "LSTM"]])}.`;
    }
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
      ? `LSTM output: ${readable(label)} · anomaly score ${score === null || score === undefined ? "unavailable" : Number(score).toFixed(4)}`
      : "LSTM output is unavailable for this incident.";
    elements.investigationSourceNote.textContent = source === "ml"
      ? "Detected by Varish's LSTM model."
      : String(reason || "").startsWith("Backend fallback rule:")
        ? "Detected by backend rules because the ML service was unavailable."
        : "Detected by Varish's ML rule engine.";
    elements.investigationSourceNote.className = `investigation-source-note source-note-${source}`;
  }

  function renderIncidents(incidents) {
    const rowsKey = JSON.stringify(incidents);
    elements.tableMessage.hidden = incidents.length > 0;
    elements.tableMessage.textContent = incidents.length
      ? ""
      : allIncidents.length === 0
        ? "No incidents yet. Load logs with send_logs.py"
        : "No incidents match these filters. Try changing or clearing your filters.";
    if (rowsKey === lastRenderedRows) return;
    lastRenderedRows = rowsKey;
    elements.incidentsBody.replaceChildren();

    incidents.forEach((incident) => {
      const row = document.createElement("tr");
      row.className = "incident-row";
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

      const timeCell = makeCell(formatTime(incident.created_at), "date-cell");
      const idCell = makeCell(incident.code, "incident-code");
      const attackCell = makeCell(readable(incident.attack_type), "attack-type");
      const severityCell = document.createElement("td");
      severityCell.appendChild(makePill(incident.severity, "severity"));
      const approvalCell = document.createElement("td");
      approvalCell.appendChild(makePill(approvalLabel(incident), "approval"));
      const statusCell = document.createElement("td");
      const statusPill = makePill(incident.status, "status");
      if (incident.approval === "approved" && incident.status === "failed") {
        statusPill.textContent = "Action failed";
        statusPill.title = "The analyst approved the action, but the response action or approval resume failed.";
      } else if (incident.approval === "approved" && incident.status === "executed") {
        statusPill.textContent = "Executed";
        statusPill.title = "The analyst approved the action and it completed successfully.";
      } else if (incident.approval === "not_required" && incident.status === "failed") {
        statusPill.textContent = "Response failed";
        statusPill.title = "No approval decision was requested; the response agent could not propose or complete an action.";
      }
      statusCell.appendChild(statusPill);
      const sourceCell = document.createElement("td");
      sourceCell.appendChild(makePill(incident.source || "rule", "source"));
      const mlScoreCell = document.createElement("td");
      mlScoreCell.className = "ml-score-cell";
      const mlScore = Number(incident.ml_score);
      if (incident.ml_score === null || incident.ml_score === undefined || !Number.isFinite(mlScore)) {
        mlScoreCell.textContent = "—";
      } else {
        const scoreBar = document.createElement("span");
        scoreBar.className = "ml-score-bar";
        scoreBar.setAttribute("role", "meter");
        scoreBar.setAttribute("aria-valuemin", "0");
        scoreBar.setAttribute("aria-valuemax", "1");
        scoreBar.setAttribute("aria-valuenow", String(Math.max(0, Math.min(1, mlScore))));
        scoreBar.setAttribute("aria-label", `LSTM anomaly score ${mlScore.toFixed(4)}; this is not model confidence`);
        scoreBar.title = "LSTM anomaly score (1 − P(normal)); this is not model confidence.";
        const scoreFill = document.createElement("span");
        scoreFill.style.width = `${Math.max(0, Math.min(100, mlScore * 100))}%`;
        scoreBar.appendChild(scoreFill);
        const scoreNumber = document.createElement("span");
        scoreNumber.className = "ml-score-number";
        scoreNumber.textContent = mlScore.toFixed(4);
        mlScoreCell.append(scoreBar, scoreNumber);
      }

      row.append(
        timeCell,
        idCell,
        makeCell(incident.ip, "ip-address"),
        attackCell,
        severityCell,
        makeCell(Number(incident.score).toFixed(4), "score-cell"),
        makeCell(readable(incident.action)),
        approvalCell,
        statusCell,
        sourceCell,
        mlScoreCell,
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
    elements.approvalList.replaceChildren();
    currentPending = pending;
    const pendingCodes = new Set(pending.map((item) => item.code));
    if (pending.length === 0 && approvalMessages.size === 0) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = "No approvals are waiting.";
      elements.approvalList.appendChild(empty);
      return;
    }

    pending.forEach((item) => {
      const card = document.createElement("article");
      card.className = "approval-card";

      const top = document.createElement("div");
      top.className = "approval-card-top";
      const code = document.createElement("strong");
      code.textContent = item.code;
      top.append(code, makePill(item.severity, "severity"));

      const ip = document.createElement("p");
      ip.className = "approval-ip";
      ip.textContent = item.ip;

      const action = document.createElement("p");
      action.className = "approval-action";
      action.textContent = `${readable(item.action)} requested`;

      const reason = document.createElement("p");
      reason.className = "approval-reason";
      reason.textContent = item.reason || "No action reason provided.";

      const proposedActionLabel = document.createElement("span");
      proposedActionLabel.className = "proposed-action-label";
      proposedActionLabel.textContent = "Proposed action";
      action.prepend(proposedActionLabel);

      const buttons = document.createElement("div");
      buttons.className = "approval-buttons";
      const approve = document.createElement("button");
      approve.type = "button";
      approve.textContent = "Approve";
      const reject = document.createElement("button");
      reject.type = "button";
      reject.textContent = "Reject";
      approve.disabled = reject.disabled = approvalsInFlight.has(item.code);
      approve.addEventListener("click", () => decideApproval(item, "approved"));
      reject.addEventListener("click", () => decideApproval(item, "rejected"));
      buttons.append(approve, reject);

      card.append(top, ip, action, reason, buttons);
      const message = approvalMessages.get(item.code);
      if (message) card.appendChild(makeApprovalMessage(message));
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
        ? `Log accepted as event ${eventId}. Checking classification…`
        : "Log accepted. Refreshing incidents…";
      if (eventId) {
        const outcome = await waitForTestLogOutcome(eventId);
        await refreshAfterAction();
        if (outcome.type === "incident") {
          elements.testLogMessage.textContent = `Event ${eventId} created ${outcome.incident.code}; dashboard refreshed.`;
        } else if (outcome.type === "blocked") {
          elements.testLogMessage.textContent = `Event ${eventId} was saved, but this IP is blocked, so classification was skipped. Use a different IP.`;
        } else if (outcome.type === "rate_limited") {
          elements.testLogMessage.textContent = `Event ${eventId} was saved, but this IP is rate-limited, so classification was skipped.`;
        } else {
          elements.testLogMessage.textContent = `Event ${eventId} was saved; no detection was produced, so there is no incident row to show.`;
        }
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

  async function waitForTestLogOutcome(eventId) {
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline) {
      const [log, incidents] = await Promise.all([
        window.MicroSOCAPI.getLog(eventId),
        window.MicroSOCAPI.getIncidents(),
      ]);
      if (log?.blocked) return { type: "blocked" };
      if (log?.rate_limited) return { type: "rate_limited" };
      const incident = incidents.find((item) => Number(item.event_id) === Number(eventId));
      if (incident) return { type: "incident", incident };
      await new Promise((resolve) => window.setTimeout(resolve, 500));
    }
    return { type: "none" };
  }

  async function loadDashboard() {
    if (isLoading) {
      reloadRequested = true;
      return;
    }
    isLoading = true;
    elements.dataMode.textContent = window.MicroSOCAPI.USE_FAKE_DATA ? "OFFLINE DEMO" : "LIVE API";
    try {
      const [incidents, stats, pending, logs] = await Promise.all([
        window.MicroSOCAPI.getIncidents(),
        window.MicroSOCAPI.getStats(),
        window.MicroSOCAPI.getPending(),
        window.MicroSOCAPI.getLogs(12),
      ]);
      if (!Array.isArray(incidents) || !Array.isArray(pending) || !Array.isArray(logs)) {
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
      allLogs = logs;
      renderCounters(incidents, stats, logs.length);
      renderEventFeed(allLogs, allIncidents);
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
      if (allIncidents.length === 0) {
        elements.tableMessage.hidden = false;
        elements.tableMessage.textContent = "Incident data is unavailable.";
      }
    } finally {
      isLoading = false;
      if (reloadRequested) {
        reloadRequested = false;
        window.setTimeout(loadDashboard, 0);
      } else if (elements.autoRefresh.checked) {
        scheduleNextRefresh();
      }
    }
  }

  function scheduleNextRefresh() {
    if (refreshTimer !== null) window.clearTimeout(refreshTimer);
    refreshTimer = window.setTimeout(() => {
      refreshTimer = null;
      loadDashboard();
    }, 5000);
  }

  function updateRefreshTimer() {
    if (refreshTimer !== null) {
      window.clearTimeout(refreshTimer);
      refreshTimer = null;
    }
    if (elements.autoRefresh.checked) {
      if (!isLoading) scheduleNextRefresh();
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
