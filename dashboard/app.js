/* Render the dashboard using only the API data layer. */
(function (window, document) {
  "use strict";

  const elements = {
    total: document.getElementById("total-count"),
    open: document.getElementById("open-count"),
    pending: document.getElementById("pending-count"),
    critical: document.getElementById("critical-count"),
    eventsTotal: document.getElementById("events-total"),
    incidentsBody: document.getElementById("incidents-body"),
    tableMessage: document.getElementById("table-message"),
    approvalsTotal: document.getElementById("approvals-total"),
    approvalList: document.getElementById("approval-list"),
    pageError: document.getElementById("page-error"),
    dataMode: document.getElementById("data-mode"),
  };

  function readable(value) {
    return String(value || "—").replaceAll("_", " ");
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
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(date);
  }

  function renderCounters(incidents, stats, pending) {
    const total = Object.values(stats.by_status || {}).reduce((sum, count) => sum + count, 0);
    elements.total.textContent = total;
    elements.open.textContent = (stats.by_status || {}).open || 0;
    elements.pending.textContent = pending.length;
    elements.critical.textContent = (stats.by_severity || {}).critical || 0;
    elements.eventsTotal.textContent = `${incidents.length} events`;
    elements.approvalsTotal.textContent = pending.length;
  }

  function renderIncidents(incidents) {
    elements.incidentsBody.replaceChildren();
    elements.tableMessage.hidden = incidents.length > 0;
    elements.tableMessage.textContent = incidents.length ? "" : "No incidents to display.";

    incidents.forEach((incident) => {
      const row = document.createElement("tr");
      const idCell = makeCell(incident.code, "incident-code");
      const attackCell = makeCell(readable(incident.attack_type), "attack-type");
      const severityCell = document.createElement("td");
      severityCell.appendChild(makePill(incident.severity, "severity"));
      const approvalCell = document.createElement("td");
      approvalCell.appendChild(makePill(incident.approval, "approval"));
      const statusCell = document.createElement("td");
      statusCell.appendChild(makePill(incident.status, "status"));

      row.append(
        idCell,
        attackCell,
        makeCell(incident.ip, "ip-address"),
        severityCell,
        makeCell(Number(incident.score).toFixed(2), "score-cell"),
        makeCell(readable(incident.action)),
        approvalCell,
        statusCell,
        makeCell(formatTime(incident.created_at), "date-cell"),
      );
      elements.incidentsBody.appendChild(row);
    });
  }

  function renderApprovals(pending) {
    elements.approvalList.replaceChildren();
    if (pending.length === 0) {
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

      card.append(top, ip, action, reason);
      elements.approvalList.appendChild(card);
    });
  }

  async function loadDashboard() {
    elements.dataMode.textContent = window.MicroSOCAPI.USE_FAKE_DATA ? "FAKE DATA" : "LIVE API";
    try {
      const [incidents, stats, pending] = await Promise.all([
        window.MicroSOCAPI.getIncidents(),
        window.MicroSOCAPI.getStats(),
        window.MicroSOCAPI.getPending(),
      ]);
      renderCounters(incidents, stats, pending);
      renderIncidents(incidents);
      renderApprovals(pending);
    } catch (error) {
      elements.pageError.hidden = false;
      elements.pageError.textContent = error.message || "Dashboard data could not be loaded.";
      elements.tableMessage.hidden = false;
      elements.tableMessage.textContent = "Incident data is unavailable.";
    }
  }

  loadDashboard();
})(window, document);
