/* Render the dashboard using only the API data layer. */
(function (window, document) {
  "use strict";

  const elements = {
    total: document.getElementById("total-count"),
    open: document.getElementById("open-count"),
    pending: document.getElementById("pending-count"),
    critical: document.getElementById("critical-count"),
    eventsTotal: document.getElementById("events-total"),
    showingCount: document.getElementById("showing-count"),
    incidentsBody: document.getElementById("incidents-body"),
    tableMessage: document.getElementById("table-message"),
    attackFilter: document.getElementById("filter-attack"),
    severityFilter: document.getElementById("filter-severity"),
    statusFilter: document.getElementById("filter-status"),
    ipFilter: document.getElementById("filter-ip"),
    clearFilters: document.getElementById("clear-filters"),
    approvalsTotal: document.getElementById("approvals-total"),
    approvalList: document.getElementById("approval-list"),
    pageError: document.getElementById("page-error"),
    dataMode: document.getElementById("data-mode"),
    detailDialog: document.getElementById("incident-dialog"),
    detailTitle: document.getElementById("detail-title"),
    detailFields: document.getElementById("detail-fields"),
    detailClose: document.getElementById("detail-close"),
  };

  const LABELS = {
    sqli: "SQLi",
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
  };

  let allIncidents = [];

  function readable(value) {
    if (value === null || value === undefined || value === "") return "—";
    const text = String(value);
    return LABELS[text] || text.replaceAll("_", " ");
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

  function openDetails(incident) {
    elements.detailTitle.textContent = incident.code || "Incident details";
    elements.detailFields.replaceChildren();

    Object.entries(incident).forEach(([field, value]) => {
      const label = document.createElement("dt");
      label.textContent = field.replaceAll("_", " ");
      const detail = document.createElement("dd");
      detail.textContent = value === null ? "null" : String(value);
      elements.detailFields.append(label, detail);
    });

    if (typeof elements.detailDialog.showModal === "function") {
      elements.detailDialog.showModal();
    } else {
      elements.detailDialog.setAttribute("open", "");
    }
  }

  function renderIncidents(incidents) {
    elements.incidentsBody.replaceChildren();
    elements.tableMessage.hidden = incidents.length > 0;
    elements.tableMessage.textContent = incidents.length
      ? ""
      : "No incidents match these filters. Try changing or clearing your filters.";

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
      approvalCell.appendChild(makePill(incident.approval, "approval"));
      const statusCell = document.createElement("td");
      statusCell.appendChild(makePill(incident.status, "status"));

      row.append(
        timeCell,
        idCell,
        makeCell(incident.ip, "ip-address"),
        attackCell,
        severityCell,
        makeCell(Number(incident.score).toFixed(2), "score-cell"),
        makeCell(readable(incident.action)),
        approvalCell,
        statusCell,
      );
      elements.incidentsBody.appendChild(row);
    });
  }

  function applyFilters() {
    const attackType = elements.attackFilter.value;
    const severity = elements.severityFilter.value;
    const status = elements.statusFilter.value;
    const ipSearch = elements.ipFilter.value.trim().toLowerCase();

    const filtered = allIncidents
      .filter((incident) => attackType === "all" || incident.attack_type === attackType)
      .filter((incident) => severity === "all" || incident.severity === severity)
      .filter((incident) => status === "all" || incident.status === status)
      .filter((incident) => !ipSearch || String(incident.ip).toLowerCase().includes(ipSearch))
      .sort((left, right) => new Date(right.created_at) - new Date(left.created_at));

    elements.showingCount.textContent = `Showing ${filtered.length} of ${allIncidents.length}`;
    renderIncidents(filtered);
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
      allIncidents = incidents;
      renderCounters(incidents, stats, pending);
      applyFilters();
      renderApprovals(pending);
    } catch (error) {
      elements.pageError.hidden = false;
      elements.pageError.textContent = error.message || "Dashboard data could not be loaded.";
      elements.tableMessage.hidden = false;
      elements.tableMessage.textContent = "Incident data is unavailable.";
    }
  }

  [elements.attackFilter, elements.severityFilter, elements.statusFilter].forEach((filter) => {
    filter.addEventListener("change", applyFilters);
  });
  elements.ipFilter.addEventListener("input", applyFilters);
  elements.clearFilters.addEventListener("click", () => {
    elements.attackFilter.value = "all";
    elements.severityFilter.value = "all";
    elements.statusFilter.value = "all";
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

  loadDashboard();
})(window, document);
