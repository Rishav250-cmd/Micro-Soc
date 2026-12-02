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
    autoRefresh: document.getElementById("auto-refresh-toggle"),
    lastUpdated: document.getElementById("last-updated"),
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
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "—";
    return new Intl.DateTimeFormat(undefined, {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    }).format(date);
  }

  function renderCounters(incidents, stats) {
    const byStatus = stats.by_status || {};
    const bySeverity = stats.by_severity || {};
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
      reject.disabled = true;
      reject.textContent = "Reject";
      buttons.append(approve, reject);

      card.append(top, ip, pa, pr, reason, buttons);
      elements.approvalList.appendChild(card);
    });
  }

  async function loadDashboard() {
    if (isLoading) return;
    isLoading = true;
    elements.dataMode.textContent = window.MicroSOCAPI.USE_FAKE_DATA ? "FAKE DATA" : "LIVE API";
    try {
      const [incidents, stats, pending] = await Promise.all([
        window.MicroSOCAPI.getIncidents(),
        window.MicroSOCAPI.getStats(),
        window.MicroSOCAPI.getPending(),
      ]);
      allIncidents = incidents;
      renderCounters(incidents, stats);
      renderCharts(stats);
      applyFilters();
      renderApprovals(pending);
      elements.approvalsTotal.textContent = pending.length;
      elements.lastUpdated.textContent = `Updated ${new Date().toLocaleTimeString()}`;
      elements.pageError.hidden = true;
    } catch (error) {
      elements.pageError.hidden = false;
      elements.pageError.textContent = error.message || "Dashboard data could not be loaded.";
    } finally {
      isLoading = false;
    }
  }

  function updateRefreshTimer() {
    if (refreshTimer !== null) {
      window.clearInterval(refreshTimer);
      refreshTimer = null;
    }
    if (elements.autoRefresh.checked) {
      refreshTimer = window.setInterval(loadDashboard, 5000);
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
  elements.autoRefresh.addEventListener("change", updateRefreshTimer);

  loadDashboard();
  updateRefreshTimer();
})(window, document);
