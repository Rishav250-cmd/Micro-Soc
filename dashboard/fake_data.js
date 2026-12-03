/* Deterministic browser-only demo data. Incident objects use the shared fields. */
(function (window) {
  "use strict";

  const attackTypes = ["sqli", "xss", "brute_force", "traffic_spike"];
  const severities = ["low", "medium", "high", "critical"];
  const pendingIndexes = new Set([2, 8, 14, 20, 26, 32, 38]);
  const normalStatuses = ["open", "executed", "failed", "closed"];
  const actions = ["alert", "rate_limit", "block_ip"];

  function getActionReason(attackType, action) {
    if (action === null) return null;
    const reasons = {
      sqli: "SQL injection pattern matched in a request.",
      xss: "Script content matched in a request.",
      brute_force: "Repeated failed login attempts from this IP.",
      traffic_spike: "Request volume exceeded the configured threshold.",
    };
    return `${action.replaceAll("_", " ")}: ${reasons[attackType]}`;
  }

  function makeIncident(index) {
    const number = 1001 + index;
    const attackType = attackTypes[index % attackTypes.length];
    const severity = severities[(index * 3 + Math.floor(index / 4)) % severities.length];
    const isPending = pendingIndexes.has(index);
    const status = isPending ? "pending_approval" : normalStatuses[index % normalStatuses.length];

    let approval = "not_required";
    let action = null;
    if (isPending) {
      approval = "pending";
      action = index % 2 === 0 ? "block_ip" : "rate_limit";
    } else if (status === "executed" || status === "failed") {
      approval = index % 3 === 0 ? "approved" : "not_required";
      action = actions[index % actions.length];
    } else if (status === "closed") {
      approval = index % 2 === 0 ? "rejected" : "not_required";
      action = index % 2 === 0 ? "block_ip" : "alert";
    } else if (status === "open") {
      action = index % 3 === 0 ? "alert" : null;
    }

    const day = 2 - Math.floor(index / 16);
    const hour = 8 + (index * 3) % 12;
    const minute = (index * 7) % 60;
    const createdAt = new Date(Date.UTC(2026, 11, Math.max(day, 1), hour, minute));

    return {
      id: number,
      code: `inc_${number}`,
      event_id: `evt_${number}`,
      ip: `198.51.${(index % 2) * 2}.${10 + index}`,
      attack_type: attackType,
      severity,
      score: Number((0.61 + ((index * 17) % 38) / 100).toFixed(2)),
      source: "rule",
      ml_score: null,
      ml_label: null,
      action,
      action_reason: getActionReason(attackType, action),
      approval,
      status,
      verified: status === "executed" || status === "closed" ? "yes" : "no",
      created_at: createdAt.toISOString(),
    };
  }

  const incidents = Array.from({ length: 40 }, (_, index) => makeIncident(index));

  function countBy(field) {
    return incidents.reduce((counts, incident) => {
      const value = incident[field];
      counts[value] = (counts[value] || 0) + 1;
      return counts;
    }, {});
  }

  const stats = {
    by_status: countBy("status"),
    by_attack_type: countBy("attack_type"),
    by_severity: countBy("severity"),
    by_source: countBy("source"),
    avg_ml_score: null,
  };

  const pending = incidents
    .filter((incident) => incident.approval === "pending" && incident.status === "pending_approval")
    .map((incident) => ({
      code: incident.code,
      ip: incident.ip,
      action: incident.action,
      reason: incident.action_reason,
      severity: incident.severity,
    }));

  window.MicroSOCFakeData = Object.freeze({ incidents, stats, pending });
})(window);
