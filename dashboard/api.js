/* Dashboard data access for live API data or an explicit offline demo. */
(function (window) {
  "use strict";

  const BASE_URL = "http://localhost:8000";
  const USE_FAKE_DATA = new URLSearchParams(window.location.search).get("fake") === "1";
  const fakeDataReady = USE_FAKE_DATA
    ? new Promise((resolve, reject) => {
        const script = document.createElement("script");
        script.src = "fake_data.js";
        script.onload = resolve;
        script.onerror = reject;
        document.head.appendChild(script);
      })
    : Promise.resolve();

  async function getJson(path) {
    try {
      const response = await fetch(`${BASE_URL}${path}`, { cache: "no-store" });
      if (!response.ok) throw new Error(`Request failed (${response.status}) for ${path}`);
      return await response.json();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(`Could not load ${path}: ${message}`);
    }
  }

  async function getIncidents() {
    if (USE_FAKE_DATA) {
      await fakeDataReady;
      return window.MicroSOCFakeData.incidents;
    }
    return getJson("/incidents");
  }

  async function getStats() {
    if (USE_FAKE_DATA) {
      await fakeDataReady;
      return window.MicroSOCFakeData.stats;
    }
    return getJson("/incidents/stats");
  }

  async function getPending() {
    if (USE_FAKE_DATA) {
      await fakeDataReady;
      return window.MicroSOCFakeData.pending;
    }
    return getJson("/approvals/pending");
  }

  async function getMlStatus() {
    if (USE_FAKE_DATA) {
      return { enabled: false, reachable: false, url: BASE_URL, mode: "offline demo" };
    }
    return getJson("/ml/status");
  }

  async function getDetection(id) {
    if (USE_FAKE_DATA) return null;
    return getJson(`/detections/${encodeURIComponent(id)}`);
  }

  async function getLog(id) {
    if (USE_FAKE_DATA) return null;
    const logs = await getLogs(100);
    return Array.isArray(logs)
      ? logs.find((log) => Number(log.id) === Number(id)) || null
      : null;
  }

  async function getLogs(limit = 12) {
    if (USE_FAKE_DATA) return [];
    return getJson(`/logs?limit=${encodeURIComponent(limit)}`);
  }

  async function postJson(path, body) {
    try {
      const response = await fetch(`${BASE_URL}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      let result = null;
      try {
        result = await response.json();
      } catch (error) {
        // Some error responses may not contain JSON.
      }
      if (!response.ok) {
        const detail = result && (result.detail || result.message);
        throw new Error(detail || `Request failed (${response.status}) for ${path}`);
      }
      return result;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      throw new Error(`Could not post ${path}: ${message}`);
    }
  }

  function postLog(log) {
    return postJson("/logs", log);
  }

  function postApproval(code, decision) {
    return postJson(`/approvals/${encodeURIComponent(code)}`, {
      decision,
      reviewer: "soc_analyst",
    });
  }

  window.MicroSOCAPI = Object.freeze({
    BASE_URL,
    USE_FAKE_DATA,
    getIncidents,
    getStats,
    getPending,
    getMlStatus,
    getDetection,
    getLog,
    getLogs,
    postLog,
    postApproval,
  });
})(window);
