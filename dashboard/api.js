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
      const response = await fetch(`${BASE_URL}${path}`);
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

  window.MicroSOCAPI = Object.freeze({
    BASE_URL,
    USE_FAKE_DATA,
    getIncidents,
    getStats,
    getPending,
    getMlStatus,
    getDetection,
  });
})(window);
