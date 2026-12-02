/* Dashboard data access for fake demos or the live backend. */
(function (window) {
  "use strict";

  const USE_FAKE_DATA = false;
  const API_BASE_URL = "http://localhost:8000";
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
    const response = await fetch(`${API_BASE_URL}${path}`);
    if (!response.ok) throw new Error(`Request failed (${response.status}): ${path}`);
    return response.json();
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

  window.MicroSOCAPI = Object.freeze({
    USE_FAKE_DATA,
    getIncidents,
    getStats,
    getPending,
  });
})(window);
