/* Dashboard data access. Fake data is enabled until backend wiring is requested. */
(function (window) {
  "use strict";

  const USE_FAKE_DATA = true;
  const API_BASE_URL = "http://localhost:8000";

  async function getIncidents() {
    if (USE_FAKE_DATA) return window.MicroSOCFakeData.incidents;

    // Placeholder for: GET http://localhost:8000/incidents
    // const response = await fetch(`${API_BASE_URL}/incidents`);
    // if (!response.ok) throw new Error("Could not load incidents");
    // return response.json();
    throw new Error(`Live incidents are not connected yet (${API_BASE_URL}/incidents).`);
  }

  async function getStats() {
    if (USE_FAKE_DATA) return window.MicroSOCFakeData.stats;

    // Placeholder for: GET http://localhost:8000/incidents/stats
    // const response = await fetch(`${API_BASE_URL}/incidents/stats`);
    // if (!response.ok) throw new Error("Could not load incident stats");
    // return response.json();
    throw new Error(`Live stats are not connected yet (${API_BASE_URL}/incidents/stats).`);
  }

  async function getPending() {
    if (USE_FAKE_DATA) return window.MicroSOCFakeData.pending;

    // Placeholder for: GET http://localhost:8000/approvals/pending
    // const response = await fetch(`${API_BASE_URL}/approvals/pending`);
    // if (!response.ok) throw new Error("Could not load pending approvals");
    // return response.json();
    throw new Error(`Live approvals are not connected yet (${API_BASE_URL}/approvals/pending).`);
  }

  window.MicroSOCAPI = Object.freeze({
    USE_FAKE_DATA,
    getIncidents,
    getStats,
    getPending,
  });
})(window);
