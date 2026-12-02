# MicroSOC Dashboard

A plain HTML, CSS, and JavaScript dashboard with no build step. It starts with
40 deterministic fake incidents and fake stats. Chart.js is loaded from CDNJS;
the charts show text summaries if that CDN cannot be reached.

## Open the dashboard

Open `index.html` directly in a browser. The classic script files are loaded in
order, so the page works from a local file without a development server.

## Data layer

`app.js` loads incidents, statistics, and pending approvals only through
`api.js`:

- `getIncidents()` returns Incident records.
- `getStats()` returns `by_status`, `by_attack_type`, and `by_severity` count maps,
  matching the backend's `/incidents/stats` response.
- `getPending()` returns the backend-style pending approval items with `code`,
  `ip`, `action`, `reason`, and `severity`.

`USE_FAKE_DATA` in `api.js` is `true`. The corresponding real backend endpoints
are documented as commented placeholders; live requests are not wired yet.
The planned backend base URL is `http://localhost:8000`.

The six summary counters and both charts use `getStats()`. The attack type bar
chart and severity doughnut chart read the backend-shaped `by_attack_type` and
`by_severity` maps. Auto-refresh is on by default and reloads the data layer
every five seconds; use the toggle beside the page title to pause it. Approval
items come from `getPending()`. Approve and Reject are disabled and marked
"Connected on Day 3"; they do not call an approval endpoint.

The events table sorts newest first. Attack type, severity, status, and IP
filters combine, and selecting an incident row opens a detail dialog with all
incident fields. The Investigation section is a placeholder for the Day 3
explanation integration.

Each fake incident uses the shared Incident fields: `id`, `code`, `event_id`,
`ip`, `attack_type`, `severity`, `score`, `action`, `action_reason`, `approval`,
`status`, `verified`, and `created_at`. The data includes the four attack types,
four severities, multiple approval and status values, and a pending approval
queue.

The dashboard is a read-only display. Approval actions are not connected.

## Day 3 backend connection

When the backend integration is ready, set `USE_FAKE_DATA` to `false` in
`api.js` and wire the commented GET placeholders to `/incidents`,
`/incidents/stats`, and `/approvals/pending` at `http://localhost:8000`. The
fake source in `fake_data.js` can stay available for offline demos.
