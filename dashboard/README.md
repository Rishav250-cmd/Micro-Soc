# MicroSOC Dashboard

A plain HTML, CSS, and JavaScript dashboard with no build step. It loads live
backend incidents by default. Chart.js is loaded from CDNJS;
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

`api.js` uses `http://localhost:8000` for `/incidents`, `/incidents/stats`,
`/approvals/pending`, and `/ml/status`. The offline demo is selected only by
adding `?fake=1` to the dashboard URL; its script is loaded on demand.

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

The fake source in `fake_data.js` stays available for offline demos. The live
dashboard reads the `sqli` attack label and incident fields returned by the backend.
