"""Run and evaluate the repeatable MicroSOC hybrid detection dataset."""

import argparse
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

try:
    import requests
except ImportError:  # Keep the failure message useful on a fresh checkout.
    requests = None  # type: ignore[assignment]


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = ROOT / "log_generator" / "export.py"
DATASET = ROOT / "log_generator" / "logs.json"
REPORT = ROOT / "docs" / "eval_hybrid.md"
CLASSES = ("normal", "sqli", "xss", "brute_force", "traffic_spike")
SOURCES = ("rule", "ml", "hybrid")


def _setting(name: str, default: str) -> str:
    """Read a setting from the process or project/backend env files."""
    if name in os.environ:
        return os.environ[name]
    for env_file in (ROOT / ".env", ROOT / "backend" / ".env"):
        if not env_file.is_file():
            continue
        for line in env_file.read_text(encoding="utf-8").splitlines():
            key, separator, value = line.partition("=")
            if separator and key.strip() == name:
                return value.strip().strip("\"'")
    return default


def _get_json(url: str, timeout: float = 5.0) -> dict[str, Any]:
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    if not isinstance(payload, dict):
        raise ValueError(f"Expected a JSON object from {url}")
    return payload


def _generate_dataset() -> list[dict[str, Any]]:
    """Always build a fresh, deterministic seed-777 dataset."""
    subprocess.run(
        [sys.executable, str(GENERATOR), "--seed", "777", "--output-dir", str(DATASET.parent)],
        cwd=ROOT,
        check=True,
    )
    with DATASET.open(encoding="utf-8") as dataset_file:
        logs = json.load(dataset_file)
    if not isinstance(logs, list) or any(not isinstance(log, dict) for log in logs):
        raise ValueError(f"{DATASET} must contain a JSON list of logs")
    return sorted(logs, key=lambda log: log["time"])


def _metrics(logs: list[dict[str, Any]], detections: list[dict[str, Any]], source: str) -> dict[str, Any]:
    """Treat an event as normal for a source unless that source detected it."""
    detection_by_event = {int(row["event_id"]): row for row in detections}
    event_ids = {int(log["_event_id"]) for log in logs}
    selected = {
        event_id: row
        for event_id, row in detection_by_event.items()
        if event_id in event_ids and row.get("source") == source
    }

    per_class: dict[str, dict[str, float | int]] = {}
    for label in CLASSES:
        tp = fp = fn = 0
        for log in logs:
            truth = log.get("label") or "normal"
            detection = selected.get(int(log["_event_id"]))
            predicted = detection.get("attack_type") if detection else "normal"
            if predicted not in CLASSES:
                predicted = "normal"
            if truth == label and predicted == label:
                tp += 1
            elif truth != label and predicted == label:
                fp += 1
            elif truth == label and predicted != label:
                fn += 1
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        per_class[label] = {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "tp": tp,
            "fp": fp,
            "fn": fn,
        }

    errors = []
    for log in logs:
        event_id = int(log["_event_id"])
        truth = log.get("label") or "normal"
        detection = selected.get(event_id)
        predicted = detection.get("attack_type") if detection else "normal"
        if predicted not in CLASSES:
            predicted = "normal"
        if truth != predicted:
            errors.append({"event_id": event_id, "ip": log.get("ip", ""), "url": log.get("url", ""),
                           "truth": truth, "predicted": predicted})

    fp_examples = [error for error in errors if error["predicted"] != "normal"][:10]
    miss_examples = [error for error in errors if error["truth"] != "normal" and error["predicted"] != error["truth"]][:10]
    return {
        "counts": Counter(row.get("source", "rule") for row in selected.values()),
        "classes": per_class,
        "macro_f1": sum(item["f1"] for item in per_class.values()) / len(CLASSES),
        "false_positives": fp_examples,
        "misses": miss_examples,
    }


def _format_report(
    logs: list[dict[str, Any]],
    detections: list[dict[str, Any]],
    results: dict[str, dict[str, Any]],
    status: dict[str, Any],
    generated_at: str,
) -> str:
    lines = [
        "# Hybrid detection evaluation",
        "",
        f"- Generated: {generated_at}",
        f"- Dataset: `{DATASET.relative_to(ROOT)}` (seed 777; {len(logs)} logs)",
        f"- ML status before run: enabled `{status.get('enabled')}`, reachable `{status.get('reachable')}`, mode `{status.get('mode')}`",
        "- A mode counts only detections whose `source` exactly matches that mode; events without a matching detection are predicted as `normal`.",
        "- Per-class metrics use one-vs-rest labels from each input log. Macro F1 is the unweighted mean across the five classes.",
        "",
        "## Detection counts by source",
        "",
        "| Source | Detections |",
        "| --- | ---: |",
    ]
    source_counts = Counter(row.get("source", "rule") for row in detections)
    for source in SOURCES:
        lines.append(f"| {source} | {source_counts[source]} |")
    lines.extend(["", "## Per-class precision, recall, and F1", "", "| Source | Class | Precision | Recall | F1 | TP | FP | FN |", "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |"])
    for source in SOURCES:
        for label in CLASSES:
            item = results[source]["classes"][label]
            lines.append(f"| {source} | {label} | {item['precision']:.3f} | {item['recall']:.3f} | {item['f1']:.3f} | {item['tp']} | {item['fp']} | {item['fn']} |")
        lines.append(f"| {source} | **Macro F1** | — | — | **{results[source]['macro_f1']:.3f}** | — | — | — |")

    comparison = results["hybrid"]["macro_f1"] >= results["rule"]["macro_f1"]
    lines.extend([
        "",
        "## Comparison",
        "",
        f"Hybrid macro F1 is **{results['hybrid']['macro_f1']:.3f}** versus rules-only **{results['rule']['macro_f1']:.3f}**. Hybrid is at least as good as rules alone: **{'YES' if comparison else 'NO'}**.",
    ])
    for title, key in (("False positives (up to 10 per source)", "false_positives"), ("Misses (up to 10 per source)", "misses")):
        lines.extend(["", f"## {title}", ""])
        for source in SOURCES:
            lines.extend([f"### {source}", "", "| Event | IP | Truth | Predicted | URL |", "| ---: | --- | --- | --- | --- |"])
            examples = results[source][key]
            if not examples:
                lines.append("| — | — | — | — | No examples |")
            for item in examples:
                url = str(item["url"]).replace("|", "\\|")
                lines.append(f"| {item['event_id']} | {item['ip']} | {item['truth']} | {item['predicted']} | {url} |")
    lines.append("")
    return "\n".join(lines)


def run(args: argparse.Namespace) -> int:
    if requests is None:
        print("Install requests before running: python -m pip install requests", file=sys.stderr)
        return 1

    backend = args.backend.rstrip("/")
    try:
        status = _get_json(f"{backend}/ml/status")
    except Exception as error:
        print(f"Could not read {backend}/ml/status: {error}", file=sys.stderr)
        print("ML reachability is unknown; backend must be reachable before logs can be sent.", file=sys.stderr)
        return 1

    ml_reachable = bool(status.get("enabled") and status.get("reachable"))
    if not ml_reachable:
        print("WARNING: ML is disabled or unreachable; this run will evaluate rules-only fallback.", file=sys.stderr)
    mode = status.get("mode", "stateful")
    if status.get("enabled") and mode == "stateful":
        print("Stateful ML reminder: restart the ML service before every dataset load to clear per-IP history.")

    max_runs = max(0, int(_setting("AGENT_MAX_RUNS", "20")))
    auto_agent = _setting("AUTO_RUN_AGENT", "true").strip().lower() in {"1", "true", "yes", "on"}
    if auto_agent and max_runs > 0:
        print(f"WARNING: AUTO_RUN_AGENT is enabled (AGENT_MAX_RUNS={max_runs}). One POST batch preserves the backend's per-request cap.")
    if status.get("enabled") and mode == "stateful" and ml_reachable and not args.confirm_ml_restart:
        print("Dataset was not sent. Restart the ML service, then rerun with --confirm-ml-restart.")
        return 2

    try:
        logs = _generate_dataset()
    except (OSError, ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        print(f"Could not generate/load the seed-777 dataset: {error}", file=sys.stderr)
        return 1

    print(f"Loaded {len(logs)} logs from {DATASET.relative_to(ROOT)} in time order.")
    baseline_metrics = None
    if ml_reachable:
        try:
            baseline_metrics = _get_json(f"{status['url'].rstrip('/')}/metrics").get("total_logs_scanned")
        except Exception as error:
            print(f"WARNING: could not read ML metrics before upload: {error}", file=sys.stderr)

    try:
        # The backend resets its AGENT_MAX_RUNS counter per request, so submit
        # one ordered batch to keep the configured cap effective for the run.
        print(f"Uploading batch 1/1 ({len(logs)} logs)...")
        response = requests.post(f"{backend}/logs", json=logs, timeout=args.upload_timeout)
        response.raise_for_status()
        ids = response.json().get("ids")
        if not isinstance(ids, list) or len(ids) != len(logs):
            raise ValueError("Backend response did not return one event ID per submitted log")
    except Exception as error:
        print(f"Upload failed: {error}", file=sys.stderr)
        return 1
    for log, event_id in zip(logs, ids):
        log["_event_id"] = int(event_id)
    print(f"Upload progress: {len(ids)}/{len(logs)} logs accepted (100%).")

    if ml_reachable and isinstance(baseline_metrics, int):
        deadline = time.monotonic() + args.ml_wait
        try:
            log_response = requests.get(f"{backend}/logs", params={"limit": len(ids)}, timeout=30)
            log_response.raise_for_status()
            stored_logs = log_response.json()
            expected = sum(1 for row in stored_logs if int(row["id"]) in set(ids) and not row.get("blocked", False))
        except Exception:
            # Generated datasets normally contain no blocked source IPs.
            expected = len(ids)
        while time.monotonic() < deadline:
            try:
                current = _get_json(f"{status['url'].rstrip('/')}/metrics", timeout=2).get("total_logs_scanned")
                completed = max(0, int(current) - baseline_metrics)
                print(f"ML processing: {min(completed, expected)}/{expected}", end="\r", flush=True)
                if completed >= expected:
                    print(f"ML processing: {expected}/{expected}")
                    break
            except Exception:
                pass
            time.sleep(2)
        else:
            print("\nWARNING: ML processing did not finish before the wait limit; report includes currently stored detections.")

    try:
        response = requests.get(f"{backend}/detections", params={"limit": max(len(ids), 1)}, timeout=30)
        response.raise_for_status()
        rows = response.json()
        event_ids = {int(event_id) for event_id in ids}
        detections = [row for row in rows if int(row["event_id"]) in event_ids]
    except Exception as error:
        print(f"Could not fetch detections for this run: {error}", file=sys.stderr)
        return 1

    results = {source: _metrics(logs, detections, source) for source in SOURCES}
    report = _format_report(logs, detections, results, status, time.strftime("%Y-%m-%d %H:%M:%S %Z"))
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(report, encoding="utf-8")
    print("\nDetections by source:")
    counts = Counter(row.get("source", "rule") for row in detections)
    for source in SOURCES:
        print(f"  {source}: {counts[source]}")
    for source in SOURCES:
        print(f"{source} macro F1: {results[source]['macro_f1']:.3f}")
    print(f"Hybrid at least as good as rules alone: {'YES' if results['hybrid']['macro_f1'] >= results['rule']['macro_f1'] else 'NO'}")
    print(f"Saved detailed tables and up to 10 false positives/misses per source to {REPORT.relative_to(ROOT)}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate, submit, and evaluate the MicroSOC seed-777 dataset.")
    parser.add_argument("--backend", default="http://localhost:8000", help="backend base URL")
    parser.add_argument("--ml-wait", type=float, default=600, help="maximum seconds to wait for ML background processing")
    parser.add_argument("--upload-timeout", type=float, default=300, help="POST timeout in seconds")
    parser.add_argument("--confirm-ml-restart", action="store_true", help="confirm the stateful ML service was restarted for this dataset")
    return run(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
