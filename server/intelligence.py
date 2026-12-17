"""Deterministic incident analysis and capacity forecasting for SentinelX.

This module deliberately has no LLM or ML dependency. It turns telemetry into
explainable findings; it never executes remediation actions.
"""
from __future__ import annotations

from datetime import datetime, timezone
from math import isfinite
from typing import Any, Iterable


def _number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if isfinite(number) else None


def metric_observations(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    """Normalize supported SentinelX metric shapes into threshold observations."""
    observations: list[dict[str, Any]] = []

    cpu = _number(metrics.get("cpu_percent"))
    if cpu is None and isinstance(metrics.get("cpu"), dict):
        cpu = _number(metrics["cpu"].get("percent"))
    if cpu is not None:
        observations.append({
            "rule_key": "cpu.utilization",
            "title": "High CPU utilization",
            "metric": "cpu",
            "value": cpu,
            "warning": 80.0,
            "critical": 90.0,
            "unit": "%",
        })

    memory = metrics.get("memory")
    if isinstance(memory, dict):
        value = _number(memory.get("percent"))
        if value is not None:
            observations.append({
                "rule_key": "memory.utilization",
                "title": "High memory utilization",
                "metric": "memory",
                "value": value,
                "warning": 80.0,
                "critical": 90.0,
                "unit": "%",
            })

    disks = metrics.get("disk")
    if isinstance(disks, dict):
        for mountpoint, volume in disks.items():
            if not isinstance(volume, dict):
                continue
            value = _number(volume.get("percent"))
            if value is None:
                continue
            observations.append({
                "rule_key": f"disk.utilization:{str(mountpoint)[:180]}",
                "title": f"High disk utilization on {str(mountpoint)[:180]}",
                "metric": "disk",
                "dimension": str(mountpoint)[:180],
                "value": value,
                "warning": 80.0,
                "critical": 90.0,
                "unit": "%",
            })
    return observations


def evaluate_metric_rules(metrics: dict[str, Any]) -> list[dict[str, Any]]:
    """Return active threshold alerts. A metric below 80% produces no alert."""
    alerts = []
    for observation in metric_observations(metrics):
        value = observation["value"]
        if value >= observation["critical"]:
            severity, threshold = "critical", observation["critical"]
        elif value >= observation["warning"]:
            severity, threshold = "warning", observation["warning"]
        else:
            continue
        alerts.append({
            **observation,
            "severity": severity,
            "threshold": threshold,
            "message": (
                f'{observation["metric"]} utilization is {value:.1f}% '
                f'(threshold {threshold:.1f}%).'
            ),
        })
    return alerts


def analyze_alerts(alerts: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Create an evidence-backed, deterministic incident hypothesis."""
    items = list(alerts)
    if not items:
        return {
            "summary": "No active threshold alerts are associated with this incident.",
            "probable_cause": "No current cause can be inferred from the available alerts.",
            "evidence": [],
            "recommendations": [],
            "severity": "info",
        }

    metrics = {str(item.get("metric", "unknown")) for item in items}
    severity_rank = {"info": 0, "warning": 1, "high": 2, "critical": 3}
    severity = max(
        (str(item.get("severity", "warning")) for item in items),
        key=lambda value: severity_rank.get(value, 1),
    )
    evidence = [
        f'{item.get("title", item.get("rule_key", "Alert"))}: '
        f'{_number(item.get("value")) if _number(item.get("value")) is not None else "unknown"}'
        f'{item.get("unit", "%")} (threshold {item.get("threshold", "unknown")}{item.get("unit", "%")})'
        for item in items
    ]

    if len(metrics) > 1:
        cause = (
            "Multiple resource-pressure signals are present. The available telemetry "
            "does not prove a single root cause; investigate the highest and earliest "
            "resource trend first."
        )
    elif "disk" in metrics:
        cause = "Disk capacity pressure is the leading hypothesis for this incident."
    elif "memory" in metrics:
        cause = "Memory pressure is the leading hypothesis; check for a growing process or workload."
    elif "cpu" in metrics:
        cause = "CPU saturation is the leading hypothesis; inspect workload and process activity."
    else:
        cause = "The active alert pattern requires operator investigation."

    recommendations = []
    if "disk" in metrics:
        recommendations.append("Identify large or rapidly growing files and review retention; do not delete files automatically.")
    if "memory" in metrics:
        recommendations.append("Review top memory-consuming processes and compare usage over time.")
    if "cpu" in metrics:
        recommendations.append("Inspect CPU-consuming processes and correlate the increase with recent workload changes.")
    if len(metrics) > 1:
        recommendations.append("Check whether the resource signals began together before attributing causality.")
    recommendations.append("Validate the hypothesis against host logs and application health before remediation.")

    return {
        "summary": f"{len(items)} active alert(s) across {len(metrics)} resource category/categories.",
        "probable_cause": cause,
        "evidence": evidence,
        "recommendations": recommendations,
        "severity": severity,
    }


def forecast_series(
    samples: Iterable[tuple[float, float]],
    threshold: float = 90.0,
) -> dict[str, Any]:
    """Forecast a percentage threshold using least-squares linear regression.

    Input timestamps are Unix seconds. At least four samples spanning 15 minutes
    are required. The result is a trend estimate, not a guarantee of failure.
    """
    points = sorted(
        (float(timestamp), float(value))
        for timestamp, value in samples
        if _number(timestamp) is not None and _number(value) is not None
    )
    if len(points) < 4 or points[-1][0] - points[0][0] < 900:
        return {
            "status": "insufficient_data",
            "sample_count": len(points),
            "message": "At least four valid samples spanning 15 minutes are required.",
        }

    origin = points[0][0]
    xs = [(timestamp - origin) / 3600.0 for timestamp, _ in points]
    ys = [value for _, value in points]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    denominator = sum((x - mean_x) ** 2 for x in xs)
    if denominator <= 0:
        return {"status": "insufficient_data", "sample_count": len(points)}

    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denominator
    intercept = mean_y - slope * mean_x
    predicted = [intercept + slope * x for x in xs]
    residual = sum((actual - estimate) ** 2 for actual, estimate in zip(ys, predicted))
    total = sum((actual - mean_y) ** 2 for actual in ys)
    r_squared = 1.0 if total == 0 and residual == 0 else (0.0 if total == 0 else max(0.0, 1.0 - residual / total))

    if slope <= 0 or ys[-1] >= threshold:
        return {
            "status": "no_upward_capacity_risk",
            "sample_count": len(points),
            "slope_percent_per_hour": round(slope, 3),
            "r_squared": round(r_squared, 3),
        }

    hours_to_threshold = (threshold - ys[-1]) / slope
    if hours_to_threshold < 0:
        hours_to_threshold = 0.0
    eta = datetime.fromtimestamp(points[-1][0] + hours_to_threshold * 3600, timezone.utc).isoformat()
    confidence = "high" if len(points) >= 8 and r_squared >= 0.85 else (
        "medium" if len(points) >= 6 and r_squared >= 0.65 else "low"
    )
    return {
        "status": "risk_detected",
        "sample_count": len(points),
        "current_percent": round(ys[-1], 2),
        "threshold_percent": threshold,
        "slope_percent_per_hour": round(slope, 3),
        "estimated_hours_to_threshold": round(hours_to_threshold, 2),
        "estimated_threshold_time": eta,
        "r_squared": round(r_squared, 3),
        "confidence": confidence,
        "message": "Linear trend estimate only; validate against workload cycles and additional samples.",
    }
