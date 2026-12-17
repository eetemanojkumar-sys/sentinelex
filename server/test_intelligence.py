"""Unit tests for deterministic SentinelX incident intelligence."""
import unittest
from datetime import datetime, timezone

from server.intelligence import analyze_alerts, evaluate_metric_rules, forecast_series


class MetricRuleTests(unittest.TestCase):
    def test_cpu_warning_and_critical_thresholds(self):
        self.assertEqual(evaluate_metric_rules({"cpu_percent": 84})[0]["severity"], "warning")
        self.assertEqual(evaluate_metric_rules({"cpu_percent": 94})[0]["severity"], "critical")
        self.assertEqual(evaluate_metric_rules({"cpu_percent": 45}), [])

    def test_disk_rules_are_per_mountpoint(self):
        alerts = evaluate_metric_rules({
            "disk": {"/": {"percent": 91}, "/data": {"percent": 82}}
        })
        self.assertEqual({item["rule_key"] for item in alerts},
                         {"disk.utilization:/", "disk.utilization:/data"})
        self.assertEqual({item["severity"] for item in alerts}, {"warning", "critical"})


class IncidentAnalysisTests(unittest.TestCase):
    def test_correlated_resource_alerts_include_evidence_and_safe_actions(self):
        analysis = analyze_alerts([
            {"metric": "memory", "severity": "critical", "title": "High memory",
             "value": 94, "threshold": 90, "unit": "%"},
            {"metric": "disk", "severity": "warning", "title": "Disk high",
             "value": 83, "threshold": 80, "unit": "%"},
        ])
        self.assertEqual(analysis["severity"], "critical")
        self.assertEqual(len(analysis["evidence"]), 2)
        self.assertTrue(any("do not delete" in item for item in analysis["recommendations"]))


class ForecastTests(unittest.TestCase):
    def test_forecasts_increasing_capacity_usage(self):
        start = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
        samples = [(start + index * 1800, 60 + index * 2) for index in range(6)]
        result = forecast_series(samples)
        self.assertEqual(result["status"], "risk_detected")
        self.assertAlmostEqual(result["slope_percent_per_hour"], 4.0)
        self.assertGreater(result["estimated_hours_to_threshold"], 0)

    def test_requires_minimum_history(self):
        start = 100000.0
        result = forecast_series([(start + i * 60, 50 + i) for i in range(4)])
        self.assertEqual(result["status"], "insufficient_data")


if __name__ == "__main__":
    unittest.main()
