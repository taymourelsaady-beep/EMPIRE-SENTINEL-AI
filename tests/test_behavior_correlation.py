import unittest

from src.behavior_analyzer import correlate_behavior_anomalies


class TestBehaviorCorrelation(unittest.TestCase):

    def test_empty_findings(self):
        results = correlate_behavior_anomalies([])
        self.assertEqual(results, [])

    def test_single_anomaly(self):
        findings = [
            {
                "source_ip": "192.168.1.10",
                "severity": "MEDIUM",
                "anomaly_type": "SOURCE_IP_ALERT_SPIKE",
            }
        ]

        results = correlate_behavior_anomalies(findings)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.10")
        self.assertEqual(results[0]["anomaly_count"], 1)

    def test_multiple_anomalies_same_ip(self):
        findings = [
            {
                "source_ip": "192.168.1.10",
                "severity": "MEDIUM",
                "anomaly_type": "SOURCE_IP_ALERT_SPIKE",
            },
            {
                "source_ip": "192.168.1.10",
                "severity": "HIGH",
                "anomaly_type": "TIME_WINDOW_SPIKE",
            },
        ]

        results = correlate_behavior_anomalies(findings)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["anomaly_count"], 2)
        self.assertEqual(
            len(results[0]["anomaly_types"]), 2
        )

    def test_different_ips_remain_separate(self):
        findings = [
            {
                "source_ip": "192.168.1.10",
                "severity": "MEDIUM",
                "anomaly_type": "SOURCE_IP_ALERT_SPIKE",
            },
            {
                "source_ip": "192.168.1.20",
                "severity": "HIGH",
                "anomaly_type": "TIME_WINDOW_SPIKE",
            },
        ]

        results = correlate_behavior_anomalies(findings)

        self.assertEqual(len(results), 2)

    def test_risk_score_is_bounded(self):
        findings = [
            {
                "source_ip": "192.168.1.10",
                "severity": "HIGH",
                "anomaly_type": "SOURCE_IP_ALERT_SPIKE",
            }
            for _ in range(10)
        ]

        results = correlate_behavior_anomalies(findings)

        self.assertGreaterEqual(results[0]["risk_score"], 0)
        self.assertLessEqual(results[0]["risk_score"], 100)

    def test_invalid_findings_ignored(self):
        findings = [
            None,
            {},
            {
                "source_ip": "invalid-ip",
                "severity": "HIGH",
                "anomaly_type": "SOURCE_IP_ALERT_SPIKE",
            },
        ]

        results = correlate_behavior_anomalies(findings)

        self.assertEqual(results, [])


if __name__ == "__main__":
    unittest.main()
