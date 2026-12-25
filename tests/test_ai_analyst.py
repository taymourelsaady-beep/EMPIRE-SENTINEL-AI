import unittest

from src.ai_analyst import (
    classify_ip,
    identify_port,
    determine_connection_direction,
    enrich_alert,
    calculate_contextual_risk,
    analyze_alert
)


class TestIPClassification(unittest.TestCase):
    def test_private_ip(self):
        self.assertEqual(classify_ip("192.168.1.1"), "PRIVATE")

    def test_public_ip(self):
        self.assertEqual(classify_ip("8.8.8.8"), "PUBLIC")

    def test_loopback_ip(self):
        self.assertEqual(classify_ip("127.0.0.1"), "LOOPBACK")

    def test_invalid_ip(self):
        self.assertEqual(classify_ip("invalid-ip"), "INVALID IP")

    def test_unknown_ip(self):
        self.assertEqual(classify_ip("Unknown"), "UNKNOWN")


class TestPortIdentification(unittest.TestCase):
    def test_ssh_port(self):
        self.assertEqual(identify_port(22)["service"], "SSH")

    def test_http_port(self):
        self.assertEqual(identify_port(80)["service"], "HTTP")

    def test_https_port(self):
        self.assertEqual(identify_port(443)["service"], "HTTPS")

    def test_unknown_high_port(self):
        self.assertEqual(
            identify_port(50000)["service"],
            "NON-WELL-KNOWN / UNIDENTIFIED"
        )

    def test_invalid_port(self):
        self.assertEqual(identify_port(70000)["service"], "INVALID PORT")


class TestConnectionDirection(unittest.TestCase):
    def test_outbound(self):
        self.assertEqual(
            determine_connection_direction("PRIVATE", "PUBLIC"),
            "OUTBOUND"
        )

    def test_inbound(self):
        self.assertEqual(
            determine_connection_direction("PUBLIC", "PRIVATE"),
            "INBOUND"
        )

    def test_internal(self):
        self.assertEqual(
            determine_connection_direction("PRIVATE", "PRIVATE"),
            "INTERNAL"
        )

    def test_external(self):
        self.assertEqual(
            determine_connection_direction("PUBLIC", "PUBLIC"),
            "EXTERNAL"
        )


class TestAlertEnrichment(unittest.TestCase):
    def test_enrich_alert(self):
        alert = {
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "protocol": "TCP"
        }

        result = enrich_alert(alert)

        self.assertEqual(result["source_ip_type"], "PRIVATE")
        self.assertEqual(result["destination_ip_type"], "PUBLIC")
        self.assertEqual(result["destination_service"], "HTTPS")
        self.assertEqual(result["connection_direction"], "OUTBOUND")


class TestContextualRisk(unittest.TestCase):
    def test_http_anomaly_risk(self):
        alert = {
            "signature": "SURICATA HTTP Response excessive header repetition",
            "severity": 3,
            "dest_port": 80
        }

        result = calculate_contextual_risk(
            alert, {"connection_direction": "OUTBOUND"}
        )

        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["risk_level"], "LOW")

    def test_high_risk_inbound_remote_access(self):
        alert = {
            "signature": "Possible exploit detected",
            "severity": 1,
            "dest_port": 22
        }

        result = calculate_contextual_risk(
            alert, {"connection_direction": "INBOUND"}
        )

        self.assertEqual(result["risk_score"], 80)
        self.assertEqual(result["risk_level"], "HIGH")


class TestCompleteAlertAnalysis(unittest.TestCase):
    def test_apt_alert_analysis(self):
        alert = {
            "signature": "APT User-Agent detected",
            "category": "Misc activity",
            "severity": 3,
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 80,
            "protocol": "TCP"
        }

        result = analyze_alert(alert)

        self.assertEqual(
            result["assessment"], "POSSIBLY EXPECTED ACTIVITY"
        )
        self.assertIn("risk_score", result)
        self.assertIn("risk_level", result)
        self.assertIn("risk_findings", result)
        self.assertTrue(result["evidence"])
        self.assertTrue(result["recommendation"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

import unittest

from src.ai_analyst import (
    classify_ip,
    identify_port,
    determine_connection_direction,
    enrich_alert,
    calculate_contextual_risk,
    analyze_alert
)


class TestIPClassification(unittest.TestCase):
    def test_private_ip(self):
        self.assertEqual(classify_ip("192.168.1.1"), "PRIVATE")

    def test_public_ip(self):
        self.assertEqual(classify_ip("8.8.8.8"), "PUBLIC")

    def test_loopback_ip(self):
        self.assertEqual(classify_ip("127.0.0.1"), "LOOPBACK")

    def test_invalid_ip(self):
        self.assertEqual(classify_ip("invalid-ip"), "INVALID IP")

    def test_unknown_ip(self):
        self.assertEqual(classify_ip("Unknown"), "UNKNOWN")


class TestPortIdentification(unittest.TestCase):
    def test_ssh_port(self):
        self.assertEqual(identify_port(22)["service"], "SSH")

    def test_http_port(self):
        self.assertEqual(identify_port(80)["service"], "HTTP")

    def test_https_port(self):
        self.assertEqual(identify_port(443)["service"], "HTTPS")

    def test_unknown_high_port(self):
        self.assertEqual(
            identify_port(50000)["service"],
            "NON-WELL-KNOWN / UNIDENTIFIED"
        )

    def test_invalid_port(self):
        self.assertEqual(identify_port(70000)["service"], "INVALID PORT")


class TestConnectionDirection(unittest.TestCase):
    def test_outbound(self):
        self.assertEqual(
            determine_connection_direction("PRIVATE", "PUBLIC"),
            "OUTBOUND"
        )

    def test_inbound(self):
        self.assertEqual(
            determine_connection_direction("PUBLIC", "PRIVATE"),
            "INBOUND"
        )

    def test_internal(self):
        self.assertEqual(
            determine_connection_direction("PRIVATE", "PRIVATE"),
            "INTERNAL"
        )

    def test_external(self):
        self.assertEqual(
            determine_connection_direction("PUBLIC", "PUBLIC"),
            "EXTERNAL"
        )


class TestAlertEnrichment(unittest.TestCase):
    def test_enrich_alert(self):
        alert = {
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "protocol": "TCP"
        }

        result = enrich_alert(alert)

        self.assertEqual(result["source_ip_type"], "PRIVATE")
        self.assertEqual(result["destination_ip_type"], "PUBLIC")
        self.assertEqual(result["destination_service"], "HTTPS")
        self.assertEqual(result["connection_direction"], "OUTBOUND")


class TestContextualRisk(unittest.TestCase):

    def test_http_anomaly_risk(self):
        alert = {
            "signature": "SURICATA HTTP Response excessive header repetition",
            "severity": 3,
            "dest_port": 80
        }

        result = calculate_contextual_risk(
            alert, {"connection_direction": "OUTBOUND"}
        )

        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["risk_level"], "LOW")

    def test_high_risk_inbound_remote_access(self):
        alert = {
            "signature": "Possible exploit detected",
            "severity": 1,
            "dest_port": 22
        }

        result = calculate_contextual_risk(
            alert, {"connection_direction": "INBOUND"}
        )

        self.assertEqual(result["risk_score"], 80)
        self.assertEqual(result["risk_level"], "HIGH")

    def test_risk_score_boundaries(self):

        cases = [
            (0, "INFO"),
            (14, "INFO"),
            (15, "LOW"),
            (34, "LOW"),
            (35, "MEDIUM"),
            (59, "MEDIUM"),
            (60, "HIGH"),
            (100, "HIGH")
        ]

        for score, expected_level in cases:

            with self.subTest(score=score):

                # Severity 2 contributes 15 points.
                # The remaining score is supplied by a controlled
                # synthetic enrichment setup.
                alert = {
                    "signature": "",
                    "severity": 0,
                    "dest_port": -1
                }

                if score == 0:
                    alert["severity"] = 0
                    enrichment = {"connection_direction": "OUTBOUND"}

                elif score == 15:
                    alert["severity"] = 2
                    enrichment = {"connection_direction": "OUTBOUND"}

                elif score == 25:
                    alert["severity"] = 3
                    alert["signature"] = "SURICATA HTTP Response excessive header repetition"
                    enrichment = {"connection_direction": "OUTBOUND"}

                else:
                    # Use a controlled mock of the score's rule inputs
                    # by combining available risk indicators.
                    alert["severity"] = 1 if score >= 60 else 2
                    alert["signature"] = (
                        "Possible exploit detected" if score >= 35 else ""
                    )
                    alert["dest_port"] = 22 if score >= 60 else -1
                    enrichment = {
                        "connection_direction": (
                            "INBOUND" if score >= 60 else "OUTBOUND"
                        )
                    }

                result = calculate_contextual_risk(alert, enrichment)

                self.assertEqual(
                    result["risk_level"],
                    expected_level
                )


class TestCompleteAlertAnalysis(unittest.TestCase):
    def test_apt_alert_analysis(self):
        alert = {
            "signature": "APT User-Agent detected",
            "category": "Misc activity",
            "severity": 3,
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 80,
            "protocol": "TCP"
        }

        result = analyze_alert(alert)

        self.assertEqual(
            result["assessment"], "POSSIBLY EXPECTED ACTIVITY"
        )
        self.assertIn("risk_score", result)
        self.assertIn("risk_level", result)
        self.assertIn("risk_findings", result)
        self.assertTrue(result["evidence"])
        self.assertTrue(result["recommendation"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
    def test_risk_score_boundaries(self):
        cases = [
            (0, "INFO"),
            (14, "INFO"),
            (15, "LOW"),
            (34, "LOW"),
            (35, "MEDIUM"),
            (59, "MEDIUM"),
            (60, "HIGH"),
            (100, "HIGH")
        ]

        for score, expected_level in cases:
            with self.subTest(score=score):
                self.assertEqual(
                    classify_risk_level(score),
                    expected_level
                )

import unittest

from src.ai_analyst import (
    classify_ip,
    identify_port,
    determine_connection_direction,
    enrich_alert,
    calculate_contextual_risk,
    analyze_alert,
    classify_risk_level
)


class TestIPClassification(unittest.TestCase):
    def test_private_ip(self):
        self.assertEqual(classify_ip("192.168.1.1"), "PRIVATE")

    def test_public_ip(self):
        self.assertEqual(classify_ip("8.8.8.8"), "PUBLIC")

    def test_loopback_ip(self):
        self.assertEqual(classify_ip("127.0.0.1"), "LOOPBACK")

    def test_invalid_ip(self):
        self.assertEqual(classify_ip("invalid-ip"), "INVALID IP")

    def test_unknown_ip(self):
        self.assertEqual(classify_ip("Unknown"), "UNKNOWN")


class TestPortIdentification(unittest.TestCase):
    def test_ssh_port(self):
        self.assertEqual(identify_port(22)["service"], "SSH")

    def test_http_port(self):
        self.assertEqual(identify_port(80)["service"], "HTTP")

    def test_https_port(self):
        self.assertEqual(identify_port(443)["service"], "HTTPS")

    def test_unknown_high_port(self):
        self.assertEqual(
            identify_port(50000)["service"],
            "NON-WELL-KNOWN / UNIDENTIFIED"
        )

    def test_invalid_port(self):
        self.assertEqual(identify_port(70000)["service"], "INVALID PORT")


class TestConnectionDirection(unittest.TestCase):
    def test_outbound(self):
        self.assertEqual(
            determine_connection_direction("PRIVATE", "PUBLIC"),
            "OUTBOUND"
        )

    def test_inbound(self):
        self.assertEqual(
            determine_connection_direction("PUBLIC", "PRIVATE"),
            "INBOUND"
        )

    def test_internal(self):
        self.assertEqual(
            determine_connection_direction("PRIVATE", "PRIVATE"),
            "INTERNAL"
        )

    def test_external(self):
        self.assertEqual(
            determine_connection_direction("PUBLIC", "PUBLIC"),
            "EXTERNAL"
        )


class TestAlertEnrichment(unittest.TestCase):
    def test_enrich_alert(self):
        alert = {
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "protocol": "TCP"
        }

        result = enrich_alert(alert)

        self.assertEqual(result["source_ip_type"], "PRIVATE")
        self.assertEqual(result["destination_ip_type"], "PUBLIC")
        self.assertEqual(result["destination_service"], "HTTPS")
        self.assertEqual(result["connection_direction"], "OUTBOUND")


class TestContextualRisk(unittest.TestCase):
    def test_http_anomaly_risk(self):
        alert = {
            "signature": "SURICATA HTTP Response excessive header repetition",
            "severity": 3,
            "dest_port": 80
        }

        result = calculate_contextual_risk(
            alert, {"connection_direction": "OUTBOUND"}
        )

        self.assertEqual(result["risk_score"], 25)
        self.assertEqual(result["risk_level"], "LOW")

    def test_high_risk_inbound_remote_access(self):
        alert = {
            "signature": "Possible exploit detected",
            "severity": 1,
            "dest_port": 22
        }

        result = calculate_contextual_risk(
            alert, {"connection_direction": "INBOUND"}
        )

        self.assertEqual(result["risk_score"], 80)
        self.assertEqual(result["risk_level"], "HIGH")

    def test_risk_score_boundaries(self):
        cases = [
            (0, "INFO"),
            (14, "INFO"),
            (15, "LOW"),
            (34, "LOW"),
            (35, "MEDIUM"),
            (59, "MEDIUM"),
            (60, "HIGH"),
            (100, "HIGH")
        ]

        for score, expected_level in cases:
            with self.subTest(score=score):
                self.assertEqual(
                    classify_risk_level(score),
                    expected_level
                )


class TestCompleteAlertAnalysis(unittest.TestCase):
    def test_apt_alert_analysis(self):
        alert = {
            "signature": "APT User-Agent detected",
            "category": "Misc activity",
            "severity": 3,
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 80,
            "protocol": "TCP"
        }

        result = analyze_alert(alert)

        self.assertEqual(
            result["assessment"], "POSSIBLY EXPECTED ACTIVITY"
        )
        self.assertIn("risk_score", result)
        self.assertIn("risk_level", result)
        self.assertIn("risk_findings", result)
        self.assertTrue(result["evidence"])
        self.assertTrue(result["recommendation"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
