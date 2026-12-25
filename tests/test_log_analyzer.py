
import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            with self.assertRaises(FileNotFoundError):
                log_analyzer.analyze_logs()
if __name__ == "__main__":
    unittest.main(verbosity=2)

import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        with patch.object(
            log_analyzer,
            "LOG_FILE",
            "/this/path/does/not/exist/eve.json"
        ):
            with self.assertRaises(FileNotFoundError):
                log_analyzer.analyze_logs()

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)

import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Suricata log file not found",
            output.getvalue()
        )

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)

import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Suricata log file not found",
            output.getvalue()
        )

    def test_empty_log_file(self):

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "empty_eve.json"
            report_file = temporary_path / "reports" / "empty_report.txt"

            log_file.write_text("")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 0", report)
            self.assertIn("Total alerts: 0", report)
            self.assertIn("Flow events: 0", report)

            self.assertIn("HIGH: 0", report)
            self.assertIn("MEDIUM: 0", report)
            self.assertIn("LOW: 0", report)
            self.assertIn("UNKNOWN: 0", report)

            self.assertIn("Total events: 0", console_output)
            self.assertIn("Alerts: 0", console_output)
            self.assertIn("Flows: 0", console_output)

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)

import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Suricata log file not found",
            output.getvalue()
        )

    def test_empty_log_file(self):

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "empty_eve.json"
            report_file = temporary_path / "reports" / "empty_report.txt"

            log_file.write_text("")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 0", report)
            self.assertIn("Total alerts: 0", report)
            self.assertIn("Flow events: 0", report)

            self.assertIn("HIGH: 0", report)
            self.assertIn("MEDIUM: 0", report)
            self.assertIn("LOW: 0", report)
            self.assertIn("UNKNOWN: 0", report)

            self.assertIn("Total events: 0", console_output)
            self.assertIn("Alerts: 0", console_output)
            self.assertIn("Flows: 0", console_output)

    def test_alert_with_missing_fields(self):

        incomplete_alert_event = {
            "event_type": "alert",
            "alert": {}
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "incomplete_eve.json"
            report_file = temporary_path / "reports" / "incomplete_report.txt"

            log_file.write_text(
                json.dumps(incomplete_alert_event) + "\n"
            )

            output = io.StringIO()

            mock_analysis = {
                "signature": "Unknown",
                "assessment": "INSUFFICIENT DATA",
                "confidence": "LOW",
                "risk_score": 0,
                "risk_level": "INFO",
                "evidence": [],
                "risk_findings": [],
                "explanation": "Insufficient alert information.",
                "recommendation": "Collect more event details."
            }

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 1", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Signature: Unknown", report)
            self.assertIn("AI Risk Score: 0/100", report)

            self.assertIn("Alerts: 1", console_output)

            mock_analyzer.assert_called_once()

            analyzer_input = mock_analyzer.call_args.args[0]

            self.assertEqual(analyzer_input["signature"], "Unknown")
            self.assertEqual(analyzer_input["category"], "Unknown")
            self.assertEqual(analyzer_input["severity"], 0)
            self.assertEqual(analyzer_input["src_ip"], "Unknown")
            self.assertEqual(analyzer_input["dest_ip"], "Unknown")

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)


import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Suricata log file not found",
            output.getvalue()
        )

    def test_permission_error(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/protected/eve.json"
            ),
            patch(
                "builtins.open",
                side_effect=PermissionError
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Permission denied",
            output.getvalue()
        )

    def test_empty_log_file(self):

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "empty_eve.json"
            report_file = temporary_path / "reports" / "empty_report.txt"

            log_file.write_text("")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 0", report)
            self.assertIn("Total alerts: 0", report)
            self.assertIn("Flow events: 0", report)

            self.assertIn("HIGH: 0", report)
            self.assertIn("MEDIUM: 0", report)
            self.assertIn("LOW: 0", report)
            self.assertIn("UNKNOWN: 0", report)

            self.assertIn("Total events: 0", console_output)
            self.assertIn("Alerts: 0", console_output)
            self.assertIn("Flows: 0", console_output)

    def test_alert_with_missing_fields(self):

        incomplete_alert_event = {
            "event_type": "alert",
            "alert": {}
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "incomplete_eve.json"
            report_file = temporary_path / "reports" / "incomplete_report.txt"

            log_file.write_text(
                json.dumps(incomplete_alert_event) + "\n"
            )

            output = io.StringIO()

            mock_analysis = {
                "signature": "Unknown",
                "assessment": "INSUFFICIENT DATA",
                "confidence": "LOW",
                "risk_score": 0,
                "risk_level": "INFO",
                "evidence": [],
                "risk_findings": [],
                "explanation": "Insufficient alert information.",
                "recommendation": "Collect more event details."
            }

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 1", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Signature: Unknown", report)
            self.assertIn("AI Risk Score: 0/100", report)

            self.assertIn("Alerts: 1", console_output)

            mock_analyzer.assert_called_once()

            analyzer_input = mock_analyzer.call_args.args[0]

            self.assertEqual(analyzer_input["signature"], "Unknown")
            self.assertEqual(analyzer_input["category"], "Unknown")
            self.assertEqual(analyzer_input["severity"], 0)
            self.assertEqual(analyzer_input["src_ip"], "Unknown")
            self.assertEqual(analyzer_input["dest_ip"], "Unknown")

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)

import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Suricata log file not found",
            output.getvalue()
        )

    def test_permission_error(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/protected/eve.json"
            ),
            patch(
                "builtins.open",
                side_effect=PermissionError
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Permission denied",
            output.getvalue()
        )

    def test_empty_log_file(self):

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "empty_eve.json"
            report_file = temporary_path / "reports" / "empty_report.txt"

            log_file.write_text("")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 0", report)
            self.assertIn("Total alerts: 0", report)
            self.assertIn("Flow events: 0", report)

            self.assertIn("HIGH: 0", report)
            self.assertIn("MEDIUM: 0", report)
            self.assertIn("LOW: 0", report)
            self.assertIn("UNKNOWN: 0", report)

            self.assertIn("Total events: 0", console_output)
            self.assertIn("Alerts: 0", console_output)
            self.assertIn("Flows: 0", console_output)

    def test_alert_with_missing_fields(self):

        incomplete_alert_event = {
            "event_type": "alert",
            "alert": {}
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "incomplete_eve.json"
            report_file = temporary_path / "reports" / "incomplete_report.txt"

            log_file.write_text(
                json.dumps(incomplete_alert_event) + "\n"
            )

            output = io.StringIO()

            mock_analysis = {
                "signature": "Unknown",
                "assessment": "INSUFFICIENT DATA",
                "confidence": "LOW",
                "risk_score": 0,
                "risk_level": "INFO",
                "evidence": [],
                "risk_findings": [],
                "explanation": "Insufficient alert information.",
                "recommendation": "Collect more event details."
            }

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 1", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Signature: Unknown", report)
            self.assertIn("AI Risk Score: 0/100", report)

            self.assertIn("Alerts: 1", console_output)

            mock_analyzer.assert_called_once()

            analyzer_input = mock_analyzer.call_args.args[0]

            self.assertEqual(analyzer_input["signature"], "Unknown")
            self.assertEqual(analyzer_input["category"], "Unknown")
            self.assertEqual(analyzer_input["severity"], 0)
            self.assertEqual(analyzer_input["src_ip"], "Unknown")
            self.assertEqual(analyzer_input["dest_ip"], "Unknown")

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)

import io
import json
import tempfile
import unittest

from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from src import log_analyzer


class TestSeverityClassification(unittest.TestCase):

    def test_classify_severity(self):
        cases = [
            (1, "HIGH"),
            (2, "MEDIUM"),
            (3, "LOW"),
            (0, "UNKNOWN"),
            (None, "UNKNOWN")
        ]

        for severity, expected in cases:
            with self.subTest(severity=severity):
                self.assertEqual(
                    log_analyzer.classify_severity(severity),
                    expected
                )


class TestLogProcessing(unittest.TestCase):

    def test_missing_log_file(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/this/path/does/not/exist/eve.json"
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Suricata log file not found",
            output.getvalue()
        )

    def test_permission_error(self):

        output = io.StringIO()

        with (
            patch.object(
                log_analyzer,
                "LOG_FILE",
                "/protected/eve.json"
            ),
            patch(
                "builtins.open",
                side_effect=PermissionError
            ),
            redirect_stdout(output)
        ):
            result = log_analyzer.analyze_logs()

        self.assertIsNone(result)

        self.assertIn(
            "ERROR: Permission denied",
            output.getvalue()
        )

    def test_empty_log_file(self):

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "empty_eve.json"
            report_file = temporary_path / "reports" / "empty_report.txt"

            log_file.write_text("")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 0", report)
            self.assertIn("Total alerts: 0", report)
            self.assertIn("Flow events: 0", report)

            self.assertIn("HIGH: 0", report)
            self.assertIn("MEDIUM: 0", report)
            self.assertIn("LOW: 0", report)
            self.assertIn("UNKNOWN: 0", report)

            self.assertIn("Total events: 0", console_output)
            self.assertIn("Alerts: 0", console_output)
            self.assertIn("Flows: 0", console_output)

    def test_alert_with_missing_fields(self):

        incomplete_alert_event = {
            "event_type": "alert",
            "alert": {}
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "incomplete_eve.json"
            report_file = temporary_path / "reports" / "incomplete_report.txt"

            log_file.write_text(
                json.dumps(incomplete_alert_event) + "\n"
            )

            output = io.StringIO()

            mock_analysis = {
                "signature": "Unknown",
                "assessment": "INSUFFICIENT DATA",
                "confidence": "LOW",
                "risk_score": 0,
                "risk_level": "INFO",
                "evidence": [],
                "risk_findings": [],
                "explanation": "Insufficient alert information.",
                "recommendation": "Collect more event details."
            }

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 1", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Signature: Unknown", report)
            self.assertIn("AI Risk Score: 0/100", report)

            self.assertIn("Alerts: 1", console_output)

            mock_analyzer.assert_called_once()

            analyzer_input = mock_analyzer.call_args.args[0]

            self.assertEqual(analyzer_input["signature"], "Unknown")
            self.assertEqual(analyzer_input["category"], "Unknown")
            self.assertEqual(analyzer_input["severity"], 0)
            self.assertEqual(analyzer_input["src_ip"], "Unknown")
            self.assertEqual(analyzer_input["dest_ip"], "Unknown")

    def test_multiple_alerts(self):

        first_alert = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "First synthetic alert",
                "category": "Test category",
                "severity": 1
            }
        }

        second_alert = {
            "event_type": "alert",
            "src_ip": "192.168.1.10",
            "dest_ip": "1.1.1.1",
            "src_port": 51000,
            "dest_port": 80,
            "proto": "TCP",
            "alert": {
                "signature": "Second synthetic alert",
                "category": "Test category",
                "severity": 2
            }
        }

        first_analysis = {
            "signature": "First synthetic alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 75,
            "risk_level": "HIGH",
            "evidence": ["First synthetic evidence"],
            "risk_findings": ["First synthetic finding"],
            "explanation": "First synthetic explanation.",
            "recommendation": "First synthetic recommendation."
        }

        second_analysis = {
            "signature": "Second synthetic alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "MEDIUM",
            "risk_score": 40,
            "risk_level": "MEDIUM",
            "evidence": ["Second synthetic evidence"],
            "risk_findings": ["Second synthetic finding"],
            "explanation": "Second synthetic explanation.",
            "recommendation": "Second synthetic recommendation."
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "multiple_alerts.json"
            report_file = temporary_path / "reports" / "multiple_report.txt"

            events = [
                json.dumps(first_alert),
                json.dumps(second_alert)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    side_effect=[first_analysis, second_analysis]
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 2", report)
            self.assertIn("Total alerts: 2", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("MEDIUM: 1", report)

            self.assertIn("First synthetic alert", report)
            self.assertIn("Second synthetic alert", report)

            self.assertIn("AI Risk Score: 75/100", report)
            self.assertIn("AI Risk Score: 40/100", report)

            self.assertIn("Alerts: 2", console_output)

            mock_analyzer.assert_has_calls([
                unittest.mock.call({
                    "signature": "First synthetic alert",
                    "category": "Test category",
                    "severity": 1,
                    "src_ip": "10.0.2.15",
                    "dest_ip": "8.8.8.8",
                    "src_port": 50000,
                    "dest_port": 443,
                    "protocol": "TCP"
                }),
                unittest.mock.call({
                    "signature": "Second synthetic alert",
                    "category": "Test category",
                    "severity": 2,
                    "src_ip": "192.168.1.10",
                    "dest_ip": "1.1.1.1",
                    "src_port": 51000,
                    "dest_port": 80,
                    "protocol": "TCP"
                })
            ])

            self.assertEqual(mock_analyzer.call_count, 2)

    def test_analyze_logs_and_generate_report(self):

        alert_event = {
            "event_type": "alert",
            "src_ip": "10.0.2.15",
            "dest_ip": "8.8.8.8",
            "src_port": 50000,
            "dest_port": 443,
            "proto": "TCP",
            "alert": {
                "signature": "Test security alert",
                "category": "Test category",
                "severity": 1
            }
        }

        flow_event = {
            "event_type": "flow"
        }

        other_event = {
            "event_type": "dns"
        }

        mock_analysis = {
            "signature": "Test security alert",
            "assessment": "TEST ASSESSMENT",
            "confidence": "HIGH",
            "risk_score": 42,
            "risk_level": "MEDIUM",
            "evidence": ["Synthetic test evidence"],
            "risk_findings": ["Synthetic test finding"],
            "explanation": "Synthetic test explanation",
            "recommendation": "Synthetic test recommendation"
        }

        with tempfile.TemporaryDirectory() as temporary_directory:

            temporary_path = Path(temporary_directory)

            log_file = temporary_path / "test_eve.json"
            report_file = temporary_path / "reports" / "test_report.txt"

            events = [
                json.dumps(alert_event),
                json.dumps(flow_event),
                "THIS IS NOT VALID JSON",
                json.dumps(other_event)
            ]

            log_file.write_text("\n".join(events) + "\n")

            output = io.StringIO()

            with (
                patch.object(log_analyzer, "LOG_FILE", str(log_file)),
                patch.object(log_analyzer, "REPORT_FILE", report_file),
                patch.object(
                    log_analyzer,
                    "analyze_alert",
                    return_value=mock_analysis
                ) as mock_analyzer,
                redirect_stdout(output)
            ):
                log_analyzer.analyze_logs()

            self.assertTrue(report_file.exists())

            report = report_file.read_text()
            console_output = output.getvalue()

            self.assertIn("Total events: 3", report)
            self.assertIn("Total alerts: 1", report)
            self.assertIn("Flow events: 1", report)
            self.assertIn("HIGH: 1", report)
            self.assertIn("Test security alert", report)
            self.assertIn("AI Risk Score: 42/100", report)

            self.assertIn("Total events: 3", console_output)
            self.assertIn("Alerts: 1", console_output)
            self.assertIn("Flows: 1", console_output)

            mock_analyzer.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
