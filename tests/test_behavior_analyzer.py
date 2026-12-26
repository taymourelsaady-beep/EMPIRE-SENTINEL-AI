from src.behavior_analyzer import detect_time_window_alert_spikes

import unittest

from src.behavior_analyzer import (
    detect_source_ip_spikes,
    detect_destination_port_diversity,
    detect_protocol_diversity,
)


class TestSourceIPSpikes(unittest.TestCase):

    def test_detect_repeated_alerts(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.10"}
            for _ in range(5)
        ]

        results = detect_source_ip_spikes(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.10")
        self.assertEqual(results[0]["alert_count"], 5)
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_severity_spike(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.20"}
            for _ in range(10)
        ]

        results = detect_source_ip_spikes(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_normal_activity(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.30"}
            for _ in range(4)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_custom_threshold(self):
        events = [
            {"event_type": "alert", "src_ip": "10.0.0.5"}
            for _ in range(3)
        ]

        results = detect_source_ip_spikes(events, threshold=3)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 3)

    def test_invalid_source_ip_ignored(self):
        events = [
            {"event_type": "alert", "src_ip": "invalid-ip"}
            for _ in range(10)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_unspecified_source_ip_ignored(self):
        events = [
            {"event_type": "alert", "src_ip": "0.0.0.0"}
            for _ in range(10)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {"event_type": "flow", "src_ip": "192.168.1.40"}
            for _ in range(10)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_multiple_source_ips(self):
        events = (
            [
                {"event_type": "alert", "src_ip": "192.168.1.50"}
                for _ in range(5)
            ]
            + [
                {"event_type": "alert", "src_ip": "192.168.1.60"}
                for _ in range(3)
            ]
        )

        results = detect_source_ip_spikes(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.50")

    def test_empty_events(self):
        self.assertEqual(detect_source_ip_spikes([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_source_ip_spikes([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(TypeError):
            detect_source_ip_spikes([], threshold=2.5)


class TestDestinationPortDiversity(unittest.TestCase):

    def test_detect_multiple_destination_ports(self):
        ports = [22, 80, 443, 445, 8080]

        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.100",
                "dest_port": port,
            }
            for port in ports
        ]

        results = detect_destination_port_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.100")
        self.assertEqual(results[0]["unique_port_count"], 5)
        self.assertEqual(results[0]["destination_ports"], sorted(ports))
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_port_diversity(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.101",
                "dest_port": port,
            }
            for port in range(1, 11)
        ]

        results = detect_destination_port_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_repeated_destination_port_counted_once(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.102",
                "dest_port": 80,
            }
            for _ in range(10)
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_normal_port_diversity(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.103",
                "dest_port": port,
            }
            for port in [80, 443, 8080]
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_custom_threshold(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.104",
                "dest_port": port,
            }
            for port in [21, 22, 23]
        ]

        results = detect_destination_port_diversity(events, threshold=3)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_port_count"], 3)

    def test_invalid_destination_ports_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.105",
                "dest_port": port,
            }
            for port in [0, 65536, "invalid", None, True]
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {
                "event_type": "flow",
                "src_ip": "192.168.1.106",
                "dest_port": port,
            }
            for port in [22, 80, 443, 445, 8080]
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_multiple_source_ips(self):
        events = (
            [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.107",
                    "dest_port": port,
                }
                for port in [22, 80, 443, 445, 8080]
            ]
            + [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.108",
                    "dest_port": port,
                }
                for port in [80, 443]
            ]
        )

        results = detect_destination_port_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.107")

    def test_empty_events(self):
        self.assertEqual(detect_destination_port_diversity([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_destination_port_diversity([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(TypeError):
            detect_destination_port_diversity([], threshold=2.5)


class TestProtocolDiversity(unittest.TestCase):

    def test_detect_multiple_protocols(self):
        protocols = ["TCP", "UDP", "ICMP"]

        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.200",
                "proto": protocol,
            }
            for protocol in protocols
        ]

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_protocol_count"], 3)
        self.assertEqual(results[0]["protocols"], sorted(protocols))
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_protocol_diversity(self):
        protocols = ["TCP", "UDP", "ICMP", "ICMPV6"]

        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.201",
                "proto": protocol,
            }
            for protocol in protocols
        ]

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_repeated_protocol_counted_once(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.202",
                "proto": "TCP",
            }
            for _ in range(10)
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_normal_protocol_diversity(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.203", "proto": "TCP"},
            {"event_type": "alert", "src_ip": "192.168.1.203", "proto": "UDP"},
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_custom_threshold(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.204",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP"]
        ]

        results = detect_protocol_diversity(events, threshold=2)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_protocol_count"], 2)

    def test_invalid_protocols_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.205",
                "proto": protocol,
            }
            for protocol in ["", "UNKNOWN", "INVALID", None, 123]
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {
                "event_type": "flow",
                "src_ip": "192.168.1.206",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP", "ICMP"]
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_invalid_source_ip_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "invalid-ip",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP", "ICMP"]
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_protocols_are_case_insensitive(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "tcp"},
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "udp"},
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "icmp"},
        ]

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["protocols"], ["ICMP", "TCP", "UDP"])

    def test_multiple_source_ips(self):
        events = (
            [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.208",
                    "proto": protocol,
                }
                for protocol in ["TCP", "UDP", "ICMP"]
            ]
            + [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.209",
                    "proto": "TCP",
                }
            ]
        )

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.208")

    def test_empty_events(self):
        self.assertEqual(detect_protocol_diversity([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_protocol_diversity([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(TypeError):
            detect_protocol_diversity([], threshold=2.5)


if __name__ == "__main__":
    unittest.main()

import unittest

from src.behavior_analyzer import (
    detect_source_ip_spikes,
    detect_destination_port_diversity,
    detect_protocol_diversity,
)


class TestSourceIPSpikes(unittest.TestCase):

    def test_detect_repeated_alerts(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.10"}
            for _ in range(5)
        ]

        results = detect_source_ip_spikes(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.10")
        self.assertEqual(results[0]["alert_count"], 5)
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_severity_spike(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.20"}
            for _ in range(10)
        ]

        results = detect_source_ip_spikes(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_normal_activity(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.30"}
            for _ in range(4)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_custom_threshold(self):
        events = [
            {"event_type": "alert", "src_ip": "10.0.0.5"}
            for _ in range(3)
        ]

        results = detect_source_ip_spikes(events, threshold=3)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 3)

    def test_invalid_source_ip_ignored(self):
        events = [
            {"event_type": "alert", "src_ip": "invalid-ip"}
            for _ in range(10)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_unspecified_source_ip_ignored(self):
        events = [
            {"event_type": "alert", "src_ip": "0.0.0.0"}
            for _ in range(10)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {"event_type": "flow", "src_ip": "192.168.1.40"}
            for _ in range(10)
        ]

        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_multiple_source_ips(self):
        events = (
            [
                {"event_type": "alert", "src_ip": "192.168.1.50"}
                for _ in range(5)
            ]
            + [
                {"event_type": "alert", "src_ip": "192.168.1.60"}
                for _ in range(3)
            ]
        )

        results = detect_source_ip_spikes(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.50")

    def test_empty_events(self):
        self.assertEqual(detect_source_ip_spikes([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_source_ip_spikes([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(ValueError):
            detect_source_ip_spikes([], threshold=2.5)


class TestDestinationPortDiversity(unittest.TestCase):

    def test_detect_multiple_destination_ports(self):
        ports = [22, 80, 443, 445, 8080]

        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.100",
                "dest_port": port,
            }
            for port in ports
        ]

        results = detect_destination_port_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.100")
        self.assertEqual(results[0]["unique_port_count"], 5)
        self.assertEqual(results[0]["destination_ports"], sorted(ports))
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_port_diversity(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.101",
                "dest_port": port,
            }
            for port in range(1, 11)
        ]

        results = detect_destination_port_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_repeated_destination_port_counted_once(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.102",
                "dest_port": 80,
            }
            for _ in range(10)
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_normal_port_diversity(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.103",
                "dest_port": port,
            }
            for port in [80, 443, 8080]
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_custom_threshold(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.104",
                "dest_port": port,
            }
            for port in [21, 22, 23]
        ]

        results = detect_destination_port_diversity(events, threshold=3)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_port_count"], 3)

    def test_invalid_destination_ports_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.105",
                "dest_port": port,
            }
            for port in [0, 65536, "invalid", None, True]
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {
                "event_type": "flow",
                "src_ip": "192.168.1.106",
                "dest_port": port,
            }
            for port in [22, 80, 443, 445, 8080]
        ]

        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_multiple_source_ips(self):
        events = (
            [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.107",
                    "dest_port": port,
                }
                for port in [22, 80, 443, 445, 8080]
            ]
            + [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.108",
                    "dest_port": port,
                }
                for port in [80, 443]
            ]
        )

        results = detect_destination_port_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.107")

    def test_empty_events(self):
        self.assertEqual(detect_destination_port_diversity([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_destination_port_diversity([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(ValueError):
            detect_destination_port_diversity([], threshold=2.5)


class TestProtocolDiversity(unittest.TestCase):

    def test_detect_multiple_protocols(self):
        protocols = ["TCP", "UDP", "ICMP"]

        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.200",
                "proto": protocol,
            }
            for protocol in protocols
        ]

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_protocol_count"], 3)
        self.assertEqual(results[0]["protocols"], sorted(protocols))
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_protocol_diversity(self):
        protocols = ["TCP", "UDP", "ICMP", "ICMPV6"]

        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.201",
                "proto": protocol,
            }
            for protocol in protocols
        ]

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_repeated_protocol_counted_once(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.202",
                "proto": "TCP",
            }
            for _ in range(10)
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_normal_protocol_diversity(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.203", "proto": "TCP"},
            {"event_type": "alert", "src_ip": "192.168.1.203", "proto": "UDP"},
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_custom_threshold(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.204",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP"]
        ]

        results = detect_protocol_diversity(events, threshold=2)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_protocol_count"], 2)

    def test_invalid_protocols_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.205",
                "proto": protocol,
            }
            for protocol in ["", "UNKNOWN", "INVALID", None, 123]
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {
                "event_type": "flow",
                "src_ip": "192.168.1.206",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP", "ICMP"]
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_invalid_source_ip_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "invalid-ip",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP", "ICMP"]
        ]

        self.assertEqual(detect_protocol_diversity(events), [])

    def test_protocols_are_case_insensitive(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "tcp"},
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "udp"},
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "icmp"},
        ]

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["protocols"], ["ICMP", "TCP", "UDP"])

    def test_multiple_source_ips(self):
        events = (
            [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.208",
                    "proto": protocol,
                }
                for protocol in ["TCP", "UDP", "ICMP"]
            ]
            + [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.209",
                    "proto": "TCP",
                }
            ]
        )

        results = detect_protocol_diversity(events)

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.208")

    def test_empty_events(self):
        self.assertEqual(detect_protocol_diversity([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_protocol_diversity([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(ValueError):
            detect_protocol_diversity([], threshold=2.5)


if __name__ == "__main__":
    unittest.main()
from src.behavior_analyzer import detect_time_window_alert_spikes

import unittest

from src.behavior_analyzer import (
    detect_source_ip_spikes,
    detect_destination_port_diversity,
    detect_protocol_diversity,
    detect_time_window_alert_spikes,
)


class TestSourceIPSpikes(unittest.TestCase):

    def test_detect_repeated_alerts(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.10"}
            for _ in range(5)
        ]
        results = detect_source_ip_spikes(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.10")
        self.assertEqual(results[0]["alert_count"], 5)
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_severity_spike(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.20"}
            for _ in range(10)
        ]
        results = detect_source_ip_spikes(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_normal_activity(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.30"}
            for _ in range(4)
        ]
        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_custom_threshold(self):
        events = [
            {"event_type": "alert", "src_ip": "10.0.0.5"}
            for _ in range(3)
        ]
        results = detect_source_ip_spikes(events, threshold=3)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 3)

    def test_invalid_source_ip_ignored(self):
        events = [
            {"event_type": "alert", "src_ip": "invalid-ip"}
            for _ in range(10)
        ]
        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_unspecified_source_ip_ignored(self):
        events = [
            {"event_type": "alert", "src_ip": "0.0.0.0"}
            for _ in range(10)
        ]
        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {"event_type": "flow", "src_ip": "192.168.1.40"}
            for _ in range(10)
        ]
        self.assertEqual(detect_source_ip_spikes(events), [])

    def test_multiple_source_ips(self):
        events = (
            [
                {"event_type": "alert", "src_ip": "192.168.1.50"}
                for _ in range(5)
            ]
            + [
                {"event_type": "alert", "src_ip": "192.168.1.60"}
                for _ in range(3)
            ]
        )
        results = detect_source_ip_spikes(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.50")

    def test_empty_events(self):
        self.assertEqual(detect_source_ip_spikes([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_source_ip_spikes([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(ValueError):
            detect_source_ip_spikes([], threshold=2.5)


class TestDestinationPortDiversity(unittest.TestCase):

    def test_detect_multiple_destination_ports(self):
        ports = [22, 80, 443, 445, 8080]
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.100",
                "dest_port": port,
            }
            for port in ports
        ]
        results = detect_destination_port_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.100")
        self.assertEqual(results[0]["unique_port_count"], 5)
        self.assertEqual(results[0]["destination_ports"], sorted(ports))
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_port_diversity(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.101",
                "dest_port": port,
            }
            for port in range(1, 11)
        ]
        results = detect_destination_port_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_repeated_destination_port_counted_once(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.102",
                "dest_port": 80,
            }
            for _ in range(10)
        ]
        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_normal_port_diversity(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.103",
                "dest_port": port,
            }
            for port in [80, 443, 8080]
        ]
        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_custom_threshold(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.104",
                "dest_port": port,
            }
            for port in [21, 22, 23]
        ]
        results = detect_destination_port_diversity(events, threshold=3)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_port_count"], 3)

    def test_invalid_destination_ports_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.105",
                "dest_port": port,
            }
            for port in [0, 65536, "invalid", None, True]
        ]
        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {
                "event_type": "flow",
                "src_ip": "192.168.1.106",
                "dest_port": port,
            }
            for port in [22, 80, 443, 445, 8080]
        ]
        self.assertEqual(detect_destination_port_diversity(events), [])

    def test_multiple_source_ips(self):
        events = (
            [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.107",
                    "dest_port": port,
                }
                for port in [22, 80, 443, 445, 8080]
            ]
            + [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.108",
                    "dest_port": port,
                }
                for port in [80, 443]
            ]
        )
        results = detect_destination_port_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.107")

    def test_empty_events(self):
        self.assertEqual(detect_destination_port_diversity([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_destination_port_diversity([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(ValueError):
            detect_destination_port_diversity([], threshold=2.5)


class TestProtocolDiversity(unittest.TestCase):

    def test_detect_multiple_protocols(self):
        protocols = ["TCP", "UDP", "ICMP"]
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.200",
                "proto": protocol,
            }
            for protocol in protocols
        ]
        results = detect_protocol_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_protocol_count"], 3)
        self.assertEqual(results[0]["protocols"], sorted(protocols))
        self.assertEqual(results[0]["severity"], "MEDIUM")

    def test_high_protocol_diversity(self):
        protocols = ["TCP", "UDP", "ICMP", "ICMPV6"]
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.201",
                "proto": protocol,
            }
            for protocol in protocols
        ]
        results = detect_protocol_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_repeated_protocol_counted_once(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.202",
                "proto": "TCP",
            }
            for _ in range(10)
        ]
        self.assertEqual(detect_protocol_diversity(events), [])

    def test_normal_protocol_diversity(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.203", "proto": "TCP"},
            {"event_type": "alert", "src_ip": "192.168.1.203", "proto": "UDP"},
        ]
        self.assertEqual(detect_protocol_diversity(events), [])

    def test_custom_threshold(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.204",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP"]
        ]
        results = detect_protocol_diversity(events, threshold=2)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["unique_protocol_count"], 2)

    def test_invalid_protocols_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "192.168.1.205",
                "proto": protocol,
            }
            for protocol in ["", "UNKNOWN", "INVALID", None, 123]
        ]
        self.assertEqual(detect_protocol_diversity(events), [])

    def test_non_alert_events_ignored(self):
        events = [
            {
                "event_type": "flow",
                "src_ip": "192.168.1.206",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP", "ICMP"]
        ]
        self.assertEqual(detect_protocol_diversity(events), [])

    def test_invalid_source_ip_ignored(self):
        events = [
            {
                "event_type": "alert",
                "src_ip": "invalid-ip",
                "proto": protocol,
            }
            for protocol in ["TCP", "UDP", "ICMP"]
        ]
        self.assertEqual(detect_protocol_diversity(events), [])

    def test_protocols_are_case_insensitive(self):
        events = [
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "tcp"},
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "udp"},
            {"event_type": "alert", "src_ip": "192.168.1.207", "proto": "icmp"},
        ]
        results = detect_protocol_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["protocols"], ["ICMP", "TCP", "UDP"])

    def test_multiple_source_ips(self):
        events = (
            [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.208",
                    "proto": protocol,
                }
                for protocol in ["TCP", "UDP", "ICMP"]
            ]
            + [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.209",
                    "proto": "TCP",
                }
            ]
        )
        results = detect_protocol_diversity(events)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["source_ip"], "192.168.1.208")

    def test_empty_events(self):
        self.assertEqual(detect_protocol_diversity([]), [])

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_protocol_diversity([], threshold=0)

    def test_non_integer_threshold(self):
        with self.assertRaises(ValueError):
            detect_protocol_diversity([], threshold=2.5)


class TestTimeWindowAlertSpikes(unittest.TestCase):

    def make_event(
        self, timestamp, source_ip="192.168.1.10", event_type="alert"
    ):
        return {
            "event_type": event_type,
            "src_ip": source_ip,
            "timestamp": timestamp,
        }

    def test_detect_alert_burst(self):
        events = [
            self.make_event("2026-12-25T13:00:00Z"),
            self.make_event("2026-12-25T13:00:10Z"),
            self.make_event("2026-12-25T13:00:20Z"),
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=3, window_seconds=60
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 3)
        self.assertEqual(results[0]["severity"], "MEDIUM")
        self.assertEqual(results[0]["anomaly_type"], "TIME_WINDOW_SPIKE")

    def test_high_severity_burst(self):
        events = [
            self.make_event(f"2026-12-25T13:00:{second:02d}Z")
            for second in range(6)
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=3, window_seconds=60
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 6)
        self.assertEqual(results[0]["severity"], "HIGH")

    def test_alerts_spread_outside_window(self):
        events = [
            self.make_event("2026-12-25T13:00:00Z"),
            self.make_event("2026-12-25T13:02:00Z"),
            self.make_event("2026-12-25T13:04:00Z"),
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=3, window_seconds=60
        )
        self.assertEqual(results, [])

    def test_custom_threshold(self):
        events = [
            self.make_event("2026-12-25T13:00:00Z"),
            self.make_event("2026-12-25T13:00:10Z"),
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=2, window_seconds=60
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 2)

    def test_invalid_timestamps_ignored(self):
        events = [
            self.make_event("invalid-timestamp"),
            self.make_event(None),
            self.make_event(""),
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=1, window_seconds=60
        )
        self.assertEqual(results, [])

    def test_non_alert_events_ignored(self):
        events = [
            self.make_event(
                "2026-12-25T13:00:00Z", event_type="flow"
            )
            for _ in range(5)
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=2, window_seconds=60
        )
        self.assertEqual(results, [])

    def test_invalid_source_ip_ignored(self):
        events = [
            self.make_event(
                "2026-12-25T13:00:00Z", source_ip="invalid-ip"
            )
            for _ in range(5)
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=2, window_seconds=60
        )
        self.assertEqual(results, [])

    def test_timezone_offsets_supported(self):
        events = [
            self.make_event("2026-12-25T15:00:00+02:00"),
            self.make_event("2026-12-25T13:00:10+00:00"),
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=2, window_seconds=60
        )
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["alert_count"], 2)

    def test_exact_window_boundary_included(self):
        events = [
            self.make_event("2026-12-25T13:00:00Z"),
            self.make_event("2026-12-25T13:01:00Z"),
        ]
        results = detect_time_window_alert_spikes(
            events, threshold=2, window_seconds=60
        )
        self.assertEqual(len(results), 1)

    def test_empty_events(self):
        self.assertEqual(
            detect_time_window_alert_spikes([]),
            []
        )

    def test_invalid_threshold(self):
        with self.assertRaises(ValueError):
            detect_time_window_alert_spikes([], threshold=0)

    def test_invalid_window(self):
        with self.assertRaises(ValueError):
            detect_time_window_alert_spikes([], window_seconds=0)


if __name__ == "__main__":
    unittest.main()
