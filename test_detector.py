
import unittest
from datetime import datetime, timezone, timedelta
from detection_engine import SentinelDetector


class TestSentinelDetector(unittest.TestCase):

    def setUp(self):
        self.detector = SentinelDetector()
        self.start = datetime.now(timezone.utc)

    def analyse(self, port, seconds, source="192.0.2.10"):
        return self.detector.analyse(
            source,
            "192.0.2.20",
            port,
            self.start + timedelta(seconds=seconds)
        )[0]

    def test_normal_traffic(self):
        for i in range(10):
            self.assertEqual(
                self.analyse(443, i),
                "NO ALERT"
            )

    def test_port_scan_pattern(self):
        for i in range(4):
            self.assertEqual(
                self.analyse(8000 + i, i),
                "NO ALERT"
            )

        self.assertEqual(
            self.analyse(8004, 4),
            "REVIEW"
        )

    def test_slow_connections(self):
        for i in range(6):
            self.assertEqual(
                self.analyse(8000 + i, i * 15),
                "NO ALERT"
            )

    def test_independent_sources(self):
        for i in range(6):
            self.assertEqual(
                self.analyse(
                    8000 + i,
                    i,
                    source=f"192.0.2.{30 + i}"
                ),
                "NO ALERT"
            )

    def test_window_expiration(self):
        for i in range(5):
            self.analyse(8000 + i, i)

        self.assertEqual(
            self.analyse(443, 30),
            "NO ALERT"
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
