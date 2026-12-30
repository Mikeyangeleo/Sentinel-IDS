
import unittest
from datetime import datetime, timezone, timedelta
from detection_engine import SentinelDetector


class TestOptimizedDetector(unittest.TestCase):

    def setUp(self):
        self.detector = SentinelDetector(
            window=90,
            threshold=5
        )
        self.start = datetime.now(timezone.utc)

    def test_slow_pattern_detection(self):

        for i in range(5):
            status, _, _ = self.detector.analyse(
                "192.0.2.10",
                "192.0.2.20",
                8000 + i,
                self.start + timedelta(seconds=i * 15)
            )

        self.assertEqual(status, "REVIEW")

    def test_repeated_normal_connections(self):

        for i in range(100):
            status, _, _ = self.detector.analyse(
                "192.0.2.10",
                "192.0.2.20",
                443,
                self.start + timedelta(seconds=i)
            )

            self.assertEqual(status, "NO ALERT")


if __name__ == "__main__":
    unittest.main(verbosity=2)
