
from collections import defaultdict, deque


class SentinelDetector:

    def __init__(self, window=10, threshold=5):
        self.window = window
        self.threshold = threshold
        self.history = defaultdict(deque)

    def analyse(self, source, destination, port, timestamp):

        key = (source, destination)
        recent = self.history[key]

        recent.append((timestamp, port))

        while recent and (
            timestamp - recent[0][0]
        ).total_seconds() > self.window:
            recent.popleft()

        unique_ports = len({
            item[1] for item in recent
        })

        status = "NO ALERT"
        reason = "No detection rule triggered"

        if unique_ports >= self.threshold:
            status = "REVIEW"
            reason = "Potential port-scanning behaviour"

        return status, reason, unique_ports
