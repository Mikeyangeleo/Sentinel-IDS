
from detection_engine import SentinelDetector
import csv
from collections import defaultdict, deque
from datetime import datetime, timezone, timedelta

WINDOW = 10
THRESHOLD = 5

detector = SentinelDetector(window=90, threshold=5)
events = []

def analyse_packet(source, destination, port, timestamp):
    status, reason, unique_ports = detector.analyse(
    source, destination, port, timestamp
)

    event = {
        "timestamp": timestamp.isoformat(),
        "source_ip": source,
        "destination_ip": destination,
        "port": port,
        "protocol": "TCP",
        "status": status,
        "data_source": "SIMULATED",
        "reason": reason,
        "unique_ports": unique_ports
    }

    events.append(event)

    print(
        f"{source} | Port {port} | "
        f"{status} | {reason}"
    )


start = datetime.now(timezone.utc)

# Simulated normal traffic
for i, port in enumerate([443, 80, 443]):
    analyse_packet(
        "192.0.2.10",
        "192.0.2.20",
        port,
        start + timedelta(seconds=i)
    )

# Simulated suspicious traffic
for i, port in enumerate(range(8000, 8006)):
    analyse_packet(
        "192.0.2.30",
        "192.0.2.20",
        port,
        start + timedelta(seconds=i + 3)
    )


with open("security_events.csv", "w", newline="") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=events[0].keys()
    )
    writer.writeheader()
    writer.writerows(events)

print("\nSecurity events saved successfully.")
