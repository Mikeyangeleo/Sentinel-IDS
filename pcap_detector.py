
from detection_engine import SentinelDetector
import csv
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from scapy.all import rdpcap, IP, TCP

WINDOW = 10
THRESHOLD = 5

base = Path(__file__).parent
detector = SentinelDetector(window=90, threshold=5)
events = []

packets = rdpcap(str(base / "local_capture.pcap"))

for packet in sorted(packets, key=lambda p: p.time):

    if IP not in packet or TCP not in packet:
        continue

    source = packet[IP].src
    destination = packet[IP].dst
    port = packet[TCP].dport

    timestamp = datetime.fromtimestamp(
        float(packet.time),
        tz=timezone.utc
    )

    status, reason, unique_ports = detector.analyse(
    source, destination, port, timestamp
)

    events.append({
        "timestamp": timestamp.isoformat(),
        "source_ip": source,
        "destination_ip": destination,
        "port": port,
        "protocol": "TCP",
        "status": status,
        "data_source": "LOCAL PCAP",
        "reason": reason,
        "unique_ports": unique_ports
    })

    print(f"{source} -> {destination}")
    print(f"Port: {port} | Status: {status}")

if events:
    with open(
        base / "capture_events.csv",
        "w",
        newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=events[0].keys()
        )
        writer.writeheader()
        writer.writerows(events)

    print(f"\nTotal events: {len(events)}")
    print("Capture events saved successfully.")
else:
    print("No supported packets found.")
