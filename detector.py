
import csv
from datetime import datetime, timezone
from scapy.all import IP, TCP

events = []

def analyse_packet(packet):
    source = packet[IP].src
    destination = packet[IP].dst
    port = packet[TCP].dport

    if port in [23, 445, 3389]:
        status = "REVIEW"
    else:
        status = "NO ALERT"

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": source,
        "destination_ip": destination,
        "port": port,
        "protocol": "TCP",
        "status": status,
        "data_source": "SIMULATED"
    }

    events.append(event)

    print(f"{source} -> {destination}")
    print(f"Port: {port} | Status: {status}")


print("SENTINEL IDS - Security Event Logger")
print("=" * 40)

for port in [443, 80, 23, 445, 3389]:
    packet = IP(
        src="192.0.2.10",
        dst="192.0.2.20"
    ) / TCP(dport=port)

    analyse_packet(packet)

with open("security_events.csv", "w", newline="") as file:
    writer = csv.DictWriter(
        file,
        fieldnames=events[0].keys()
    )
    writer.writeheader()
    writer.writerows(events)

print("=" * 40)
print(f"Total events recorded: {len(events)}")
print("Security events saved successfully.")
