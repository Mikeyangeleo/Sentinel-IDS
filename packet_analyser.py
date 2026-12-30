
from scapy.all import rdpcap, IP, TCP

packets = rdpcap("local_capture.pcap")

print("SENTINEL IDS - Real Packet Analysis")
print("=" * 40)

for packet in packets:
    if IP in packet and TCP in packet:
        print("Source:", packet[IP].src)
        print("Destination:", packet[IP].dst)
        print("Source port:", packet[TCP].sport)
        print("Destination port:", packet[TCP].dport)
        print("TCP flags:", packet[TCP].flags)
        print("-" * 40)

print(f"Total packets captured: {len(packets)}")
