
from scapy.all import IP, TCP

print("SENTINEL IDS")
print("Network analysis engine started.")

packet = IP(
    src="192.0.2.10",
    dst="192.0.2.20"
) / TCP(dport=443)

print("Source IP:", packet[IP].src)
print("Destination IP:", packet[IP].dst)
print("Destination Port:", packet[TCP].dport)
print("Protocol: TCP")
