from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP
import time

packet_count = defaultdict(int)
start_time = time.time()

def show_packet(packet):
    if IP in packet:
        src = packet[IP].src
        dst = packet[IP].dst

        packet_count[src] += 1

        # Simple alert logic
        if packet_count[src] > 50:
            print(f"⚠ ALERT: Possible suspicious activity from {src}")

        if TCP in packet:
            print(f"{src} -> {dst} | TCP {packet[TCP].sport} -> {packet[TCP].dport}")
        elif UDP in packet:
            print(f"{src} -> {dst} | UDP {packet[UDP].sport} -> {packet[UDP].dport}")

sniff(prn=show_packet, count=100)
