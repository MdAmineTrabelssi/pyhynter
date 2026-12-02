from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap

folder = Path("demo")
folder.mkdir(exist_ok=True)
base = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")/IP(src="192.0.2.10", dst="192.0.2.20")
packets = [base/TCP(dport=p, flags="S") for p in [22, 80, 443, 445, 3389]]
packets.append(base/UDP(dport=53)/DNS(qd=DNSQR(qname="a1b2c3d4e5f6g7h8.example.test")))
for i, pkt in enumerate(packets):
    pkt.time = 1767225600+i
wrpcap(str(folder/"scenario.pcap"), packets)
(folder/"auth.log").write_text("".join(f"2026-01-01T00:01:{i:02}Z lab sshd[42]: Failed password for alice from 192.0.2.10 port 5000 ssh2\n" for i in range(10)))
