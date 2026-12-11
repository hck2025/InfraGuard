"""Offline classic Ethernet/IPv4 PCAP codec for dependency-restricted environments.

Scapy remains the primary reader/generator. This deliberately small fallback
rejects unsupported link types, fragmentation and truncated records explicitly.
"""
from dataclasses import dataclass
import ipaddress
from pathlib import Path
import socket
import struct


@dataclass
class Packet:
    time: float
    source: str
    destination: str
    protocol: str
    sport: int
    dport: int
    flags: int = 0
    sequence: int = 0
    payload: bytes = b""
    query: str = ""


def checksum(data):
    if len(data) % 2: data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16: total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def dns_payload(query):
    labels = query.rstrip(".").split(".")
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in labels) + b"\0"
    return struct.pack("!6H", 1, 0x100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)


def frame(packet):
    source, destination = socket.inet_aton(packet.source), socket.inet_aton(packet.destination)
    protocol = 6 if packet.protocol == "TCP" else 17
    payload = dns_payload(packet.query) if packet.query else packet.payload
    if protocol == 6:
        segment = struct.pack("!HHIIBBHHH", packet.sport, packet.dport, packet.sequence, 0, 0x50, packet.flags, 8192, 0, 0) + payload
        pseudo = source + destination + struct.pack("!BBH", 0, protocol, len(segment))
        segment = segment[:16] + struct.pack("!H", checksum(pseudo + segment)) + segment[18:]
    else:
        segment = struct.pack("!HHHH", packet.sport, packet.dport, 8 + len(payload), 0) + payload
        pseudo = source + destination + struct.pack("!BBH", 0, protocol, len(segment))
        segment = segment[:6] + struct.pack("!H", checksum(pseudo + segment) or 0xffff) + segment[8:]
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(segment), 1, 0, 64, protocol, 0, source, destination)
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return bytes.fromhex("0200000000020200000000010800") + header + segment


def write_classic(path, packets):
    with Path(path).open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for packet in packets:
            data = frame(packet)
            seconds = int(packet.time)
            out.write(struct.pack("<IIII", seconds, round((packet.time - seconds) * 1_000_000), len(data), len(data)))
            out.write(data)


def read_query(payload):
    if len(payload) < 12: return ""
    if payload[2] & 0x80 or struct.unpack("!H", payload[4:6])[0] == 0: return ""
    offset, labels = 12, []
    while offset < len(payload):
        length = payload[offset]; offset += 1
        if length == 0: return ".".join(labels)
        if length > 63 or offset + length > len(payload): raise ValueError("지원하지 않는 DNS 레이블/압축")
        labels.append(payload[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    raise ValueError("잘린 DNS 질의")


def read_classic(path):
    packets = []
    with Path(path).open("rb") as stream:
        header = stream.read(24)
        magic = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6), b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
        if len(header) != 24 or header[:4] not in magic: raise ValueError("classic PCAP 헤더 오류")
        endian, divisor = magic[header[:4]]
        if struct.unpack(endian + "I", header[20:24])[0] != 1: raise ValueError("Ethernet PCAP만 지원")
        while True:
            record = stream.read(16)
            if not record: break
            if len(record) != 16: raise ValueError("잘린 PCAP 레코드")
            sec, subsec, length, original = struct.unpack(endian + "IIII", record)
            if length > 1_048_576 or length > original: raise ValueError("잘못된 패킷 길이")
            data = stream.read(length)
            if len(data) != length or length < 14: raise ValueError("잘린 프레임")
            if data[12:14] != b"\x08\x00": raise ValueError("fallback은 IPv4 Ethernet만 지원")
            ip = data[14:]
            if len(ip) < 20 or ip[0] >> 4 != 4: raise ValueError("잘린 IPv4 헤더")
            offset = (ip[0] & 15) * 4
            total = struct.unpack("!H", ip[2:4])[0]
            if offset < 20 or total > len(ip) or total < offset: raise ValueError("잘못된 IPv4 길이")
            if struct.unpack("!H", ip[6:8])[0] & 0x3fff: raise ValueError("IP fragment는 scapy 확인 필요")
            segment = ip[offset:total]
            sport, dport, flags, seq, payload, query = 0, 0, 0, 0, b"", ""
            protocol = "OTHER"
            if ip[9] == 6:
                if len(segment) < 20: raise ValueError("잘린 TCP 헤더")
                sport, dport, seq = struct.unpack("!HHI", segment[:8]); flags = segment[13]
                size = (segment[12] >> 4) * 4
                if size < 20 or size > len(segment): raise ValueError("잘못된 TCP 길이")
                payload, protocol = segment[size:], "TCP"
            elif ip[9] == 17:
                if len(segment) < 8: raise ValueError("잘린 UDP 헤더")
                sport, dport, size = struct.unpack("!HHH", segment[:6])
                if size < 8 or size > len(segment): raise ValueError("잘못된 UDP 길이")
                payload, protocol = segment[8:size], "UDP"
                if dport == 53: query = read_query(payload)
            packets.append(Packet(sec + subsec / divisor, str(ipaddress.ip_address(ip[12:16])), str(ipaddress.ip_address(ip[16:20])), protocol, sport, dport, flags, seq, payload, query))
    return packets


def read_packets(path):
    try:
        from scapy.all import DNS, DNSQR, IP, TCP, UDP, PcapReader
        from scapy.error import Scapy_Exception
    except ImportError:
        return read_classic(path), "stdlib-classic-pcap"
    packets = []
    try:
        stream = PcapReader(str(path))
    except Scapy_Exception as exc:
        raise ValueError("지원하지 않거나 손상된 PCAP") from exc
    with stream:
        for packet in stream:
            if IP not in packet: continue
            ip = packet[IP]
            if ip.frag or int(ip.flags) & 1: raise ValueError("IP fragment 재조립은 지원하지 않음")
            transport = packet[TCP] if TCP in packet else packet[UDP] if UDP in packet else None
            query = packet[DNSQR].qname.decode("ascii", errors="replace").rstrip(".") if DNS in packet and packet[DNS].qr == 0 and DNSQR in packet else ""
            packets.append(Packet(float(packet.time), ip.src, ip.dst, "TCP" if TCP in packet else "UDP" if UDP in packet else "OTHER", int(transport.sport) if transport else 0, int(transport.dport) if transport else 0, int(packet[TCP].flags) if TCP in packet else 0, int(packet[TCP].seq) if TCP in packet else 0, bytes(transport.payload) if transport else b"", query))
    return packets, "scapy"
