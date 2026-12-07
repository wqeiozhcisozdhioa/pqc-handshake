import struct
import ipaddress
from pathlib import Path

def pcap_syns(path):
    """Ethernet classic-pcap TCP SYN flow exports; no external tshark needed."""
    rows = []
    with Path(path).open("rb") as stream:
        header = stream.read(24)
        magic = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
                 b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
        endian, scale = magic.get(header[:4], (None, None))
        if not endian or len(header) != 24 or struct.unpack(endian + "I", header[20:24])[0] != 1:
            raise RuntimeError("unsupported pcap format/linktype")
        frame = 0
        while True:
            packet_header = stream.read(16)
            if not packet_header:
                break
            if len(packet_header) != 16:
                raise RuntimeError("truncated pcap packet header")
            seconds, fraction, caplen, wirelen = struct.unpack(endian + "IIII", packet_header)
            data = stream.read(caplen)
            frame += 1
            if len(data) != caplen or caplen < wirelen:
                raise RuntimeError("truncated pcap capture")
            offset, ether = 14, data[12:14]
            while ether in (b"\x81\x00", b"\x88\xa8"):
                ether = data[offset + 2:offset + 4]
                offset += 4
            if ether != b"\x08\x00" or len(data) < offset + 20 or data[offset + 9] != 6:
                continue
            ihl = (data[offset] & 15) * 4
            fragment = int.from_bytes(data[offset + 6:offset + 8], "big") & 0x1fff
            tcp = offset + ihl
            if fragment or len(data) < tcp + 20:
                continue
            if data[tcp + 13] & 0x12 != 0x02:
                continue
            rows.append({"frame": frame, "epoch_ns": seconds * 1_000_000_000 + fraction * scale,
                         "source_ip": str(ipaddress.ip_address(data[offset + 12:offset + 16])),
                         "destination_ip": str(ipaddress.ip_address(data[offset + 16:offset + 20])),
                         "source_port": int.from_bytes(data[tcp:tcp + 2], "big"),
                         "destination_port": int.from_bytes(data[tcp + 2:tcp + 4], "big"),
                         "sequence": int.from_bytes(data[tcp + 4:tcp + 8], "big")})
    return rows
