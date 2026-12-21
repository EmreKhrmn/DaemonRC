import os
import socket
import struct
import threading
import time

IPPROTO_CUSTOM = 253
MAX_RECV_SIZE = 65535
PCAP_LINKTYPE_RAW = 101  # Raw IPv4 packets










class PcapWriter:
    """Writes standard libpcap (.pcap) files for raw IPv4 packets (LINKTYPE_RAW = 101)"""

    def __init__(self, filepath):
        self.filepath = filepath
        self._lock = threading.Lock()
        folder = os.path.dirname(filepath)
        if folder:
            os.makedirs(folder, exist_ok=True)

        # write 24-byte pcap global header if file is new/empty
        if not os.path.isfile(filepath) or os.path.getsize(filepath) == 0:
            with open(filepath, "wb") as f:
                # magic, major, minor, thiszone, sigfigs, snaplen, network
                f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, MAX_RECV_SIZE, PCAP_LINKTYPE_RAW))

    def write_packet(self, raw_ipv4_packet: bytes):
        now = time.time()
        ts_sec = int(now)
        ts_usec = int((now - ts_sec) * 1_000_000)
        pkt_len = len(raw_ipv4_packet)
        rec_hdr = struct.pack("<IIII", ts_sec, ts_usec, pkt_len, pkt_len)
        with self._lock:
            with open(self.filepath, "ab") as f:
                f.write(rec_hdr)
                f.write(raw_ipv4_packet)














class FaultConfig:
    """
    Configurable packet loss / corruption hook inside the raw IPv4 carrier
    Counters are one-shot unledss drop_all_data is True
    """

    def __init__(self):
        self._lock = threading.Lock()
        self.drop_next_data = 0
        self.drop_next_ack = 0
        self.corrupt_next_data = 0
        self.corrupt_next_ack = 0
        self.drop_all_data = False

    def reset(self):
        with self._lock:
            self.drop_next_data = 0
            self.drop_next_ack = 0
            self.corrupt_next_data = 0
            self.corrupt_next_ack = 0
            self.drop_all_data = False

    def set_drop_data_once(self, count=1):
        with self._lock:
            self.drop_next_data = max(0, int(count))

    def set_drop_ack_once(self, count=1):
        with self._lock:
            self.drop_next_ack = max(0, int(count))

    def set_corrupt_data_once(self, count=1):
        with self._lock:
            self.corrupt_next_data = max(0, int(count))

    def set_corrupt_ack_once(self, count=1):
        with self._lock:
            self.corrupt_next_ack = max(0, int(count))

    def set_drop_all_data(self, enabled: bool):
        with self._lock:
            self.drop_all_data = bool(enabled)

    def apply_outgoing(self, segment_bytes: bytes):
        """
        Inspects outgoing transport segment bytes for fault hooks
        Returns (action, modified_bytes, summary_text) where action is 'SEND', 'DROP', or 'CORRUPT'
        """
        # peek at transport header fields only for logging/fault selection
        pkt_type = segment_bytes[1] if len(segment_bytes) >= 20 else 0
        seq_num, ack_num = (0, 0)
        if len(segment_bytes) >= 20:
            seq_num, ack_num = struct.unpack("!II", segment_bytes[12:20])

        is_data = (pkt_type == 1)
        is_ack = (pkt_type == 2)

        with self._lock:
            if is_data and self.drop_all_data:
                return "DROP", segment_bytes, f"FAULT[DROP_ALL_DATA]: dropped outgoing DATA seq={seq_num}"

            if is_data and self.drop_next_data > 0:
                self.drop_next_data -= 1
                return "DROP", segment_bytes, f"FAULT[DROP_DATA]: dropped outgoing DATA seq={seq_num}"

            if is_ack and self.drop_next_ack > 0:
                self.drop_next_ack -= 1
                return "DROP", segment_bytes, f"FAULT[DROP_ACK]: dropped outgoing ACK ack={ack_num}"

            if is_data and self.corrupt_next_data > 0:
                self.corrupt_next_data -= 1
                bad = bytearray(segment_bytes)
                bad[-1] ^= 0xFF
                return "CORRUPT", bytes(bad), f"FAULT[CORRUPT_DATA]: flipped last byte of outgoing DATA seq={seq_num}"

            if is_ack and self.corrupt_next_ack > 0:
                self.corrupt_next_ack -= 1
                bad = bytearray(segment_bytes)
                bad[-1] ^= 0xFF
                return "CORRUPT", bytes(bad), f"FAULT[CORRUPT_ACK]: flipped last byte of outgoing ACK ack={ack_num}"

        return "SEND", segment_bytes, ""





def parse_ipv4_packet(raw_packet: bytes):
    """
    Validates IPv4 header, verifies protocol 253, strips variable IHL bytes,
    and returns (ipv4_info_dict, segment_bytes)
    """
    if len(raw_packet) < 20:
        raise ValueError(f"IPv4 packet shorter than 20 bytes ({len(raw_packet)} B)")

    ver_ihl = raw_packet[0]
    version = ver_ihl >> 4
    ihl = ver_ihl & 0x0F
    ip_header_len = ihl * 4

    if version != 4:
        raise ValueError(f"Not IPv4 (version={version})")

    if ip_header_len < 20 or ip_header_len > len(raw_packet):
        raise ValueError(f"Invalid IPv4 header length: {ip_header_len} B (packet={len(raw_packet)} B)")

    total_len = struct.unpack("!H", raw_packet[2:4])[0]
    ttl = raw_packet[8]
    protocol = raw_packet[9]
    src_ip = socket.inet_ntoa(raw_packet[12:16])
    dst_ip = socket.inet_ntoa(raw_packet[16:20])

    if protocol != IPPROTO_CUSTOM:
        raise ValueError(f"Unexpected IP protocol {protocol} (expected {IPPROTO_CUSTOM})")

    # slice using IPv4 total_len when sane so trailing padding isn't treated as payload
    if ip_header_len <= total_len <= len(raw_packet):
        segment = raw_packet[ip_header_len:total_len]
        raw_trimmed = raw_packet[:total_len]
    else:
        segment = raw_packet[ip_header_len:]
        raw_trimmed = raw_packet

    info = {
        "version": version,
        "ihl": ihl,
        "ip_header_len": ip_header_len,
        "total_len": total_len,
        "ttl": ttl,
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "segment_len": len(segment),
    }
    return info, segment, raw_trimmed




def format_ipv4_evidence(info: dict, raw_packet: bytes) -> str:
    """Creates a readable hex dump proving IPv4 proto 253 carries our segment with no TCP/UDP header"""
    ip_hdr = raw_packet[:info["ip_header_len"]]
    seg_preview = raw_packet[info["ip_header_len"]:info["ip_header_len"] + 32]
    return (
        f"IPv4 Evidence: ver={info['version']} ihl={info['ihl']} ({info['ip_header_len']}B) "
        f"proto={info['protocol']} ttl={info['ttl']} total_len={info['total_len']} "
        f"{info['src_ip']} -> {info['dst_ip']} | seg_len={info['segment_len']}B\n"
        f"  IPv4 Header ({len(ip_hdr)}B) : {ip_hdr.hex(' ')}\n"
        f"  Segment @+{info['ip_header_len']} (first {len(seg_preview)}B): {seg_preview.hex(' ')}"
    )








class RawIPv4Carrier:
    """
    Raw IPv4 (AF_INET, SOCK_RAW, proto=253) carrier with IP_HDRINCL disabled
    This is the ONLY module allowed to open, send, or receive raw sockets
    """

    def __init__(self, bind_ip="0.0.0.0", protocol=IPPROTO_CUSTOM,
                 recv_timeout=0.5, pcap_path=None, log_fn=None):
        self.bind_ip = bind_ip
        self.protocol = protocol
        self.log_fn = log_fn
        self.faults = FaultConfig()
        self.pcap = PcapWriter(pcap_path) if pcap_path else None
        self.dumped_evidence = False
        self._closed = False

        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, self.protocol)
        except PermissionError as e:
            raise PermissionError(
                f"Raw socket (proto={self.protocol}) requires Administrator (Windows) or root/CAP_NET_RAW (Linux): {e}"
            ) from e

        # keep IP_HDRINCL disabled so OS builds the IPv4 header
        try:
            self.sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 0)
        except OSError:
            pass

        self.sock.bind((self.bind_ip, 0))
        self.sock.settimeout(recv_timeout)
        self._log(f"Raw IPv4 carrier bound to {self.bind_ip} (AF_INET, SOCK_RAW, proto={self.protocol}, IP_HDRINCL=0)")

    def _log(self, msg):
        if self.log_fn:
            self.log_fn(msg)

    def send_segment(self, dest_ip: str, segment_bytes: bytes) -> bool:
        if self._closed:
            raise OSError("Carrier socket is closed")

        action, out_bytes, note = self.faults.apply_outgoing(segment_bytes)
        if note:
            self._log(note)

        if action == "DROP":
            return False

        self.sock.sendto(out_bytes, (dest_ip, 0))
        return True

    def recv_segment(self, timeout=None):
        """
        Receives one IPv4 proto-253 packet, parses/strips its IPv4 header,
        and returns (src_ip, dst_ip, segment_bytes, ipv4_info) or None on timeout
        """
        if self._closed:
            return None

        if timeout is not None:
            self.sock.settimeout(timeout)

        try:
            raw_packet, addr = self.sock.recvfrom(MAX_RECV_SIZE)
        except socket.timeout:
            return None
        except OSError:
            return None

        try:
            info, segment, raw_trimmed = parse_ipv4_packet(raw_packet)
        except ValueError:
            return None

        if self.pcap is not None:
            self.pcap.write_packet(raw_trimmed)

        # log one clear IPv4 proto-253 header + hex dump automatically on first packet
        if not self.dumped_evidence:
            self.dumped_evidence = True
            self._log(format_ipv4_evidence(info, raw_trimmed))

        return info["src_ip"], info["dst_ip"], segment, info

    def close(self):
        if not self._closed:
            self._closed = True
            try:
                self.sock.close()
            except OSError:
                pass







if __name__ == "__main__":
    # quick loopback self-test
    from transport_packet import TYPE_DATA, build_segment, parse_segment

    print("Running Raw IPv4 proto-253 loopback check...")
    carrier = RawIPv4Carrier(bind_ip="127.0.0.1", pcap_path="logs/carrier_check.pcap", log_fn=print)
    try:
        raw_seg = build_segment(TYPE_DATA, 200, 100, 7, 1, 0, b"raw-ipv4-smoke-test")
        carrier.send_segment("127.0.0.1", raw_seg)

        res = carrier.recv_segment(timeout=2.0)
        if res is None:
            print("Timed out waiting for loopback packet.")
        else:
            src_ip, dst_ip, seg_bytes, ip_info = res
            parsed = parse_segment(seg_bytes)
            print(f"Loopback OK: {src_ip} -> {dst_ip} (IP proto={ip_info['protocol']}, IHL={ip_info['ip_header_len']}B)")
            print("Decoded segment:", parsed, parsed.payload)
    finally:
        carrier.close()