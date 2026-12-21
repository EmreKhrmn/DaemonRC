import struct
import zlib

PROTOCOL_VERSION = 1

TYPE_DATA = 1
TYPE_ACK = 2

TYPE_NAMES = {
    TYPE_DATA: "DATA",
    TYPE_ACK: "ACK",
}






# !BBHHHIIII -> 1 + 1 + 2 + 2 + 2 + 4 + 4 + 4 + 4 = 24 bytes (network big-endian)
HEADER_FMT = "!BBHHHIIII"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
MAX_PAYLOAD_SIZE = 512

UINT16_MAX = 0xFFFF
UINT32_MAX = 0xFFFFFFFF





class PacketError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message




class Segment:
    def __init__(self, version, pkt_type, src_id, dst_id, payload_len,
                 session_id, seq_num, ack_num, checksum, payload=b""):
        self.version = version
        self.pkt_type = pkt_type
        self.src_id = src_id
        self.dst_id = dst_id
        self.payload_len = payload_len
        self.session_id = session_id
        self.seq_num = seq_num
        self.ack_num = ack_num
        self.checksum = checksum
        self.payload = payload







    @property
    def type_name(self):
        return TYPE_NAMES.get(self.pkt_type, f"UNKNOWN({self.pkt_type})")

    def __repr__(self):
        return (
            f"Segment(v={self.version}, type={self.type_name}, "
            f"src={self.src_id}, dst={self.dst_id}, sess={self.session_id}, "
            f"seq={self.seq_num}, ack={self.ack_num}, len={self.payload_len}, "
            f"crc=0x{self.checksum:08x})"
        )





def compute_checksum(data: bytes) -> int:
    return zlib.crc32(data) & UINT32_MAX





def _validate_fields(version, pkt_type, src_id, dst_id, payload_len,
                     session_id, seq_num, ack_num):
    if version != PROTOCOL_VERSION:
        raise PacketError("INVALID_VERSION", f"Unsupported transport version: {version}")

    if pkt_type not in (TYPE_DATA, TYPE_ACK):
        raise PacketError("INVALID_TYPE", f"Unsupported packet type: {pkt_type}")

    if not (1 <= src_id <= UINT16_MAX) or not (1 <= dst_id <= UINT16_MAX):
        raise PacketError("INVALID_ENDPOINT", f"Endpoint IDs must be 1..{UINT16_MAX} (got src={src_id}, dst={dst_id})")

    if not (0 <= session_id <= UINT32_MAX):
        raise PacketError("INVALID_SESSION", f"Session ID out of uint32 range: {session_id}")

    if not (0 <= seq_num <= UINT32_MAX) or not (0 <= ack_num <= UINT32_MAX):
        raise PacketError("INVALID_SEQ_ACK", f"Seq/Ack out of uint32 range (seq={seq_num}, ack={ack_num})")

    if payload_len < 0 or payload_len > MAX_PAYLOAD_SIZE:
        raise PacketError("PAYLOAD_TOO_LARGE", f"Payload length {payload_len} exceeds max {MAX_PAYLOAD_SIZE} bytes")

    if pkt_type == TYPE_DATA and seq_num == 0:
        raise PacketError("INVALID_SEQ", "DATA segment must have seq_num >= 1")

    if pkt_type == TYPE_ACK:
        if payload_len != 0:
            raise PacketError("INVALID_ACK_LENGTH", f"ACK segment must have 0-byte payload, got {payload_len}")
        if ack_num == 0:
            raise PacketError("INVALID_ACK_NUM", "ACK segment must have ack_num >= 1")


def build_segment(pkt_type: int, src_id: int, dst_id: int, session_id: int,
                  seq_num: int, ack_num: int, payload: bytes = b"",
                  version: int = PROTOCOL_VERSION) -> bytes:
    if not isinstance(payload, (bytes, bytearray)):
        raise PacketError("INVALID_PAYLOAD", "Payload must be bytes")

    payload = bytes(payload)
    payload_len = len(payload)

    _validate_fields(version, pkt_type, src_id, dst_id, payload_len,
                     session_id, seq_num, ack_num)





    # pack header with checksum field zeroed out first
    header_zero = struct.pack(
        HEADER_FMT,
        version,
        pkt_type,
        src_id,
        dst_id,
        payload_len,
        session_id,
        seq_num,
        ack_num,
        0,
    )
    crc = compute_checksum(header_zero + payload)



    header = struct.pack(
        HEADER_FMT,
        version,
        pkt_type,
        src_id,
        dst_id,
        payload_len,
        session_id,
        seq_num,
        ack_num,
        crc,
    )
    return header + payload








def parse_segment(raw: bytes) -> Segment:
    if not isinstance(raw, (bytes, bytearray)):
        raise PacketError("INVALID_INPUT", "Raw seğment must be bytes")

    raw = bytes(raw)
    if len(raw) < HEADER_SIZE:
        raise PacketError("TRUNCATED_HEADER", f"Segment too short: {len(raw)} bytes (need {HEADER_SIZE})")

    (
        version,
        pkt_type,
        src_id,
        dst_id,
        payload_len,
        session_id,
        seq_num,
        ack_num,
        recv_crc,
    ) = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])

    _validate_fields(version, pkt_type, src_id, dst_id, payload_len,
                     session_id, seq_num, ack_num)

    payload = raw[HEADER_SIZE:]
    if len(payload) != payload_len:
        raise PacketError(
            "LENGTH_MISMATCH",
            f"Header payload_len={payload_len} does not match actuıal payload={len(payload)} bytes",
        )
















    # zero out checksum bytes [20:24] and recompute CRC-32
    header_zero = raw[:20] + b"\x00\x00\x00\x00"
    expected_crc = compute_checksum(header_zero + payload)
    if recv_crc != expected_crc:
        raise PacketError(
            "CHECKSUM_MISMATCH",
            f"CRC-32 mismatch: got 0x{recv_crc:08x}, expected 0x{expected_crc:08x}",
        )





    return Segment(
        version=version,
        pkt_type=pkt_type,
        src_id=src_id,
        dst_id=dst_id,
        payload_len=payload_len,
        session_id=session_id,
        seq_num=seq_num,
        ack_num=ack_num,
        checksum=recv_crc,
        payload=payload,
    )


if __name__ == "__main__":
    # quick self-check for valid, corrupted, bad-version, and bad-length segments
    raw_data = build_segment(TYPE_DATA, 200, 100, 42, 1, 0, b"hello raw ipv4")
    seg = parse_segment(raw_data)
    print("OK DATA:", seg, seg.payload)

    raw_ack = build_segment(TYPE_ACK, 100, 200, 42, 0, 1)
    ack_seg = parse_segment(raw_ack)
    print("OK ACK :", ack_seg)

    # flip a bit in payload to check CRC-32 rejection
    corrupted = bytearray(raw_data)
    corrupted[-1] ^= 0xFF
    try:
        parse_segment(bytes(corrupted))
    except PacketError as e:
        print("REJECTED CORRUPT:", e.code, "-", e.message)

    # bad version check
    bad_ver = bytearray(raw_data)
    bad_ver[0] = 9
    try:
        parse_segment(bytes(bad_ver))
    except PacketError as e:
        print("REJECTED VERSION:", e.code, "-", e.message)