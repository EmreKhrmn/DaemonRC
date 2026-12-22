import json
import time

APP_PROTO_VERSION = 1
MAX_APP_PAYLOAD_BYTES = 512

MSG_HELLO = "HELLO"
MSG_CHAT = "CHAT"
MSG_BYE = "BYE"
MSG_ERROR = "ERROR"

VALID_TYPES = {MSG_HELLO, MSG_CHAT, MSG_BYE, MSG_ERROR}
VALID_ROLES = {"client", "server"}

STATE_INIT = "INIT"
STATE_HANDSHAKE = "HANDSHAKE"
STATE_ACTIVE = "ACTIVE"
STATE_CLOSED = "CLOSED"


class AppProtocolError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message









def _check_sender(sender) -> str:
    if not isinstance(sender, str):
        raise AppProtocolError("INVALID_SENDER", "Field 'sender' must be a string")
    clean = sender.strip()
    if not (1 <= len(clean) <= 32):
        raise AppProtocolError("INVALID_SENDER", "Field 'sender' must be 1..32 non-empty characters")
    if any(ord(ch) < 32 for ch in clean):
        raise AppProtocolError("INVALID_SENDER", "Field 'sender' cannot contain copntrol characters")
    return clean











def _check_ts(ts) -> int:
    # bool is a subclass of int in Python, so reject bools explicitly
    if isinstance(ts, bool) or not isinstance(ts, int) or ts < 0:
        raise AppProtocolError("INVALID_TIMESTAMP", "Field 'ts' must be a non-negative integer")
    return ts









def validate_message(msg: dict) -> dict:
    """Validates a decoded application message dict and returns a clean copy."""
    if not isinstance(msg, dict):
        raise AppProtocolError("INVALID_MESSAGE", "Application message must be a JSON object")

    msg_type = msg.get("type")
    if not isinstance(msg_type, str) or msg_type not in VALID_TYPES:
        raise AppProtocolError("UNKNOWN_TYPE", f"Unsupported message type: {msg_type!r}")

    sender = _check_sender(msg.get("sender"))
    ts = _check_ts(msg.get("ts"))

    if msg_type == MSG_HELLO:
        allowed_keys = {"type", "sender", "ts", "proto", "role"}
        extra = set(msg.keys()) - allowed_keys
        if extra:
            raise AppProtocolError("UNEXPECTED_FIELDS", f"Unexpected HELLO fields: {sorted(extra)}")

        proto = msg.get("proto")
        if isinstance(proto, bool) or proto != APP_PROTO_VERSION:
            raise AppProtocolError("UNSUPPORTED_PROTO", f"Unsupported app protocol version: {proto!r}")

        role = msg.get("role")
        if not isinstance(role, str) or role not in VALID_ROLES:
            raise AppProtocolError("INVALID_ROLE", f"Field 'role' must be 'client' or 'server', got {role!r}")

        return {
            "type": MSG_HELLO,
            "sender": sender,
            "ts": ts,
            "proto": proto,
            "role": role,
        }














    if msg_type == MSG_CHAT:
        allowed_keys = {"type", "sender", "ts", "msg_id", "text"}
        extra = set(msg.keys()) - allowed_keys
        if extra:
            raise AppProtocolError("UNEXPECTED_FIELDS", f"Unexpected CHAT fields: {sorted(extra)}")

        msg_id = msg.get("msg_id")
        if isinstance(msg_id, bool) or not isinstance(msg_id, int) or msg_id < 1:
            raise AppProtocolError("INVALID_MSG_ID", "Field 'msg_id' must be an integer >= 1")

        text = msg.get("text")
        if not isinstance(text, str) or not text.strip():
            raise AppProtocolError("EMPTY_TEXT", "Field 'text' must be a non-empty string")
        if len(text) > 380:
            raise AppProtocolError("TEXT_TOO_LONG", "Chat text exceeds 380 characters")

        return {
            "type": MSG_CHAT,
            "sender": sender,
            "ts": ts,
            "msg_id": msg_id,
            "text": text,
        }

    if msg_type == MSG_BYE:
        allowed_keys = {"type", "sender", "ts", "reason"}
        extra = set(msg.keys()) - allowed_keys
        if extra:
            raise AppProtocolError("UNEXPECTED_FIELDS", f"Unexpected BYE fields: {sorted(extra)}")

        reason = msg.get("reason", "normal")
        if not isinstance(reason, str) or len(reason) > 120:
            raise AppProtocolError("INVALID_REASON", "Field 'reason' must be a string up to 120 chars")

        return {
            "type": MSG_BYE,
            "sender": sender,
            "ts": ts,
            "reason": reason.strip() or "normal",
        }

    if msg_type == MSG_ERROR:
        allowed_keys = {"type", "sender", "ts", "code", "detail"}
        extra = set(msg.keys()) - allowed_keys
        if extra:
            raise AppProtocolError("UNEXPECTED_FIELDS", f"Unexpected ERROR fields: {sorted(extra)}")

        code = msg.get("code")
        if not isinstance(code, str) or not (1 <= len(code.strip()) <= 40):
            raise AppProtocolError("INVALID_ERROR_CODE", "Field 'code' must be a 1..40 char string")

        detail = msg.get("detail")
        if not isinstance(detail, str) or not (1 <= len(detail.strip()) <= 200):
            raise AppProtocolError("INVALID_ERROR_DETAIL", "Field 'detail' must be a 1..200 char string")

        return {
            "type": MSG_ERROR,
            "sender": sender,
            "ts": ts,
            "code": code.strip().upper(),
            "detail": detail.strip(),
        }

    raise AppProtocolError("UNKNOWN_TYPE", f"Unsupported message type: {msg_type!r}")


















def encode_message(msg: dict) -> bytes:
    """Validates and deterministically serializes an app message into UTF-8 JSON bytes."""
    clean = validate_message(msg)
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(raw) > MAX_APP_PAYLOAD_BYTES:
        raise AppProtocolError(
            "MESSAGE_TOO_LONG",
            f"Serialized message is {len(raw)} bytes (max {MAX_APP_PAYLOAD_BYTES} bytes)",
        )
    return raw













def decode_message(raw: bytes) -> dict:
    """Decodes UTF-8 JSON bytes and validates the application message structure."""
    if not isinstance(raw, (bytes, bytearray)):
        raise AppProtocolError("INVALID_BYTES", "Input payload must be bytes")
    if len(raw) == 0:
        raise AppProtocolError("EMPTY_PAYLOAD", "Application payload is empty")
    if len(raw) > MAX_APP_PAYLOAD_BYTES:
        raise AppProtocolError(
            "MESSAGE_TOO_LONG",
            f"Payload is {len(raw)} bytes (max {MAX_APP_PAYLOAD_BYTES} bytes)",
        )

    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as e:
        raise AppProtocolError("INVALID_UTF8", f"Payload is not valid UTF-8: {e}") from e

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as e:
        raise AppProtocolError("INVALID_JSON", f"Malformed JSON payload: {e.msg}") from e

    return validate_message(parsed)












# Convenience builders
def make_hello(sender: str, role: str, ts: int = None) -> dict:
    return validate_message({
        "type": MSG_HELLO,
        "sender": sender,
        "ts": int(time.time()) if ts is None else ts,
        "proto": APP_PROTO_VERSION,
        "role": role,
    })






def make_chat(sender: str, msg_id: int, text: str, ts: int = None) -> dict:
    return validate_message({
        "type": MSG_CHAT,
        "sender": sender,
        "ts": int(time.time()) if ts is None else ts,
        "msg_id": msg_id,
        "text": text,
    })









def make_bye(sender: str, reason: str = "normal", ts: int = None) -> dict:
    return validate_message({
        "type": MSG_BYE,
        "sender": sender,
        "ts": int(time.time()) if ts is None else ts,
        "reason": reason,
    })










def make_error(sender: str, code: str, detail: str, ts: int = None) -> dict:
    return validate_message({
        "type": MSG_ERROR,
        "sender": sender,
        "ts": int(time.time()) if ts is None else ts,
        "code": code,
        "detail": detail,
    })






class SessionStateMachine:
    """
    Tracks one-to-one chat session states:
        INIT -> HANDSHAKE -> ACTIVE -> CLOSED
    """

    def __init__(self, role: str):
        if role not in VALID_ROLES:
            raise ValueError(f"Role must be 'client' or 'server', got {role!r}")
        self.role = role
        self.state = STATE_INIT
        self.peer_name = None
        self.sent_hello = False
        self.recv_hello = False
        self.next_msg_id = 1



    def reset(self):
        self.state = STATE_INIT
        self.peer_name = None
        self.sent_hello = False
        self.recv_hello = False
        self.next_msg_id = 1




    def allocate_msg_id(self) -> int:
        mid = self.next_msg_id
        self.next_msg_id += 1
        return mid





    def on_send(self, msg: dict):
        msg = validate_message(msg)
        mtype = msg["type"]

        if mtype == MSG_ERROR:
            return

        if self.state == STATE_CLOSED:
            raise AppProtocolError("SESSION_CLOSED", f"Cannot send {mtype} while session is CLOSED")

        if mtype == MSG_HELLO:
            if self.sent_hello:
                raise AppProtocolError("UNEXPECTED_STATE", "HELLO was already sent in this session")
            if msg["role"] != self.role:
                raise AppProtocolError("INVALID_ROLE", f"Local role is {self.role}, cannot send role={msg['role']}")
            self.sent_hello = True
            self.state = STATE_ACTIVE if self.recv_hello else STATE_HANDSHAKE
            return

        if mtype == MSG_CHAT:
            if self.state != STATE_ACTIVE:
                raise AppProtocolError("UNEXPECTED_STATE", f"Cannot send CHAT in state {self.state}; HELLO first")
            return

        if mtype == MSG_BYE:
            self.state = STATE_CLOSED
            return










    def on_receive(self, msg: dict):
        msg = validate_message(msg)
        mtype = msg["type"]

        if mtype == MSG_ERROR:
            return

        if self.state == STATE_CLOSED:
            raise AppProtocolError("SESSION_CLOSED", f"Received {mtype} after session CLOSED")

        if mtype == MSG_HELLO:
            if self.recv_hello:
                raise AppProtocolError("UNEXPECTED_STATE", "Duplicate HELLO received after handshake")
            expected_peer_role = "server" if self.role == "client" else "client"
            if msg["role"] != expected_peer_role:
                raise AppProtocolError(
                    "INVALID_ROLE",
                    f"Expected peer role '{expected_peer_role}', got '{msg['role']}'",
                )
            self.recv_hello = True
            self.peer_name = msg["sender"]
            self.state = STATE_ACTIVE if self.sent_hello else STATE_HANDSHAKE
            return

        if mtype == MSG_CHAT:
            if self.state != STATE_ACTIVE:
                raise AppProtocolError(
                    "UNEXPECTED_STATE",
                    f"Received CHAT while in state {self.state} (expected HELLO first)",
                )
            return

        if mtype == MSG_BYE:
            self.state = STATE_CLOSED
            return












if __name__ == "__main__":
    print("=== Application Protocol & State Machine Self-Test ===")

    # 1. Deterministic encoding / decoding check
    h_cli = make_hello("Alice", "client", ts=1700000001)
    h_srv = make_hello("Server", "server", ts=1700000002)
    c_msg = make_chat("Alice", 1, "Hey over raw IPv4!", ts=1700000003)
    e_msg = make_error("Server", "BAD_FIELD", "Example error", ts=1700000004)
    b_msg = make_bye("Alice", "done chatting", ts=1700000005)

    for sample in (h_cli, h_srv, c_msg, e_msg, b_msg):
        raw = encode_message(sample)
        decoded = decode_message(raw)
        assert decoded == sample
        print(f"OK {sample['type']:5s} ({len(raw):3d}B): {raw.decode('utf-8')}")












    # 2. Validation rejections
    bad_inputs = [
        b"{not valid json",
        b'{"type":"UNKNOWN","sender":"A","ts":1}',
        b'{"type":"CHAT","sender":"A","ts":1,"msg_id":1,"text":"   "}',
        b'{"type":"CHAT","sender":"A","ts":1,"msg_id":0,"text":"hi"}',
        b'{"type":"HELLO","sender":"A","ts":1,"proto":99,"role":"client"}',
    ]
    for raw in bad_inputs:
        try:
            decode_message(raw)
            raise AssertionError(f"Should have rejected: {raw!r}")
        except AppProtocolError as e:
            print(f"REJECTED ({e.code}): {e.message}")









    # 3. State machine flow (client <-> server)
    cli_sm = SessionStateMachine("client")
    srv_sm = SessionStateMachine("server")










    # CHAT before HELLO must be rejected
    try:
        srv_sm.on_receive(c_msg)
        raise AssertionError("Server should reject CHAT before HELLO")
    except AppProtocolError as e:
        print(f"STATE REJECT ({e.code}): {e.message}")

 
    cli_sm.on_send(h_cli)
    assert cli_sm.state == STATE_HANDSHAKE
    srv_sm.on_receive(h_cli)
    assert srv_sm.state == STATE_HANDSHAKE
    srv_sm.on_send(h_srv)
    assert srv_sm.state == STATE_ACTIVE
    cli_sm.on_receive(h_srv)
    assert cli_sm.state == STATE_ACTIVE

    cli_sm.on_send(c_msg)
    srv_sm.on_receive(c_msg)
    cli_sm.on_send(b_msg)
    srv_sm.on_receive(b_msg)
    assert cli_sm.state == STATE_CLOSED and srv_sm.state == STATE_CLOSED
    print("ALL APP PROTOCOL & STATE MACHINE TESTS PASSED!")