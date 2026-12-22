import os
import struct
import threading
import time

from app_protocol import (
    MSG_BYE,
    MSG_CHAT,
    MSG_ERROR,
    MSG_HELLO,
    STATE_ACTIVE,
    STATE_CLOSED,
    AppProtocolError,
    SessionStateMachine,
    decode_message,
    encode_message,
    make_bye,
    make_chat,
    make_error,
    make_hello,
)
from raw_carrier import RawIPv4Carrier
from reliable_transport import ReliableTransport, TransportError

LOG_FILE = "logs/test_scenarios.log"
PCAP_FILE = "logs/test_scenarios.pcap"











class RunLogger:
    def __init__(self, filepath: str):
        self.filepath = filepath
        self._lock = threading.Lock()
        folder = os.path.dirname(filepath)
        if folder:
            os.makedirs(folder, exist_ok=True)
        # start with a fresh log on each test run
        with open(self.filepath, "w", encoding="utf-8") as f:
            f.write(f"DaemonRC Reproducible Test Run - {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write("=" * 72 + "\n")

    def log(self, tag: str, msg: str):
        line = f"[{time.strftime('%H:%M:%S')}] [{tag}] {msg}"
        with self._lock:
            print(line)
            with open(self.filepath, "a", encoding="utf-8") as f:
                f.write(line + "\n")











class ChatPeer:
    """Headless chat endpoint using only ReliableTransport.send/receive + app_protocol"""

    def __init__(self, role: str, name: str, transport: ReliableTransport, logger: RunLogger):
        self.role = role
        self.name = name
        self.transport = transport
        self.logger = logger
        self.tag = "SRV-APP" if role == "server" else "CLI-APP"

        self.sm = SessionStateMachine(role)
        self.chats = []
        self.errors = []
        self._cond = threading.Condition()
        self._running = True
        self._thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._thread.start()








    def _recv_loop(self):
        while self._running:
            try:
                raw = self.transport.receive(timeout=0.1)
            except TimeoutError:
                continue
            except TransportError:
                break

            try:
                msg = decode_message(raw)
            except AppProtocolError as e:
                self.logger.log(self.tag, f"Malformed app payload ({e.code}): {e.message}")
                self._send_error(e.code, e.message)
                continue

            try:
                with self._cond:
                    self.sm.on_receive(msg)
                    state_now = self.sm.state
                    if msg["type"] == MSG_CHAT:
                        self.chats.append((msg["sender"], msg["text"]))
                    elif msg["type"] == MSG_ERROR:
                        self.errors.append((msg["code"], msg["detail"]))
                    self._cond.notify_all()
            except AppProtocolError as e:
                self.logger.log(self.tag, f"State error ({e.code}): {e.message}")
                self._send_error(e.code, e.message)
                continue

            mtype = msg["type"]
            if mtype == MSG_HELLO:
                self.logger.log(self.tag, f"RECV HELLO from {msg['sender']} (state={state_now})")
                if self.role == "server":
                    self.send_hello()
            elif mtype == MSG_CHAT:
                self.logger.log(self.tag, f"DISPLAY CHAT #{msg['msg_id']} | {msg['sender']}: {msg['text']}")
            elif mtype == MSG_BYE:
                self.logger.log(self.tag, f"RECV BYE from {msg['sender']} ({msg['reason']}) -> CLOSED")
            elif mtype == MSG_ERROR:
                self.logger.log(self.tag, f"RECV ERROR [{msg['code']}]: {msg['detail']}")





    def _send_error(self, code: str, detail: str):
        try:
            err = make_error(self.name, code, detail)
            raw = encode_message(err)
            seq = self.transport.send(raw)
            self.logger.log(self.tag, f"SENT ERROR [{code}] (seq={seq})")
        except (AppProtocolError, TransportError) as e:
            self.logger.log(self.tag, f"Failed to send ERROR: {e}")









    def send_hello(self):
        msg = make_hello(self.name, self.role)
        raw = encode_message(msg)
        with self._cond:
            self.sm.on_send(msg)
            self._cond.notify_all()
        seq = self.transport.send(raw)
        self.logger.log(self.tag, f"SENT HELLO (seq={seq}, state={self.sm.state})")







    def send_chat(self, text: str):
        with self._cond:
            mid = self.sm.allocate_msg_id()
            msg = make_chat(self.name, mid, text)
            self.sm.on_send(msg)
        raw = encode_message(msg)
        seq = self.transport.send(raw)
        self.logger.log(self.tag, f"SENT CHAT #{mid} (seq={seq}): {text}")






    def send_bye(self, reason: str = "test complete"):
        msg = make_bye(self.name, reason)
        raw = encode_message(msg)
        with self._cond:
            self.sm.on_send(msg)
            self._cond.notify_all()
        seq = self.transport.send(raw)
        self.logger.log(self.tag, f"SENT BYE (seq={seq}, reason={reason})")





    def wait_state(self, target_state: str, timeout: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while self.sm.state != target_state:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=rem)
            return True




    def wait_chats(self, count: int, timeout: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.chats) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=rem)
            return True





    def wait_errors(self, count: int, timeout: float = 4.0) -> bool:
        deadline = time.monotonic() + timeout
        with self._cond:
            while len(self.errors) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._cond.wait(timeout=rem)
            return True





    def stop(self):
        self._running = False
        self.transport.close()
        self._thread.join(timeout=1.0)





def make_pair(session_id: int, logger: RunLogger, timeout=0.45, max_retries=3, pcap_path=None):
    srv_carrier = RawIPv4Carrier(
        bind_ip="127.0.0.1",
        pcap_path=pcap_path,
        log_fn=lambda m: logger.log("SRV-RAW", m),
    )
    cli_carrier = RawIPv4Carrier(
        bind_ip="127.0.0.1",
        log_fn=lambda m: logger.log("CLI-RAW", m),
    )

    srv_tx = ReliableTransport(
        srv_carrier,
        local_id=100,
        timeout=timeout,
        max_retries=max_retries,
        log_fn=lambda m: logger.log("SRV-TX", m),
    )
    cli_tx = ReliableTransport(
        cli_carrier,
        local_id=200,
        peer_ip="127.0.0.1",
        peer_id=100,
        session_id=session_id,
        timeout=timeout,
        max_retries=max_retries,
        log_fn=lambda m: logger.log("CLI-TX", m),
    )




    srv_tx.start()
    cli_tx.start()

    srv = ChatPeer("server", "Server", srv_tx, logger)
    cli = ChatPeer("client", "Client", cli_tx, logger)
    return srv, cli, srv_carrier, cli_carrier




def count_pcap_packets(filepath: str) -> int:
    if not os.path.isfile(filepath):
        return 0
    size = os.path.getsize(filepath)
    if size < 24:
        return 0
    count = 0
    with open(filepath, "rb") as f:
        f.seek(24)  # skip 24-byte pcap global header
        while True:
            hdr = f.read(16)
            if len(hdr) < 16:
                break
            _, _, incl_len, _ = struct.unpack("<IIII", hdr)
            f.seek(incl_len, os.SEEK_CUR)
            count += 1
    return count





def scenario_1_normal_exchange(logger: RunLogger):
    logger.log("SCENARIO", "=== Scenario 1: Normal Bidirectional Exchange (HELLO, CHAT, BYE) ===")
    srv, cli, _, _ = make_pair(4101, logger, pcap_path=PCAP_FILE)
    try:
        cli.send_hello()
        assert srv.wait_state(STATE_ACTIVE) and cli.wait_state(STATE_ACTIVE), "Handshake did not reach ACTIVE"

        cli.send_chat("Hi Server, message 1 over raw IPv4!")
        cli.send_chat("Message 2 right behind it.")
        assert srv.wait_chats(2)

        srv.send_chat("Hello Client, loud and clear on proto 253.")
        srv.send_chat("Reply 2 from Server.")
        assert cli.wait_chats(2)

        cli.send_bye("normal finish")
        assert srv.wait_state(STATE_CLOSED) and cli.wait_state(STATE_CLOSED)

        assert srv.chats == [
            ("Client", "Hi Server, message 1 over raw IPv4!"),
            ("Client", "Message 2 right behind it."),
        ]
        assert cli.chats == [
            ("Server", "Hello Client, loud and clear on proto 253."),
            ("Server", "Reply 2 from Server."),
        ]
        assert srv.transport.stats["retransmissions"] == 0
        assert cli.transport.stats["retransmissions"] == 0
        logger.log("PASS", "Scenario 1 PASSED: HELLO, ordered bidirectional CHATs, and BYE verified.")
    finally:
        cli.stop()
        srv.stop()









def scenario_2_drop_data(logger: RunLogger):
    logger.log("SCENARIO", "=== Scenario 2: Drop One DATA Packet (Timeout & Retransmit) ===")
    srv, cli, _, cli_carrier = make_pair(4102, logger, pcap_path=PCAP_FILE)
    try:
        cli.send_hello()
        assert srv.wait_state(STATE_ACTIVE) and cli.wait_state(STATE_ACTIVE)

        cli_carrier.faults.set_drop_data_once(1)
        cli.send_chat("Recovering after 1 dropped DATA packet")
        assert srv.wait_chats(1)

        assert srv.chats == [("Client", "Recovering after 1 dropped DATA packet")]
        assert cli.transport.stats["retransmissions"] == 1
        assert srv.transport.stats["duplicate_data"] == 0

        cli.send_bye("done drop-data")
        assert srv.wait_state(STATE_CLOSED)
        logger.log("PASS", "Scenario 2 PASSED: Sender retransmitted after timeout; receiver displayed 1 message.")
    finally:
        cli.stop()
        srv.stop()








def scenario_3_drop_ack_duplicate_data(logger: RunLogger):
    logger.log("SCENARIO", "=== Scenario 3: Drop One ACK / Duplicate DATA Suppression ===")
    srv, cli, srv_carrier, _ = make_pair(4103, logger, pcap_path=PCAP_FILE)
    try:
        cli.send_hello()
        assert srv.wait_state(STATE_ACTIVE) and cli.wait_state(STATE_ACTIVE)

        srv_carrier.faults.set_drop_ack_once(1)
        cli.send_chat("ACK dropped -> must display once only")
        assert srv.wait_chats(1)
        time.sleep(0.15)  # make sure no extra duplicate shows up

        assert srv.chats == [("Client", "ACK dropped -> must display once only")]
        assert cli.transport.stats["retransmissions"] == 1
        assert srv.transport.stats["duplicate_data"] == 1

        cli.send_bye("done drop-ack")
        assert srv.wait_state(STATE_CLOSED)
        logger.log("PASS", "Scenario 3 PASSED: Duplicate DATA re-ACKed cleanlüy and displayed only once.")
    finally:
        cli.stop()
        srv.stop()











def scenario_4_corrupt_and_retry_exhaustion(logger: RunLogger):
    logger.log("SCENARIO", "=== Scenario 4A: Corrupt One DATA Packet (CRC-32 Rejection + Recovery) ===")
    srv, cli, _, cli_carrier = make_pair(4104, logger, pcap_path=PCAP_FILE)
    try:
        cli.send_hello()
        assert srv.wait_state(STATE_ACTIVE) and cli.wait_state(STATE_ACTIVE)

        cli_carrier.faults.set_corrupt_data_once(1)
        cli.send_chat("Survived a corrupted packet via CRC-32!")
        assert srv.wait_chats(1)

        assert srv.chats == [("Client", "Survived a corrupted packet via CRC-32!")]
        assert srv.transport.stats["bad_packets"] >= 1
        assert cli.transport.stats["retransmissions"] == 1
        logger.log("PASS", "Scenario 4A PASSED: Corrupted packet failed CRC-32; retransmission succeeded.")

        logger.log("SCENARIO", "=== Scenario 4B: Persistent Loss (Retry Exhaustion Reports Failure) ===")
        cli_carrier.faults.set_drop_all_data(True)
        failed_code = None
        try:
            cli.send_chat("This packet is dropped on every attempt")
        except TransportError as e:
            failed_code = e.code
            logger.log("CLI-APP", f"Expected send failure reported: {e.code} - {e.message}")

        assert failed_code == "RETRY_EXHAUSTED", f"Expected RETRY_EXHAUSTED, got {failed_code}"
        assert cli.transport.stats["send_failures"] == 1
        assert len(srv.chats) == 1  # still only the 4A message
        logger.log("PASS", "Scenario 4B PASSED: Persistent loss exhausted retries and reported failure.")
    finally:
        cli.stop()
        srv.stop()














def scenario_5_malformed_app_json(logger: RunLogger):
    logger.log("SCENARIO", "=== Scenario 5: Malformed Application JSON (Server Sends ERROR & Stays Up) ===")
    srv, cli, _, _ = make_pair(4105, logger, pcap_path=PCAP_FILE)
    try:
        cli.send_hello()
        assert srv.wait_state(STATE_ACTIVE) and cli.wait_state(STATE_ACTIVE)

        # send broken JSON directly via transport API
        cli.transport.send(b'{"type":"CHAT","broken_json":')
        assert cli.wait_errors(1), "Client did not receive ERROR response from server"
        assert cli.errors[0][0] == "INVALID_JSON"

        # confirm server stayed alive and still processes normal CHAT
        cli.send_chat("Server still alive after bad JSON!")
        assert srv.wait_chats(1)
        assert srv.chats == [("Client", "Server still alive after bad JSON!")]

        cli.send_bye("done error-check")
        assert srv.wait_state(STATE_CLOSED)
        logger.log("PASS", "Scenario 5 PASSED: Server returned ERROR(INVALID_JSON) and kept running.")
    finally:
        cli.stop()
        srv.stop()

















def main():
    if os.path.isfile(PCAP_FILE):
        os.remove(PCAP_FILE)

    logger = RunLogger(LOG_FILE)
    try:
        scenario_1_normal_exchange(logger)
        scenario_2_drop_data(logger)
        scenario_3_drop_ack_duplicate_data(logger)
        scenario_4_corrupt_and_retry_exhaustion(logger)
        scenario_5_malformed_app_json(logger)
    except PermissionError as e:
        logger.log("ERROR", f"Raw socket permission denied: {e}")
        logger.log("ERROR", "Run PowerShell as Administrator on Windows, or sudo on Linux.")
        raise SystemExit(1)

    pcap_count = count_pcap_packets(PCAP_FILE)
    logger.log("SUMMARY", "=" * 68)
    logger.log("SUMMARY", "ALL 5 SCENARIOS PASSED (Normal, Drop DATA, Drop ACK, Corrupt+Exhaust, Bad JSON)")
    logger.log("SUMMARY", f"Saved full text log : {LOG_FILE}")
    logger.log("SUMMARY", f"Saved IPv4 pcap     : {PCAP_FILE} ({pcap_count} raw IPv4 proto-253 packets)")
    logger.log("SUMMARY", "=" * 68)






if __name__ == "__main__":
    main()