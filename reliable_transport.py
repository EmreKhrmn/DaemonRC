import queue
import threading
import time


from transport_packet import (
    MAX_PAYLOAD_SIZE,
    TYPE_ACK,
    TYPE_DATA,
    PacketError,
    build_segment,
    parse_segment,
)

DEFAULT_TIMEOUT = 1.0
DEFAULT_MAX_RETRIES = 4












class TransportError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message











class ReliableTransport:
    """
    Bidirectional Stop-and-Wait ARQ transport over RawIPv4Carrier
    Application code interacts only through send(payload bytes) and receive() -> bytes
    """

    def __init__(
        self,
        carrier,
        local_id: int,
        peer_ip: str = None,
        peer_id: int = None,
        session_id: int = None,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        log_fn=None,
    ):
        self.carrier = carrier
        self.local_id = int(local_id)
        self.peer_ip = peer_ip
        self.peer_id = int(peer_id) if peer_id is not None else None
        self.session_id = int(session_id) if session_id is not None else None
        self.timeout = float(timeout)
        self.max_retries = int(max_retries)
        self.log_fn = log_fn

        # independent sequence state for each direction (first DATA seq is always 1 tho)
        self.next_send_seq = 1
        self.expected_recv_seq = 1

        self._recv_queue = queue.Queue()
        self._send_lock = threading.Lock()
        self._tx_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._ack_cond = threading.Condition()

        self._waiting_ack_seq = None
        self._ack_received = False

        self._running = False
        self._closed = False
        self._rx_thread = None

        self.stats = {
            "data_sent": 0,
            "retransmissions": 0,
            "data_delivered": 0,
            "duplicate_data": 0,
            "acks_sent": 0,
            "acks_received": 0,
            "invalid_acks": 0,
            "bad_packets": 0,
            "send_failures": 0,
        }




    def _log(self, msg: str):
        if self.log_fn:
            self.log_fn(msg)





    def start(self):
        if self._running:
            return
        self._running = True
        self._closed = False
        self._rx_thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._rx_thread.start()
        self._log(
            f"[TRANSPORT_START] local_id={self.local_id} peer_ip={self.peer_ip} "
            f"peer_id={self.peer_id} session={self.session_id} "
            f"timeout={self.timeout:.2f}s max_retries={self.max_retries}"
        )




    def reset_session(self, session_id=None, peer_ip=None, peer_id=None, clear_peer=False):
        with self._state_lock:
            self.next_send_seq = 1
            self.expected_recv_seq = 1
            if clear_peer:
                self.peer_ip = None
                self.peer_id = None
                self.session_id = None
            else:
                if session_id is not None:
                    self.session_id = int(session_id)
                if peer_ip is not None:
                    self.peer_ip = peer_ip
                if peer_id is not None:
                    self.peer_id = int(peer_id)

        with self._ack_cond:
            self._waiting_ack_seq = None
            self._ack_received = False
            self._ack_cond.notify_all()

        self._log(
            f"[SESSION_RESET] peer_ip={self.peer_ip} peer_id={self.peer_id} "
            f"session={self.session_id} next_seq=1 expected_recv=1"
        )





    def send(self, payload: bytes) -> int:
        """
        Reliably sends one payload using Stop-and-Wait ARQ
        Returns the acknowledged sequence number, or raises TransportError on failure
        """
        if self._closed:
            raise TransportError("TRANSPORT_CLOSED", "Cannot send on closed transport")

        if not isinstance(payload, (bytes, bytearray)):
            raise TransportError("INVALID_PAYLOAD", "Payload must be bytes")

        payload = bytes(payload)
        if len(payload) > MAX_PAYLOAD_SIZE:
            raise TransportError(
                "PAYLOAD_TOO_LARGE",
                f"Payload {len(payload)} bytes exceeds max {MAX_PAYLOAD_SIZE} bytes",
            )

        with self._send_lock:
            with self._state_lock:
                peer_ip = self.peer_ip
                peer_id = self.peer_id
                session_id = self.session_id
                seq = self.next_send_seq


            if not peer_ip or peer_id is None or session_id is None:
                raise TransportError("NO_PEER", "Peer IP, endpoint ID, and session ID must be set before sending")

            raw_seg = build_segment(
                pkt_type=TYPE_DATA,
                src_id=self.local_id,
                dst_id=peer_id,
                session_id=session_id,
                seq_num=seq,
                ack_num=0,
                payload=payload,
            )

            total_attempts = self.max_retries + 1




            for attempt in range(total_attempts):
                if self._closed:
                    raise TransportError("TRANSPORT_CLOSED", "Transport closed while sending")

                with self._ack_cond:
                    self._waiting_ack_seq = seq
                    self._ack_received = False

                if attempt == 0:
                    self._log(
                        f"[SEND_DATA] seq={seq} len={len(payload)}B -> "
                        f"{peer_ip} (dst={peer_id}, sess={session_id}) [attempt 1/{total_attempts}]"
                    )
                else:
                    self.stats["retransmissions"] += 1
                    self._log(
                        f"[RETRANSMIT] seq={seq} len={len(payload)}B -> "
                        f"{peer_ip} [retry {attempt}/{self.max_retries}]"
                    )






                self.stats["data_sent"] += 1
                with self._tx_lock:
                    self.carrier.send_segment(peer_ip, raw_seg)



                deadline = time.monotonic() + self.timeout
                got_ack = False




                with self._ack_cond:
                    while not self._ack_received and not self._closed:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        self._ack_cond.wait(timeout=remaining)
                    got_ack = self._ack_received
                    if got_ack:
                        self._waiting_ack_seq = None

                if got_ack:
                    with self._state_lock:
                        self.next_send_seq += 1
                    return seq

                if self._closed:
                    raise TransportError("TRANSPORT_CLOSED", "Transport closed while waiting for ACK")

                self._log(f"[TIMEOUT] seq={seq} no valid ACK within {self.timeout:.2f}s")





            # exhausted all retries
            with self._ack_cond:
                self._waiting_ack_seq = None

            self.stats["send_failures"] += 1
            msg = f"Delivery failed for seq={seq} after {self.max_retries} retries ({total_attempts} attempts)"
            self._log(f"[SEND_FAILED] {msg}")
            raise TransportError("RETRY_EXHAUSTED", msg)







    def receive(self, timeout: float = None) -> bytes:
        """
        Blocks until the next in-order application payload arrives and returns it as bytes
        Raises TimeoutError if timeout expires, or TransportError if transport is closed
        """
        if self._closed and self._recv_queue.empty():
            raise TransportError("TRANSPORT_CLOSED", "Transport is closed")

        try:
            item = self._recv_queue.get(timeout=timeout)
        except queue.Empty as e:
            raise TimeoutError("Timed out waiting for incoming payload") from e

        if item is None:
            raise TransportError("TRANSPORT_CLOSED", "Transport is closed")
        return item

    def _send_ack(self, dest_ip: str, dest_id: int, session_id: int, ack_num: int):
        raw_ack = build_segment(
            pkt_type=TYPE_ACK,
            src_id=self.local_id,
            dst_id=dest_id,
            session_id=session_id,
            seq_num=0,
            ack_num=ack_num,
            payload=b"",
        )
        self.stats["acks_sent"] += 1
        with self._tx_lock:
            self.carrier.send_segment(dest_ip, raw_ack)

    def _recv_loop(self):
        while self._running and not self._closed:
            res = self.carrier.recv_segment(timeout=0.1)
            if res is None:
                continue
            src_ip, dst_ip, seg_bytes, ip_info = res
            self._handle_raw_segment(src_ip, seg_bytes)

    def _handle_raw_segment(self, src_ip: str, seg_bytes: bytes):
        # skip our own outgoing loopback echo even if a fault hook corrupted its payload
        if len(seg_bytes) >= 6:
            peek_src = int.from_bytes(seg_bytes[2:4], "big")
            peek_dst = int.from_bytes(seg_bytes[4:6], "big")
            if peek_src == self.local_id and peek_dst != self.local_id:
                return



        try:
            seg = parse_segment(seg_bytes)
        except PacketError as e:
            self.stats["bad_packets"] += 1
            self._log(f"[BAD_PACKET] from {src_ip} rejected ({e.code}): {e.message}")
            return

        # ignore packets not addressed to us or sent by our own endpoint ID (same host loopback)
        if seg.dst_id != self.local_id or seg.src_id == self.local_id:
            return

        with self._state_lock:
            # if server is waiting for a client, attach on a fresh seq=1 DATA packet
            if self.session_id is None:
                if seg.pkt_type != TYPE_DATA or seg.seq_num != 1:
                    return
                if self.peer_ip is not None and src_ip != self.peer_ip:
                    return
                if self.peer_id is not None and seg.src_id != self.peer_id:
                    return
                self.peer_ip = src_ip
                self.peer_id = seg.src_id
                self.session_id = seg.session_id
                self.next_send_seq = 1
                self.expected_recv_seq = 1
                self._log(
                    f"[SESSION_ATTACH] peer={src_ip} peer_id={seg.src_id} "
                    f"session={seg.session_id} (first seq=1)"
                )



            # strict peer IP, endpoint ID, and session filtering
            if self.peer_ip is not None and src_ip != self.peer_ip:
                return
            if self.peer_id is not None and seg.src_id != self.peer_id:
                return
            if seg.session_id != self.session_id:
                self._log(
                    f"[FILTERED] ignored {seg.type_name} with session={seg.session_id} "
                    f"(active session={self.session_id})"
                )
                return

            active_peer_ip = self.peer_ip
            active_peer_id = self.peer_id
            active_session = self.session_id

        if seg.pkt_type == TYPE_ACK:
            self._handle_ack(seg)
        elif seg.pkt_type == TYPE_DATA:
            self._handle_data(seg, active_peer_ip, active_peer_id, active_session)



    def _handle_ack(self, seg):
        with self._ack_cond:
            expected = self._waiting_ack_seq
            if expected is not None and seg.ack_num == expected and not self._ack_received:
                self._ack_received = True
                self.stats["acks_received"] += 1
                self._log(f"[RECV_ACK] ack={seg.ack_num} matched -> send complete")
                self._ack_cond.notify_all()
            else:
                self.stats["invalid_acks"] += 1
                self._log(
                    f"[INVALID_ACK] ignored ack={seg.ack_num} "
                    f"(expected={expected})"
                )



    def _handle_data(self, seg, peer_ip: str, peer_id: int, session_id: int):
        with self._state_lock:
            expected = self.expected_recv_seq

            if seg.seq_num == expected:
                self.expected_recv_seq += 1
                self.stats["data_delivered"] += 1
                deliver = True
                send_ack = True
                log_line = (
                    f"[RECV_DATA] seq={seg.seq_num} len={seg.payload_len}B "
                    f"-> accepted & delivered, sending ACK={seg.seq_num}"
                )
            elif 1 <= seg.seq_num < expected:
                self.stats["duplicate_data"] += 1
                deliver = False
                send_ack = True
                log_line = (
                    f"[DUP_DATA] seq={seg.seq_num} (expected {expected}) "
                    f"-> duplicate suppressed, re-sending ACK={seg.seq_num}"
                )
            else:
                deliver = False
                send_ack = False
                log_line = (
                    f"[OUT_OF_ORDER] seq={seg.seq_num} (expected {expected}) "
                    f"-> ignored"
                )

        self._log(log_line)



        if send_ack:
            self._send_ack(peer_ip, peer_id, session_id, seg.seq_num)

        if deliver:
            self._recv_queue.put(seg.payload)



    def close(self, close_carrier: bool = True):
        if self._closed:
            return
        self._closed = True
        self._running = False

        with self._ack_cond:
            self._ack_cond.notify_all()

        self._recv_queue.put(None)

        if self._rx_thread and self._rx_thread.is_alive():
            self._rx_thread.join(timeout=1.0)

        if close_carrier and self.carrier is not None:
            self.carrier.close()




if __name__ == "__main__":
    # quick end-to-end ARQ self-test over raw IPv4 loopback 
    from raw_carrier import RawIPv4Carrier

    print("=== ReliableTransport Stop-and-Wait ARQ Self-Test ===")
    srv_carrier = RawIPv4Carrier(bind_ip="127.0.0.1", log_fn=lambda m: print("[SRV-RAW]", m))
    cli_carrier = RawIPv4Carrier(bind_ip="127.0.0.1", log_fn=lambda m: print("[CLI-RAW]", m))

    srv = ReliableTransport(
        srv_carrier, local_id=100, timeout=0.5, max_retries=3,
        log_fn=lambda m: print("[SRV]", m),
    )
    cli = ReliableTransport(
        cli_carrier, local_id=200, peer_ip="127.0.0.1", peer_id=100,
        session_id=9001, timeout=0.5, max_retries=3,
        log_fn=lambda m: print("[CLI]", m),
    )

    srv.start()
    cli.start()

    try:
        print("\n--- 1. Normal bidirectional exchange ---")
        cli.send(b"hello from client")
        assert srv.receive(timeout=2.0) == b"hello from client"
        srv.send(b"hello from server")
        assert cli.receive(timeout=2.0) == b"hello from server"






        print("\n--- 2. Drop one DATA packet ---")
        cli_carrier.faults.set_drop_data_once(1)
        cli.send(b"message after dropped data")
        assert srv.receive(timeout=2.0) == b"message after dropped data"








        print("\n--- 3. Drop one ACK (triggers duplicate DATA) ---")
        srv_carrier.faults.set_drop_ack_once(1)
        cli.send(b"message after dropped ack")
        assert srv.receive(timeout=2.0) == b"message after dropped ack"
        assert srv.stats["duplicate_data"] == 1








        print("\n--- 4. Corrupt one DATA packet (CRC-32 failure + recovery) ---")
        cli_carrier.faults.set_corrupt_data_once(1)
        cli.send(b"message after corruption")
        assert srv.receive(timeout=2.0) == b"message after corruption"
        assert srv.stats["bad_packets"] >= 1








        print("\n--- 5. Persistent loss (retry exhaustion) ---")
        cli_carrier.faults.set_drop_all_data(True)
        try:
            cli.send(b"this will fail")
            raise AssertionError("Expected TransportError on persistent loss")
        except TransportError as e:
            print("Caught expected failure:", e.code, "-", e.message)

        print("\nALL 5 ARQ SELF-TESTS PASSED!")
    finally:
        cli.close()
        srv.close()