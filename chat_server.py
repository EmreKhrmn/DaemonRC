import argparse
import os
import threading
import time
import customtkinter as ctk

from app_protocol import (
    MSG_BYE,
    MSG_CHAT,
    MSG_ERROR,
    MSG_HELLO,
    STATE_ACTIVE,
    STATE_CLOSED,
    STATE_HANDSHAKE,
    STATE_INIT,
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
from reliable_transport import (
    DEFAULT_MAX_RETRIES,
    DEFAULT_TIMEOUT,
    ReliableTransport,
    TransportError,
)

STATE_COLORS = {
    STATE_INIT: "#4b5563",
    STATE_HANDSHAKE: "#b45309",
    STATE_ACTIVE: "#15803d",
    STATE_CLOSED: "#b91c1c",
}


class DaemonRCServerApp(ctk.CTk):
    def __init__(self, args):
        super().__init__()
        self.args = args

        self.title("DaemonRC — Raw IPv4 Chat Server (protıo 253)")
        self.geometry("940x740")
        self.minsize(840, 660)

        self.carrier = None
        self.transport = None
        self.sm = SessionStateMachine("server")
        self._sm_lock = threading.Lock()
        self._log_lock = threading.Lock()
        self._running = False
        self._rx_thread = None

        self.log_path = args.log_file
        if self.log_path:
            folder = os.path.dirname(self.log_path)
            if folder:
                os.makedirs(folder, exist_ok=True)

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        if args.autostart:
            self.after(200, self.start_server)











    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=3)
        self.grid_rowconfigure(5, weight=2)

        # Top header bar
        top = ctk.CTkFrame(self, corner_radius=8)
        top.grid(row=0, column=0, padx=12, pady=(10, 6), sticky="ew")
        top.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            top,
            text="DaemonRC — Chat Server (Raw IPv4 proto 253)",
            font=ctk.CTkFont(size=16, weight="bold"),
        ).grid(row=0, column=0, padx=12, pady=8, sticky="w")

        self.peer_info_label = ctk.CTkLabel(
            top, text="Peer: waiting for HELLO...", text_color="#9ca3af"
        )
        self.peer_info_label.grid(row=0, column=1, padx=8, pady=8, sticky="e")

        self.state_badge = ctk.CTkLabel(
            top,
            text="INIT",
            width=110,
            corner_radius=6,
            fg_color=STATE_COLORS[STATE_INIT],
            font=ctk.CTkFont(size=12, weight="bold"),
        )
        self.state_badge.grid(row=0, column=2, padx=(6, 12), pady=8)











        # Server settings bar
        cfg = ctk.CTkFrame(self, corner_radius=8)
        cfg.grid(row=1, column=0, padx=12, pady=(0, 6), sticky="ew")

        ctk.CTkLabel(cfg, text="Bind IP:").grid(row=0, column=0, padx=(10, 4), pady=8)
        self.bind_ip_entry = ctk.CTkEntry(cfg, width=115)
        self.bind_ip_entry.insert(0, self.args.bind_ip)
        self.bind_ip_entry.grid(row=0, column=1, padx=(0, 8), pady=8)

        ctk.CTkLabel(cfg, text="Server ID:").grid(row=0, column=2, padx=(4, 4), pady=8)
        self.local_id_entry = ctk.CTkEntry(cfg, width=65)
        self.local_id_entry.insert(0, str(self.args.local_id))
        self.local_id_entry.grid(row=0, column=3, padx=(0, 8), pady=8)

        ctk.CTkLabel(cfg, text="Name:").grid(row=0, column=4, padx=(4, 4), pady=8)
        self.name_entry = ctk.CTkEntry(cfg, width=105)
        self.name_entry.insert(0, self.args.name)
        self.name_entry.grid(row=0, column=5, padx=(0, 8), pady=8)

        ctk.CTkLabel(cfg, text="Timeout(s):").grid(row=0, column=6, padx=(4, 4), pady=8)
        self.timeout_entry = ctk.CTkEntry(cfg, width=55)
        self.timeout_entry.insert(0, str(self.args.timeout))
        self.timeout_entry.grid(row=0, column=7, padx=(0, 8), pady=8)

        ctk.CTkLabel(cfg, text="Retries:").grid(row=0, column=8, padx=(4, 4), pady=8)
        self.retries_entry = ctk.CTkEntry(cfg, width=45)
        self.retries_entry.insert(0, str(self.args.max_retries))
        self.retries_entry.grid(row=0, column=9, padx=(0, 10), pady=8)

        self.start_btn = ctk.CTkButton(
            cfg, text="Start Listening", width=118, fg_color="#1d4ed8", command=self.start_server
        )
        self.start_btn.grid(row=0, column=10, padx=4, pady=8)

        self.reset_btn = ctk.CTkButton(
            cfg, text="Reset Session", width=108, fg_color="#4b5563", command=self.reset_session
        )
        self.reset_btn.grid(row=0, column=11, padx=(4, 10), pady=8)

        # Chat display box
        chat_frame = ctk.CTkFrame(self, corner_radius=8)
        chat_frame.grid(row=2, column=0, padx=12, pady=(0, 6), sticky="nsew")
        chat_frame.grid_columnconfigure(0, weight=1)
        chat_frame.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(
            chat_frame, text="Chat Messages", font=ctk.CTkFont(size=13, weight="bold")
        ).grid(row=0, column=0, padx=10, pady=(6, 2), sticky="w")

        self.chat_box = ctk.CTkTextbox(
            chat_frame, font=ctk.CTkFont(family="Consolas", size=13), state="disabled"
        )
        self.chat_box.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")

        # Message input row
        send_row = ctk.CTkFrame(self, corner_radius=8)
        send_row.grid(row=3, column=0, padx=12, pady=(0, 6), sticky="ew")
        send_row.grid_columnconfigure(0, weight=1)

        self.msg_entry = ctk.CTkEntry(send_row, placeholder_text="Type a reply to the connected client...")
        self.msg_entry.grid(row=0, column=0, padx=(10, 6), pady=8, sticky="ew")
        self.msg_entry.bind("<Return>", lambda _e: self.send_chat())

        self.send_btn = ctk.CTkButton(
            send_row, text="Send CHAT", width=105, fg_color="#15803d", command=self.send_chat
        )
        self.send_btn.grid(row=0, column=1, padx=4, pady=8)

        self.bye_btn = ctk.CTkButton(
            send_row, text="Send BYE", width=95, fg_color="#b91c1c", command=self.send_bye
        )
        self.bye_btn.grid(row=0, column=2, padx=(4, 10), pady=8)

        # Fault-injection bar (for reproducible loss / corruption tests)
        faults = ctk.CTkFrame(self, corner_radius=8)
        faults.grid(row=4, column=0, padx=12, pady=(0, 6), sticky="ew")

        ctk.CTkLabel(
            faults, text="Carrier Fault Hooks:", font=ctk.CTkFont(size=12, weight="bold")
        ).grid(row=0, column=0, padx=(10, 6), pady=7)

        ctk.CTkButton(
            faults, text="Drop Next ACK", width=112, fg_color="#9a3412",
            command=self._fault_drop_ack
        ).grid(row=0, column=1, padx=4, pady=7)

        ctk.CTkButton(
            faults, text="Drop Next DATA", width=115, fg_color="#9a3412",
            command=self._fault_drop_data
        ).grid(row=0, column=2, padx=4, pady=7)

        ctk.CTkButton(
            faults, text="Corrupt Next DATA", width=128, fg_color="#7c2d12",
            command=self._fault_corrupt_data
        ).grid(row=0, column=3, padx=4, pady=7)

        self.drop_all_var = ctk.BooleanVar(value=False)
        self.drop_all_chk = ctk.CTkCheckBox(
            faults, text="Drop ALL DATA (Retry Exhaustion)",
            variable=self.drop_all_var, command=self._fault_toggle_drop_all
        )
        self.drop_all_chk.grid(row=0, column=4, padx=10, pady=7)

        ctk.CTkButton(
            faults, text="Clear Faults", width=92, fg_color="#374151",
            command=self._fault_reset
        ).grid(row=0, column=5, padx=(4, 10), pady=7)

        # Transport & ARQ log panel
        log_frame = ctk.CTkFrame(self, corner_radius=8)
        log_frame.grid(row=5, column=0, padx=12, pady=(0, 10), sticky="nsew")
        log_frame.grid_columnconfigure(0, weight=1)
        log_frame.grid_rowconfigure(1, weight=1)

        log_hdr = ctk.CTkFrame(log_frame, fg_color="transparent")
        log_hdr.grid(row=0, column=0, padx=10, pady=(6, 2), sticky="ew")
        log_hdr.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            log_hdr, text="Transport / ARQ & Raw IPv4 Log", font=ctk.CTkFont(size=13, weight="bold")
        ).grid(row=0, column=0, sticky="w")

        self.stats_label = ctk.CTkLabel(
            log_hdr, text="Sent: 0 | Retries: 0 | Dups: 0 | Bad: 0 | Failed: 0", text_color="#9ca3af"
        )
        self.stats_label.grid(row=0, column=1, padx=8, sticky="e")

        ctk.CTkButton(
            log_hdr, text="Clear Log", width=75, height=24, fg_color="#374151", command=self._clear_log
        ).grid(row=0, column=2)

        self.log_box = ctk.CTkTextbox(
            log_frame, font=ctk.CTkFont(family="Consolas", size=11), state="disabled"
        )
        self.log_box.grid(row=1, column=0, padx=10, pady=(0, 10), sticky="nsew")

    def _ts(self):
        return time.strftime("%H:%M:%S")









    def _append_chat(self, line: str):
        def _do():
            self.chat_box.configure(state="normal")
            self.chat_box.insert("end", f"[{self._ts()}] {line}\n")
            self.chat_box.see("end")
            self.chat_box.configure(state="disabled")
        self.after(0, _do)











    def _append_log(self, msg: str):
        stamped = f"[{self._ts()}] {msg}"
        if self.log_path:
            with self._log_lock:
                with open(self.log_path, "a", encoding="utf-8") as f:
                    f.write(stamped + "\n")











        def _do():
            self.log_box.configure(state="normal")
            self.log_box.insert("end", stamped + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")
            self._refresh_stats()
        self.after(0, _do)









    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")












    def _refresh_stats(self):
        if not self.transport:
            return
        st = self.transport.stats
        self.stats_label.configure(
            text=(
                f"Sent: {st['data_sent']} | Retries: {st['retransmissions']} | "
                f"Dups: {st['duplicate_data']} | Bad: {st['bad_packets']} | "
                f"Failed: {st['send_failures']}"
            )
        )








    def _update_status_ui(self):
        with self._sm_lock:
            state = self.sm.state
            peer_name = self.sm.peer_name

        if self.transport and self.transport.session_id is not None:
            peer_txt = (
                f"Peer: {peer_name or '?'} @ {self.transport.peer_ip} "
                f"(id={self.transport.peer_id}, sess={self.transport.session_id})"
            )
        else:
            peer_txt = "Peer: waiting for HELLO..."

        def _do():
            self.state_badge.configure(text=state, fg_color=STATE_COLORS.get(state, "#4b5563"))
            self.peer_info_label.configure(text=peer_txt)
        self.after(0, _do)









    def start_server(self):
        if self._running:
            self._append_log("[SERVER] Already listening.")
            return

        try:
            bind_ip = self.bind_ip_entry.get().strip() or "127.0.0.1"
            local_id = int(self.local_id_entry.get().strip())
            timeout = float(self.timeout_entry.get().strip())
            max_retries = int(self.retries_entry.get().strip())
        except ValueError as e:
            self._append_chat(f"[SYSTEM] Invalid config value: {e}")
            return

        try:
            self.carrier = RawIPv4Carrier(
                bind_ip=bind_ip,
                pcap_path=self.args.pcap_file,
                log_fn=self._append_log,
            )
        except PermissionError as e:
            self._append_chat("[ERROR] Permission denied opening raw socket! Run terminal as Administrator.")
            self._append_log(f"[PERM_ERROR] {e}")
            return
        except OSError as e:
            self._append_chat(f"[ERROR] Failed to bind raw socket on {bind_ip}: {e}")
            self._append_log(f"[OS_ERROR] {e}")
            return

        self.transport = ReliableTransport(
            carrier=self.carrier,
            local_id=local_id,
            timeout=timeout,
            max_retries=max_retries,
            log_fn=self._append_log,
        )
        self.transport.start()
        self._running = True

        self.start_btn.configure(state="disabled", text="Listening")
        self._append_chat(f"[SYSTEM] Server listening on {bind_ip} (local_id={local_id}, proto=253). Waiting for HELLO...")
        self._update_status_ui()

        self._rx_thread = threading.Thread(target=self._recv_worker, daemon=True)
        self._rx_thread.start()








    def reset_session(self):
        if not self.transport:
            return
        with self._sm_lock:
            self.sm.reset()
        self.transport.reset_session(clear_peer=True)
        self._update_status_ui()
        self._append_chat("[SYSTEM] Session reset -> waiting for a new client HELLO...")









    def _recv_worker(self):
        while self._running and self.transport:
            try:
                raw_payload = self.transport.receive(timeout=0.25)
            except TimeoutError:
                continue
            except TransportError:
                break

            try:
                msg = decode_message(raw_payload)
            except AppProtocolError as e:
                self._append_log(f"[APP_ERROR] Malformed incoming payload ({e.code}): {e.message}")
                self._append_chat(f"[APP_ERROR] Rejected malformed message ({e.code}): {e.message}")
                self._send_error_async(e.code, e.message)
                continue

            try:
                with self._sm_lock:
                    self.sm.on_receive(msg)
                    state_now = self.sm.state
            except AppProtocolError as e:
                self._append_log(f"[STATE_ERROR] {msg['type']} rejected ({e.code}): {e.message}")
                self._append_chat(f"[STATE_ERROR] Unexpected {msg['type']} ({e.code}): {e.message}")
                self._send_error_async(e.code, e.message)
                continue

            self._update_status_ui()
            mtype = msg["type"]

            if mtype == MSG_HELLO:
                self._append_log(f"[APP_RECV] HELLO from {msg['sender']} (role={msg['role']}, state={state_now})")
                self._append_chat(f"[HANDSHAKE] {msg['sender']} connected (HELLO received). Sending server HELLO...")
                self._send_hello_reply_async()
            elif mtype == MSG_CHAT:
                self._append_log(f"[APP_RECV] CHAT #{msg['msg_id']} from {msg['sender']}: {msg['text']!r}")
                self._append_chat(f"{msg['sender']}: {msg['text']}")
            elif mtype == MSG_BYE:
                self._append_log(f"[APP_RECV] BYE from {msg['sender']} (reason={msg['reason']!r}) -> CLOSED")
                self._append_chat(f"[CLOSED] {msg['sender']} ended the chat (BYE: {msg['reason']}). Click 'Reset Session' for a new client.")
            elif mtype == MSG_ERROR:
                self._append_log(f"[APP_RECV] ERROR from {msg['sender']} [{msg['code']}]: {msg['detail']}")
                self._append_chat(f"[PEER ERROR] {msg['sender']} [{msg['code']}]: {msg['detail']}")











    def _send_hello_reply_async(self):
        sender = self.name_entry.get().strip() or "Server"

        def _work():
            try:
                hello_msg = make_hello(sender, "server")
                raw = encode_message(hello_msg)
                with self._sm_lock:
                    self.sm.on_send(hello_msg)
                seq = self.transport.send(raw)
                self._append_log(f"[APP_SEND] HELLO reply delivered (seq={seq}) -> ACTIVE")
                self._append_chat(f"[ACTIVE] Handshake complete with {self.sm.peer_name}. You can chat now.")
                self._update_status_ui()
            except (AppProtocolError, TransportError) as e:
                self._append_log(f"[APP_SEND_FAIL] HELLO reply failed: {e}")
                self._append_chat(f"[SEND FAILED] Could not deliver server HELLO: {e}")

        threading.Thread(target=_work, daemon=True).start()









    def _send_error_async(self, code: str, detail: str):
        if not self.transport or self.transport.session_id is None:
            return
        sender = self.name_entry.get().strip() or "Server"

        def _work():
            try:
                err_msg = make_error(sender, code, detail)
                raw = encode_message(err_msg)
                seq = self.transport.send(raw)
                self._append_log(f"[APP_SEND] ERROR [{code}] delivered (seq={seq})")
            except (AppProtocolError, TransportError) as e:
                self._append_log(f"[APP_SEND_FAIL] ERROR [{code}] not delivered: {e}")

        threading.Thread(target=_work, daemon=True).start()










    def send_chat(self):
        if not self.transport:
            self._append_chat("[SYSTEM] Click 'Start Listening' first.")
            return

        text = self.msg_entry.get().strip()
        if not text:
            return

        sender = self.name_entry.get().strip() or "Server"

        try:
            with self._sm_lock:
                msg_id = self.sm.allocate_msg_id()
                chat_msg = make_chat(sender, msg_id, text)
                self.sm.on_send(chat_msg)
            raw = encode_message(chat_msg)
        except AppProtocolError as e:
            self._append_chat(f"[CANNOT SEND] {e.message}")
            return

        self.msg_entry.delete(0, "end")










        def _work():
            try:
                seq = self.transport.send(raw)
                self._append_log(f"[APP_SEND] CHAT #{msg_id} delivered (seq={seq})")
                self._append_chat(f"{sender} (you): {text}")
            except TransportError as e:
                self._append_log(f"[APP_SEND_FAIL] CHAT #{msg_id} failed ({e.code}): {e.message}")
                self._append_chat(f"[SEND FAILED] '{text}' was NOT delivered ({e.code})")

        threading.Thread(target=_work, daemon=True).start()









    def send_bye(self):
        if not self.transport or self.transport.session_id is None:
            self._append_chat("[SYSTEM] No active client session to close.")
            return

        sender = self.name_entry.get().strip() or "Server"

        try:
            bye_msg = make_bye(sender, "server closed chat")
            raw = encode_message(bye_msg)
            with self._sm_lock:
                self.sm.on_send(bye_msg)
        except AppProtocolError as e:
            self._append_chat(f"[CANNOT SEND BYE] {e.message}")
            return

        self._update_status_ui()







        def _work():
            try:
                seq = self.transport.send(raw)
                self._append_log(f"[APP_SEND] BYE delivered (seq={seq}) -> CLOSED")
                self._append_chat("[CLOSED] Sent BYE to client. Click 'Reset Session' to accept a new client.")
            except TransportError as e:
                self._append_log(f"[APP_SEND_FAIL] BYE failed ({e.code}): {e.message}")
                self._append_chat(f"[SEND FAILED] BYE failed ({e.code}); local session marked CLOSED.")

        threading.Thread(target=_work, daemon=True).start()












    # Fault-hook callbacks
    def _check_carrier(self):
        if not self.carrier:
            self._append_chat("[SYSTEM] Start the server before arming fault hooks.")
            return False
        return True



    def _fault_drop_ack(self):
        if self._check_carrier():
            self.carrier.faults.set_drop_ack_once(1)
            self._append_log("[FAULT_ARMED] Server will DROP the next outgoing ACK")



    def _fault_drop_data(self):
        if self._check_carrier():
            self.carrier.faults.set_drop_data_once(1)
            self._append_log("[FAULT_ARMED] Server will DROP the next outgoing DATA")


    def _fault_corrupt_data(self):
        if self._check_carrier():
            self.carrier.faults.set_corrupt_data_once(1)
            self._append_log("[FAULT_ARMED] Server will CORRUPT the next outgoing DATA")

    def _fault_toggle_drop_all(self):
        if self._check_carrier():
            flag = self.drop_all_var.get()
            self.carrier.faults.set_drop_all_data(flag)
            self._append_log(f"[FAULT_ARMED] Server drop_all_data = {flag}")


    def _fault_reset(self):
        self.drop_all_var.set(False)
        if self.carrier:
            self.carrier.faults.reset()
            self._append_log("[FAULT_CLEARED] All server fault hooks cleared")


    def _on_close(self):
        self._running = False
        if self.transport:
            self.transport.close()
        self.destroy()


def parse_args():
    p = argparse.ArgumentParser(description="DaemonRC Raw IPv4 Chat Server")
    p.add_argument("--bind-ip", default="127.0.0.1", help="IPv4 address to bind raw socket")
    p.add_argument("--local-id", type=int, default=100, help="Logical endpoint ID for server")
    p.add_argument("--name", default="Server", help="Display sender name")
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="ARQ retransmit timeout (s)")
    p.add_argument("--max-retries", type=int, default=DEFAULT_MAX_RETRIES, help="ARQ max retries")
    p.add_argument("--log-file", default="logs/server.log", help="Local text log output file")
    p.add_argument("--pcap-file", default="logs/server_capture.pcap", help="Raw IPv4 pcap capture file")
    p.add_argument("--autostart", action="store_true", help="Start listening immediately on launch")
    return p.parse_args()



if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")
    app = DaemonRCServerApp(parse_args())
    app.mainloop()