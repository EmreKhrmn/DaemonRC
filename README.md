# DaemonRC (Daemon Reliable Chat over Raw IPv4)

Course: CEN437 - Network Programming (Project 4A)
Student: Emre Kahraman
Student ID: 2022555035
Team: Emre Kahraman (1 student)

DaemonRC is my Project 4A implementation of a one-to-one, bidirectional text chat built directly on top of raw IPv4 sockets (IP protocol `253`). No TCP, no UDP, no ports just my own UTF-8 JSON app messages packed into my own 24-byte binary transport segments and pushed straight into raw IPv4 packets. On top of that sits a stop-and-wait ARQ layer so dropped or corrupted packets actually get caught and retransmitted instead of just vanishing.

Instead of doing a super barebones terminal prompt (which honestly gets messy when you want to watch retransmissions, duplicate suppression and chat lines at the same time), I wrapped the chat endpoints in `customtkinter` windows with live ARQ logs and a couple fault-injection buttons. There is also a headless `test_scenarios.py` runner so all the grading cases can be replayed cleanly in one command.

## Requirements & Setup

Tested on Windows with **Python 3.14.3**. Almost everything uses Python's standard library (`socket`, `struct`, `zlib`, `threading`, `queue`, `json`, `time`, `os`, `argparse`, `random`), and the only third-party package needed for the GUI windows is:

- `customtkinter==6.0.0`

Install it into the same Python you'll run from your elevated terminal:
```bash
python -m pip install -r requirements.txt
```
*(Or just `python -m pip install customtkinter==6.0.0` directly. The automated `test_scenarios.py` script and all lower-layer module self-tests don't even need `customtkinter`.)*


### Important: Administrator / Root Privileges
Raw IPv4 sockets (`AF_INET`, `SOCK_RAW`, protocol `253`) are blocked for normal users.
- **Windows:** open PowerShell as an Administrator.
- **Linux:** run with `sudo` or give the binary `CAP_NET_RAW`.

If you forget, `raw_carrier.py` catches `PermissionError` and prints a clear reminder instead of crashing.


## How to Run It

By default both apps run over loopback (`127.0.0.1`) using logical endpoint IDs (`100` for server, `200` for client) instead of TCP/UDP ports.

### Running the Two GUI Chat Windows
Always start the server first so it's listening when the client sends `HELLO`.

1. Elevated Terminal 1 (Server):
```bash
python chat_server.py
```
Click **Start Listening** (or pass `--autostart`).

2. Elevated Terminal 2 (Client):
```bash
python chat_client.py
```
Click **Connect (HELLO)**. Once both top-right badges flip green to **ACTIVE**, you can type and send messages from either side in any order.

Useful CLI flags if you want to change IDs, timeouts, names, or run between two machines on an isolated test LAN:
```bash
python chat_server.py --bind-ip 0.0.0.0 --local-id 100 --name Server --timeout 1.0 --max-retries 4 --log-file logs/server.log --pcap-file logs/server_capture.pcap --autostart
python chat_client.py --server-ip 192.168.1.50 --local-id 200 --peer-id 100 --name Client --timeout 1.0 --max-retries 4 --log-file logs/client.log
```
Optional flags: `--bind-ip` on the client (defaults to `127.0.0.1` for loopback or `0.0.0.0` otherwise), `--session-id` to pin a fixed session instead of generating a random one (`1000..999999`), and `--pcap-file` on the client if you want a client-side capture too.

### Running the Automated Test Suite
From an elevated terminal inside `DaemonRC`:
```bash
python test_scenarios.py
```
It takes ~4-5 seconds because of the intentional timeouts and retry exhaustion checks, then prints a summary and saves fresh outputs to `logs/test_scenarios.log` and `logs/test_scenarios.pcap`.

You can also run the quick standalone self-checks inside the lower-layer modules:
```bash
python transport_packet.py    # no admin needed - checks pack/unpack, CRC-32 & bad version
python app_protocol.py        # no admin needed - checks JSON schemas & state machine
python raw_carrier.py         # admin needed - loopback proto 253 smoke test
python reliable_transport.py  # admin needed - 5 ARQ tests over raw IPv4 loopback
```


## Layering & Project Layout

I kept the strict boundary required by the brief: **only `raw_carrier.py`** imports `socket`, opens raw sockets, or parses IPv4 headers. Nothing above it touches sockets or IP headers at all.

```text
chat_server.py / chat_client.py / test_scenarios.py   (UI or headless chat peer)
                    |
            app_protocol.py                           (UTF-8 JSON messages + session states)
                    |
         reliable_transport.py                        (Stop-and-Wait ARQ: send() / receive())
                    |
          transport_packet.py                         (24B binary header + CRC-32 codec)
                    |
            raw_carrier.py                            (ONLY module using AF_INET/SOCK_RAW/253)
```

- `transport_packet.py` — header packing/unpacking (`!BBHHHIIII`), field range checks, CRC-32 checksum calculation & validation, `PacketError`, and `Segment`.
- `raw_carrier.py` — raw socket I/O with `IP_HDRINCL` disabled (`0`), variable IPv4 `ihl * 4` parsing + `total_len` trimming, protocol `253` filtering, `PcapWriter` (raw IPv4 libpcap linktype `101`), `FaultConfig` drop/corruption hooks, and readable IPv4 header hex dumps.
- `reliable_transport.py` — bidirectional stop-and-wait engine exposing `send(payload: bytes)` and `receive(timeout=None) -> bytes`, peer IP/endpoint/session filtering, loopback echo rejection, duplicate handling, invalid ACK filtering, and finite retries.
- `app_protocol.py` — deterministic UTF-8 JSON serializer/validator for `HELLO`, `CHAT`, `BYE`, and `ERROR` plus `SessionStateMachine`.
- `chat_server.py` & `chat_client.py` — separate desktop chat windows wired strictly through `ReliableTransport.send()` / `receive()`.
- `test_scenarios.py` — headless test script that replays every grading scenario reproducibly over real IPv4 protocol `253`.
- `evidence/` — saved snapshot of the passing test run (`test_scenarios.log` and `test_scenarios.pcap`).
- `screenshots/` — S01 through S05 evidence screenshots.
- `logs/` — runtime scratch logs created automatically when you run the apps (`server.log`, `client.log`, `server_capture.pcap`, latest test run).

*Note on UI design:* For the visual presentation side only, specifically the `customtkinter` widget layouts, color styling, buttons/badges, and displaying data that was already handed to the UI in `chat_server.py` and `chat_client.py`, I used AI assistance to help make both windows cleaner and easier to read.


## Raw IPv4 Boundary & Endpoint Filtering

Sockets are opened with:
```python
socket.socket(socket.AF_INET, socket.SOCK_RAW, 253)
```
`IP_HDRINCL` is explicitly kept disabled (`0`), so we only pass our custom transport segment bytes to `sendto()` and let the OS build the IPv4 header (setting IP protocol field `253`, hex `0xFD`). On receive, `parse_ipv4_packet()` reads the actual Internet Header Length from byte 0 (`ihl = raw_packet[0] & 0x0F`, `ip_header_len = ihl * 4`), verifies IPv4 (`version == 4`) and `protocol == 253`, trims to `total_len` when valid so trailing padding never leaks into the segment, and passes only the segment bytes upward.

Because there are no UDP/TCP ports in Project 4A and Windows loopback echoes outgoing raw packets back to sockets listening on the same host, filtering happens in two spots:
1. Before parsing, `_handle_raw_segment()` peeks at bytes `2:6` (`src_id`, `dst_id`) and skips our own outgoing loopback echoes (`peek_src == local_id` and `peek_dst != local_id`) even if a fault hook corrupted that packet's CRC.
2. After `parse_segment()`, it requires `dst_id == local_id`, `src_id != local_id`, matching `peer_ip`, matching `peer_id`, and matching `session_id`. On the server side, before a client attaches, it waits for a valid `DATA` segment with `seq_num == 1` to bind the active peer IP, endpoint ID, and session ID.

On the first recieved packet, `raw_carrier.py` automatically logs the full 20-byte IPv4 header hex dump plus the first 32 bytes of our transport segment starting right at offset `+20` (confirming `proto=253` and zero TCP/UDP header in between). It also saves raw IPv4 packets into a standard `.pcap` file (`LINKTYPE_RAW = 101`) that can be opened directly in Wireshark.


## Custom Transport Protocol (`transport_packet.py`)

Every segment starts with a fixed **24-byte big-endian header** (`struct` format `!BBHHHIIII`), immediately followed by `0..512` bytes of payload (`MAX_PAYLOAD_SIZE = 512`). Each chat message fits inside one single `DATA` packet.

| Byte Offset | Field | Format | Width | Valid Range / Rule |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `version` | `B` (uint8) | 1 B | Must be `1` |
| `1` | `pkt_type` | `B` (uint8) | 1 B | `1` (`DATA`) or `2` (`ACK`) |
| `2-3` | `src_id` | `H` (uint16) | 2 B | `1..65535` (logical sender ID) |
| `4-5` | `dst_id` | `H` (uint16) | 2 B | `1..65535` (logical receiver ID) |
| `6-7` | `payload_len` | `H` (uint16) | 2 B | `0..512` for `DATA`; must be `0` for `ACK` |
| `8-11` | `session_id` | `I` (uint32) | 4 B | `0..4294967295` |
| `12-15` | `seq_num` | `I` (uint32) | 4 B | `>= 1` for `DATA`; `0` for `ACK` |
| `16-19` | `ack_num` | `I` (uint32) | 4 B | `>= 1` for `ACK`; `0` for `DATA` |
| `20-23` | `checksum` | `I` (uint32) | 4 B | Unsigned 32-bit CRC-32 |

### Checksum Calculation
I went with **CRC-32** (`zlib.crc32(...) & 0xFFFFFFFF`).
- When building a packet, the 24-byte header is packed with bytes `20..23` (`checksum`) set to `0x00000000`, concatenated with the payload bytes, run through `zlib.crc32`, and then re-packed with the real checksum.
- When parsing, we check minimum length (`>= 24`), validate version/type/ranges/`payload_len`, verify `len(raw[24:]) == payload_len`, zero out `raw[20:24]`, recompute CRC-32 over header + payload, and reject anything that mismatches with `PacketError("CHECKSUM_MISMATCH")`. Malformed versions, lengths, types, or truncated headers all raise structured `PacketError` codes instead of slipping through.


## Stop-and-Wait ARQ Rules (`reliable_transport.py`)

Both directions keep their own seperate sequence counters, both starting at **`1`** whenever a session starts or resets (`next_send_seq = 1`, `expected_recv_seq = 1`). The server learns the new client's `session_id` from the client's first `seq=1` `DATA` segment (`HELLO`).

- **Sending (`send(payload)`):** protected by `_send_lock` so only one unacknowledged `DATA` packet is in flight per direction. Waits on a condition variable for a matching `ACK(ack_num == seq)`. Default timeout is `1.0s` (`0.45s` in `test_scenarios.py`) and default `max_retries` is `4` (`5` total attempts; `3` retries / `4` attempts in `test_scenarios.py`). Only advances `next_send_seq += 1` once a valid matching `ACK` arrives.
- **Receiving (background daemon thread):**
  - `seq == expected_recv_seq` -> increments `expected_recv_seq`, sends `ACK(ack_num = seq)`, pushes payload to `_recv_queue` once for `receive()`.
  - `1 <= seq < expected_recv_seq` -> duplicate! Drops the duplicate payload (never displayed again) and immediately re-sends `ACK(ack_num = seq)` so the sender stops retransmitting.
  - `seq > expected_recv_seq` -> out-of-order, ignored and logged.
- **Invalid ACKs:** wrong `ack_num`, or an `ACK` arriving when nothing is waiting (or already ACKed), gets logged as `[INVALID_ACK]` and ignored—it never finishes a send.
- **Retry Exhaustion:** if all attempts time out without a valid `ACK`, `send()` increments `send_failures`, logs `[SEND_FAILED]`, and raises `TransportError("RETRY_EXHAUSTED")`. In the GUI, the chat box explicitly displays `[SEND FAILED] ... was NOT delivered (RETRY_EXHAUSTED)` instead of pretending it worked.
- **Logging & Stats:** every send, retransmission, timeout, ACK, duplicate, bad packet, and failure is logged with timestamps and sequence numbers, plus live counters (`Sent`, `Retries`, `Dups`, `Bad`, `Failed`).


## Application Protocol & Session States (`app_protocol.py`)

Application messages are encoded as deterministic UTF-8 JSON (`sort_keys=True`, compact `(",", ":")` separators, `ensure_ascii=False`) and capped at `512` bytes so every message fits in a single transport segment. Transport `ACK` packets only live inside the transport layer and are never exposed or confused with `CHAT` messages.

Every message must be a JSON object with no extra/unexpected keys, a non-empty `sender` (`1..32` chars, no control chars), and a non-negative integer `ts` (booleans explicitly rejected).

- **`HELLO`**: `{"proto":1,"role":"client"|"server","sender":"...","ts":...,"type":"HELLO"}`
- **`CHAT`**: `{"msg_id":1,"sender":"...","text":"...","ts":...,"type":"CHAT"}` (`msg_id >= 1`, non-empty `text <= 380` chars)
- **`BYE`**: `{"reason":"...","sender":"...","ts":...,"type":"BYE"}` (`reason <= 120` chars)
- **`ERROR`**: `{"code":"...","detail":"...","sender":"...","ts":...,"type":"ERROR"}` (`code` uppercased `1..40` chars, `detail` `1..200` chars)

### Session State Machine
`INIT` -> `HANDSHAKE` -> `ACTIVE` -> `CLOSED`
- `INIT`: nothing sent or recieved yet.
- `HANDSHAKE`: one side sent or received a `HELLO`, waiting for the other side's `HELLO`.
- `ACTIVE`: both `HELLO`s exchanged—`CHAT` messages allowed in both directions.
- `CLOSED`: after sending or receiving `BYE`. Further `CHAT`/`HELLO` messages are rejected with `SESSION_CLOSED`. On the server GUI, click **Reset Session** when you want to accept a brand new client session.

If broken JSON, invalid UTF-8, missing/extra fields, or out-of-state messages show up (e.g. clicking **Send Bad JSON** in the client), the receiver catches `AppProtocolError`, sends back an `ERROR` message, and keeps running without crashing.


## Fault-Injection Hooks (`FaultConfig`)

To make every loss and corruption test easy to reproduce without unplugging cables, `raw_carrier.py` includes a small outgoing fault hook (`FaultConfig`) controlled by either `test_scenarios.py` or the GUI buttons:
- **Drop Next DATA** (`set_drop_data_once(1)`) — drops one outgoing `DATA` segment before `sendto()`, logging `FAULT[DROP_DATA] ... seq=...`.
- **Drop Next ACK** (`set_drop_ack_once(1)`) — drops one outgoing `ACK` segment, logging `FAULT[DROP_ACK] ... ack=...` (forces the peer to retransmit duplicate `DATA`).
- **Corrupt Next DATA / ACK** (`set_corrupt_data_once(1)` / `set_corrupt_ack_once(1)`) — flips the last byte (`^= 0xFF`) so the receiver hits CRC-32 `CHECKSUM_MISMATCH`.
- **Drop ALL DATA** (`set_drop_all_data(True)`) — persistent loss switch for testing retry exhaustion.

Each fault hook records the exact packet type and `seq`/`ack` number it touched in the logs.


## Tests & Captured Evidence

All required scenarios were tested both through the headless runner (`python test_scenarios.py`, snapshots saved in `evidence/test_scenarios.log` and `evidence/test_scenarios.pcap`) and manually across the two live GUI windows.

### S01 - Automated Test Runner Summary
Running `python test_scenarios.py` executes all 5 scenarios back-to-back over raw IPv4 loopback (`session_id` `4101` through `4105`): normal bidirectional exchange, drop 1 `DATA`, drop 1 `ACK` / duplicate `DATA`, corrupt 1 `DATA` + persistent loss (`RETRY_EXHAUSTED`), and malformed app JSON (`ERROR: INVALID_JSON`). All 5 passed and wrote the full log + raw IPv4 `.pcap` capture.

![S01 Automated Test Scenarios Pass](screenshots/S01_test_scenarios_pass.png)

### S02 - IPv4 Protocol 253 & `.pcap` Evidence
Top of `evidence/test_scenarios.log` alongside `evidence/test_scenarios.pcap` in VS Code. The captured header shows `ver=4 ihl=5 (20B) proto=253`, byte 9 in the raw hex dump is `fd` (`253`), and our custom 24-byte transport segment starts immediately at offset `+20` (`01 01 00 c8 00 64 ...` -> version `1`, `DATA`, `src_id=200`, `dst_id=100`) with zero UDP/TCP header in between.

![S02 IPv4 Protocol 253 Header Evidence](screenshots/S02_ipv4_proto253_evidence.png)

### S03 - Live Bidirectional GUI Chat (Normal Exchange)
Server (`chat_server.py`) and Client (`chat_client.py`) running side-by-side in separate processes. Both completed `HELLO`, flipped to green `ACTIVE`, and exchanged two `CHAT` messages each way once and in order with `Retries: 0 | Dups: 0 | Bad: 0 | Failed: 0`.

![S03 Live GUI Normal Chat](screenshots/S03_gui_normal_chat.png)

### S04 - Live Fault Recovery & Malformed JSON Handling
Triggered inside the same running GUI session:
1. Armed **Drop Next DATA** on Client -> timeout + retransmit, message appeared once on Server.
2. Armed **Drop Next ACK** on Server -> Client retransmitted, Server logged `[DUP_DATA] ... duplicate suppressed`, re-ACKed, and displayed the message once (`Dups: 1`).
3. Armed **Corrupt Next DATA** on Client -> Server rejected the flipped packet with `CHECKSUM_MISMATCH` (`Bad: 1`), Client retransmitted, and delivery succeeded.
4. Clicked **Send Bad JSON** on Client -> Server replied with `ERROR [INVALID_JSON]` and both sides stayed `ACTIVE`.

![S04 Live GUI Fault Recovery](screenshots/S04_gui_fault_recovery.png)

### S05 - Persistent Loss (Retry Exhaustion) & Clean `BYE`
Checked **Drop ALL DATA** on Client and sent a chat message -> after 1 initial try + 4 retries, Client logged `[SEND_FAILED]` and showed `[SEND FAILED] ... (RETRY_EXHAUSTED)` (`Failed: 1`), while Server never displayed that message. Unchecked the hook and clicked **Send BYE** -> both windows transitioned cleanly to red `CLOSED`.

![S05 Retry Exhaustion and Clean BYE](screenshots/S05_gui_retry_exhaust_and_bye.png)


## Known Limitations
- One chat message must fit inside a single `DATA` segment (max `512` bytes JSON payload); there is no fragmentation/reassembly.
- Fixed retransmission timeout (no RTT estimation).
- Single connected client at a time, and no encryption or authentication—everything is plaintext UTF-8 JSON inside raw IPv4.
- Raw socket usage requires Administrator/root privileges, and some firewalls/NIC drivers drop custom IP protocol `253` across routed networks, so testing is best on loopback or an isolated LAN.
- The server's `CLOSED` state ignores new client connections until you press **Reset Session** (intentional so late retransmitted `BYE` packets still get ACKed cleanly).
