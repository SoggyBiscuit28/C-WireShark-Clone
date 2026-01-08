## C-Shark Packet Sniffer

C-Shark is a command-line network analysis tool built on top of `libpcap`. It offers a streamlined workflow for discovering local interfaces, capturing traffic with optional filters, and inspecting captured packets down to individual protocol fields.

### Build

Prerequisites:

- POSIX-compliant system with `gcc` and `make`
- `libpcap` headers and libraries (edit `HOMEBREW_PREFIX` in the `Makefile` if your installation lives elsewhere)

Compile with:

```
make        # builds the cshark binary
make clean  # removes objects and the binary
```

### Run

```
./cshark
```

You will be prompted to pick a network interface, then presented with an interactive menu.

### Interactive Workflow

1. **Interface selection** – Enumerates devices via `pcap_findalldevs` and validates the user’s choice.
2. **Start sniffing (all traffic)** – Opens the interface in promiscuous mode and logs packets until `Ctrl+C` stops the capture.
3. **Start sniffing (with filters)** – Provides a curated list of Berkeley Packet Filter expressions (HTTP, HTTPS, DNS, ARP, TCP, UDP) before launching the capture.
4. **Inspect last session** – Displays a summary of stored packets and allows deep inspection of any packet ID, including hex dumps and layer-by-layer decoding.
5. **Exit** – Returns control to the shell.

### Capture Behaviour

- Uses a 65,535-byte snap length to retain full frames when possible.
- Stores packet metadata and payloads (up to the snap length) for post-capture review.
- Prioritises clean termination: `Ctrl+C` breaks out of the active `pcap_loop`; `Ctrl+D` exits menus gracefully.
- Supports VLAN-tagged Ethernet, IPv4, IPv6, TCP, UDP, and ARP decoding; summarizes higher-layer payloads up to `PAYLOAD_PREVIEW_BYTES`.

### Session Inspection

Captured data is kept in-memory until the next session starts. While browsing a session you can:

- Review per-packet summaries with timestamps and decoded L2/L3/L4 details.
- Drill into any packet for annotated field breakdowns, including offsets and formatted addresses.
- View full-frame hexadecimal dumps to support manual analysis.

### Source Layout

- `cshark.c` – program entry point and high-level control flow
- `capture.c` / `session.c` – capture orchestration, signal handling, and session persistence
- `filters.c` / `menu.c` / `ui.c` – user interaction helpers for menu navigation and interface discovery
- `decoder.c` / `inspection.c` / `protocol.h` – protocol parsing logic and detailed inspection routines
- `utils.c` – formatting helpers (timestamps, MAC/IP rendering, hexdump utilities)

### Troubleshooting

- Ensure your user has permission to open the selected interface (root or appropriate capabilities may be required).
- If `libpcap` resides outside `/home/linuxbrew/.linuxbrew`, adjust `HOMEBREW_PREFIX` in the `Makefile` or export `CFLAGS`/`LDFLAGS` before invoking `make`.
- Packet storage is capped at `MAX_PACKETS` (see `session.h`); exceeding this limit skips additional frames but keeps the session active.

### License

See `LICENSE` in the repository root for licensing details.