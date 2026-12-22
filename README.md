# Tuxfus

A fast, lightweight, native **Linux port of Rufus** written in **Rust**.

No Electron bloat — just a single native binary with an `egui` desktop UI, strict system-disk protection, live SHA-256 verification, and `pkexec` privilege separation.

## Features

- **Strict Safety Guardrails**: Uses `lsblk --json` to show **only removable USB/SD drives**. Internal NVMe/SATA drives, loop devices, read-only devices, and any drive containing protected mountpoints (`/`, `/boot`, `/home`, `[SWAP]`, …) are blocked in both the UI and the privileged flash worker.
- **Privilege Separation**: The GUI runs as a normal unprivileged user and elevates via `pkexec` only for the raw block write (`--flash-worker`).
- **SHA-256 Checksum & Verification**:
  - Computes the ISO/IMG SHA-256 hash in the background as soon as you select a file.
  - Paste an expected SHA-256 hash to verify integrity before flashing.
  - Optional post-flash **read-back SHA-256 verification** to confirm the bytes on the USB drive match the source image.
- **Configurable DD-Image Flashing**: Choose block size (`1M`, `4M`, `8M`, `16M`), live progress bar with MB/s & ETA, automatic partition unmounting, `fsync`, and optional safe eject (`udisksctl power-off`).
- **CLI Utilities Included**:
  - `tuxfus --list` — list safe removable drives
  - `tuxfus --hash <file>` — compute SHA-256 of any image

## Requirements (Linux)

- `lsblk` (`util-linux`)
- `pkexec` (`polkit`)
- `umount` (`util-linux`)
- Optional: `udisksctl` (`udisks2`) for safe power-off/eject

## Build & Run

```bash
cargo build --release
./target/release/tuxfus
```

Run tests:

```bash
cargo test
```

## Project Structure

```text
src/
├── main.rs      # CLI dispatch & GUI entry point
├── app.rs       # egui/eframe Rufus-style GUI
├── devices.rs   # lsblk JSON parsing & safety validation
├── hasher.rs    # Streaming SHA-256 hashing & verification
└── flasher.rs   # Privileged --flash-worker backend (JSON progress stream)
```

## License

MIT — see [LICENSE](LICENSE).
