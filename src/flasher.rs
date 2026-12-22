use crate::devices::{BlockDevice, list_removable_devices, validate_flash_target};
use crate::hasher::hex_encode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum FlashEvent {
    Phase {
        phase: String,
        message: String,
        total: Option<u64>,
    },
    Progress {
        phase: String,
        written: u64,
        total: u64,
        speed_bps: f64,
        eta_s: f64,
    },
    Done {
        written: u64,
        elapsed_s: f64,
        verified: bool,
        ejected: bool,
    },
    Error {
        message: String,
    },
}

fn emit(ev: &FlashEvent) {
    if let Ok(line) = serde_json::to_string(ev) {
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    }
}

pub fn parse_block_size(label: &str) -> Option<usize> {
    match label {
        "1M" => Some(1 * 1024 * 1024),
        "4M" => Some(4 * 1024 * 1024),
        "8M" => Some(8 * 1024 * 1024),
        "16M" => Some(16 * 1024 * 1024),
        _ => None,
    }
}

fn unmount_device_partitions(device: &BlockDevice) {
    for part in &device.partitions {
        let _ = Command::new("umount").arg(part).output();
    }
    let _ = Command::new("umount").arg(&device.path).output();
}

pub fn run_flash_worker(
    image_path: &Path,
    device_path: &str,
    block_size: usize,
    verify: bool,
    eject: bool,
) -> i32 {
    let devices = match list_removable_devices() {
        Ok(d) => d,
        Err(e) => {
            emit(&FlashEvent::Error { message: e });
            return 1;
        }
    };

    let Some(device) = devices.into_iter().find(|d| d.path == device_path) else {
        emit(&FlashEvent::Error {
            message: format!(
                "Sicherheitsstopp: Gerät {device_path} wurde nicht als sicheres entfernbares USB/SD-Gerät erkannt."
            ),
        });
        return 1;
    };

    let errors = validate_flash_target(&device, image_path);
    if !errors.is_empty() {
        emit(&FlashEvent::Error {
            message: errors.join(" "),
        });
        return 1;
    }

    let total_bytes = match std::fs::metadata(image_path) {
        Ok(m) => m.len(),
        Err(e) => {
            emit(&FlashEvent::Error {
                message: format!("Kann Image nicht lesen: {e}"),
            });
            return 1;
        }
    };

    emit(&FlashEvent::Phase {
        phase: "unmounting".into(),
        message: "Hänge Partitionen aus…".into(),
        total: None,
    });
    unmount_device_partitions(&device);

    emit(&FlashEvent::Phase {
        phase: "writing".into(),
        message: "Schreibe Image auf USB-Gerät…".into(),
        total: Some(total_bytes),
    });

    let mut src = match File::open(image_path) {
        Ok(f) => f,
        Err(e) => {
            emit(&FlashEvent::Error {
                message: format!("Kann Image nicht öffnen: {e}"),
            });
            return 1;
        }
    };

    let mut dst = match OpenOptions::new().write(true).open(&device.path) {
        Ok(f) => f,
        Err(e) => {
            emit(&FlashEvent::Error {
                message: format!("Kann Zielgerät {} nicht zum Schreiben öffnen: {e}", device.path),
            });
            return 1;
        }
    };

    let mut src_hasher = verify.then(Sha256::new);
    let mut buf = vec![0u8; block_size];
    let mut written: u64 = 0;
    let start = Instant::now();
    let mut last_emit = Instant::now();

    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                emit(&FlashEvent::Error {
                    message: format!("Lesefehler im Image: {e}"),
                });
                return 1;
            }
        };

        if let Some(h) = src_hasher.as_mut() {
            h.update(&buf[..n]);
        }

        if let Err(e) = dst.write_all(&buf[..n]) {
            emit(&FlashEvent::Error {
                message: format!("Schreibfehler auf {}: {e}", device.path),
            });
            return 1;
        }

        written += n as u64;
        if last_emit.elapsed().as_millis() >= 120 || written >= total_bytes {
            let elapsed = start.elapsed().as_secs_f64().max(0.001);
            let speed = written as f64 / elapsed;
            let rem = total_bytes.saturating_sub(written) as f64;
            let eta = if speed > 0.0 { rem / speed } else { 0.0 };
            emit(&FlashEvent::Progress {
                phase: "writing".into(),
                written,
                total: total_bytes,
                speed_bps: speed,
                eta_s: eta,
            });
            last_emit = Instant::now();
        }
    }

    emit(&FlashEvent::Phase {
        phase: "syncing".into(),
        message: "Synchronisiere Schreibcache (fsync)…".into(),
        total: None,
    });
    if let Err(e) = dst.sync_all() {
        emit(&FlashEvent::Error {
            message: format!("fsync fehlgeschlagen: {e}"),
        });
        return 1;
    }
    drop(dst);

    if let Some(h) = src_hasher {
        let expected_hex = hex_encode(&h.finalize());
        emit(&FlashEvent::Phase {
            phase: "verifying".into(),
            message: "Verifiziere geschriebene Daten (SHA-256)…".into(),
            total: Some(total_bytes),
        });

        // Best-effort drop page cache so read-back hits the USB drive
        let _ = std::fs::write("/proc/sys/vm/drop_caches", "3\n");

        let mut dev_in = match File::open(&device.path) {
            Ok(f) => f,
            Err(e) => {
                emit(&FlashEvent::Error {
                    message: format!("Kann Gerät zur Verifizierung nicht lesen: {e}"),
                });
                return 1;
            }
        };

        let mut verify_hasher = Sha256::new();
        let mut checked: u64 = 0;
        let v_start = Instant::now();
        let mut v_emit = Instant::now();

        while checked < total_bytes {
            let to_read = (total_bytes - checked).min(block_size as u64) as usize;
            let n = match dev_in.read(&mut buf[..to_read]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    emit(&FlashEvent::Error {
                        message: format!("Verifizierungs-Lesefehler: {e}"),
                    });
                    return 1;
                }
            };
            verify_hasher.update(&buf[..n]);
            checked += n as u64;

            if v_emit.elapsed().as_millis() >= 120 || checked >= total_bytes {
                let elapsed = v_start.elapsed().as_secs_f64().max(0.001);
                let speed = checked as f64 / elapsed;
                let rem = total_bytes.saturating_sub(checked) as f64;
                let eta = if speed > 0.0 { rem / speed } else { 0.0 };
                emit(&FlashEvent::Progress {
                    phase: "verifying".into(),
                    written: checked,
                    total: total_bytes,
                    speed_bps: speed,
                    eta_s: eta,
                });
                v_emit = Instant::now();
            }
        }

        let actual_hex = hex_encode(&verify_hasher.finalize());
        if actual_hex != expected_hex {
            emit(&FlashEvent::Error {
                message: format!(
                    "SHA-256 Verifizierung fehlgeschlagen! Erwartet: {}…, Gefunden: {}…",
                    &expected_hex[..16],
                    &actual_hex[..16]
                ),
            });
            return 1;
        }
    }

    if eject {
        emit(&FlashEvent::Phase {
            phase: "ejecting".into(),
            message: "Werfe Gerät sicher aus…".into(),
            total: None,
        });
        let _ = Command::new("udisksctl")
            .args(["power-off", "-b", &device.path])
            .output();
    }

    emit(&FlashEvent::Done {
        written,
        elapsed_s: start.elapsed().as_secs_f64(),
        verified: verify,
        ejected: eject,
    });
    0
}
