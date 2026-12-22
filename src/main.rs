mod app;
mod devices;
mod flasher;
mod hasher;

use devices::{format_bytes, list_removable_devices};
use flasher::{parse_block_size, run_flash_worker};
use hasher::compute_sha256;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!(
        "Tuxfus {} — Native Linux port of Rufus (Rust)\n\n\
         USAGE:\n\
         \ttuxfus                                  Startet die grafische Oberfläche\n\
         \ttuxfus --list                           Listet sichere entfernbare USB/SD-Geräte auf\n\
         \ttuxfus --hash <DATEI>                   Berechnet die SHA-256 Prüfsumme einer Datei\n\
         \ttuxfus --help                           Zeigt diese Hilfe an",
        env!("CARGO_PKG_VERSION")
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        let options = eframe::NativeOptions {
            viewport: eframe::egui::ViewportBuilder::default()
                .with_inner_size([560.0, 520.0])
                .with_min_inner_size([480.0, 440.0])
                .with_title("Tuxfus — Rufus für Linux"),
            ..Default::default()
        };
        return match eframe::run_native(
            "Tuxfus",
            options,
            Box::new(|cc| Ok(Box::new(app::TuxfusApp::new(cc)))),
        ) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("GUI-Fehler: {e}");
                ExitCode::FAILURE
            }
        };
    }

    match args[0].as_str() {
        "-h" | "--help" => {
            print_help();
            ExitCode::SUCCESS
        }
        "--list" => match list_removable_devices() {
            Ok(devs) if devs.is_empty() => {
                println!("Keine entfernbaren USB/SD-Geräte gefunden.");
                ExitCode::SUCCESS
            }
            Ok(devs) => {
                for d in devs {
                    println!(
                        "{}\t{}\t{}\t{}",
                        d.path,
                        format_bytes(d.size_bytes),
                        d.transport.to_uppercase(),
                        d.short_label()
                    );
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Fehler: {e}");
                ExitCode::FAILURE
            }
        },
        "--hash" => {
            let Some(file) = args.get(1) else {
                eprintln!("Bitte eine Datei angeben: tuxfus --hash <DATEI>");
                return ExitCode::FAILURE;
            };
            let path = PathBuf::from(file);
            match compute_sha256(&path, None, None, |_, _| {}) {
                Ok(Some(digest)) => {
                    println!("{digest}  {}", path.display());
                    ExitCode::SUCCESS
                }
                Ok(None) => ExitCode::FAILURE,
                Err(e) => {
                    eprintln!("Fehler beim Hashen: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--flash-worker" => {
            let mut image: Option<PathBuf> = None;
            let mut device: Option<String> = None;
            let mut block_size: usize = 4 * 1024 * 1024;
            let mut verify = false;
            let mut eject = false;

            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--image" => {
                        i += 1;
                        image = args.get(i).map(PathBuf::from);
                    }
                    "--device" => {
                        i += 1;
                        device = args.get(i).cloned();
                    }
                    "--block-size" => {
                        i += 1;
                        if let Some(val) = args.get(i).and_then(|s| parse_block_size(s)) {
                            block_size = val;
                        }
                    }
                    "--verify" => verify = true,
                    "--eject" => eject = true,
                    _ => {}
                }
                i += 1;
            }

            match (image, device) {
                (Some(img), Some(dev)) => {
                    let code = run_flash_worker(&img, &dev, block_size, verify, eject);
                    if code == 0 {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                _ => {
                    eprintln!("Fehlende Argumente für --flash-worker (--image und --device erforderlich).");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("Unbekanntes Argument: {other}");
            print_help();
            ExitCode::FAILURE
        }
    }
}
