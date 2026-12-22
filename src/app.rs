use crate::devices::{BlockDevice, format_bytes, list_removable_devices, validate_flash_target};
use crate::flasher::FlashEvent;
use crate::hasher::{compute_sha256, verify_hash_match};
use eframe::egui;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;

enum HashMsg {
    Progress(u64, u64),
    Done(Result<String, String>),
}

pub struct TuxfusApp {
    devices: Vec<BlockDevice>,
    selected_device_idx: Option<usize>,
    device_error: Option<String>,

    image_path: Option<PathBuf>,
    image_size: u64,

    // SHA-256 background state
    hash_result: Option<String>,
    hash_error: Option<String>,
    hash_progress: Option<f32>,
    hash_rx: Option<Receiver<HashMsg>>,
    hash_cancel: Arc<AtomicBool>,
    expected_hash: String,

    // Flash options
    block_size: String,
    verify_after_flash: bool,
    eject_after_flash: bool,

    // Flash execution state
    is_flashing: bool,
    flash_rx: Option<Receiver<FlashEvent>>,
    progress_fraction: f32,
    status_text: String,
    speed_text: String,
    error_banner: Option<String>,
    success_banner: Option<String>,

    // Safety confirmation modal
    show_confirm_modal: bool,
}

impl TuxfusApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.window_corner_radius = egui::CornerRadius::same(10);
        visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(24, 26, 32);
        cc.egui_ctx.set_visuals(visuals);

        let mut app = Self {
            devices: Vec::new(),
            selected_device_idx: None,
            device_error: None,
            image_path: None,
            image_size: 0,
            hash_result: None,
            hash_error: None,
            hash_progress: None,
            hash_rx: None,
            hash_cancel: Arc::new(AtomicBool::new(false)),
            expected_hash: String::new(),
            block_size: "4M".to_string(),
            verify_after_flash: true,
            eject_after_flash: false,
            is_flashing: false,
            flash_rx: None,
            progress_fraction: 0.0,
            status_text: "Bereit".to_string(),
            speed_text: String::new(),
            error_banner: None,
            success_banner: None,
            show_confirm_modal: false,
        };
        app.refresh_devices();
        app
    }

    fn refresh_devices(&mut self) {
        let prev_path = self
            .selected_device_idx
            .and_then(|i| self.devices.get(i))
            .map(|d| d.path.clone());

        match list_removable_devices() {
            Ok(list) => {
                self.device_error = None;
                self.devices = list;
                self.selected_device_idx = prev_path
                    .and_then(|p| self.devices.iter().position(|d| d.path == p))
                    .or_else(|| if self.devices.is_empty() { None } else { Some(0) });
            }
            Err(e) => {
                self.devices.clear();
                self.selected_device_idx = None;
                self.device_error = Some(e);
            }
        }
    }

    fn selected_device(&self) -> Option<&BlockDevice> {
        self.selected_device_idx.and_then(|i| self.devices.get(i))
    }

    fn pick_image(&mut self, ctx: &egui::Context) {
        if let Some(path) = rfd::FileDialog::new()
            .set_title("ISO / IMG Datei auswählen")
            .add_filter("Disk Images", &["iso", "img", "raw"])
            .add_filter("Alle Dateien", &["*"])
            .pick_file()
        {
            self.image_size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            self.image_path = Some(path.clone());
            self.error_banner = None;
            self.success_banner = None;
            self.start_hash_job(path, ctx.clone());
        }
    }

    fn start_hash_job(&mut self, path: PathBuf, ctx: egui::Context) {
        // Cancel any previous hash worker
        self.hash_cancel.store(true, Ordering::Relaxed);
        let cancel = Arc::new(AtomicBool::new(false));
        self.hash_cancel = cancel.clone();

        self.hash_result = None;
        self.hash_error = None;
        self.hash_progress = Some(0.0);

        let (tx, rx) = mpsc::channel();
        self.hash_rx = Some(rx);

        thread::spawn(move || {
            let res = compute_sha256(&path, None, Some(&cancel), |done, total| {
                let _ = tx.send(HashMsg::Progress(done, total));
                ctx.request_repaint();
            });
            match res {
                Ok(Some(digest)) => {
                    let _ = tx.send(HashMsg::Done(Ok(digest)));
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = tx.send(HashMsg::Done(Err(e.to_string())));
                }
            }
            ctx.request_repaint();
        });
    }

    fn start_flash(&mut self, ctx: &egui::Context) {
        let (Some(device), Some(image_path)) =
            (self.selected_device().cloned(), self.image_path.clone())
        else {
            return;
        };

        let validation_errors = validate_flash_target(&device, &image_path);
        if !validation_errors.is_empty() {
            self.error_banner = Some(validation_errors.join("\n"));
            return;
        }

        let current_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                self.error_banner = Some(format!("Kann eigenen Programmpfad nicht ermitteln: {e}"));
                return;
            }
        };

        self.is_flashing = true;
        self.progress_fraction = 0.0;
        self.status_text = "Warte auf Administrator-Freigabe (pkexec)…".to_string();
        self.speed_text.clear();
        self.error_banner = None;
        self.success_banner = None;

        let block_size = self.block_size.clone();
        let verify = self.verify_after_flash;
        let eject = self.eject_after_flash;

        let (tx, rx) = mpsc::channel();
        self.flash_rx = Some(rx);
        let ctx = ctx.clone();

        thread::spawn(move || {
            let mut cmd = Command::new("pkexec");
            cmd.arg(current_exe)
                .arg("--flash-worker")
                .arg("--image")
                .arg(&image_path)
                .arg("--device")
                .arg(&device.path)
                .arg("--block-size")
                .arg(&block_size);
            if verify {
                cmd.arg("--verify");
            }
            if eject {
                cmd.arg("--eject");
            }
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    let _ = tx.send(FlashEvent::Error {
                        message: format!("Konnte pkexec nicht starten: {e}"),
                    });
                    ctx.request_repaint();
                    return;
                }
            };

            let mut saw_terminal_event = false;
            if let Some(stdout) = child.stdout.take() {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if let Ok(ev) = serde_json::from_str::<FlashEvent>(&line) {
                        if matches!(ev, FlashEvent::Done { .. } | FlashEvent::Error { .. }) {
                            saw_terminal_event = true;
                        }
                        let _ = tx.send(ev);
                        ctx.request_repaint();
                    }
                }
            }

            let status = child.wait();
            if !saw_terminal_event {
                let msg = match status {
                    Ok(s) if s.code() == Some(126) || s.code() == Some(127) => {
                        "Authentifizierung abgebrochen.".to_string()
                    }
                    Ok(s) => format!("Flash-Vorgang unerwartet beendet (Code: {:?}).", s.code()),
                    Err(e) => format!("Fehler beim Warten auf Flash-Prozess: {e}"),
                };
                let _ = tx.send(FlashEvent::Error { message: msg });
                ctx.request_repaint();
            }
        });
    }

    fn poll_background_channels(&mut self) {
        if let Some(rx) = &self.hash_rx {
            let mut finished = false;
            while let Ok(msg) = rx.try_recv() {
                match msg {
                    HashMsg::Progress(done, total) => {
                        self.hash_progress = Some(if total > 0 {
                            (done as f32 / total as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        });
                    }
                    HashMsg::Done(Ok(digest)) => {
                        self.hash_result = Some(digest);
                        self.hash_progress = None;
                        finished = true;
                    }
                    HashMsg::Done(Err(e)) => {
                        self.hash_error = Some(e);
                        self.hash_progress = None;
                        finished = true;
                    }
                }
            }
            if finished {
                self.hash_rx = None;
            }
        }

        if let Some(rx) = &self.flash_rx {
            let mut finished = false;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    FlashEvent::Phase { message, .. } => {
                        self.status_text = message;
                    }
                    FlashEvent::Progress {
                        phase,
                        written,
                        total,
                        speed_bps,
                        eta_s,
                    } => {
                        self.progress_fraction = if total > 0 {
                            (written as f32 / total as f32).clamp(0.0, 1.0)
                        } else {
                            0.0
                        };
                        let label = if phase == "verifying" {
                            "Verifiziere"
                        } else {
                            "Schreibe"
                        };
                        self.status_text = format!(
                            "{label}: {} / {} ({:.1}%)",
                            format_bytes(written),
                            format_bytes(total),
                            self.progress_fraction * 100.0
                        );
                        self.speed_text = format!(
                            "{:.1} MB/s  •  ETA ~{}s",
                            speed_bps / 1_000_000.0,
                            eta_s.round() as u64
                        );
                    }
                    FlashEvent::Done {
                        written,
                        elapsed_s,
                        verified,
                        ejected,
                    } => {
                        self.is_flashing = false;
                        self.progress_fraction = 1.0;
                        self.status_text = "Fertig!".to_string();
                        self.speed_text.clear();
                        let mut notes = vec![format!(
                            "{} in {:.1}s geschrieben",
                            format_bytes(written),
                            elapsed_s
                        )];
                        if verified {
                            notes.push("SHA-256 verifiziert".into());
                        }
                        if ejected {
                            notes.push("Gerät sicher ausgeworfen".into());
                        }
                        self.success_banner = Some(notes.join(" • "));
                        finished = true;
                    }
                    FlashEvent::Error { message } => {
                        self.is_flashing = false;
                        self.status_text = "Fehler".to_string();
                        self.speed_text.clear();
                        self.error_banner = Some(message);
                        finished = true;
                    }
                }
            }
            if finished {
                self.flash_rx = None;
                self.refresh_devices();
            }
        }
    }
}

impl eframe::App for TuxfusApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_background_channels();

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.heading(egui::RichText::new("Tuxfus").size(24.0).strong());
                ui.label(
                    egui::RichText::new("Rufus für Linux  •  Rust")
                        .color(egui::Color32::from_rgb(150, 160, 180)),
                );
            });
            ui.separator();
            ui.add_space(6.0);

            // 1. Laufwerk (USB/SD)
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new("1. Zielgerät (USB / SD)").strong());
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(!self.is_flashing, egui::Button::new("↻ Aktualisieren"))
                                .clicked()
                            {
                                self.refresh_devices();
                            }
                        });
                    });
                    ui.add_space(4.0);

                    if let Some(err) = &self.device_error {
                        ui.colored_label(egui::Color32::LIGHT_RED, err);
                    } else if self.devices.is_empty() {
                        ui.colored_label(
                            egui::Color32::from_rgb(240, 190, 90),
                            "Kein entfernbares USB- oder SD-Gerät gefunden. Stick einstecken & aktualisieren.",
                        );
                    } else {
                        let current_label = self
                            .selected_device()
                            .map(|d| d.display_name())
                            .unwrap_or_else(|| "Gerät wählen…".into());

                        ui.add_enabled_ui(!self.is_flashing, |ui| {
                            egui::ComboBox::from_id_salt("device_combo")
                                .width(ui.available_width())
                                .selected_text(current_label)
                                .show_ui(ui, |ui| {
                                    for (idx, dev) in self.devices.iter().enumerate() {
                                        ui.selectable_value(
                                            &mut self.selected_device_idx,
                                            Some(idx),
                                            dev.display_name(),
                                        );
                                    }
                                });
                        });

                        if let Some(dev) = self.selected_device() {
                            ui.add_space(3.0);
                            let ro_note = if dev.read_only { " • READ-ONLY!" } else { "" };
                            ui.label(
                                egui::RichText::new(format!(
                                    "Transport: {} • Schutz aktiv: interne Festplatten sind ausgeblendet{ro_note}",
                                    dev.transport.to_uppercase()
                                ))
                                .small()
                                .color(egui::Color32::from_rgb(140, 155, 175)),
                            );
                        }
                    }
                });

            ui.add_space(8.0);

            // 2. Startart / ISO Auswahl
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("2. Abbild-Datei (ISO / IMG)").strong());
                    ui.add_space(4.0);

                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!self.is_flashing, egui::Button::new("📂 AUSWAHL…"))
                            .clicked()
                        {
                            self.pick_image(ctx);
                        }
                        if let Some(path) = &self.image_path {
                            let fname = path
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| path.display().to_string());
                            ui.label(format!("{fname} ({})", format_bytes(self.image_size)));
                        } else {
                            ui.label(
                                egui::RichText::new("Keine Datei gewählt")
                                    .color(egui::Color32::GRAY),
                            );
                        }
                    });

                    if self.image_path.is_some() {
                        ui.add_space(6.0);
                        if let Some(p) = self.hash_progress {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("SHA-256:").small());
                                ui.add(
                                    egui::ProgressBar::new(p)
                                        .desired_width(180.0)
                                        .text(format!("Berechne… {:.0}%", p * 100.0)),
                                );
                            });
                        } else if let Some(hash) = &self.hash_result {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("SHA-256:").small().strong());
                                ui.label(
                                    egui::RichText::new(&hash[..24])
                                        .monospace()
                                        .small()
                                        .color(egui::Color32::from_rgb(160, 210, 255)),
                                );
                                ui.label(egui::RichText::new("…").small());
                                if ui.small_button("Kopieren").clicked() {
                                    ctx.copy_text(hash.clone());
                                }
                            });
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("Prüfen:").small());
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.expected_hash)
                                        .hint_text("Erwarteten SHA-256 einfügen…")
                                        .desired_width(260.0),
                                );
                                if !self.expected_hash.trim().is_empty() {
                                    if verify_hash_match(hash, &self.expected_hash) {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(90, 220, 130),
                                            "✓ Stimmt überein",
                                        );
                                    } else {
                                        ui.colored_label(
                                            egui::Color32::LIGHT_RED,
                                            "✗ Abweichung!",
                                        );
                                    }
                                }
                            });
                        } else if let Some(err) = &self.hash_error {
                            ui.colored_label(egui::Color32::LIGHT_RED, format!("Hash-Fehler: {err}"));
                        }
                    }
                });

            ui.add_space(8.0);

            // 3. Optionen
            egui::Frame::group(ui.style())
                .inner_margin(egui::Margin::same(10))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new("3. Schreib-Optionen (DD-Image-Modus)").strong());
                    ui.add_space(4.0);

                    ui.add_enabled_ui(!self.is_flashing, |ui| {
                        ui.horizontal(|ui| {
                            ui.label("Blockgröße:");
                            egui::ComboBox::from_id_salt("bs_combo")
                                .width(80.0)
                                .selected_text(&self.block_size)
                                .show_ui(ui, |ui| {
                                    for opt in ["1M", "4M", "8M", "16M"] {
                                        ui.selectable_value(
                                            &mut self.block_size,
                                            opt.to_string(),
                                            opt,
                                        );
                                    }
                                });
                            ui.add_space(12.0);
                            ui.checkbox(&mut self.verify_after_flash, "Nach Schreiben verifizieren (SHA-256)");
                        });
                        ui.checkbox(&mut self.eject_after_flash, "Gerät nach Abschluss sicher auswerfen");
                    });
                });

            ui.add_space(8.0);

            // Banners
            if let Some(err) = &self.error_banner {
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(80, 28, 32))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.colored_label(egui::Color32::from_rgb(255, 175, 175), err);
                    });
                ui.add_space(6.0);
            }
            if let Some(ok) = &self.success_banner {
                egui::Frame::new()
                    .fill(egui::Color32::from_rgb(24, 70, 42))
                    .corner_radius(egui::CornerRadius::same(6))
                    .inner_margin(egui::Margin::same(8))
                    .show(ui, |ui| {
                        ui.colored_label(egui::Color32::from_rgb(155, 245, 185), format!("✓ {ok}"));
                    });
                ui.add_space(6.0);
            }

            // 4. Status & Progress
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&self.status_text).strong());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if !self.speed_text.is_empty() {
                        ui.label(
                            egui::RichText::new(&self.speed_text)
                                .small()
                                .color(egui::Color32::from_rgb(150, 200, 255)),
                        );
                    }
                });
            });
            ui.add(
                egui::ProgressBar::new(self.progress_fraction)
                    .desired_height(20.0)
                    .animate(self.is_flashing),
            );

            ui.add_space(10.0);

            // Start button
            let can_start =
                !self.is_flashing && self.selected_device().is_some() && self.image_path.is_some();

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let start_btn = egui::Button::new(
                    egui::RichText::new(if self.is_flashing {
                        "Schreibt…"
                    } else {
                        "▶ START"
                    })
                    .size(15.0)
                    .strong(),
                )
                .min_size(egui::vec2(120.0, 34.0));

                if ui.add_enabled(can_start, start_btn).clicked() {
                    self.show_confirm_modal = true;
                }
            });
        });

        // Double-confirmation safety dialog
        if self.show_confirm_modal {
            let mut open = true;
            egui::Window::new("⚠ WARNUNG: ALLE DATEN WERDEN GELÖSCHT")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .open(&mut open)
                .show(ctx, |ui| {
                    if let (Some(dev), Some(img)) = (self.selected_device(), &self.image_path) {
                        ui.label("Du bist dabei, folgendes Laufwerk vollständig zu überschreiben:");
                        ui.add_space(6.0);
                        ui.label(
                            egui::RichText::new(dev.display_name())
                                .strong()
                                .color(egui::Color32::from_rgb(255, 190, 110)),
                        );
                        ui.label(format!("Image: {}", img.display()));
                        ui.add_space(8.0);
                        ui.colored_label(
                            egui::Color32::LIGHT_RED,
                            "Alle vorhandenen Partitionen und Dateien auf diesem USB-Gerät gehen unwiderruflich verloren!",
                        );
                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Abbrechen").clicked() {
                                self.show_confirm_modal = false;
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    let confirm = egui::Button::new(
                                        egui::RichText::new("Ja, jetzt flashen")
                                            .color(egui::Color32::WHITE)
                                            .strong(),
                                    )
                                    .fill(egui::Color32::from_rgb(185, 45, 45));
                                    if ui.add(confirm).clicked() {
                                        self.show_confirm_modal = false;
                                        self.start_flash(ctx);
                                    }
                                },
                            );
                        });
                    }
                });
            if !open {
                self.show_confirm_modal = false;
            }
        }
    }
}
