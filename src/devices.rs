use serde::Deserialize;
use std::path::Path;
use std::process::Command;

pub const PROTECTED_MOUNTPOINTS: &[&str] = &[
    "/",
    "/boot",
    "/boot/efi",
    "/home",
    "/usr",
    "/var",
    "/etc",
    "/opt",
    "[SWAP]",
];

const ALLOWED_TRANSPORTS: &[&str] = &["usb", "mmc"];
const INTERNAL_TRANSPORTS: &[&str] = &["sata", "nvme", "ata", "scsi", "sas", "virtio"];
const EXCLUDED_NAME_PREFIXES: &[&str] = &["loop", "zram", "ram", "sr", "dm-"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockDevice {
    pub path: String,
    pub name: String,
    pub model: String,
    pub vendor: String,
    pub size_bytes: u64,
    pub transport: String,
    pub removable: bool,
    pub read_only: bool,
    pub mountpoints: Vec<String>,
    pub partitions: Vec<String>,
}

impl BlockDevice {
    pub fn short_label(&self) -> String {
        let vendor = self.vendor.trim();
        let model = self.model.trim();
        match (vendor.is_empty(), model.is_empty()) {
            (false, false) => format!("{vendor} {model}"),
            (false, true) => vendor.to_string(),
            (true, false) => model.to_string(),
            (true, true) => self.name.clone(),
        }
    }

    pub fn display_name(&self) -> String {
        format!(
            "{} ({}) — {}",
            self.short_label(),
            self.path,
            format_bytes(self.size_bytes)
        )
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    for &unit in UNITS {
        if val < 1000.0 || unit == "TB" {
            return if unit == "B" {
                format!("{bytes} B")
            } else {
                format!("{val:.2} {unit}")
            };
        }
        val /= 1000.0;
    }
    format!("{val:.2} TB")
}

#[derive(Debug, Deserialize)]
struct LsblkOutput {
    #[serde(default)]
    blockdevices: Vec<LsblkNode>,
}

#[derive(Debug, Deserialize)]
struct LsblkNode {
    name: Option<String>,
    path: Option<String>,
    #[serde(rename = "type")]
    dev_type: Option<String>,
    #[serde(default, deserialize_with = "de_opt_u64")]
    size: u64,
    model: Option<String>,
    vendor: Option<String>,
    tran: Option<String>,
    #[serde(default, deserialize_with = "de_boolish")]
    rm: bool,
    #[serde(default, deserialize_with = "de_boolish")]
    ro: bool,
    #[serde(default, deserialize_with = "de_boolish")]
    hotplug: bool,
    mountpoint: Option<String>,
    #[serde(default)]
    mountpoints: Vec<Option<String>>,
    #[serde(default)]
    children: Vec<LsblkNode>,
}

fn de_opt_u64<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Number(n) => Ok(n.as_u64().unwrap_or(0)),
        serde_json::Value::String(s) => Ok(s.trim().parse::<u64>().unwrap_or(0)),
        _ => Ok(0),
    }
}

fn de_boolish<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::Bool(b) => Ok(b),
        serde_json::Value::Number(n) => Ok(n.as_u64().unwrap_or(0) != 0),
        serde_json::Value::String(s) => {
            Ok(matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        }
        _ => Ok(false),
    }
}

fn collect_mounts_and_parts(node: &LsblkNode, mounts: &mut Vec<String>, parts: &mut Vec<String>) {
    if let Some(mp) = &node.mountpoint {
        if !mp.is_empty() && !mounts.contains(mp) {
            mounts.push(mp.clone());
        }
    }
    for mp in node.mountpoints.iter().flatten() {
        if !mp.is_empty() && !mounts.contains(mp) {
            mounts.push(mp.clone());
        }
    }
    for child in &node.children {
        if let Some(p) = &child.path {
            if !parts.contains(p) {
                parts.push(p.clone());
            }
        }
        collect_mounts_and_parts(child, mounts, parts);
    }
}

pub fn parse_lsblk_json(raw_json: &str) -> Result<Vec<BlockDevice>, String> {
    let parsed: LsblkOutput =
        serde_json::from_str(raw_json).map_err(|e| format!("lsblk JSON parse error: {e}"))?;

    let mut devices = Vec::new();
    for entry in parsed.blockdevices {
        if entry.dev_type.as_deref() != Some("disk") {
            continue;
        }
        let path = match entry.path.clone() {
            Some(p) if p.starts_with("/dev/") => p,
            _ => continue,
        };
        let name = entry.name.clone().unwrap_or_default();
        if EXCLUDED_NAME_PREFIXES.iter().any(|pre| name.starts_with(pre)) {
            continue;
        }
        if entry.size == 0 {
            continue;
        }

        let transport = entry
            .tran
            .clone()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let removable = entry.rm || entry.hotplug;

        // Must be removable OR explicitly on USB/MMC transport
        if !removable && !ALLOWED_TRANSPORTS.contains(&transport.as_str()) {
            continue;
        }
        // Reject internal transports unless explicitly marked rm=true
        if INTERNAL_TRANSPORTS.contains(&transport.as_str()) && !entry.rm {
            continue;
        }

        let mut mountpoints = Vec::new();
        let mut partitions = Vec::new();
        collect_mounts_and_parts(&entry, &mut mountpoints, &mut partitions);

        // Hard safety check: never list any device holding a system mountpoint
        if mountpoints
            .iter()
            .any(|mp| PROTECTED_MOUNTPOINTS.contains(&mp.as_str()))
        {
            continue;
        }

        devices.push(BlockDevice {
            path,
            name,
            model: entry.model.unwrap_or_default().trim().to_string(),
            vendor: entry.vendor.unwrap_or_default().trim().to_string(),
            size_bytes: entry.size,
            transport: if transport.is_empty() {
                "removable".to_string()
            } else {
                transport
            },
            removable,
            read_only: entry.ro,
            mountpoints,
            partitions,
        });
    }

    Ok(devices)
}

pub fn list_removable_devices() -> Result<Vec<BlockDevice>, String> {
    let output = Command::new("lsblk")
        .args([
            "--json",
            "--bytes",
            "--paths",
            "--output",
            "NAME,PATH,TYPE,SIZE,MODEL,VENDOR,TRAN,RM,RO,HOTPLUG,MOUNTPOINT,MOUNTPOINTS",
        ])
        .output()
        .map_err(|e| format!("Konnte lsblk nicht ausführen: {e}"))?;

    if !output.status.success() {
        return Err(format!(
            "lsblk fehlgeschlagen: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_lsblk_json(&stdout)
}

pub fn validate_flash_target(device: &BlockDevice, image_path: &Path) -> Vec<String> {
    let mut errors = Vec::new();

    if !image_path.exists() || !image_path.is_file() {
        errors.push(format!("Image-Datei nicht gefunden: {}", image_path.display()));
        return errors;
    }

    let image_size = match std::fs::metadata(image_path) {
        Ok(meta) => meta.len(),
        Err(e) => {
            errors.push(format!("Kann Image-Größe nicht lesen: {e}"));
            return errors;
        }
    };

    if image_size == 0 {
        errors.push("Die gewählte Image-Datei ist leer (0 Bytes).".to_string());
    }

    if device.read_only {
        errors.push(format!("Gerät {} ist schreibgeschützt (Read-Only).", device.path));
    }

    if !device.removable && !ALLOWED_TRANSPORTS.contains(&device.transport.as_str()) {
        errors.push(format!(
            "Sicherheitsstopp: {} ist kein entfernbares USB/SD-Gerät.",
            device.path
        ));
    }

    for mp in &device.mountpoints {
        if PROTECTED_MOUNTPOINTS.contains(&mp.as_str()) {
            errors.push(format!(
                "Sicherheitsstopp: {} enthält System-Mountpoint '{mp}'.",
                device.path
            ));
        }
    }

    if image_size > device.size_bytes {
        errors.push(format!(
            "Image ({}) ist größer als das Zielgerät ({}).",
            format_bytes(image_size),
            format_bytes(device.size_bytes)
        ));
    }

    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_out_nvme_system_disk_and_keeps_usb() {
        let sample = r#"{
            "blockdevices": [
                {
                    "name": "nvme0n1",
                    "path": "/dev/nvme0n1",
                    "type": "disk",
                    "size": 1000204886016,
                    "model": "Samsung SSD 980",
                    "vendor": null,
                    "tran": "nvme",
                    "rm": false,
                    "ro": false,
                    "hotplug": false,
                    "children": [
                        {"name": "nvme0n1p1", "path": "/dev/nvme0n1p1", "mountpoint": "/boot/efi"},
                        {"name": "nvme0n1p2", "path": "/dev/nvme0n1p2", "mountpoint": "/"}
                    ]
                },
                {
                    "name": "sdb",
                    "path": "/dev/sdb",
                    "type": "disk",
                    "size": 31000000000,
                    "model": "Ultra Fit",
                    "vendor": "SanDisk",
                    "tran": "usb",
                    "rm": true,
                    "ro": false,
                    "hotplug": true,
                    "children": [
                        {"name": "sdb1", "path": "/dev/sdb1", "mountpoint": "/run/media/manu/USB"}
                    ]
                },
                {
                    "name": "loop0",
                    "path": "/dev/loop0",
                    "type": "disk",
                    "size": 1048576,
                    "rm": true,
                    "ro": false,
                    "hotplug": false
                }
            ]
        }"#;

        let devs = parse_lsblk_json(sample).unwrap();
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].path, "/dev/sdb");
        assert_eq!(devs[0].short_label(), "SanDisk Ultra Fit");
        assert_eq!(devs[0].partitions, vec!["/dev/sdb1"]);
        assert_eq!(devs[0].mountpoints, vec!["/run/media/manu/USB"]);
    }

    #[test]
    fn blocks_usb_disk_if_mounted_as_root() {
        let sample = r#"{
            "blockdevices": [
                {
                    "name": "sdc",
                    "path": "/dev/sdc",
                    "type": "disk",
                    "size": 64000000000,
                    "model": "Live USB",
                    "tran": "usb",
                    "rm": true,
                    "ro": false,
                    "children": [
                        {"name": "sdc1", "path": "/dev/sdc1", "mountpoint": "/"}
                    ]
                }
            ]
        }"#;

        let devs = parse_lsblk_json(sample).unwrap();
        assert!(devs.is_empty());
    }

    #[test]
    fn rejects_oversized_image_and_readonly_target() {
        let tmp = std::env::temp_dir().join("tuxfus_test_img.bin");
        std::fs::write(&tmp, vec![0u8; 2048]).unwrap();

        let dev = BlockDevice {
            path: "/dev/sdb".into(),
            name: "sdb".into(),
            model: "Tiny Stick".into(),
            vendor: "Test".into(),
            size_bytes: 1024,
            transport: "usb".into(),
            removable: true,
            read_only: true,
            mountpoints: vec![],
            partitions: vec![],
        };

        let errs = validate_flash_target(&dev, &tmp);
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(errs.len(), 2);
        assert!(errs.iter().any(|e| e.contains("schreibgeschützt")));
        assert!(errs.iter().any(|e| e.contains("größer")));
    }

    #[test]
    fn formats_bytes_cleanly() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1_500_000), "1.50 MB");
        assert_eq!(format_bytes(32_000_000_000), "32.00 GB");
    }
}
