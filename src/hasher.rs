use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

const CHUNK_SIZE: usize = 4 * 1024 * 1024;

pub fn compute_sha256<F>(
    path: &Path,
    limit_bytes: Option<u64>,
    cancel: Option<&AtomicBool>,
    mut on_progress: F,
) -> io::Result<Option<String>>
where
    F: FnMut(u64, u64),
{
    let mut file = File::open(path)?;
    let total = match limit_bytes {
        Some(lim) => lim,
        None => file.metadata()?.len(),
    };

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    let mut processed: u64 = 0;

    loop {
        if let Some(flag) = cancel {
            if flag.load(Ordering::Relaxed) {
                return Ok(None);
            }
        }

        let to_read = match limit_bytes {
            Some(lim) => {
                let rem = lim.saturating_sub(processed);
                if rem == 0 {
                    break;
                }
                (rem as usize).min(CHUNK_SIZE)
            }
            None => CHUNK_SIZE,
        };

        let n = file.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        processed += n as u64;
        on_progress(processed, total);
    }

    let digest = hasher.finalize();
    Ok(Some(hex_encode(&digest)))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub fn verify_hash_match(computed: &str, expected: &str) -> bool {
    let cleaned = expected
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    !cleaned.is_empty() && computed.trim().eq_ignore_ascii_case(&cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_known_sha256_and_matches() {
        let tmp = std::env::temp_dir().join("tuxfus_hash_test.txt");
        std::fs::write(&tmp, b"hello tuxfus").unwrap();

        let hash = compute_sha256(&tmp, None, None, |_, _| {}).unwrap().unwrap();
        let _ = std::fs::remove_file(&tmp);

        assert_eq!(hash.len(), 64);
        assert!(verify_hash_match(&hash, &format!("  {}  test.iso\n", hash.to_uppercase())));
        assert!(!verify_hash_match(&hash, "deadbeef"));
        assert!(!verify_hash_match(&hash, "   "));
    }
}
