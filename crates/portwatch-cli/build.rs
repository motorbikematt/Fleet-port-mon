use std::env;
use std::fs;
use std::path::PathBuf;

/// Generates a binary Win32 `RT_MESSAGETABLE` (Resource Type 11, ID 1) directly in Rust
/// without requiring `mc.exe`, so Windows Event Viewer renders `%1` descriptions cleanly
/// for Event IDs 1001..=1002, 2001, 3001..=3005, and 4001. Add new IDs here too, or their
/// events show with no message text.
fn build_messagetable_bytes() -> Vec<u8> {
    let blocks: &[(u32, u32)] = &[
        (1001, 1002),
        (2001, 2001),
        (3001, 3005),
        (4001, 4001),
    ];

    // Each MESSAGE_RESOURCE_ENTRY: Length (u16 = 16), Flags (u16 = 1 UNICODE), UTF-16 "%1\r\n\0\0" (12 bytes) = 16 bytes
    let mut entry = Vec::with_capacity(16);
    entry.extend_from_slice(&16u16.to_le_bytes());
    entry.extend_from_slice(&1u16.to_le_bytes()); // MESSAGE_RESOURCE_UNICODE
    for ch in [0x0025u16, 0x0031, 0x000D, 0x000A, 0x0000, 0x0000] {
        entry.extend_from_slice(&ch.to_le_bytes());
    }
    assert_eq!(entry.len(), 16);

    let header_len = 4 + blocks.len() * 12;
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(&(blocks.len() as u32).to_le_bytes());

    let mut cur_offset = header_len as u32;
    let mut total_entries = 0usize;
    for &(low, high) in blocks {
        let count = (high - low + 1) as usize;
        out.extend_from_slice(&low.to_le_bytes());
        out.extend_from_slice(&high.to_le_bytes());
        out.extend_from_slice(&cur_offset.to_le_bytes());
        cur_offset += (count * 16) as u32;
        total_entries += count;
    }

    for _ in 0..total_entries {
        out.extend_from_slice(&entry);
    }

    out
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let Ok(out_dir) = env::var("OUT_DIR").map(PathBuf::from) else {
        return;
    };
    let bin_path = out_dir.join("msgtable.bin");
    if fs::write(&bin_path, build_messagetable_bytes()).is_err() {
        return;
    }

    let escaped_bin = bin_path.to_string_lossy().replace('\\', "\\\\");
    let mut res = winres::WindowsResource::new();
    res.set("ProductName", "PortWatch");
    res.set("FileDescription", "PortWatch Native Server Telemetry & Control");
    res.append_rc_content(&format!("1 11 \"{escaped_bin}\"\n"));

    if let Err(e) = res.compile() {
        println!("cargo:warning=winres resource compilation skipped: {e}");
    }
}
