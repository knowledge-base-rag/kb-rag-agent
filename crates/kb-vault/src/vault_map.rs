use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultMapEntry {
    pub rel_path: String,
    pub title: String,
    pub tags: Vec<String>,
    pub incoming_links: usize,
    pub outgoing_links: usize,
}

const MAX_FOLDERS: usize = 80;
const MAX_TOP_TAGS: usize = 30;
const MAX_KEY_NOTES: usize = 25;

/// Build a deterministically sorted, structural-only compact Markdown Vault Map
/// along with its deterministic SHA-256 hex digest.
///
/// Volatile metadata (timestamps, line counts, per-folder/per-tag file counts, sync run IDs)
/// is intentionally omitted so LLM KV prefix caches remain hot across routine file edits
/// and additions inside existing folders.
pub fn build_vault_map(entries: &[VaultMapEntry]) -> (String, String) {
    let mut folders: BTreeSet<String> = BTreeSet::new();
    let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();

    // Sort a view of entries by rel_path for total determinism regardless of input order.
    let mut sorted_entries: Vec<&VaultMapEntry> = entries.iter().collect();
    sorted_entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

    for entry in &sorted_entries {
        let folder = match entry.rel_path.rfind('/') {
            Some(idx) => entry.rel_path[..idx].to_owned(),
            None => "/".to_owned(),
        };
        folders.insert(folder);

        for tag in &entry.tags {
            let trimmed = tag.trim().trim_start_matches('#');
            if !trimmed.is_empty() {
                *tag_counts.entry(trimmed.to_owned()).or_insert(0) += 1;
            }
        }
    }

    let mut md = String::new();
    md.push_str("# Vault Map\n\n");

    // 1. Folders (sorted deterministically without volatile per-folder file counts)
    md.push_str("## Folders\n");
    if folders.is_empty() {
        md.push_str("- (empty vault)\n");
    } else {
        for folder in folders.iter().take(MAX_FOLDERS) {
            md.push_str(&format!("- `{folder}`\n"));
        }
        if folders.len() > MAX_FOLDERS {
            let remaining = folders.len() - MAX_FOLDERS;
            md.push_str(&format!("- ... (+{remaining} more folders)\n"));
        }
    }

    // 2. Top Tags (selected by frequency DESC, rendered in deterministic alphabetical order without counts)
    md.push_str("\n## Top Tags\n");
    if tag_counts.is_empty() {
        md.push_str("- (none)\n");
    } else {
        let mut tags_vec: Vec<(String, usize)> = tag_counts.into_iter().collect();
        tags_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut top_tags: Vec<String> = tags_vec.into_iter().take(MAX_TOP_TAGS).map(|(tag, _)| tag).collect();
        top_tags.sort();
        for tag in top_tags {
            md.push_str(&format!("- #{tag}\n"));
        }
    }

    // 3. Key Notes (Root / MOC / Hub notes, deterministic ordering)
    md.push_str("\n## Key Notes\n");
    if sorted_entries.is_empty() {
        md.push_str("- (none)\n");
    } else {
        let mut ranked: Vec<(&VaultMapEntry, bool, bool, usize)> = sorted_entries
            .iter()
            .map(|entry| {
                let is_root = !entry.rel_path.contains('/');
                let is_moc = is_moc_note(entry);
                let degree = entry.incoming_links.saturating_add(entry.outgoing_links);
                (*entry, is_moc, is_root, degree)
            })
            .collect();

        ranked.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| b.3.cmp(&a.3))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.0.rel_path.cmp(&b.0.rel_path))
        });

        for (entry, _, _, _) in ranked.into_iter().take(MAX_KEY_NOTES) {
            if entry.title.is_empty() {
                md.push_str(&format!("- `{}`\n", entry.rel_path));
            } else {
                md.push_str(&format!("- `{}` — {}\n", entry.rel_path, entry.title));
            }
        }
    }

    let hash = sha256_hex(md.as_bytes());
    (md, hash)
}

fn is_moc_note(entry: &VaultMapEntry) -> bool {
    let base_lower = entry
        .rel_path
        .rsplit('/')
        .next()
        .unwrap_or(&entry.rel_path)
        .to_ascii_lowercase();
    if matches!(
        base_lower.as_str(),
        "readme.md" | "index.md" | "home.md" | "moc.md" | "_index.md"
    ) || base_lower.contains("moc")
    {
        return true;
    }

    entry.tags.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        lower == "moc" || lower == "index" || lower.ends_with("/moc")
    })
}

/// Pure-Rust FIPS 180-4 SHA-256 hex digest (zero extra crate dependencies).
fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98,
        0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
        0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8,
        0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
        0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
        0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((input.len() + 9 + 63) & !63);
    padded.extend_from_slice(input);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, &word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(word);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for word in h {
        for byte in word.to_be_bytes() {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}
