//! A minimal stored-only ZIP writer, for the extension download.
//!
//! The Hub hands out the browser extension as one `.zip` because that is what a
//! person can unzip and "load unpacked" — no store listing, no signing key, no
//! `.crx` version-check dance. A store-only archive is the right tool here: the
//! payload is three small text files, so deflating them would save a few
//! kilobytes and cost a compression dependency that would then live in every
//! Hub binary forever.
//!
//! The format is written out by hand rather than pulled from a crate, and that
//! is deliberate: this is the smallest correct subset (one disk, no extra fields,
//! no data descriptors, no comments), and the tests below pin the byte layout so
//! a future refactor cannot quietly produce an archive Windows Explorer refuses
//! to open.
//!
//! Timestamps are fixed at 1980-01-01 rather than taken from the clock: the same
//! build must produce the same bytes, so an operator can compare a download
//! against the binary that served it.

/// Builds a stored (uncompressed) ZIP archive from `entries`.
///
/// `entries` are `(path, contents)`; `path` is the name inside the archive and
/// may contain `/`. Order is preserved, because the central directory offset of
/// each entry is recorded as it is written.
pub fn store(entries: &[(&str, &[u8])]) -> Vec<u8> {
    /// DOS time 00:00:00 and date 1980-01-01, the ZIP epoch.
    const DOS_TIME: u16 = 0;
    const DOS_DATE: u16 = 0x0021;
    /// Bit 11: the name is UTF-8. Every name here is ASCII, but declaring it
    /// keeps a non-ASCII name from being reinterpreted as CP437 later.
    const UTF8_NAMES: u16 = 0x0800;
    const VERSION: u16 = 20;

    let mut body = Vec::new();
    let mut directory = Vec::new();

    for (name, contents) in entries {
        let name = name.as_bytes();
        let crc = crc32(contents);
        let offset = body.len() as u32;
        let size = contents.len() as u32;

        // Local file header.
        body.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        body.extend_from_slice(&VERSION.to_le_bytes());
        body.extend_from_slice(&UTF8_NAMES.to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        body.extend_from_slice(&DOS_TIME.to_le_bytes());
        body.extend_from_slice(&DOS_DATE.to_le_bytes());
        body.extend_from_slice(&crc.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&size.to_le_bytes());
        body.extend_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // extra field length
        body.extend_from_slice(name);
        body.extend_from_slice(contents);

        // Central directory entry.
        directory.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        directory.extend_from_slice(&VERSION.to_le_bytes()); // version made by
        directory.extend_from_slice(&VERSION.to_le_bytes()); // version needed
        directory.extend_from_slice(&UTF8_NAMES.to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        directory.extend_from_slice(&DOS_TIME.to_le_bytes());
        directory.extend_from_slice(&DOS_DATE.to_le_bytes());
        directory.extend_from_slice(&crc.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&size.to_le_bytes());
        directory.extend_from_slice(&(name.len() as u16).to_le_bytes());
        directory.extend_from_slice(&0u16.to_le_bytes()); // extra
        directory.extend_from_slice(&0u16.to_le_bytes()); // comment
        directory.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        directory.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        directory.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        directory.extend_from_slice(&offset.to_le_bytes());
        directory.extend_from_slice(name);
    }

    let directory_offset = body.len() as u32;
    let directory_size = directory.len() as u32;
    body.extend_from_slice(&directory);

    // End of central directory.
    body.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // this disk
    body.extend_from_slice(&0u16.to_le_bytes()); // disk with the directory
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    body.extend_from_slice(&directory_size.to_le_bytes());
    body.extend_from_slice(&directory_offset.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // archive comment length

    body
}

/// CRC-32 (the ZIP/IEEE 802.3 polynomial, reflected: `0xEDB88320`).
///
/// Bitwise rather than table-driven: the table would be 1 KiB of `const` in the
/// binary to save a few microseconds on three small files, which is the wrong
/// trade for code that runs once per download.
pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The published check value for "123456789" (`CRC-32/ISO-HDLC`).
    #[test]
    fn crc32_matches_the_reference_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn an_archive_starts_with_a_local_header_and_ends_with_a_directory() {
        let archive = store(&[("manifest.json", b"{}")]);
        assert_eq!(&archive[..4], b"PK\x03\x04");
        // End of central directory: 22 bytes, fixed size, always last here.
        let eocd = &archive[archive.len() - 22..];
        assert_eq!(&eocd[..4], b"PK\x05\x06");
        assert_eq!(u16::from_le_bytes([eocd[10], eocd[11]]), 1);
    }

    /// The offsets have to point at real headers, or the archive opens as an
    /// empty folder in Explorer while `unzip` on Linux still manages it.
    #[test]
    fn the_directory_points_back_at_each_local_header() {
        let archive = store(&[("a.js", b"one"), ("b/c.js", b"two")]);
        let eocd = archive.len() - 22;
        let directory_offset = u32::from_le_bytes([
            archive[eocd + 16],
            archive[eocd + 17],
            archive[eocd + 18],
            archive[eocd + 19],
        ]) as usize;
        assert_eq!(
            &archive[directory_offset..directory_offset + 4],
            b"PK\x01\x02"
        );

        // Walk both central entries and check each recorded offset lands on a
        // local file header with the same name.
        let mut cursor = directory_offset;
        for expected in ["a.js", "b/c.js"] {
            assert_eq!(&archive[cursor..cursor + 4], b"PK\x01\x02");
            let name_len =
                u16::from_le_bytes([archive[cursor + 28], archive[cursor + 29]]) as usize;
            let offset = u32::from_le_bytes([
                archive[cursor + 42],
                archive[cursor + 43],
                archive[cursor + 44],
                archive[cursor + 45],
            ]) as usize;
            assert_eq!(&archive[offset..offset + 4], b"PK\x03\x04");
            let name = &archive[cursor + 46..cursor + 46 + name_len];
            assert_eq!(std::str::from_utf8(name).unwrap(), expected);
            assert_eq!(&archive[offset + 30..offset + 30 + name_len], name);
            cursor += 46 + name_len;
        }
    }

    #[test]
    fn the_same_entries_always_produce_the_same_bytes() {
        let entries: &[(&str, &[u8])] = &[("manifest.json", b"{\"v\":3}")];
        assert_eq!(store(entries), store(entries));
    }
}
