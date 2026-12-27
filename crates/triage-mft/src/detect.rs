use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactType {
    Mft,
    UsnJournal,
    Boot,
    Sds,
    LogFile,
    I30,
    Unknown,
}

pub fn detect_by_path(path: impl AsRef<Path>) -> ArtifactType {
    let file_name = path
        .as_ref()
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    let decoded = percent_encoding::percent_decode_str(file_name)
        .decode_utf8_lossy()
        .to_ascii_lowercase();

    match decoded.as_str() {
        "$mft" => ArtifactType::Mft,
        "$boot" => ArtifactType::Boot,
        "$logfile" => ArtifactType::LogFile,
        "$secure:$sds" | "$sds" => ArtifactType::Sds,
        "$usnjrnl:$j" | "$j" => ArtifactType::UsnJournal,
        "$i30" => ArtifactType::I30,
        _ => ArtifactType::Unknown,
    }
}

/// MFTECmd `GetFileType` (`Program.cs:3045`): the type from the first 50
/// bytes of a file whose name says nothing. Fewer than 20 bytes is
/// `Unknown` (upstream reports an empty file).
pub fn detect_by_signature(head: &[u8]) -> ArtifactType {
    const INDX: u32 = 0x5844_4E49;
    const RSTR: u32 = 0x5254_5352;
    const CHKD: u32 = 0x444B_4843;
    const FILE: u32 = 0x454C_4946;
    const SDS: u32 = 0x32FE_C6CB;
    const NTFS: u32 = 0x5346_544E;

    let u32_at = |at: usize| {
        head.get(at..at + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let i16_at = |at: usize| {
        head.get(at..at + 2)
            .and_then(|b| b.try_into().ok())
            .map(i16::from_le_bytes)
    };
    if head.len() < 20 {
        return ArtifactType::Unknown;
    }
    let (Some(sig), Some(major), Some(minor)) = (u32_at(0), i16_at(4), i16_at(6)) else {
        return ArtifactType::Unknown;
    };
    match sig {
        INDX => ArtifactType::I30,
        RSTR | CHKD => ArtifactType::LogFile,
        FILE => ArtifactType::Mft,
        SDS => ArtifactType::Sds,
        // A sparse $J starts with zeros.
        0 if major == 0 && minor == 0 => ArtifactType::UsnJournal,
        0 => ArtifactType::Unknown,
        _ if u32_at(3) == Some(NTFS) => ArtifactType::Boot,
        _ if major == 2 && minor == 0 => ArtifactType::UsnJournal,
        // The first $SDS entry's offset field.
        _ if head.get(8..16).is_some_and(|b| b.iter().all(|&x| x == 0)) => ArtifactType::Sds,
        _ => ArtifactType::Unknown,
    }
}

/// The type of `path`: by its name, else by its first 50 bytes
/// ([`detect_by_signature`]). `Unknown` when it cannot be read.
pub fn detect(path: impl AsRef<Path>) -> ArtifactType {
    let path = path.as_ref();
    match detect_by_path(path) {
        ArtifactType::Unknown => detect_by_signature(&read_head(path)),
        known => known,
    }
}

/// Up to the first 50 bytes of `path` (none when it cannot be read).
pub fn read_head(path: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut head = Vec::with_capacity(50);
    if let Ok(file) = std::fs::File::open(path) {
        // A read error leaves what was read; too little is `Unknown`.
        let _ = file.take(50).read_to_end(&mut head);
    }
    head
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_plain_artifact_names() {
        assert_eq!(detect_by_path("$MFT"), ArtifactType::Mft);
        assert_eq!(detect_by_path("$Boot"), ArtifactType::Boot);
        assert_eq!(detect_by_path("$LogFile"), ArtifactType::LogFile);
        assert_eq!(detect_by_path("$I30"), ArtifactType::I30);
    }

    #[test]
    fn detects_url_encoded_collection_names() {
        assert_eq!(detect_by_path("$UsnJrnl%3A$J"), ArtifactType::UsnJournal);
        assert_eq!(detect_by_path("$Secure%3A$SDS"), ArtifactType::Sds);
    }

    #[test]
    fn unknown_for_unrecognized_names() {
        assert_eq!(detect_by_path("settings.dat"), ArtifactType::Unknown);
    }

    /// One head of 50 bytes with `bytes` at `at`.
    fn head(parts: &[(usize, &[u8])]) -> Vec<u8> {
        let mut h = vec![0x11u8; 50];
        for (at, bytes) in parts {
            h[*at..*at + bytes.len()].copy_from_slice(bytes);
        }
        h
    }

    #[test]
    fn signature_typing_matches_get_file_type() {
        use ArtifactType::*;
        assert_eq!(detect_by_signature(&head(&[(0, b"INDX")])), I30);
        assert_eq!(detect_by_signature(&head(&[(0, b"RSTR")])), LogFile);
        assert_eq!(detect_by_signature(&head(&[(0, b"CHKD")])), LogFile);
        assert_eq!(detect_by_signature(&head(&[(0, b"FILE")])), Mft);
        assert_eq!(
            detect_by_signature(&head(&[(0, &0x32FE_C6CB_u32.to_le_bytes())])),
            Sds
        );
        // A sparse $J: zeros, major and minor version 0.
        assert_eq!(detect_by_signature(&head(&[(0, &[0; 8])])), UsnJournal);
        // Zeros with a version: upstream's `case 0x0` returns Unknown.
        assert_eq!(
            detect_by_signature(&head(&[(0, &[0, 0, 0, 0, 2, 0, 0, 0])])),
            Unknown
        );
        assert_eq!(detect_by_signature(&head(&[(3, b"NTFS")])), Boot);
        assert_eq!(
            detect_by_signature(&head(&[(4, &[2, 0, 0, 0])])),
            UsnJournal
        );
        // A $SDS whose first hash is not the usual one: its offset field is 0.
        assert_eq!(detect_by_signature(&head(&[(8, &[0; 8])])), Sds);
        assert_eq!(detect_by_signature(&head(&[])), Unknown);
        assert_eq!(detect_by_signature(&[0; 19]), Unknown);
        assert_eq!(detect_by_signature(b"INDX"), Unknown);
    }

    #[test]
    fn detect_falls_back_to_the_signature_for_an_unknown_name() {
        let dir = tempfile::tempdir().unwrap();
        let renamed = dir.path().join("copy.bin");
        std::fs::write(&renamed, head(&[(0, b"INDX")])).unwrap();
        assert_eq!(detect(&renamed), ArtifactType::I30);
        // The name wins over the content.
        let named = dir.path().join("$MFT");
        std::fs::write(&named, head(&[(0, b"INDX")])).unwrap();
        assert_eq!(detect(&named), ArtifactType::Mft);
        assert_eq!(detect(dir.path().join("missing")), ArtifactType::Unknown);
    }
}
