//! A non-resident attribute's run list, decoded as `NonResidentData.cs` and
//! `DataRun.cs` (MFT 2026.10.4) decode it for MFTECmd's `--de`.

/// One run: the cluster offset relative to the previous run (negative runs
/// move backwards) and its length in clusters, both as stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataRun {
    pub cluster_offset: i64,
    /// Upstream's `ulong ClustersInRun`, kept as its bit pattern.
    pub clusters: i64,
}

/// The runs of a run list that starts at `bytes[0]`. A header byte of 0 (or
/// the end of `bytes`) ends the list; a damaged run (a nibble above 8, or one
/// that runs past the end) ends it too, keeping the runs read so far.
pub fn decode_data_runs(bytes: &[u8]) -> Vec<DataRun> {
    let mut runs = Vec::new();
    let mut index = 0usize;
    while let Some(&header) = bytes.get(index).filter(|&&b| b != 0) {
        let offset_len = usize::from(header >> 4);
        let length_len = usize::from(header & 0x0F);
        index += 1;
        let (Some(length), Some(offset)) = (
            bytes.get(index..index + length_len),
            bytes.get(index + length_len..index + length_len + offset_len),
        ) else {
            break;
        };
        if length_len > 8 || offset_len > 8 {
            break;
        }
        let mut clusters = [0u8; 8];
        clusters[..length_len].copy_from_slice(length);
        // Negative offsets: the top byte's sign fills the rest.
        let fill = match offset.last() {
            Some(&top) if top >= 0x80 => 0xFF,
            _ => 0x00,
        };
        let mut cluster_offset = [fill; 8];
        cluster_offset[..offset_len].copy_from_slice(offset);
        runs.push(DataRun {
            cluster_offset: i64::from_le_bytes(cluster_offset),
            clusters: i64::from_le_bytes(clusters),
        });
        index += length_len + offset_len;
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_runs_decode_negative_offsets() {
        // The DESKTOP `$Secure:$SDS` extension record's first four runs.
        let bytes = [
            0x31, 0x89, 0x37, 0xFB, 0x00, // 0x89 clusters at +0xFB37
            0x31, 0x01, 0x82, 0xBC, 0x2C, // 1 at +0x2CBC82
            0x21, 0x01, 0x9D, 0x00, // 1 at +0x9D
            0x11, 0x01, 0x92, // 1 at -0x6E
            0x00,
        ];
        let runs = decode_data_runs(&bytes);
        let offsets: Vec<i64> = runs.iter().map(|r| r.cluster_offset).collect();
        assert_eq!(offsets, [0xFB37, 0x2C_BC82, 0x9D, -0x6E]);
        assert_eq!(runs[0].clusters, 0x89);
        assert_eq!(
            format!("0x{:X}", runs[3].cluster_offset),
            "0xFFFFFFFFFFFFFF92"
        );
    }

    #[test]
    fn damaged_run_lists_keep_what_was_read() {
        // A length nibble above 8 ends the list.
        assert_eq!(decode_data_runs(&[0x11, 0x01, 0x05, 0x19]).len(), 1);
        // A run past the end of the bytes ends it.
        assert_eq!(decode_data_runs(&[0x11, 0x01, 0x05, 0x44, 0x01]).len(), 1);
        // A sparse run (no offset bytes) has offset 0.
        assert_eq!(
            decode_data_runs(&[0x01, 0x10, 0x00]),
            [DataRun {
                cluster_offset: 0,
                clusters: 0x10
            }]
        );
        assert!(decode_data_runs(&[]).is_empty());
        // Eight length bytes of 0xFF: the full u64 pattern.
        assert_eq!(
            decode_data_runs(&[0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])[0].clusters,
            -1
        );
    }
}
