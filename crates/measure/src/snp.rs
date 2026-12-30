//! SEV-SNP launch digests of UKIs that QEMU boots with `kernel-hashes=on`
//!
//! There are no runtime registers on SEV-SNP. The one launch digest covers
//! the firmware, a page with the hashes of the kernel, initrd and command
//! line, and the initial state of every vCPU.

use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_with::{hex::Hex, serde_as};
pub use sev::measurement::vcpu_types::CpuType;
use sev::{
    error::MeasurementError,
    measurement::{
        ovmf::{OVMF, SectionType},
        vmsa::{GuestFeatures, VMMType, VMSA},
    },
};
use sha2::{Digest, Sha256, Sha384};
use thiserror::Error;
use types::SnpImageHashes;

/// `SEV_FEATURES` of a guest with only SEV-SNP enabled
pub const FEATURES_SNP: u64 = 1;
/// `SEV_FEATURES` of a guest that also has Secure TSC, which stops the host
/// from controlling guest time
pub const FEATURES_SNP_SECURE_TSC: u64 = FEATURES_SNP | 1 << 9;

const PAGE_SIZE: usize = 4096;

/// Page types of the SNP_LAUNCH_UPDATE firmware command
const PAGE_NORMAL: u8 = 1;
const PAGE_VMSA: u8 = 2;
const PAGE_ZERO: u8 = 3;
const PAGE_SECRETS: u8 = 5;
const PAGE_CPUID: u8 = 6;

/// Address the SEV firmware measures VMSA pages at
const VMSA_GPA: u64 = 0xFFFF_FFFF_F000;

/// GUIDs of the SEV hash table, in the byte order of EFI_GUID
const HASH_TABLE_GUID: [u8; 16] = hex_literal::hex!("06d63894224fc94cb479a793d411fd21");
const KERNEL_GUID: [u8; 16] = hex_literal::hex!("3794e74dd2ab7f42b835d5b172d2045b");
const INITRD_GUID: [u8; 16] = hex_literal::hex!("31f7ba442f3ad74b9af141e29169781d");
const CMDLINE_GUID: [u8; 16] = hex_literal::hex!("d82dd09720bd944caa78e7714d36ab2a");

#[derive(Error, Debug)]
pub enum SnpError {
    #[error("SEV firmware: {0}")]
    Firmware(#[from] MeasurementError),
    #[error("Firmware has no measured page for kernel hashes")]
    NoKernelHashes,
}

/// A page range the firmware asks the VMM to add to the launch digest
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Section {
    gpa: u64,
    size: u64,
    kind: SectionKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum SectionKind {
    Zero,
    Secrets,
    Cpuid,
    KernelHashes,
}

/// What a launch digest needs from an OVMF build, without the firmware blob
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpFirmware {
    /// Launch digest after only the firmware volume has been added
    #[serde_as(as = "Hex")]
    pub digest: [u8; 48],
    sections: Vec<Section>,
    hash_table_gpa: u64,
    ap_reset_eip: u64,
}

impl SnpFirmware {
    /// Parse an OVMF build made from `OvmfPkg/AmdSev/AmdSevX64.dsc`
    pub fn from_file(path: &Path) -> Result<Self, SnpError> {
        let ovmf = OVMF::new(path.to_path_buf())?;
        if !ovmf.has_metadata_section(SectionType::SnpKernelHashes) {
            return Err(SnpError::NoKernelHashes);
        }
        let sections = ovmf
            .metadata_items()
            .iter()
            .map(|item| Section {
                gpa: item.gpa.into(),
                size: item.size.into(),
                kind: match item.section_type {
                    SectionType::SnpSecMemory | SectionType::SvsmCaa => SectionKind::Zero,
                    SectionType::SnpSecrets => SectionKind::Secrets,
                    SectionType::Cpuid => SectionKind::Cpuid,
                    SectionType::SnpKernelHashes => SectionKind::KernelHashes,
                },
            })
            .collect();
        Ok(Self {
            digest: ovmf.data().as_chunks::<PAGE_SIZE>().0.iter().zip(0..).fold(
                [0; 48],
                |digest, (page, index)| {
                    let gpa = ovmf.gpa() + index * PAGE_SIZE as u64;
                    extend(digest, PAGE_NORMAL, gpa, Some(page))
                },
            ),
            sections,
            hash_table_gpa: ovmf.sev_hashes_table_gpa().map_err(MeasurementError::from)?,
            ap_reset_eip: ovmf.sev_es_reset_eip().map_err(MeasurementError::from)?.into(),
        })
    }
}

/// Launch digests of the image with 1, 2, ... `max_vcpus` vCPUs, in order
///
/// Every vCPU extends the digest of the vCPUs before it, so all counts cost
/// one pass.
pub fn launch_digests(
    firmware: &SnpFirmware,
    image: &SnpImageHashes,
    cpu: CpuType,
    sev_features: u64,
    max_vcpus: usize,
) -> Result<Vec<[u8; 48]>, SnpError> {
    let mut digest = firmware.digest;
    for section in &firmware.sections {
        let hashes = kernel_hashes_page(image, firmware.hash_table_gpa);
        let (page_type, contents) = match section.kind {
            SectionKind::Zero => (PAGE_ZERO, None),
            SectionKind::Secrets => (PAGE_SECRETS, None),
            SectionKind::Cpuid => (PAGE_CPUID, None),
            SectionKind::KernelHashes => (PAGE_NORMAL, Some(hashes.as_slice())),
        };
        for gpa in (section.gpa..section.gpa + section.size).step_by(PAGE_SIZE) {
            digest = extend(digest, page_type, gpa, contents);
        }
    }

    let vmsa =
        VMSA::new(firmware.ap_reset_eip, cpu, VMMType::QEMU, None, GuestFeatures(sev_features));
    // The first page is the boot vCPU, all others are identical
    let pages = vmsa.pages(2)?;
    Ok((0..max_vcpus)
        .map(|vcpu| {
            digest = extend(digest, PAGE_VMSA, VMSA_GPA, Some(&pages[vcpu.min(1)]));
            digest
        })
        .collect())
}

/// Add one page to a launch digest, as the PAGE_INFO structure in the
/// SEV-SNP firmware ABI specification defines it
fn extend(digest: [u8; 48], page_type: u8, gpa: u64, contents: Option<&[u8]>) -> [u8; 48] {
    let mut info = [0; 112];
    info[..48].copy_from_slice(&digest);
    if let Some(page) = contents {
        info[48..96].copy_from_slice(&Sha384::digest(page));
    }
    info[96..98].copy_from_slice(&112u16.to_le_bytes());
    info[98] = page_type;
    info[104..].copy_from_slice(&gpa.to_le_bytes());
    Sha384::digest(info).into()
}

/// The page QEMU builds for `-kernel` without `-initrd` and `-append`
fn kernel_hashes_page(image: &SnpImageHashes, table_gpa: u64) -> [u8; PAGE_SIZE] {
    let entries: [([u8; 16], [u8; 32]); 3] = [
        (CMDLINE_GUID, Sha256::digest([0]).into()),
        (INITRD_GUID, Sha256::digest([]).into()),
        (KERNEL_GUID, image.uki_sha256),
    ];
    let mut table = Vec::new();
    table.extend_from_slice(&HASH_TABLE_GUID);
    table.extend_from_slice(&168u16.to_le_bytes());
    for (guid, hash) in entries {
        table.extend_from_slice(&guid);
        table.extend_from_slice(&50u16.to_le_bytes());
        table.extend_from_slice(&hash);
    }

    let mut page = [0; PAGE_SIZE];
    let offset = table_gpa as usize % PAGE_SIZE;
    page[offset..offset + table.len()].copy_from_slice(&table);
    page
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Digests that https://github.com/virtee/sev-snp-measure computed for
    /// Ubuntu's OVMF.amdsev.fd 2025.11-3ubuntu7.4 and a stand-in kernel
    const VECTORS: &str = include_str!("../tests/data/snp-digests.json");

    #[derive(Deserialize)]
    struct Vectors {
        #[serde(flatten)]
        image: SnpImageHashes,
        firmware: SnpFirmware,
        digests: Vec<Vector>,
    }

    #[derive(Deserialize)]
    struct Vector {
        cpu: String,
        vcpus: usize,
        sev_features: u64,
        digest: String,
    }

    #[test]
    fn matches_sev_snp_measure() {
        let vectors: Vectors = serde_json::from_str(VECTORS).unwrap();
        assert!(!vectors.digests.is_empty());
        for v in vectors.digests {
            let cpu = CpuType::try_from(v.cpu.as_str()).unwrap();
            let digests =
                launch_digests(&vectors.firmware, &vectors.image, cpu, v.sev_features, v.vcpus)
                    .unwrap();
            assert_eq!(digests.len(), v.vcpus);
            assert_eq!(hex::encode(digests[v.vcpus - 1]), v.digest, "{} {}", v.cpu, v.vcpus);
        }
    }
}
