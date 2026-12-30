//! Types shared between the prove, verify, and measure crates

use std::fmt;

use parity_scale_codec::{Decode, Encode};
use serde::{Deserialize, Serialize};
use serde_with::{base64::Base64, hex::Hex, serde_as};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestationType {
    GcpTdx,
    AzureTdx,
    SelfHostedTdx,
    SelfHostedSnp,
}

impl AttestationType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::GcpTdx => "gcp-tdx",
            Self::AzureTdx => "azure-tdx",
            Self::SelfHostedTdx => "self-hosted-tdx",
            Self::SelfHostedSnp => "self-hosted-snp",
        }
    }
}

impl fmt::Display for AttestationType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Encode for AttestationType {
    fn encode(&self) -> Vec<u8> {
        self.as_str().encode()
    }
}

impl Decode for AttestationType {
    fn decode<I: parity_scale_codec::Input>(
        input: &mut I,
    ) -> Result<Self, parity_scale_codec::Error> {
        let s = String::decode(input)?;
        serde_json::from_str(&format!("\"{s}\"")).map_err(|_| "unknown attestation type".into())
    }
}

/// Hashes of ACPI tables. These tables are sandboxed on Easy-TEE images
#[serde_with::apply([u8; 48] => #[serde_as(as = "Hex")])]
#[serde_with::serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Encode, Decode)]
pub struct AcpiHashes {
    pub loader: [u8; 48],
    pub rsdp: [u8; 48],
    pub tables: [u8; 48],
}

/// Additional platform information used to reconstruct registers
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode)]
pub struct PlatformMetadata {
    pub attestation_type: AttestationType,
    pub ram_bytes: u64,
    pub num_disks: u32,
    pub acpi: Option<AcpiHashes>,
    /// Only used on VMs booted with recent OVMF versions
    #[serde(default)]
    #[serde_as(as = "Option<Hex>")]
    pub smbios_handoff: Option<[u8; 48]>,
    #[serde(default)]
    pub dm_verity_boot: bool,
}

/// Output of `prove` function
/// Raw quote bytes plus info needed to reconstruct registers
#[serde_as]
#[derive(Debug, Clone, Serialize, Deserialize, Encode, Decode)]
pub struct AttestationEvidence {
    #[serde_as(as = "Base64")]
    pub quote: Vec<u8>,
    pub platform: PlatformMetadata,
}

/// Final Azure vTPM PCR values
#[serde_with::apply([u8; 32] => #[serde_as(as = "Hex")])]
#[serde_with::serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AzureRegisters {
    pub pcr4: [u8; 32],
    pub pcr9: [u8; 32],
    pub pcr11: [u8; 32],
}

/// Image-specific intermediate hashes for DCAP platforms
/// Combined with platform events at verify time to reconstruct RTMRs
#[serde_with::apply([u8; 48] => #[serde_as(as = "Hex")])]
#[serde_with::serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcapImageHashes {
    pub uki_authenticode: [u8; 48],
    pub kernel_authenticode: [u8; 48],
    pub cmdline_hash: [u8; 48],
    pub initrd_hash: [u8; 48],
    pub gpt_disk_guid_hash: [u8; 48],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde_as(as = "Option<Hex>")]
    pub pe_sections: Option<[u8; 48]>,
}

/// Image-dependent DCAP register values
/// MRTD and RTMR0 must be reconstructed or verified separately
#[serde_with::apply([u8; 48] => #[serde_as(as = "Hex")])]
#[serde_with::serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DcapRegisters {
    pub rtmr1: [u8; 48],
    pub rtmr2: [u8; 48],
}

/// Image-specific hash for SEV-SNP guests that QEMU boots directly
/// Combined with firmware and vCPU state at verify time to reconstruct the
/// launch digest
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpImageHashes {
    #[serde_as(as = "Hex")]
    pub uki_sha256: [u8; 32],
}

/// Launch digest of one SEV-SNP guest configuration
#[serde_as]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnpRegisters {
    #[serde_as(as = "Hex")]
    pub launch_digest: [u8; 48],
}

/// Contains only measurement values that depend on the image
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableMeasurements {
    pub azure: Option<AzureRegisters>,
    pub dcap: DcapImageHashes,
    /// Absent in files written before SEV-SNP support
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snp: Option<SnpImageHashes>,
}

/// Output of `attest measure` command
/// Contains expected measurements for use by verify function
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum MeasurementOutput {
    Portable(Box<PortableMeasurements>),
    Dcap(DcapRegisters),
    Azure(AzureRegisters),
    Snp(SnpRegisters),
}
