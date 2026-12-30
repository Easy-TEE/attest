//! CVM attestation evidence generation

#[cfg(feature = "azure")]
pub mod azure;

use measure::platform;
use thiserror::Error;
use types::{AttestationEvidence, AttestationType, PlatformMetadata};

/// Generate an attestation for the current CVM and gather platform metadata
pub fn prove(input_data: [u8; 64]) -> Result<AttestationEvidence, ProveError> {
    prove_with_metadata(platform::metadata()?, input_data)
}

/// Generate an attestation using preexisting platform metadata
pub fn prove_with_metadata(
    platform: PlatformMetadata,
    input_data: [u8; 64],
) -> Result<AttestationEvidence, ProveError> {
    let quote = match platform.attestation_type {
        AttestationType::GcpTdx | AttestationType::SelfHostedTdx => {
            tdx_attest::get_quote(&input_data)?
        }
        AttestationType::AzureTdx => {
            #[cfg(not(feature = "azure"))]
            return Err(ProveError::AzureFeatureDisabled);
            #[cfg(feature = "azure")]
            azure::create_quote(input_data)?
        }
        AttestationType::SelfHostedSnp => return Err(ProveError::SnpUnsupported),
    };
    Ok(AttestationEvidence { quote, platform })
}

#[derive(Error, Debug)]
pub enum ProveError {
    #[error("SEV-SNP is only supported for measurement")]
    SnpUnsupported,
    #[cfg(not(feature = "azure"))]
    #[error("Azure attestation requested but `azure` feature is not enabled")]
    AzureFeatureDisabled,
    #[error("DCAP quote: {0}")]
    DcapQuote(#[from] tdx_attest::TdxAttestError),
    #[error("Platform: {0}")]
    Platform(#[from] platform::PlatformError),
    #[cfg(feature = "azure")]
    #[error("Azure: {0}")]
    Azure(#[from] azure::AzureError),
}
