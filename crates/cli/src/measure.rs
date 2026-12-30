use std::path::{Path, PathBuf};

use anyhow::Result;
use clap::Subcommand;
use measure::{
    Measurement,
    snp::{self, CpuType, SnpFirmware},
    uki::Uki,
};
use serde_json::{Value, to_string_pretty, to_value};
use types::{MeasurementOutput, PortableMeasurements, SnpRegisters};

#[derive(Subcommand)]
pub(crate) enum Target {
    /// Cross-platform register values that aren't tied to firmware/platform
    Portable {
        /// Image file to measure
        uki: PathBuf,
        /// Omit the Azure PCR section (for non-Azure targets)
        #[arg(long)]
        no_azure: bool,
    },
    /// Azure vTPM PCR values
    Azure {
        /// Image file to measure
        uki: PathBuf,
        #[arg(long)]
        debug: bool,
    },
    /// Static GCP TDX register values
    Gcp {
        /// Image file to measure
        uki: PathBuf,
        #[arg(long)]
        debug: bool,
    },
    /// SEV-SNP launch digest of one guest configuration on QEMU with
    /// `kernel-hashes=on`
    Snp {
        /// UKI passed to QEMU with `-kernel`
        uki: PathBuf,
        /// OVMF build made from `AmdSevX64.dsc`
        #[arg(long)]
        firmware: PathBuf,
        /// QEMU CPU model, for example EPYC-Turin
        #[arg(long, value_parser = parse_cpu)]
        cpu: CpuType,
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        vcpus: u16,
        /// The guest runs with `secure-tsc=on`
        #[arg(long)]
        secure_tsc: bool,
    },
    /// Static self-hosted TDX register values
    SelfHosted {
        /// Image file to measure
        uki: PathBuf,
        #[arg(long)]
        debug: bool,
    },
}

pub(crate) fn run(target: Target) -> Result<()> {
    let out = match target {
        Target::Portable { uki, no_azure } => {
            let uki = load_uki(&uki)?;
            to_value(MeasurementOutput::Portable(Box::new(PortableMeasurements {
                azure: (!no_azure).then(|| measure::azure::measure(&uki).finalize()),
                dcap: measure::dcap::measure(&uki),
                snp: Some(uki.snp_image_hashes()),
            })))?
        }
        Target::Azure { uki, debug } => {
            emit(measure::azure::measure(&load_uki(&uki)?), debug, MeasurementOutput::Azure)?
        }
        Target::Gcp { uki, debug } => {
            let hashes = measure::dcap::measure(&load_uki(&uki)?);
            emit(measure::dcap::gcp::measure(&hashes), debug, MeasurementOutput::Dcap)?
        }
        Target::Snp { uki, firmware, cpu, vcpus, secure_tsc } => {
            let image = load_uki(&uki)?.snp_image_hashes();
            let features =
                if secure_tsc { snp::FEATURES_SNP_SECURE_TSC } else { snp::FEATURES_SNP };
            let firmware = SnpFirmware::from_file(&firmware)?;
            let digests = snp::launch_digests(&firmware, &image, cpu, features, vcpus.into())?;
            let launch_digest = *digests.last().expect("at least one vCPU");
            to_value(MeasurementOutput::Snp(SnpRegisters { launch_digest }))?
        }
        Target::SelfHosted { uki, debug } => {
            let uki = load_uki(&uki)?;
            let hashes = measure::dcap::measure(&uki);
            let registers = measure::dcap::self_hosted::measure(&hashes, uki.has_rootfs);
            emit(registers, debug, MeasurementOutput::Dcap)?
        }
    };
    println!("{}", to_string_pretty(&out)?);
    Ok(())
}

fn emit<M: Measurement>(
    regs: M,
    debug: bool,
    wrap: impl FnOnce(M::Wire) -> MeasurementOutput,
) -> Result<Value> {
    Ok(if debug { regs.debug_json() } else { to_value(wrap(regs.finalize()))? })
}

fn parse_cpu(name: &str) -> Result<CpuType, String> {
    CpuType::try_from(name).map_err(|err| err.to_string())
}

fn load_uki(path: &Path) -> Result<Uki> {
    Ok(Uki::parse(&std::fs::read(path)?)?)
}
