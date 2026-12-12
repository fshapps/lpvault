use std::fs;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use lp_core::blob::{
    build_demo_vault_blob, parse_vault_blob, DEMO_EMAIL, DEMO_ITERATIONS, DEMO_PASSWORD,
};
use lp_core::{
    estimate_entropy_bits, generate_passphrase, generate_password, DecryptionKey,
    PassphraseOptions, PasswordOptions, PasswordStrength, TotpConfig,
};

#[derive(Debug, Parser)]
#[command(
    name = "lp-cli",
    version,
    about = "LPVault companion CLI for headless vault inspection, demo blob generation, and password tools"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Generate a fully encrypted synthetic LastPass binary vault blob for testing.
    DemoBlob {
        /// Output file path for the encrypted binary blob.
        output: PathBuf,
        #[arg(long, default_value = DEMO_EMAIL)]
        email: String,
        #[arg(long, default_value = DEMO_PASSWORD)]
        password: String,
        #[arg(long, default_value_t = DEMO_ITERATIONS)]
        iterations: u32,
    },
    /// Decrypt and inspect a LastPass binary vault blob (prints metadata only; secrets stay redacted).
    Inspect {
        /// Path to the encrypted binary blob file.
        blob: PathBuf,
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value_t = DEMO_ITERATIONS)]
        iterations: u32,
    },
    /// Generate a cryptographically secure password or passphrase.
    Generate {
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        passphrase: bool,
        #[arg(long, default_value_t = 5)]
        words: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Compute the current RFC 6238 TOTP code from a Base32 secret or otpauth:// URI.
    Totp {
        /// Base32 secret or otpauth://totp/... URI.
        secret: String,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    match cli.command {
        Command::DemoBlob {
            output,
            email,
            password,
            iterations,
        } => {
            let dk = DecryptionKey::derive(&email, &password, iterations)?;
            let (blob, _pk) = build_demo_vault_blob(&dk);
            fs::write(&output, &blob)?;
            println!(
                "Wrote encrypted demo vault blob ({} bytes) to {}",
                blob.len(),
                output.display()
            );
            println!("Credentials: email={email} iterations={iterations}");
        }
        Command::Inspect {
            blob,
            email,
            password,
            iterations,
        } => {
            let bytes = fs::read(&blob)?;
            let dk = DecryptionKey::derive(&email, &password, iterations)?;
            let vault = parse_vault_blob(&bytes, &dk, None)?;
            println!(
                "Vault version: {} | Accounts: {} | Shared folders: {}",
                vault.version,
                vault.accounts.len(),
                vault.shares.len()
            );
            for acc in &vault.accounts {
                let totp_flag = if acc.totp_secret.is_some() {
                    " [2FA]"
                } else {
                    ""
                };
                let fav_flag = if acc.favorite { " ★" } else { "" };
                println!(
                    "  - [{}] {} ({}) user='{}' folder='{}'{}{}",
                    acc.id,
                    acc.name,
                    acc.kind.label(),
                    acc.username,
                    acc.display_folder(),
                    totp_flag,
                    fav_flag
                );
            }
        }
        Command::Generate {
            length,
            passphrase,
            words,
            no_symbols,
        } => {
            let secret = if passphrase {
                generate_passphrase(&PassphraseOptions {
                    words,
                    ..Default::default()
                })?
            } else {
                generate_password(&PasswordOptions {
                    length,
                    symbols: !no_symbols,
                    ..Default::default()
                })?
            };
            let bits = estimate_entropy_bits(secret.expose());
            let strength = PasswordStrength::from_entropy(bits);
            println!("{}", secret.expose());
            eprintln!("Strength: {} (~{:.1} bits)", strength.label(), bits);
        }
        Command::Totp { secret } => {
            let cfg = TotpConfig::parse(&secret)?;
            let code = cfg.generate_now()?;
            println!(
                "{} (valid for {}s / {}s)",
                code.formatted(),
                code.remaining_secs,
                code.period
            );
        }
    }

    Ok(())
}
