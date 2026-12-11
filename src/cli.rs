//! CLI skeleton for common DID-wallet operations.
//!
//! This CLI is designed for use by an agent. Each command that requires
//! cryptographic access takes `--password` and unlocks the wallet internally
//! (stateless pattern). For long-running agents, consider running a daemon
//! that holds the wallet in memory between requests.
//!
//! `run()` is deliberately a skeleton: every arm is `todo!()` and left for the
//! implementer. See `crate::wallet::WalletTrait` and `DidRequest` for the
//! operations each arm should call.
//!
//! # Command Tree
//!
//! ```text
//! init
//! import
//! status
//! key jwk
//! key mnemonic
//! did create  --did did:web:... [--out ...]
//! did resolve [--did ...]
//! sign claims    --json ... | --file ...
//! sign challenge --challenge ... [--domain ...]
//! verify jws     --jws ... | --file ... [--jwk ...]
//! ```
//!
//! # Global Options
//!
//! - `--store` / `IDW_STORE` — Path to encrypted keystore (default: /tmp/keystore.ebin)
//! - `--index` / `IDW_INDEX` — BIP44 account index (default: 0). Single source
//!   of truth; usable at any subcommand depth.
//! - `--password` / `IDW_PASSWORD` — Vault password
//! - `--format` — human (default) or JSON for agent orchestration; wire in `run()`
//!
//! # Common Agent Usage Scenarios
//!
//! ## 1. Agent Startup — Create or Import Identity
//! ```bash
//! wallet init --password "$AGENT_PASSWORD"
//! wallet import --mnemonic "abandon abandon ..." --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 2. Agent Reads Its Own Material
//! ```bash
//! wallet key jwk --password "$AGENT_PASSWORD" --format json
//! wallet key mnemonic --password "$AGENT_PASSWORD"   # SECRET, backup only
//! ```
//!
//! ## 3. Publish a did:web DID Document (offline authoring)
//!
//! `did create` builds the `did.json` content locally — no HTTP fetch. The site
//! owner hosts it at the DID path, e.g. `did:web:example.com:user:alice` →
//! `https://example.com/user/alice/did.json`.
//! ```bash
//! wallet did create \
//!   --did "did:web:example.com:user:alice" \
//!   --index 0 \
//!   --password "$AGENT_PASSWORD" \
//!   --out ./did.json
//! ```
//!
//! ## 4. Resolve an Already-Published DID
//! ```bash
//! # Network fetch for did:web
//! wallet did resolve --did "did:web:example.com:user:alice" --password "$AGENT_PASSWORD"
//!
//! # Local deterministic derivation for did:key
//! wallet did resolve --did "did:key:z..." --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 5. Sign / Authenticate / Verify
//! ```bash
//! wallet sign claims --json '{"credential":"Verified"}' --password "$AGENT_PASSWORD"
//! wallet sign challenge --challenge "$SERVER_NONCE" --domain "service.example.com" \
//!   --password "$AGENT_PASSWORD"
//! wallet verify jws --jws "eyJ..." --jwk '{"kty":"EC"...}'
//! ```
//!
//! # Design Decisions Baked Into The Tree
//!
//! - No `export`, `card`, `lock`, or `--method` namespace: those duplicated
//!   capabilities or contradicted the stateless CLI.
//! - `--did` has one meaning: "the DID to act on". `did create` requires it
//!   (a `did:web` you are assigning); `did resolve` takes it optionally (omit
//!   to derive/resolve the wallet's own `did:key`).
//! - `did:key` is derived from the key, so it is not authored: get it from
//!   `status` / `did resolve`, not `did create`. Switching this decision means
//!   making `DidCmd::Create.did` optional and handling `--did did:key:...`.

use crate::keystore::StoreFile;
use crate::wallet::DidRequest::{self, Authenticate};
use crate::wallet::{DIDOptions, DidResponse, Wallet, WalletError, WalletTrait};
use bip39::{Language, Mnemonic, WordCount};
use clap::{Parser, Subcommand, ValueEnum};
use ssi_dids::DIDBuf;
use std::path::PathBuf;

/// Top-level CLI structure.
#[derive(Parser, Debug, Clone)]
#[command(
    name = "IdentiyWallet",
    author,
    version,
    about = "Local DID identity wallet for agents",
    long_about = None
)]
pub struct Cli {
    /// Encrypted keystore path (default: /tmp/keystore.ebin)
    #[arg(long, global = true, env = "IDW_STORE")]
    pub store: Option<PathBuf>,

    /// BIP44 account index (default: 0) — single source of truth
    #[arg(long, global = true, env = "IDW_INDEX")]
    pub index: Option<u32>,

    /// Vault password (prefer env IDW_PASSWORD in production)
    #[arg(long, global = true, env = "IDW_PASSWORD")]
    pub password: Option<String>,

    /// Output format: human-readable (default) or JSON for agent orchestration
    #[arg(long, global = true, default_value = "human", value_enum)]
    pub format: OutputFormat,

    #[command(subcommand)]
    pub command: Commands,
}

/// Output format for agent integration.
#[derive(Clone, Debug, ValueEnum, Default)]
pub enum OutputFormat {
    #[default]
    Human,
    Json,
}

impl Cli {
    /// Unlock the vault and derive identity for this invocation.
    ///
    /// Shared scaffolding: `run()` arms can call `cli.unlock().await` to get an
    /// unlocked `Wallet<StoreFile>`. Status goes to stderr so stdout stays clean
    /// for exported artifacts.
    pub async fn unlock(&mut self) -> Result<Wallet<StoreFile>, WalletError> {
        let path = self.store.as_ref().and_then(|p| p.to_str());
        let pass = self
            .password
            .as_deref()
            .ok_or_else(|| WalletError::Other("password is required".to_string()))?;
        let mut wallet = Wallet::open(StoreFile::default(path), pass)?;

        if wallet.unlock(pass, self.index.unwrap_or(0)).await.is_ok() {
            eprintln!("unlock succeeded");
            Ok(wallet)
        } else {
            eprintln!("unlock failed");
            Err(WalletError::Locked)
        }
    }
}

/// Top-level commands, grouped by agent intent.
#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Create a new wallet (generate mnemonic + encrypt to store)
    Init {
        /// Optional password; generated if omitted
        #[arg(long)]
        password: Option<String>,
    },

    /// Import an existing BIP39 mnemonic into the store
    Import {
        /// Space-separated mnemonic phrase
        #[arg(long)]
        mnemonic: String,
        #[arg(long)]
        password: Option<String>,
    },

    /// Show high-level wallet / identity status
    Status,

    /// Public / secret key material
    #[command(subcommand)]
    Key(KeyCmd),

    /// DID document flows: offline authoring vs. resolution
    #[command(subcommand)]
    Did(DidCmd),

    /// Sign payloads with the unlocked key → JWS
    #[command(subcommand)]
    Sign(SignCmd),

    /// Verify signatures / JWS
    #[command(subcommand)]
    Verify(VerifyCmd),
}

/// Key material exposed by the wallet.
#[derive(Subcommand, Debug, Clone)]
pub enum KeyCmd {
    /// Print the public JWK as JSON (safe to share)
    Jwk,

    /// Print the BIP39 mnemonic — SECRET, backup/recovery only
    Mnemonic,
}

/// DID document operations.
#[derive(Subcommand, Debug, Clone)]
pub enum DidCmd {
    /// Author a `did:web` DID document offline for a website to host.
    ///
    /// Creation, not resolution: no HTTP fetch. Output is the content of
    /// `did.json` (`id`, `verificationMethod` with `publicKeyJwk`,
    /// `authentication` / `assertionMethod`). `--index` selects which wallet
    /// key is bound to the fixed `--did`.
    Create {
        /// Full DID string, e.g. `did:web:example.com:user:alice`
        #[arg(long)]
        did: String,
        /// Write the JSON document to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Resolve a DID document.
    ///
    /// `did:web` → network fetch via ssi's resolver; `did:key` → local
    /// deterministic derivation. Omit `--did` to resolve the wallet's own
    /// derived `did:key`.
    Resolve {
        #[arg(long)]
        did: Option<String>,
    },
}

/// Signing operations; both produce a raw JWS on stdout.
#[derive(Subcommand, Debug, Clone)]
pub enum SignCmd {
    /// Sign a JSON claims object as JWS
    Claims {
        /// Inline JSON string
        #[arg(long, conflicts_with = "file")]
        json: Option<String>,
        /// Path to a JSON file
        #[arg(long)]
        file: Option<PathBuf>,
    },

    /// Prove control of the DID (challenge → JWS)
    Challenge {
        /// Server-supplied nonce / challenge text
        #[arg(long)]
        challenge: String,
        /// Domain the challenge is scoped to (owner decides validity)
        #[arg(long)]
        domain: Option<String>,
    },
}

/// Verification operations.
#[derive(Subcommand, Debug, Clone)]
pub enum VerifyCmd {
    /// Verify a JWS with a public JWK (default: unlocked wallet public key)
    Jws {
        #[arg(long, conflicts_with = "file")]
        jws: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        /// Public JWK JSON
        #[arg(long)]
        jwk: Option<String>,
    },
}

/// Verify a compact JWS against a public JWK.
///
/// Deliberately independent of `WalletTrait::handle`: with `--jwk` supplied
/// there is no `DidRequest::Verify` variant and no keystore/password needed, so
/// the check is a pure offline predicate. `--jwk` omitted falls back to the
/// unlocked wallet's public key.
async fn verify_jws_cmd(cli: &Cli) -> Result<(), String> {
    let Commands::Verify(VerifyCmd::Jws { jwk, jws, file }) = &cli.command else {
        return Err("expected a `verify jws` command".to_string());
    };

    // 1. Compact JWS text, from --jws or --file.
    let raw = match (jws.as_deref(), file.as_deref()) {
        (Some(s), None) => s.to_string(),
        (None, Some(path)) => std::fs::read_to_string(path).map_err(|e| e.to_string())?,
        (None, None) => return Err("verify jws: --jws or --file is required".to_string()),
        (Some(_), Some(_)) => unreachable!("clap conflicts_with prevents both"),
    };
    let jws_text = raw.trim();

    // 2. Public key: explicit --jwk (offline) or the unlocked wallet key.
    let jwk: ssi_jwk::JWK = match jwk {
        Some(s) => serde_json::from_str(s).map_err(|e| format!("invalid --jwk JSON: {e}"))?,
        None => {
            let mut cc = cli.clone();
            let wallet = cc.unlock().await.map_err(|e| e.to_string())?;
            wallet.public_jwk().map_err(|e| e.to_string())?
        }
    };

    // 3. Parse + verify. `Jws::verify` returns Result<Verification, _> where
    //    Verification is itself Result<(), Invalid> — both layers must pass.
    let jws = ssi_jws::Jws::from_str_const(jws_text).map_err(|e| format!("invalid JWS: {e}"))?;
    // `Jws::verify` decodes with an internal `unwrap()` and panics on malformed
    // base64; `from_str_const` only checks URL-safe syntax, so decode first.
    let decoded = jws.decode().map_err(|e| format!("invalid JWS: {e}"))?;
    let (ok, reason) = match decoded.verify(&jwk).await {
        Ok(Ok(())) => (true, None),
        Ok(Err(invalid)) => (false, Some(invalid.to_string())),
        Err(e) => (false, Some(e.to_string())),
    };

    match &cli.format {
        OutputFormat::Json => println!("{}", serde_json::json!({ "valid": ok, "error": reason })),
        OutputFormat::Human => match &reason {
            Some(r) => println!("invalid: {r}"),
            None => println!("valid"),
        },
    }

    if ok {
        Ok(())
    } else {
        Err("signature verification failed".to_string())
    }
}

/// Dispatch entrypoint — SKELETON.
///
/// Every arm is left for the implementer. Toy hints point at the wallet API
/// (`WalletTrait` methods and `DidRequest` variants). Artifact-producing arms
/// should emit machine-readable output on stdout and diagnostics on stderr,
/// honoring `--format json`.
pub async fn run(cli: Cli) -> Result<(), String> {
    // `verify jws` is a pure offline predicate when `--jwk` is supplied: it
    // must run before the shared unlock, which requires a keystore/password.
    if matches!(cli.command, Commands::Verify(VerifyCmd::Jws { .. })) {
        return verify_jws_cmd(&cli).await;
    }

    let mut cc = cli.clone();
    let mut wallet = cc.unlock().await.map_err(|e| e.to_string())?;
    match cli.command {
        Commands::Init { .. } => {
            //todo!("init: bip39 Mnemonic::generate_in + Wallet::new(...) + Wallet::init(...)")
            let path = cli.store.as_ref().map(|p| p.to_str()).flatten();
            let pass = cli.password.as_deref();
            let mut wallet =
                Wallet::new(StoreFile::default(path), pass).map_err(|e| e.to_string())?;
            let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12)
                .map_err(|e| e.to_string())?;
            let result = wallet
                .init(&mnemonic.to_string(), pass)
                .map_err(|e| e.to_string())?;
            let pass = result;
            println!(
                "[stub] init store={:?} password_set={:?}",
                cli.store,
                if cli.password.is_some() {
                    "original password"
                } else {
                    pass.as_str()
                },
            );
        }
        Commands::Import { password, mnemonic } => {
            //todo!("import: Wallet::new(...) + Wallet::init(--mnemonic, pass)")
            let path = cli.store.as_ref().map(|p| p.to_str()).flatten();
            let pass = password.as_deref();
            let mut wallet =
                Wallet::new(StoreFile::default(path), pass).map_err(|e| e.to_string())?;
            let _ = wallet
                .init(&mnemonic.to_string(), pass)
                .map_err(|e| e.to_string())?;
            println!(
                "[stub] import store={:?} password_set={}",
                cli.store,
                password.is_some()
            );
        }
        Commands::Status => {
            todo!("status: store path, --index, derived did:key, supported methods")
        }
        Commands::Key(KeyCmd::Jwk) => {
            //todo!("key jwk: cli.unlock()?.public_jwk() -> raw JWK JSON on stdout")
            // let mut cli = cli.clone();
            // let wallet = cli.unlock().await.map_err(|e| e.to_string())?;
            let jwk = wallet.public_jwk().map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&jwk).map_err(|e| e.to_string())?;
            println!("{json}");
        }
        Commands::Key(KeyCmd::Mnemonic) => {
            //todo!("key mnemonic: cli.unlock()?.mnemonic() -> SECRET on stdout, warn on stderr")
            // let mut cli = cli.clone();
            // let wallet = cli.unlock().await.map_err(|e| e.to_string())?;
            let mnemonic = wallet.mnemonic().map_err(|e| e.to_string())?;
            // eprintln!("warning: exporting secret mnemonic; do not log stdout");
            println!("{mnemonic}");
        }
        Commands::Did(DidCmd::Create { did, out }) => {
            // todo!(
            //     "did create: cli.unlock()? + card(Some(DIDOptions::Web(Some(--did)))) -> serialize card.document to --out/stdout; NO network fetch"
            // )
            //let mut wallet = cc.unlock().await.map_err(|e| e.to_string())?;
            let did = DIDBuf::from_string(did).unwrap();
            let method = did.method_name();
            match method {
                "web" => {
                    let card = wallet
                        .card(Some(DIDOptions::Web(Some(did.clone().into_string()))))
                        .await
                        .map_err(|e| e.to_string())?;
                    let json =
                        serde_json::to_string_pretty(&card.document).map_err(|e| e.to_string())?;
                    match out {
                        Some(path) => {
                            std::fs::write(&path, json).map_err(|e| e.to_string())?;
                            eprintln!("wrote did:web document to {}", path.display());
                        }
                        None => println!("{json}"),
                    }
                }
                "ethr" => {
                    let card = wallet
                        .card(Some(DIDOptions::Eth(Some(did.clone().into_string()))))
                        .await
                        .map_err(|e| e.to_string())?;
                    let json =
                        serde_json::to_string_pretty(&card.document).map_err(|e| e.to_string())?;
                    match out {
                        Some(path) => {
                            std::fs::write(&path, json).map_err(|e| e.to_string())?;
                            eprintln!("wrote did:web document to {}", path.display());
                        }
                        None => println!("{json}"),
                    }
                }
                _ => {}
            }
        }
        Commands::Did(DidCmd::Resolve { did }) => {
            // todo!(
            //     "did resolve: cli.unlock()? + handle(DidRequest::ResolveDid with didbuff: --did) -> document JSON"
            // )
            let index = cli.index.unwrap_or(0);
            let pass = cli
                .password
                .as_deref()
                .ok_or_else(|| "password is required".to_string())?;

            wallet
                .unlock(pass, index)
                .await
                .map_err(|e| e.to_string())?;

            let request = DidRequest::ResolveDid {
                didbuff: Some(did.clone().unwrap()),
            };
            let response: DidResponse = wallet.handle(request).await.map_err(|e| e.to_string())?;

            println!("[stub] did resolve did={did:?} index={index:?} response={response:?}",);
        }
        Commands::Sign(SignCmd::Claims { json, file }) => {
            // todo!(
            //     "sign claims: --json/--file -> serde_json::Value + handle(DidRequest::SignClaims) -> raw JWS"
            // )

            if let Some(json_str) = json {
                let request = DidRequest::SignClaims {
                    claims: serde_json::json!(json_str),
                };
                let pass = cli
                    .password
                    .as_deref()
                    .ok_or_else(|| "password is required".to_string())?;
                wallet
                    .unlock(pass, cli.index.unwrap_or(0))
                    .await
                    .map_err(|e| e.to_string())?;
                let signed_claims = wallet.handle(request).await.map_err(|e| e.to_string())?;
                let DidResponse::Jws(jws_buf) = signed_claims else {
                    return Err("sign claims: expected a JWS response".to_string());
                };
                println!("{}", jws_buf.as_str());
            }

            if let Some(file_path) = file {
                let json_str = std::fs::read_to_string(&file_path).map_err(|e| e.to_string())?;
                let request = DidRequest::SignClaims {
                    claims: serde_json::json!(json_str),
                };
                let pass = cli
                    .password
                    .as_deref()
                    .ok_or_else(|| "password is required".to_string())?;
                wallet
                    .unlock(pass, cli.index.unwrap_or(0))
                    .await
                    .map_err(|e| e.to_string())?;
                let signed_claims = wallet.handle(request).await.map_err(|e| e.to_string())?;
                let DidResponse::Jws(jws_buf) = signed_claims else {
                    return Err("sign claims: expected a JWS response".to_string());
                };
                println!("{}", jws_buf.as_str());
            }
        }
        Commands::Sign(SignCmd::Challenge { challenge, domain }) => {
            // todo!(
            //     "sign challenge: handle(DidRequest::Authenticate with challenge, domain) -> raw JWS"
            // )
            let pass = cli
                .password
                .as_deref()
                .ok_or_else(|| "password is required".to_string())?;

            wallet
                .unlock(pass, cli.index.unwrap_or(0))
                .await
                .map_err(|e| e.to_string())?;

            let request = Authenticate { challenge, domain };
            let signed_claims = wallet.handle(request).await.map_err(|e| e.to_string())?;
            let DidResponse::Jws(jws_buf) = signed_claims else {
                return Err("sign challenge: expected a JWS response".to_string());
            };
            println!("{}", jws_buf.as_str());
        }
        Commands::Verify(VerifyCmd::Jws { .. }) => {
            unreachable!("dispatched before the shared unlock")
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // ========================================================================
    // CLI Argument Parsing Tests (new command tree)
    // ========================================================================

    #[test]
    fn test_cli_parse_init_with_password() {
        let cli = Cli::try_parse_from(["test", "init", "--password", "mysecret"]).unwrap();
        match cli.command {
            Commands::Init { password } => assert_eq!(password, Some("mysecret".to_string())),
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_cli_parse_init_without_password() {
        let cli = Cli::try_parse_from(["test", "init"]).unwrap();
        match cli.command {
            Commands::Init { password } => assert_eq!(password, None),
            _ => panic!("expected Init command"),
        }
    }

    #[test]
    fn test_cli_parse_import() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let cli = Cli::try_parse_from([
            "test",
            "import",
            "--mnemonic",
            mnemonic,
            "--password",
            "pass",
        ])
        .unwrap();
        match cli.command {
            Commands::Import {
                mnemonic: m,
                password,
            } => {
                assert_eq!(m, mnemonic);
                assert_eq!(password, Some("pass".to_string()));
            }
            _ => panic!("expected Import command"),
        }
    }

    #[test]
    fn test_cli_parse_status() {
        let cli = Cli::try_parse_from(["test", "status"]).unwrap();
        assert!(matches!(cli.command, Commands::Status));
    }

    #[test]
    fn test_cli_parse_key_jwk() {
        let cli = Cli::try_parse_from(["test", "key", "jwk"]).unwrap();
        assert!(matches!(cli.command, Commands::Key(KeyCmd::Jwk)));
    }

    #[test]
    fn test_cli_parse_key_mnemonic() {
        let cli = Cli::try_parse_from(["test", "key", "mnemonic"]).unwrap();
        assert!(matches!(cli.command, Commands::Key(KeyCmd::Mnemonic)));
    }

    #[test]
    fn test_cli_parse_did_create() {
        let cli = Cli::try_parse_from([
            "test",
            "did",
            "create",
            "--did",
            "did:web:example.com:user:alice",
            "--out",
            "/tmp/did.json",
        ])
        .unwrap();
        match cli.command {
            Commands::Did(DidCmd::Create { did, out }) => {
                assert_eq!(did, "did:web:example.com:user:alice");
                assert_eq!(out, Some(PathBuf::from("/tmp/did.json")));
            }
            _ => panic!("expected Did::Create command"),
        }
    }

    #[test]
    fn test_cli_parse_did_create_requires_did() {
        assert!(Cli::try_parse_from(["test", "did", "create"]).is_err());
    }

    #[test]
    fn test_cli_parse_did_create_global_index() {
        let cli = Cli::try_parse_from([
            "test",
            "did",
            "create",
            "--did",
            "did:web:example.com",
            "--index",
            "3",
        ])
        .unwrap();
        assert_eq!(cli.index, Some(3));
        assert!(matches!(cli.command, Commands::Did(DidCmd::Create { .. })));
    }

    #[test]
    fn test_cli_parse_did_resolve_with_did() {
        let cli = Cli::try_parse_from([
            "test",
            "did",
            "resolve",
            "--did",
            "did:web:example.com:user:alice",
        ])
        .unwrap();
        match cli.command {
            Commands::Did(DidCmd::Resolve { did }) => {
                assert_eq!(did, Some("did:web:example.com:user:alice".to_string()));
            }
            _ => panic!("expected Did::Resolve command"),
        }
    }

    #[test]
    fn test_cli_parse_did_resolve_without_did() {
        let cli = Cli::try_parse_from(["test", "did", "resolve"]).unwrap();
        match cli.command {
            Commands::Did(DidCmd::Resolve { did }) => assert_eq!(did, None),
            _ => panic!("expected Did::Resolve command"),
        }
    }

    #[test]
    fn test_cli_parse_sign_claims_json() {
        let cli = Cli::try_parse_from(["test", "sign", "claims", "--json", "{\"foo\": \"bar\"}"])
            .unwrap();
        match cli.command {
            Commands::Sign(SignCmd::Claims { json, file }) => {
                assert_eq!(json, Some("{\"foo\": \"bar\"}".to_string()));
                assert_eq!(file, None);
            }
            _ => panic!("expected Sign::Claims command"),
        }
    }

    #[test]
    fn test_cli_parse_sign_claims_file() {
        let cli =
            Cli::try_parse_from(["test", "sign", "claims", "--file", "/tmp/claims.json"]).unwrap();
        match cli.command {
            Commands::Sign(SignCmd::Claims { json, file }) => {
                assert_eq!(json, None);
                assert_eq!(file, Some(PathBuf::from("/tmp/claims.json")));
            }
            _ => panic!("expected Sign::Claims command"),
        }
    }

    #[test]
    fn test_cli_parse_sign_claims_json_file_conflict() {
        assert!(
            Cli::try_parse_from([
                "test",
                "sign",
                "claims",
                "--json",
                "{}",
                "--file",
                "/tmp/c.json"
            ])
            .is_err()
        );
    }

    #[test]
    fn test_cli_parse_sign_challenge() {
        let cli = Cli::try_parse_from([
            "test",
            "sign",
            "challenge",
            "--challenge",
            "random-challenge-123",
            "--domain",
            "example.com",
        ])
        .unwrap();
        match cli.command {
            Commands::Sign(SignCmd::Challenge { challenge, domain }) => {
                assert_eq!(challenge, "random-challenge-123");
                assert_eq!(domain, Some("example.com".to_string()));
            }
            _ => panic!("expected Sign::Challenge command"),
        }
    }

    #[test]
    fn test_cli_parse_sign_challenge_requires_challenge() {
        assert!(Cli::try_parse_from(["test", "sign", "challenge"]).is_err());
    }

    #[test]
    fn test_cli_parse_verify_jws() {
        let cli = Cli::try_parse_from([
            "test",
            "verify",
            "jws",
            "--jws",
            "eyJhbGci...",
            "--jwk",
            "{\"kty\":\"EC\"...}",
        ])
        .unwrap();
        match cli.command {
            Commands::Verify(VerifyCmd::Jws { jws, file, jwk }) => {
                assert_eq!(jws, Some("eyJhbGci...".to_string()));
                assert_eq!(file, None);
                assert_eq!(jwk, Some("{\"kty\":\"EC\"...}".to_string()));
            }
            _ => panic!("expected Verify::Jws command"),
        }
    }

    #[test]
    fn test_cli_parse_verify_jws_conflict() {
        assert!(
            Cli::try_parse_from(["test", "verify", "jws", "--jws", "abc", "--file", "/tmp/j"])
                .is_err()
        );
    }

    #[test]
    fn test_cli_global_args() {
        let cli = Cli::try_parse_from([
            "test",
            "--store",
            "/tmp/my-store.ebin",
            "--index",
            "3",
            "--password",
            "env-password",
            "--format",
            "json",
            "status",
        ])
        .unwrap();
        assert_eq!(cli.store, Some(PathBuf::from("/tmp/my-store.ebin")));
        assert_eq!(cli.index, Some(3));
        assert_eq!(cli.password, Some("env-password".to_string()));
        assert!(matches!(cli.format, OutputFormat::Json));
        assert!(matches!(cli.command, Commands::Status));
    }

    #[test]
    fn test_cli_invalid_subcommand() {
        assert!(Cli::try_parse_from(["test", "invalid-command"]).is_err());
    }

    #[test]
    fn test_cli_missing_required_arg() {
        assert!(Cli::try_parse_from(["test", "import"]).is_err());
    }

    #[test]
    fn test_cli_nested_subcommand_required() {
        for cmd in ["did", "key", "sign", "verify"] {
            assert!(
                Cli::try_parse_from(["test", cmd]).is_err(),
                "bare `{cmd}` should require a subcommand"
            );
        }
    }

    // ========================================================================
    // `verify jws` (--jwk + --jws, fully offline)
    // ========================================================================

    static NEXT_STORE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// `StoreFile::default(None)` is a shared /tmp path; parallel tests would
    /// overwrite each other's keys and produce bogus signature failures.
    fn unique_store() -> String {
        let n = NEXT_STORE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("/tmp/idw_verify_test_{}_{n}.ebin", std::process::id())
    }

    /// Build a real JWS and its public JWK via the wallet, then verify through
    /// the CLI helper with NO keystore/password (the early-dispatch path).
    async fn sign_and_jwk(index: u32) -> (String, String) {
        let path = unique_store();
        let mut wallet = Wallet::new(StoreFile::default(Some(&path)), Some("password")).unwrap();
        let mnemonic = Mnemonic::generate_in(Language::English, WordCount::Words12).unwrap();
        wallet
            .init(&mnemonic.to_string(), Some("password"))
            .unwrap();
        wallet.unlock("password", index).await.unwrap();
        let DidResponse::Jws(buf) = wallet
            .handle(DidRequest::SignClaims {
                claims: serde_json::json!({"foo": "bar"}),
            })
            .await
            .unwrap()
        else {
            panic!("expected JWS")
        };
        let jwk = serde_json::to_string(&wallet.public_jwk().unwrap()).unwrap();
        (buf.as_str().to_string(), jwk)
    }

    #[tokio::test]
    async fn test_verify_jws_with_explicit_jwk() {
        let (jws, jwk) = sign_and_jwk(0).await;
        let cli = Cli::try_parse_from([
            "test", "verify", "jws", "--jws", &jws, "--jwk", &jwk, "--format", "json",
        ])
        .unwrap();
        assert!(cli.password.is_none(), "verify must not need a password");
        assert!(verify_jws_cmd(&cli).await.is_ok());
    }

    #[tokio::test]
    async fn test_verify_jws_rejects_wrong_key() {
        let (jws, _) = sign_and_jwk(0).await;
        let (_, other_jwk) = sign_and_jwk(0).await; // different wallet => different key
        let cli =
            Cli::try_parse_from(["test", "verify", "jws", "--jws", &jws, "--jwk", &other_jwk])
                .unwrap();
        assert!(verify_jws_cmd(&cli).await.is_err());
    }

    #[tokio::test]
    async fn test_verify_jws_rejects_tampered_payload() {
        let (jws, jwk) = sign_and_jwk(0).await;
        let tampered = format!("{}x", &jws[..jws.len() - 1]);
        let cli = Cli::try_parse_from(["test", "verify", "jws", "--jws", &tampered, "--jwk", &jwk])
            .unwrap();
        assert!(verify_jws_cmd(&cli).await.is_err());
    }

    #[tokio::test]
    async fn test_verify_jws_requires_jws_or_file() {
        let (_, jwk) = sign_and_jwk(0).await;
        let cli = Cli::try_parse_from(["test", "verify", "jws", "--jwk", &jwk]).unwrap();
        assert!(verify_jws_cmd(&cli).await.is_err());
    }

    #[tokio::test]
    async fn test_run_verify_jws_skips_shared_unlock() {
        let (jws, jwk) = sign_and_jwk(0).await;
        // A nonexistent store + no password would make run()'s shared unlock
        // fail; early dispatch must bypass it entirely.
        let cli = Cli::try_parse_from([
            "test",
            "verify",
            "jws",
            "--jws",
            &jws,
            "--jwk",
            &jwk,
            "--store",
            "/tmp/idw_does_not_exist.ebin",
            "--format",
            "json",
        ])
        .unwrap();
        assert!(cli.password.is_none());
        assert!(run(cli).await.is_ok());
    }

    // ========================================================================
    // Derive Sanity
    // ========================================================================

    #[test]
    fn test_cli_debug_derive() {
        let cli = Cli::try_parse_from(["test", "status"]).unwrap();
        assert!(!format!("{:?}", cli).is_empty());
    }

    #[test]
    fn test_cli_clone_derive() {
        let cli = Cli::try_parse_from(["test", "status"]).unwrap();
        assert!(matches!(cli.clone().command, Commands::Status));
    }
}
