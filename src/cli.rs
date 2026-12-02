//! CLI skeleton for common DID-wallet operations.
//!
//! This CLI is designed for use by an agent. Each command that requires
//! cryptographic access takes `--password` and unlocks the wallet internally
//! (stateless pattern). For long-running agents, consider running a daemon
//! that holds the wallet in memory between requests.
//!
//! # Common Agent Usage Scenarios
//!
//! ## 1. Agent Startup — Create or Import Identity
//! ```bash
//! # Generate a new agent wallet
//! wallet init --password "$AGENT_PASSWORD"
//!
//! # Import an existing BIP39 mnemonic (recovery)
//! wallet import --mnemonic "abandon abandon ..." --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 2. Agent Authenticates to a Service
//! ```bash
//! # Prove agent controls its DID (challenge-response)
//! wallet did authenticate \
//!   --challenge "$SERVER_NONCE" \
//!   --domain "service.example.com" \
//!   --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 3. Agent Signs a Credential / Claim
//! ```bash
//! # Sign inline JSON claims
//! wallet sign claims \
//!   --json '{"credential":"Verified","issuer":"agent-1"}' \
//!   --password "$AGENT_PASSWORD"
//!
//! # Sign claims from a file
//! wallet sign claims --file /tmp/claims.json --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 4. Agent Resolves Another DID
//! ```bash
//! # Resolve did:key (default, derived from unlocked key)
//! wallet did resolve --password "$AGENT_PASSWORD"
//!
//! # Resolve did:web (full DID string required)
//! wallet did resolve \
//!   --did-buf "did:web:example.com:user:alice" \
//!   --index 0 \
//!   --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 5. Agent Updates Local Profile (Card)
//! ```bash
//! # Update label and alsoKnownAs
//! wallet card update \
//!   --label "Agent-01" \
//!   --also-known-as "https://agent.example.com/profile" \
//!   --password "$AGENT_PASSWORD"
//!
//! # Show current card
//! wallet card show --password "$AGENT_PASSWORD"
//!
//! # Show public JWK
//! wallet card jwk --password "$AGENT_PASSWORD"
//! ```
//!
//! ## 6. Agent Backup / Recovery
//! ```bash
//! # Export the BIP39 mnemonic — SECRET, for backup/recovery only
//! wallet export mnemonic --password "$AGENT_PASSWORD"
//!
//! # Export the public JWK as JSON (safe to share)
//! wallet export jwk --password "$AGENT_PASSWORD" --format json
//! ```
//!
//! ## 7. Publish a did:web DID Document (offline generation)
//!
//! When a website does **not** yet host a DID document, generate `did.json`
//! locally for the site owner to publish. This is creation, not resolution:
//! no HTTP fetch is performed. Resolving an already-published `did:web`
//! document is a separate operation (`wallet did resolve`).
//! ```bash
//! wallet export did \
//!   --did-buf "did:web:example.com:user:alice" \
//!   --index 0 \
//!   --password "$AGENT_PASSWORD" \
//!   --out ./did.json
//! ```
//! The site owner hosts the result at the DID's path location, e.g.
//! `did:web:example.com` → `https://example.com/.well-known/did.json` and
//! `did:web:example.com:user:alice` → `https://example.com/user/alice/did.json`.
//! The generated document contains `id`, a `verificationMethod` with the
//! wallet's `publicKeyJwk`, and `authentication` / `assertionMethod`
//! relationships referencing `did:web:...#key-1`. Without `--out`, the raw
//! JSON is printed to stdout so it can be piped into `did.json`.
//!
//! # Global Options
//!
//! - `--store` / `IDW_STORE` — Path to encrypted keystore (default: /tmp/keystore.ebin)
//! - `--index` / `IDW_INDEX` — BIP44 account index (default: 0)
//! - `--password` / `IDW_PASSWORD` — Vault password

use crate::keystore::StoreFile;
use crate::wallet::DidRequest::{self, Authenticate};
use crate::wallet::{DIDOptions, DidResponse, Wallet, WalletError, WalletTrait};
use bip39::{Language, Mnemonic, WordCount};
use clap::{Parser, Subcommand, ValueEnum};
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

    /// Unlock index (default: 0) — BIP44 account index for m/44'/60'/0'/0/{index}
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
    /// Unlock the vault and derive identity for this session.
    ///
    /// # Usage
    /// ```bash
    /// wallet --password "mysecret" --index 0
    /// ```
    ///
    /// # Output
    /// - Status printed to stderr (`unlock succeeded` / `unlock failed`) so
    ///   stdout stays clean for exported artifacts.
    pub async fn unlock(
        &mut self,
        //didopt: Option<DidMethodArg>,
        //did: Option<String>,
    ) -> Result<Wallet<StoreFile>, WalletError> {
        let path = self.store.as_ref().map(|p| p.to_str()).flatten();
        let pass = self
            .password
            .as_deref()
            .ok_or_else(|| WalletError::Other("password is required".to_string()))?;
        let mut wallet = Wallet::open(StoreFile::default(path), pass)?;

        //let didopt = didopt.map(|m| m.to_wallet_options(did)).transpose()?;
        if wallet.unlock(pass, self.index.unwrap_or(0)).await.is_ok() {
            eprintln!("unlock succeeded");
            return Ok(wallet);
        } else {
            eprintln!("unlock failed");
            return Err(WalletError::Locked);
        }
    }

    /// Clear unlocked session material (lock the wallet).
    ///
    /// # Usage
    /// ```bash
    /// wallet lock --password "mysecret"
    /// ```
    ///
    /// # Output
    /// - `Ok(())` on success (currently a stub)
    pub fn lock(&self) -> Result<(), WalletError> {
        Ok(())
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum Commands {
    /// Create a new wallet (generate mnemonic + encrypt to store)
    ///
    /// # Usage
    /// ```bash
    /// wallet init --password "mysecret"
    /// wallet init              # password is auto-generated
    /// ```
    Init {
        /// Optional password; generated if omitted
        #[arg(long)]
        password: Option<String>,
    },

    /// Import an existing BIP39 mnemonic into the store
    ///
    /// # Usage
    /// ```bash
    /// wallet import --mnemonic "abandon abandon ..." --password "mysecret"
    /// ```
    Import {
        /// Space-separated mnemonic phrase
        #[arg(long)]
        mnemonic: String,
        #[arg(long)]
        password: Option<String>,
    },

    /// Export artifacts from the wallet
    #[command(subcommand)]
    Export(ExportCmd),

    /// Show high-level wallet / identity status
    ///
    /// # Usage
    /// ```bash
    /// wallet status
    /// ```
    Status,

    /// Identity card (local DID document overlay)
    #[command(subcommand)]
    Card(CardCmd),

    /// DID document / auth flows
    #[command(subcommand)]
    Did(DidCmd),

    /// Sign payloads with the unlocked key
    #[command(subcommand)]
    Sign(SignCmd),

    /// Verify signatures / JWS
    #[command(subcommand)]
    Verify(VerifyCmd),
}

/// Artifacts that can be exported from the wallet.
#[derive(Subcommand, Debug, Clone)]
pub enum ExportCmd {
    /// Export the BIP39 mnemonic — SECRET, for backup/recovery only.
    /// Prints the phrase to stdout; keep stdout private.
    Mnemonic,

    /// Export the public JWK as pretty JSON (safe to share).
    Jwk,

    /// Generate a `did:web` DID document for a website to host — PUBLIC.
    ///
    /// This is offline creation, not resolution: the document is built from
    /// the wallet key and the supplied DID, with no HTTP fetch. The site owner
    /// then publishes it as `did.json`. Resolving an already-published document
    /// is done with `wallet did resolve` instead.
    Did {
        /// Full DID string, e.g. `did:web:example.com:user:alice`
        #[arg(long)]
        did_buf: String,
        /// BIP44 account index override for the key bound to this document
        #[arg(long)]
        index: Option<u32>,
        /// Write the JSON document to this file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

/// Supported unlock DID methods.
#[derive(Clone, Debug, ValueEnum)]
pub enum DidMethodArg {
    /// did:key — derived from the wallet public key
    Key,
    /// did:web — requires `--did did:web:...`
    Web,
    /// did:jwk — derived from the wallet public key
    Jwk,
    /// did:ethr — not wired yet
    Eth,
}

impl DidMethodArg {
    pub fn to_wallet_options(
        &self,
        did: Option<String>,
    ) -> Result<crate::wallet::DIDOptions, String> {
        use crate::wallet::DIDOptions;
        match self {
            Self::Key => Ok(DIDOptions::Key),
            Self::Jwk => Ok(DIDOptions::Jwk),
            Self::Web => {
                let did = did.ok_or_else(|| {
                    String::from(
                        "--did is required when --method web (e.g. --did did:web:example.com)",
                    )
                })?;
                Ok(DIDOptions::Web(Some(did)))
            }
            Self::Eth => Ok(DIDOptions::Eth(did)),
        }
    }
}

#[derive(Subcommand, Debug, Clone)]
pub enum CardCmd {
    /// Print DID, label, and document
    ///
    /// # Usage
    /// ```bash
    /// wallet card show --password "mysecret"
    /// ```
    Show,

    /// Local-only patches (does not rotate the DID)
    ///
    /// # Usage
    /// ```bash
    /// wallet card update \
    ///   --label "Agent-01" \
    ///   --also-known-as "https://agent.example.com/profile" \
    ///   --password "mysecret"
    /// ```
    Update {
        #[arg(long)]
        label: Option<String>,
        /// Repeatable alsoKnownAs IRIs
        #[arg(long = "also-known-as")]
        also_known_as: Vec<String>,
        /// JSON file of service endpoints (optional; wire later)
        #[arg(long)]
        services_file: Option<PathBuf>,
    },

    /// Print public JWK only
    ///
    /// # Usage
    /// ```bash
    /// wallet card jwk --password "mysecret"
    /// ```
    Jwk,
}

#[derive(Subcommand, Debug, Clone)]
pub enum DidCmd {
    /// Resolve / return the current DID document
    ///
    /// # Usage
    /// ```bash
    /// # Resolve did:key (default)
    /// wallet did resolve --password "mysecret"
    ///
    /// # Resolve did:web
    /// wallet did resolve \
    ///   --did-buf "did:web:example.com:user:alice" \
    ///   --index 0 \
    ///   --password "mysecret"
    /// ```
    Resolve {
        #[arg(long)]
        did_buf: Option<String>,
        #[arg(long)]
        index: Option<u32>,
    },

    /// Prove control of the DID (challenge → JWS)
    ///
    /// # Usage
    /// ```bash
    /// wallet did authenticate \
    ///   --challenge "$SERVER_NONCE" \
    ///   --domain "service.example.com" \
    ///   --password "mysecret"
    /// ```
    Authenticate {
        #[arg(long)]
        challenge: String,
        #[arg(long)]
        domain: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum SignCmd {
    /// Sign a JSON claims object as JWS
    ///
    /// # Usage
    /// ```bash
    /// wallet sign claims --json '{"foo":"bar"}' --password "mysecret"
    /// wallet sign claims --file /tmp/claims.json --password "mysecret"
    /// ```
    Claims {
        /// Inline JSON string
        #[arg(long, conflicts_with = "file")]
        json: Option<String>,
        /// Path to a JSON file
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum VerifyCmd {
    /// Verify a JWS with a public JWK / current wallet key
    ///
    /// # Usage
    /// ```bash
    /// wallet verify jws --jws "eyJ..." --jwk '{"kty":"EC"...}' --password "mysecret"
    /// wallet verify jws --file /tmp/signed.jws --password "mysecret"
    /// ```
    Jws {
        #[arg(long, conflicts_with = "file")]
        jws: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        /// Public JWK JSON (default: unlocked wallet public key)
        #[arg(long)]
        jwk: Option<String>,
    },
}

/// Dispatch entrypoint. Replace stubs with wallet calls.
pub async fn run(cli: Cli) -> Result<(), String> {
    let mut cl = cli.clone();
    match cli.command {
        Commands::Init { password } => {
            let path = cli.store.as_ref().map(|p| p.to_str()).flatten();
            let pass = password.as_deref();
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
                if password.is_some() {
                    "original password"
                } else {
                    pass.as_str()
                },
            );
        }
        Commands::Import { mnemonic, password } => {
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
        Commands::Export(cmd) => match cmd {
            ExportCmd::Mnemonic => {
                let wallet = cl.unlock().await.map_err(|e| e.to_string())?;
                let mnemonic = wallet.mnemonic().map_err(|e| e.to_string())?;
                eprintln!("warning: exporting secret mnemonic; do not log stdout");
                println!("{mnemonic}");
            }
            ExportCmd::Jwk => {
                let wallet = cl.unlock().await.map_err(|e| e.to_string())?;
                let jwk = wallet.public_jwk().map_err(|e| e.to_string())?;
                let json = serde_json::to_string_pretty(&jwk).map_err(|e| e.to_string())?;
                println!("{json}");
            }
            ExportCmd::Did {
                did_buf,
                index,
                out,
            } => {
                if let Some(i) = index {
                    cl.index = Some(i);
                }
                let mut wallet = cl.unlock().await.map_err(|e| e.to_string())?;
                let card = wallet
                    .card(Some(DIDOptions::Web(Some(did_buf.clone()))))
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
        },
        Commands::Status => {
            println!("[stub] status store={:?}", cli.store);
        }
        Commands::Card(ref cmd) => match cmd {
            CardCmd::Show => println!("[stub] card show"),
            CardCmd::Update {
                label,
                also_known_as,
                services_file,
            } => {
                println!(
                    "[stub] card update label={label:?} aka={also_known_as:?} services={services_file:?}"
                );
            }
            CardCmd::Jwk => println!("[stub] card jwk"),
        },
        Commands::Did(cmd) => match cmd {
            DidCmd::Resolve { did_buf, index } => {
                let index = index.unwrap_or(0);
                let pass = cli
                    .password
                    .as_deref()
                    .ok_or_else(|| "password is required".to_string())?;

                let mut wallet = cl.unlock().await.map_err(|e| e.to_string())?;

                // let opt = match did_buf.as_deref() {
                //     Some(d) if d.starts_with("did:web:") => DIDOptions::Web(Some(d.to_string())),
                //     _ => DIDOptions::Key,
                // };

                wallet
                    .unlock(pass, index)
                    .await
                    .map_err(|e| e.to_string())?;

                let request = DidRequest::ResolveDid {
                    didbuff: Some(did_buf.clone().unwrap()),
                };
                let response: DidResponse =
                    wallet.handle(request).await.map_err(|e| e.to_string())?;

                println!(
                    "[stub] did resolve did={did_buf:?} index={index:?} response={response:?}",
                );
            }
            DidCmd::Authenticate { challenge, domain } => {
                let pass = cli
                    .password
                    .as_deref()
                    .ok_or_else(|| "password is required".to_string())?;

                let mut wallet = cl.unlock().await.map_err(|e| e.to_string())?;

                //let opt = DIDOptions::Key;
                wallet
                    .unlock(pass, cl.index.unwrap_or(0))
                    .await
                    .map_err(|e| e.to_string())?;

                let request = Authenticate { challenge, domain };
                let signed_claims = wallet.handle(request).await.map_err(|e| e.to_string())?;
                println!("[stub] did authenticate signed={signed_claims:?}");
            }
        },
        Commands::Sign(cmd) => match cmd {
            SignCmd::Claims { json, file } => {
                if let Some(json_str) = json {
                    let request = DidRequest::SignClaims {
                        claims: serde_json::json!(json_str),
                    };
                    let pass = cli
                        .password
                        .as_deref()
                        .ok_or_else(|| "password is required".to_string())?;
                    let mut wallet = cl.unlock().await.map_err(|e| e.to_string())?;
                    //let opt = DIDOptions::Key;
                    wallet
                        .unlock(pass, cl.index.unwrap_or(0))
                        .await
                        .map_err(|e| e.to_string())?;
                    let signed_claims = wallet.handle(request).await.map_err(|e| e.to_string())?;
                    println!(
                        "[stub] sign claims json={json_str:?} file={file:?} signed={signed_claims:?}"
                    );
                }

                if let Some(file_path) = file {
                    let json_str =
                        std::fs::read_to_string(&file_path).map_err(|e| e.to_string())?;
                    let request = DidRequest::SignClaims {
                        claims: serde_json::json!(json_str),
                    };
                    let pass = cli
                        .password
                        .as_deref()
                        .ok_or_else(|| "password is required".to_string())?;
                    let mut wallet = cl.unlock().await.map_err(|e| e.to_string())?;
                    //let opt = DIDOptions::Key;
                    wallet
                        .unlock(pass, cl.index.unwrap_or(0))
                        .await
                        .map_err(|e| e.to_string())?;
                    let signed_claims = wallet.handle(request).await.map_err(|e| e.to_string())?;
                    println!(
                        "[stub] sign claims json={json_str:?} file={file_path:?} signed={signed_claims:?}"
                    );
                }
            }
        },
        Commands::Verify(cmd) => match cmd {
            VerifyCmd::Jws { jws, file, jwk } => {
                println!("[stub] verify jws jws={jws:?} file={file:?} jwk={jwk:?}");
            }
        },
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::DIDOptions;
    use std::path::PathBuf;

    // ========================================================================
    // CLI Argument Parsing Tests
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

    // ========================================================================
    // `export` Subcommand Parsing Tests
    // ========================================================================

    #[test]
    fn test_cli_parse_export_mnemonic() {
        let cli = Cli::try_parse_from(["test", "export", "mnemonic"]).unwrap();
        assert!(matches!(cli.command, Commands::Export(ExportCmd::Mnemonic)));
    }

    #[test]
    fn test_cli_parse_export_jwk() {
        let cli = Cli::try_parse_from(["test", "export", "jwk"]).unwrap();
        assert!(matches!(cli.command, Commands::Export(ExportCmd::Jwk)));
    }

    #[test]
    fn test_cli_parse_export_did_with_index_and_out() {
        let cli = Cli::try_parse_from([
            "test",
            "export",
            "did",
            "--did-buf",
            "did:web:example.com:user:alice",
            "--index",
            "5",
            "--out",
            "/tmp/did.json",
        ])
        .unwrap();

        match cli.command {
            Commands::Export(ExportCmd::Did {
                did_buf,
                index,
                out,
            }) => {
                assert_eq!(did_buf, "did:web:example.com:user:alice");
                assert_eq!(index, Some(5));
                assert_eq!(out, Some(PathBuf::from("/tmp/did.json")));
            }
            _ => panic!("expected Export::Did command"),
        }
    }

    #[test]
    fn test_cli_parse_export_did_requires_did_buf() {
        let result = Cli::try_parse_from(["test", "export", "did"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_cli_parse_bare_export_is_err() {
        let result = Cli::try_parse_from(["test", "export"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_cli_parse_did_resolve_with_did_buf() {
        let cli = Cli::try_parse_from([
            "test",
            "did",
            "resolve",
            "--did-buf",
            "did:web:example.com:user:alice",
            "--index",
            "5",
        ])
        .unwrap();

        match cli.command {
            Commands::Did(DidCmd::Resolve { did_buf, index }) => {
                assert_eq!(did_buf, Some("did:web:example.com:user:alice".to_string()));
                assert_eq!(index, Some(5));
            }
            _ => panic!("expected Did::Resolve command"),
        }
    }

    #[test]
    fn test_cli_parse_did_resolve_without_did_buf() {
        let cli = Cli::try_parse_from(["test", "did", "resolve"]).unwrap();

        match cli.command {
            Commands::Did(DidCmd::Resolve { did_buf, index }) => {
                assert_eq!(did_buf, None);
                assert_eq!(index, None);
            }
            _ => panic!("expected Did::Resolve command"),
        }
    }

    #[test]
    fn test_cli_parse_did_authenticate() {
        let cli = Cli::try_parse_from([
            "test",
            "did",
            "authenticate",
            "--challenge",
            "random-challenge-123",
            "--domain",
            "example.com",
        ])
        .unwrap();

        match cli.command {
            Commands::Did(DidCmd::Authenticate { challenge, domain }) => {
                assert_eq!(challenge, "random-challenge-123");
                assert_eq!(domain, Some("example.com".to_string()));
            }
            _ => panic!("expected Did::Authenticate command"),
        }
    }

    #[test]
    fn test_cli_parse_did_authenticate_without_domain() {
        let cli = Cli::try_parse_from(["test", "did", "authenticate", "--challenge", "challenge"])
            .unwrap();

        match cli.command {
            Commands::Did(DidCmd::Authenticate { challenge, domain }) => {
                assert_eq!(challenge, "challenge");
                assert_eq!(domain, None);
            }
            _ => panic!("expected Did::Authenticate command"),
        }
    }

    #[test]
    fn test_cli_parse_card_update() {
        let cli = Cli::try_parse_from([
            "test",
            "card",
            "update",
            "--label",
            "Alice Wallet",
            "--also-known-as",
            "https://example.com/alice",
            "--also-known-as",
            "did:key:z6MkfR",
            "--services-file",
            "/tmp/services.json",
        ])
        .unwrap();

        match cli.command {
            Commands::Card(CardCmd::Update {
                label,
                also_known_as,
                services_file,
            }) => {
                assert_eq!(label, Some("Alice Wallet".to_string()));
                assert_eq!(
                    also_known_as,
                    vec![
                        "https://example.com/alice".to_string(),
                        "did:key:z6MkfR".to_string(),
                    ]
                );
                assert_eq!(services_file, Some(PathBuf::from("/tmp/services.json")));
            }
            _ => panic!("expected Card::Update command"),
        }
    }

    #[test]
    fn test_cli_parse_card_show() {
        let cli = Cli::try_parse_from(["test", "card", "show"]).unwrap();
        match cli.command {
            Commands::Card(CardCmd::Show) => {}
            _ => panic!("expected Card::Show command"),
        }
    }

    #[test]
    fn test_cli_parse_card_jwk() {
        let cli = Cli::try_parse_from(["test", "card", "jwk"]).unwrap();
        match cli.command {
            Commands::Card(CardCmd::Jwk) => {}
            _ => panic!("expected Card::Jwk command"),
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
        assert!(matches!(cli.command, Commands::Status));

        match cli.format {
            OutputFormat::Json => println!("json format"),
            _ => {}
        }
    }

    #[test]
    fn test_cli_invalid_subcommand() {
        let result = Cli::try_parse_from(["test", "invalid-command"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_cli_missing_required_arg() {
        let result = Cli::try_parse_from(["test", "import"]);
        assert!(result.is_err());
    }

    // ========================================================================
    // DidMethodArg::to_wallet_options Tests
    // ========================================================================

    #[test]
    fn test_did_method_arg_key() {
        let opt = DidMethodArg::Key.to_wallet_options(None).unwrap();
        assert!(matches!(opt, DIDOptions::Key));
    }

    #[test]
    fn test_did_method_arg_jwk() {
        let opt = DidMethodArg::Jwk.to_wallet_options(None).unwrap();
        assert!(matches!(opt, DIDOptions::Jwk));
    }

    #[test]
    fn test_did_method_arg_web_with_valid_did() {
        let opt = DidMethodArg::Web
            .to_wallet_options(Some("did:web:example.com".to_string()))
            .unwrap();
        assert!(matches!(
            opt,
            DIDOptions::Web(Some(d)) if d == "did:web:example.com"
        ));
    }

    #[test]
    fn test_did_method_arg_web_without_did_fails() {
        let result = DidMethodArg::Web.to_wallet_options(None);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err(),
            "--did is required when --method web (e.g. --did did:web:example.com)"
        );
    }

    #[test]
    fn test_did_method_arg_eth() {
        let opt = DidMethodArg::Eth
            .to_wallet_options(Some("0x1234567890".to_string()))
            .unwrap();
        assert!(matches!(
            opt,
            DIDOptions::Eth(Some(d)) if d == "0x1234567890"
        ));
    }

    #[test]
    fn test_did_method_arg_eth_without_did() {
        let opt = DidMethodArg::Eth.to_wallet_options(None).unwrap();
        assert!(matches!(opt, DIDOptions::Eth(None)));
    }

    // ========================================================================
    // Clap Command Factory
    // ========================================================================

    #[test]
    fn test_cli_debug_derive() {
        let cli = Cli::try_parse_from(["test", "status"]).unwrap();
        let _debug = format!("{:?}", cli);
        assert!(!_debug.is_empty());
    }

    #[test]
    fn test_cli_clone_derive() {
        let cli = Cli::try_parse_from(["test", "status"]).unwrap();
        let _cloned = cli.clone();
        assert!(matches!(_cloned.command, Commands::Status));
    }
}
