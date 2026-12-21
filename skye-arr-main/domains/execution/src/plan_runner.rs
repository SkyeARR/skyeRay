//! Plan and runner. A plan is not a transaction.
//!
//! [`run_plan_limited`] is the only dispatcher. A ticket arms only when
//! [`operator_seal_verifies`] accepts a hybrid Ed25519 + ML-DSA-65 seal over
//! the ticket preimage. Insight cannot arm. There is no uncapped production path.

use std::fmt;

use adapter_integrity::crypto::{self, PublicBundle};
use sha2::{Digest, Sha256};

/// Canonical plan encoding version. Bumped only when the byte layout changes.
pub const PLAN_HASH_VERSION: u32 = 1;
/// ML-DSA-65 signature length (FIPS 204).
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// First eight characters of the Solana mainnet-beta genesis hash.
pub const SOLANA_MAINNET_GENESIS_PREFIX: [u8; 8] = *b"5eykt4Us";
/// First eight characters of the Solana devnet genesis hash.
pub const SOLANA_DEVNET_GENESIS_PREFIX: [u8; 8] = *b"EtWTRABZ";

/// Buy or sell.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Side {
    /// Acquire the base asset.
    Buy,
    /// Dispose of the base asset.
    Sell,
}

/// Bitcoin network that may be named. Mainnet is the default pathway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BitcoinNet {
    /// Mainnet. The vault default.
    Mainnet,
    /// Signet. The recorded testnet cycle.
    Signet,
    /// Testnet4.
    Testnet4,
}

/// Aptos network named by the USDC rail. Not a spend chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AptosNet {
    /// Aptos mainnet.
    Mainnet,
    /// Aptos testnet.
    Testnet,
    /// Aptos devnet.
    Devnet,
}

/// One plug for USDC. Base is an EVM chain id. Aptos is a named network.
/// Neither arm is a broadcast path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsdcRail {
    /// Base mainnet is 8453. Base Sepolia is 84532.
    Base {
        /// EIP-155 id.
        chain_id: u64,
    },
    /// Aptos. The contract address lives in the SDK crate, not here.
    Aptos {
        /// Which Aptos network.
        network: AptosNet,
    },
}

/// Chain identity. Mainnet and the recorded test networks are both known.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChainRef {
    /// Dry-run lane. Not a network.
    Mock,
    /// Ethereum. Chain id 1 is mainnet. Sepolia is 11155111.
    Evm {
        /// EIP-155 id.
        chain_id: u64,
        /// Account nonce. The runner does not bump it.
        nonce: u64,
    },
    /// Solana mainnet-beta or devnet, by genesis prefix.
    Solana {
        /// Eight-byte ASCII prefix of the genesis hash.
        genesis_hash_prefix: [u8; 8],
        /// Recent blockhash supplied by the caller. Not fetched here.
        recent_blockhash: String,
    },
    /// Bitcoin mainnet, signet, or testnet4.
    Bitcoin {
        /// Which network.
        network: BitcoinNet,
    },
    /// USDC on Base or Aptos. One variant. Quote only.
    UsdcBaseAptos {
        /// Which rail inside the one plug.
        rail: UsdcRail,
    },
}

impl ChainRef {
    /// Adapter lane name.
    pub fn lane(&self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Evm { .. } => "ethereum",
            Self::Solana { .. } => "solana",
            Self::Bitcoin { .. } => "bitcoin",
            Self::UsdcBaseAptos { .. } => "usdc",
        }
    }

    /// Parse a chain name. Mainnet is the open default. An unknown id fails.
    pub fn parse(chain: &str, detail: &str) -> Result<Self, RunError> {
        match chain {
            "mock" => Ok(Self::Mock),
            "ethereum" => {
                let chain_id: u64 = detail.parse().map_err(|_| RunError::Invalid("ethereum chain id"))?;
                if chain_id != 1 && chain_id != 11_155_111 {
                    return Err(RunError::Invalid("ethereum chain id is not a known network"));
                }
                Ok(Self::Evm { chain_id, nonce: 0 })
            }
            "solana" => {
                let prefix = match detail {
                    "mainnet" | "mainnet-beta" => SOLANA_MAINNET_GENESIS_PREFIX,
                    "devnet" => SOLANA_DEVNET_GENESIS_PREFIX,
                    _ => return Err(RunError::Invalid("solana cluster is not a known network")),
                };
                Ok(Self::Solana {
                    genesis_hash_prefix: prefix,
                    recent_blockhash: "not-a-fetched-blockhash!!!!!!!!!".into(),
                })
            }
            "bitcoin" => Ok(Self::Bitcoin {
                network: match detail {
                    "mainnet" => BitcoinNet::Mainnet,
                    "signet" => BitcoinNet::Signet,
                    "testnet4" => BitcoinNet::Testnet4,
                    _ => return Err(RunError::Invalid("bitcoin network")),
                },
            }),
            // CLSAG is linked in the adapter. Spend stays refused.
            "monero" => Err(RunError::Invalid(
                "monero spend is refused; the adapter is view-only",
            )),
            "base" | "aptos" | "usdc" => parse_usdc_rail(chain, detail),
            _ => Err(RunError::Invalid("chain is not in the plan set")),
        }
    }
}

fn parse_usdc_rail(chain: &str, detail: &str) -> Result<ChainRef, RunError> {
    let rail = match chain {
        "base" => {
            let chain_id: u64 = detail
                .parse()
                .map_err(|_| RunError::Invalid("base chain id"))?;
            if chain_id != 8453 && chain_id != 84532 {
                return Err(RunError::Invalid("base chain id is not a known network"));
            }
            UsdcRail::Base { chain_id }
        }
        "aptos" => UsdcRail::Aptos {
            network: match detail {
                "mainnet" => AptosNet::Mainnet,
                "testnet" => AptosNet::Testnet,
                "devnet" => AptosNet::Devnet,
                _ => return Err(RunError::Invalid("aptos network")),
            },
        },
        "usdc" => match detail {
            "base" => UsdcRail::Base { chain_id: 8453 },
            "base-sepolia" => UsdcRail::Base { chain_id: 84532 },
            "aptos" => UsdcRail::Aptos {
                network: AptosNet::Mainnet,
            },
            "aptos-testnet" => UsdcRail::Aptos {
                network: AptosNet::Testnet,
            },
            "aptos-devnet" => UsdcRail::Aptos {
                network: AptosNet::Devnet,
            },
            _ => return Err(RunError::Invalid("usdc rail is base or aptos")),
        },
        _ => return Err(RunError::Invalid("usdc rail is base or aptos")),
    };
    Ok(ChainRef::UsdcBaseAptos { rail })
}

/// Intent. Not bytes a venue will accept.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    /// Venue name.
    pub venue: String,
    /// Chain identity.
    pub chain: ChainRef,
    /// Pair label.
    pub asset_pair: String,
    /// Buy or sell.
    pub side: Side,
    /// Size in atomic units.
    pub size: u64,
    /// Limit price in atomic quote units.
    pub limit_price: u64,
    /// Unix seconds.
    pub expiry_unix: u64,
    /// Idempotency key. Retries must reuse it and the same bytes.
    pub idempotency_key: String,
    /// Layout version of [`Plan::canonical_bytes`].
    pub plan_hash_version: u32,
}

impl Plan {
    /// Reject incomplete plans and expiry. Mainnet identities are valid.
    pub fn validate(&self, now: u64) -> Result<(), RunError> {
        if self.idempotency_key.is_empty() || self.venue.is_empty() || self.size == 0 || self.plan_hash_version != PLAN_HASH_VERSION {
            return Err(RunError::Invalid("plan fields are incomplete"));
        }
        if self.expiry_unix <= now {
            return Err(RunError::Expired);
        }
        match &self.chain {
            ChainRef::Mock => {
                if self.venue != "mock" {
                    return Err(RunError::Invalid("mock chain requires the mock venue"));
                }
            }
            ChainRef::Evm { chain_id, .. } => {
                if *chain_id != 1 && *chain_id != 11_155_111 {
                    return Err(RunError::Invalid("ethereum chain id is not a known network"));
                }
            }
            ChainRef::Solana { genesis_hash_prefix, recent_blockhash } => {
                if genesis_hash_prefix != &SOLANA_MAINNET_GENESIS_PREFIX
                    && genesis_hash_prefix != &SOLANA_DEVNET_GENESIS_PREFIX
                {
                    return Err(RunError::Invalid("solana genesis prefix is not a known cluster"));
                }
                if recent_blockhash.len() < 32 || recent_blockhash.len() > 44 {
                    return Err(RunError::Invalid("solana blockhash length"));
                }
            }
            ChainRef::Bitcoin { .. } => {}
            ChainRef::UsdcBaseAptos { rail } => match rail {
                UsdcRail::Base { chain_id } if *chain_id == 8453 || *chain_id == 84532 => {}
                UsdcRail::Aptos { .. } => {}
                UsdcRail::Base { .. } => {
                    return Err(RunError::Invalid("base chain id is not a known network"));
                }
            },
        }
        Ok(())
    }

    /// One byte layout. [`crate::lifecycle::build_unsigned`] uses this and no other encoder.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        push_u32(&mut out, self.plan_hash_version);
        push_lp(&mut out, self.venue.as_bytes());
        push_lp(&mut out, self.chain_tag().as_bytes());
        push_lp(&mut out, self.asset_pair.as_bytes());
        push_lp(&mut out, match self.side {
            Side::Buy => b"buy".as_slice(),
            Side::Sell => b"sell".as_slice(),
        });
        push_u64(&mut out, self.size);
        push_u64(&mut out, self.limit_price);
        push_u64(&mut out, self.expiry_unix);
        push_lp(&mut out, self.idempotency_key.as_bytes());
        out
    }

    /// SHA-256 hex of [`Plan::canonical_bytes`].
    pub fn plan_hash(&self) -> String {
        hex_sha256(&self.canonical_bytes())
    }

    fn chain_tag(&self) -> String {
        match &self.chain {
            ChainRef::Mock => "mock".into(),
            ChainRef::Evm { chain_id, nonce } => format!("evm|{chain_id}|{nonce}"),
            ChainRef::Solana { genesis_hash_prefix, recent_blockhash } => {
                let cluster = if genesis_hash_prefix == &SOLANA_MAINNET_GENESIS_PREFIX {
                    "mainnet-beta"
                } else {
                    "devnet"
                };
                let prefix = std::str::from_utf8(genesis_hash_prefix).unwrap_or("????????");
                format!("solana|{cluster}|{prefix}|{recent_blockhash}")
            }
            ChainRef::Bitcoin { network } => match network {
                BitcoinNet::Mainnet => "bitcoin|mainnet".into(),
                BitcoinNet::Signet => "bitcoin|signet".into(),
                BitcoinNet::Testnet4 => "bitcoin|testnet4".into(),
            },
            ChainRef::UsdcBaseAptos { rail } => match rail {
                UsdcRail::Base { chain_id } => format!("usdc|base|{chain_id}"),
                UsdcRail::Aptos { network } => {
                    let name = match network {
                        AptosNet::Mainnet => "mainnet",
                        AptosNet::Testnet => "testnet",
                        AptosNet::Devnet => "devnet",
                    };
                    format!("usdc|aptos|{name}")
                }
            },
        }
    }
}

/// Hybrid operator seal. Format is not enough. [`operator_seal_verifies`] checks it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorSeal {
    /// Must be `owner`.
    pub operator_id: String,
    /// Key id from the public bundle. A model id is not a key id.
    pub key_id: String,
    /// Ed25519 signature over the hybrid SHA-256 message.
    pub ed25519_sig: [u8; 64],
    /// ML-DSA-65 signature. 3,309 bytes.
    pub ml_dsa_65_sig: [u8; ML_DSA_65_SIG_LEN],
}

/// Model attachment. It cannot arm a ticket.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentInsight {
    /// Model id from configuration.
    pub model: String,
    /// SHA-256 hex of the prompt. The definition is [`crate::model_path::prompt_hash`].
    pub prompt_hash: String,
    /// SHA-256 hex of the input.
    pub input_hash: String,
    /// Model text. Untrusted.
    pub output: String,
    /// Unix seconds.
    pub ts: u64,
}

/// Authorization bound to one plan hash.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapitalTicket {
    /// Ticket id.
    pub id: String,
    /// [`Plan::plan_hash`] this seal covers.
    pub plan_hash: String,
    /// Unix seconds after which the seal is not considered.
    pub expires_at: u64,
    /// The one operator seal.
    pub operator: Option<OperatorSeal>,
    /// Advisory attachment.
    pub insight: Option<AgentInsight>,
}

impl CapitalTicket {
    /// True only when the hybrid seal verifies over the JCS ticket preimage.
    pub fn armed(&self, public_key: &PublicBundle) -> bool {
        let Some(seal) = &self.operator else {
            return false;
        };
        if seal.operator_id != "owner" || seal.key_id != public_key.key_id {
            return false;
        }
        let Ok(preimage) = ticket_jcs(&self.id, &self.plan_hash, &seal.operator_id, self.expires_at) else {
            return false;
        };
        let digest = hex_sha256(&preimage);
        let signature = crypto::HybridSignature {
            ed25519: hex_encode(&seal.ed25519_sig),
            ml_dsa_65: hex_encode(&seal.ml_dsa_65_sig),
        };
        crypto::verify_sha256_hybrid(public_key, &digest, &signature).is_ok()
    }
}

/// JCS object with sorted keys. This is the ticket preimage, not the plan encoding.
pub fn ticket_jcs(ticket_id: &str, plan_hash: &str, operator_id: &str, expires_at: u64) -> Result<Vec<u8>, RunError> {
    let ticket_id = json_string(ticket_id)?;
    let plan_hash = json_string(plan_hash)?;
    let operator_id = json_string(operator_id)?;
    Ok(format!("{{\"expires_at\":{expires_at},\"operator_id\":{operator_id},\"plan_hash\":{plan_hash},\"ticket_id\":{ticket_id}}}").into_bytes())
}

/// Verify a seal from raw key and signature bytes. Wrong lengths are false.
#[allow(clippy::too_many_arguments)]
pub fn operator_seal_verifies(
    ticket_id: &str,
    plan_hash: &str,
    expires_at: u64,
    operator_id: &str,
    key_id: &str,
    ed_pub: &[u8],
    ml_pub: &[u8],
    ed_sig: &[u8],
    ml_sig: &[u8],
) -> bool {
    if ed_pub.len() != 32 || ed_sig.len() != 64 || ml_sig.len() != ML_DSA_65_SIG_LEN {
        return false;
    }
    let ed_hex = hex_encode(ed_pub);
    let ml_hex = hex_encode(ml_pub);
    let Ok(expect_id) = crypto::compute_key_id(&ed_hex, &ml_hex) else {
        return false;
    };
    if expect_id != key_id || operator_id != "owner" {
        return false;
    }
    let public_key = PublicBundle {
        version: crypto::BASELINE_VERSION,
        algo: crypto::ALGO_ID.into(),
        key_id: expect_id,
        ed25519: ed_hex,
        ml_dsa_65: ml_hex,
    };
    let mut ed25519_sig = [0u8; 64];
    let mut ml_dsa_65_sig = [0u8; ML_DSA_65_SIG_LEN];
    ed25519_sig.copy_from_slice(ed_sig);
    ml_dsa_65_sig.copy_from_slice(ml_sig);
    let ticket = CapitalTicket {
        id: ticket_id.to_owned(),
        plan_hash: plan_hash.to_owned(),
        expires_at,
        operator: Some(OperatorSeal {
            operator_id: operator_id.to_owned(),
            key_id: key_id.to_owned(),
            ed25519_sig,
            ml_dsa_65_sig,
        }),
        insight: None,
    };
    ticket.armed(&public_key)
}

/// What a submitter returns. The mock receipt is canned.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Submission {
    /// Adapter name.
    pub adapter: String,
    /// Canned receipt. Not a live txid.
    pub receipt: String,
}

/// Audit artifact. Confirmation fields are dry-run until a signed ADR opens a chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunAudit {
    /// Plan idempotency key.
    pub plan_key: String,
    /// SHA-256 of the canonical plan.
    pub plan_hash: String,
    /// SHA-256 of the receipt. Not a chain txid.
    pub tx_hash: String,
    /// Hex signing digest. Empty when the adapter did not sign.
    pub signing_digest: String,
    /// Hex hash of signed bytes. Empty in the dry-run mock.
    pub signed_tx_hash: String,
    /// Chain txid. Empty until a chain signer exists.
    pub txid: String,
    /// `dry-run` for the mock.
    pub confirmation_status: String,
    /// Confirmations observed. Zero in the dry-run mock.
    pub confirmations: u64,
    /// Finality label. `none` in the dry-run mock.
    pub finality_commitment: String,
    /// Ticket id.
    pub ticket_id: String,
    /// Adapter path.
    pub adapter: String,
    /// Receipt text.
    pub result: String,
}

/// Epoch spend limits. There is no production constructor for an infinite cap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunLimits {
    /// Already spent this epoch.
    pub epoch_spent: u64,
    /// Per-epoch cap.
    pub epoch_cap: u64,
    /// True when reconciliation's unexplained delta was not zero.
    pub treasury_frozen: bool,
}

impl RunLimits {
    /// Finite cap for tests. Not an infinite ceiling.
    #[cfg(test)]
    pub fn test_cap(cap: u64) -> Self {
        Self { epoch_spent: 0, epoch_cap: cap, treasury_frozen: false }
    }
}

/// Why a plan did not submit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RunError {
    /// No adapter for this venue and chain lane.
    UnknownVenue,
    /// Seal missing or [`operator_seal_verifies`] failed.
    TicketDisarmed,
    /// Expired.
    Expired,
    /// A field failed validation.
    Invalid(&'static str),
    /// Treasury reconciliation is frozen.
    TreasuryFrozen,
    /// The spend would pass the epoch cap.
    EpochCap,
    /// The adapter refused.
    Refused(&'static str),
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVenue => f.write_str("venue is not registered"),
            Self::TicketDisarmed => f.write_str("capital ticket is not armed"),
            Self::Expired => f.write_str("plan is expired"),
            Self::Invalid(reason) => write!(f, "invalid: {reason}"),
            Self::TreasuryFrozen => f.write_str("treasury is frozen"),
            Self::EpochCap => f.write_str("epoch cap exceeded"),
            Self::Refused(reason) => write!(f, "refused: {reason}"),
        }
    }
}

/// Per-chain submission.
pub trait ChainAdapter {
    /// `(venue, lane)`.
    fn key(&self) -> (&str, &str);
    /// Submit. The default posture is refusal.
    fn submit(&self, plan: &Plan) -> Result<Submission, RunError>;
}

/// Write path that always refuses.
pub struct RefusingAdapter {
    /// Venue name.
    pub venue: &'static str,
    /// Chain lane.
    pub chain: &'static str,
}

impl ChainAdapter for RefusingAdapter {
    fn key(&self) -> (&str, &str) { (self.venue, self.chain) }
    fn submit(&self, _plan: &Plan) -> Result<Submission, RunError> {
        Err(RunError::Refused("write path refuses until the owner accepts the venue ADR"))
    }
}

/// Test double. Does not open a socket.
pub struct MockTransport {
    /// Canned receipt.
    pub receipt: String,
}

impl ChainAdapter for MockTransport {
    fn key(&self) -> (&str, &str) { ("mock", "mock") }
    fn submit(&self, plan: &Plan) -> Result<Submission, RunError> {
        if plan.idempotency_key.is_empty() {
            return Err(RunError::Refused("idempotency key required"));
        }
        Ok(Submission { adapter: "mock".into(), receipt: self.receipt.clone() })
    }
}

/// Adapters the runner may delegate to.
pub struct Registry<'a> {
    /// First matching `(venue, lane)` wins.
    pub adapters: Vec<&'a dyn ChainAdapter>,
}

/// Refuse a bad plan, a disarmed ticket, a freeze, or a cap breach, then delegate.
pub fn run_plan_limited(
    plan: &Plan,
    ticket: &CapitalTicket,
    public_key: &PublicBundle,
    registry: &Registry<'_>,
    now: u64,
    limits: &RunLimits,
) -> Result<RunAudit, RunError> {
    plan.validate(now)?;
    if ticket.plan_hash != plan.plan_hash() || !ticket.armed(public_key) {
        return Err(RunError::TicketDisarmed);
    }
    if limits.treasury_frozen {
        return Err(RunError::TreasuryFrozen);
    }
    if limits.epoch_spent.saturating_add(plan.size) > limits.epoch_cap {
        return Err(RunError::EpochCap);
    }
    let mut chosen: Option<&dyn ChainAdapter> = None;
    for adapter in &registry.adapters {
        let (venue, chain) = adapter.key();
        if venue == plan.venue && chain == plan.chain.lane() {
            chosen = Some(*adapter);
            break;
        }
    }
    let Some(adapter) = chosen else {
        return Err(RunError::UnknownVenue);
    };
    let (venue, chain) = adapter.key();
    let submission = adapter.submit(plan)?;
    Ok(RunAudit {
        plan_key: plan.idempotency_key.clone(),
        plan_hash: plan.plan_hash(),
        tx_hash: hex_sha256(submission.receipt.as_bytes()),
        signing_digest: String::new(),
        signed_tx_hash: String::new(),
        txid: String::new(),
        confirmation_status: "dry-run".into(),
        confirmations: 0,
        finality_commitment: "none".into(),
        ticket_id: ticket.id.clone(),
        adapter: format!("{venue}/{chain}/{}", submission.adapter),
        result: submission.receipt,
    })
}

/// Bottom e2e tier. Uses a finite cap, not an open limit.
pub fn e2e_dry_run() -> Result<Vec<String>, String> {
    let mut steps = Vec::new();
    steps.push("mock-read".to_owned());
    steps.push("mock-ticket".to_owned());
    let plan = mock_plan(1_900_000_000);
    let (public_key, ticket) = arm(&plan, 1_900_000_100).map_err(|err| err.to_string())?;
    let transport = MockTransport { receipt: "canned-receipt".into() };
    let registry = Registry { adapters: vec![&transport] };
    let limits = RunLimits { epoch_spent: 0, epoch_cap: 1, treasury_frozen: false };
    let audit = run_plan_limited(&plan, &ticket, &public_key, &registry, 1_700_000_000, &limits).map_err(|err| err.to_string())?;
    steps.push("mock-receipt".to_owned());
    for required in ["mock-read", "mock-ticket", "mock-receipt"] {
        if !steps.iter().any(|step| step == required) {
            return Err(format!("missing artifact {required}"));
        }
    }
    if audit.result != "canned-receipt" || audit.confirmation_status != "dry-run" {
        return Err("receipt artifact was not recorded".into());
    }
    Ok(steps)
}

fn arm(plan: &Plan, expires_at: u64) -> Result<(PublicBundle, CapitalTicket), RunError> {
    let (public_key, private_key) = crypto::gen_keypair().map_err(|_| RunError::Invalid("operator keygen failed"))?;
    let ticket_id = "e2e-ticket";
    let plan_hash = plan.plan_hash();
    let preimage = ticket_jcs(ticket_id, &plan_hash, "owner", expires_at)?;
    let digest = hex_sha256(&preimage);
    let signature = crypto::sign_sha256_hybrid(&private_key, &digest).map_err(|_| RunError::Invalid("operator seal failed"))?;
    let seal = seal_from_hex(&signature.ed25519, &signature.ml_dsa_65, &public_key.key_id)?;
    Ok((public_key, CapitalTicket {
        id: ticket_id.into(),
        plan_hash,
        expires_at,
        operator: Some(seal),
        insight: None,
    }))
}

fn seal_from_hex(ed_hex: &str, ml_hex: &str, key_id: &str) -> Result<OperatorSeal, RunError> {
    let ed = decode_exact::<64>(ed_hex).map_err(|_| RunError::Invalid("ed25519 seal length"))?;
    let ml_vec = decode_vec(ml_hex).map_err(|_| RunError::Invalid("ml-dsa seal length"))?;
    if ml_vec.len() != ML_DSA_65_SIG_LEN {
        return Err(RunError::Invalid("ml-dsa seal length"));
    }
    let mut ml_dsa_65_sig = [0u8; ML_DSA_65_SIG_LEN];
    ml_dsa_65_sig.copy_from_slice(&ml_vec);
    Ok(OperatorSeal { operator_id: "owner".into(), key_id: key_id.to_owned(), ed25519_sig: ed, ml_dsa_65_sig })
}

fn mock_plan(expiry: u64) -> Plan {
    Plan {
        venue: "mock".into(),
        chain: ChainRef::Mock,
        asset_pair: "BTC-USD".into(),
        side: Side::Buy,
        size: 1,
        limit_price: 1,
        expiry_unix: expiry,
        idempotency_key: "key-1".into(),
        plan_hash_version: PLAN_HASH_VERSION,
    }
}

fn json_string(value: &str) -> Result<String, RunError> {
    let mut out = String::from("\"");
    for byte in value.bytes() {
        match byte {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' | b'\r' | 0 => return Err(RunError::Invalid("ticket field is not jcs-safe")),
            b if b < 0x20 => return Err(RunError::Invalid("ticket field is not jcs-safe")),
            b => out.push(b as char),
        }
    }
    out.push('"');
    Ok(out)
}

fn push_u32(out: &mut Vec<u8>, value: u32) { out.extend_from_slice(&value.to_le_bytes()); }
fn push_u64(out: &mut Vec<u8>, value: u64) { out.extend_from_slice(&value.to_le_bytes()); }
fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u32(out, u32::try_from(bytes.len()).unwrap_or(u32::MAX));
    out.extend_from_slice(bytes);
}

fn hex_sha256(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn decode_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_vec(hex: &str) -> Result<Vec<u8>, ()> {
    if !hex.len().is_multiple_of(2) { return Err(()); }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(hex.len() / 2);
    let mut index = 0;
    while index < bytes.len() {
        let hi = decode_nibble(bytes[index]).ok_or(())?;
        let lo = decode_nibble(bytes[index + 1]).ok_or(())?;
        out.push((hi << 4) | lo);
        index += 2;
    }
    Ok(out)
}

fn decode_exact<const N: usize>(hex: &str) -> Result<[u8; N], ()> {
    let vec = decode_vec(hex)?;
    vec.try_into().map_err(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn armed_pair(plan: &Plan) -> (PublicBundle, CapitalTicket) {
        match arm(plan, 1_900_000_100) {
            Ok(pair) => pair,
            Err(err) => panic!("{err}"),
        }
    }

    #[test]
    fn format_only_bytes_do_not_arm_and_a_real_seal_does() {
        let plan = mock_plan(1_900_000_000);
        let (public_key, ticket) = armed_pair(&plan);
        assert!(ticket.armed(&public_key));
        let mut forged = ticket.clone();
        if let Some(seal) = forged.operator.as_mut() {
            seal.ed25519_sig[0] ^= 0x01;
        }
        assert!(!forged.armed(&public_key), "a flipped byte must not arm");
        let mut wrong_plan = ticket.clone();
        wrong_plan.plan_hash.push('a');
        assert!(!wrong_plan.armed(&public_key), "a seal over a different plan must not arm");
        let zeros = CapitalTicket {
            operator: Some(OperatorSeal {
                operator_id: "owner".into(),
                key_id: public_key.key_id.clone(),
                ed25519_sig: [0; 64],
                ml_dsa_65_sig: [0; ML_DSA_65_SIG_LEN],
            }),
            ..ticket.clone()
        };
        assert!(!zeros.armed(&public_key), "format-sized zeros must not arm");
    }

    #[test]
    fn insight_only_ticket_stays_disarmed() {
        let plan = mock_plan(1_900_000_000);
        let (public_key, mut ticket) = armed_pair(&plan);
        ticket.operator = None;
        ticket.insight = Some(AgentInsight {
            model: "configured-model".into(),
            prompt_hash: "ab".repeat(32),
            input_hash: "cd".repeat(32),
            output: "hold".into(),
            ts: 1,
        });
        let transport = MockTransport { receipt: "canned".into() };
        let registry = Registry { adapters: vec![&transport] };
        assert_eq!(
            run_plan_limited(&plan, &ticket, &public_key, &registry, 1_700_000_000, &RunLimits::test_cap(10)),
            Err(RunError::TicketDisarmed)
        );
    }

    #[test]
    fn epoch_cap_and_freeze_refuse_before_dispatch() {
        let plan = mock_plan(1_900_000_000);
        let mut sized = plan.clone();
        sized.size = 2;
        let (public_key, ticket) = armed_pair(&sized);
        let transport = MockTransport { receipt: "canned".into() };
        let registry = Registry { adapters: vec![&transport] };
        let limits = RunLimits { epoch_spent: 4, epoch_cap: 5, treasury_frozen: false };
        assert_eq!(
            run_plan_limited(&sized, &ticket, &public_key, &registry, 1_700_000_000, &limits),
            Err(RunError::EpochCap)
        );
        let (public_key, ticket) = armed_pair(&plan);
        let frozen = RunLimits { treasury_frozen: true, ..limits };
        assert_eq!(
            run_plan_limited(&plan, &ticket, &public_key, &registry, 1_700_000_000, &frozen),
            Err(RunError::TreasuryFrozen)
        );
    }

    #[test]
    fn mainnet_is_a_known_network_and_unknown_chains_fail() {
        assert!(ChainRef::parse("ethereum", "1").is_ok());
        assert!(ChainRef::parse("bitcoin", "mainnet").is_ok());
        assert!(ChainRef::parse("solana", "mainnet-beta").is_ok());
        assert!(ChainRef::parse("ethereum", "11155111").is_ok());
        assert!(ChainRef::parse("bitcoin", "signet").is_ok());
        assert!(ChainRef::parse("ethereum", "5").is_err());
        assert!(ChainRef::parse("solana", "0").is_err());
        assert!(ChainRef::parse("base", "8453").is_ok());
        assert!(ChainRef::parse("base", "84532").is_ok());
        assert!(ChainRef::parse("base", "1").is_err());
        assert!(matches!(
            ChainRef::parse("usdc", "aptos"),
            Ok(ChainRef::UsdcBaseAptos {
                rail: UsdcRail::Aptos { network: AptosNet::Mainnet }
            })
        ));
        assert!(ChainRef::parse("aptos", "devnet").is_ok());
        assert!(ChainRef::parse("usdc", "solana").is_err());
        assert_eq!(
            ChainRef::parse("monero", "mainnet"),
            Err(RunError::Invalid(
                "monero spend is refused; the adapter is view-only"
            ))
        );
        let mut plan = mock_plan(1_900_000_000);
        plan.chain = ChainRef::Solana {
            genesis_hash_prefix: SOLANA_MAINNET_GENESIS_PREFIX,
            recent_blockhash: "x".repeat(32),
        };
        plan.venue = "solana".into();
        assert!(plan.validate(1_700_000_000).is_ok());
    }

    #[test]
    fn e2e_dry_run_records_every_step() {
        let steps = match e2e_dry_run() {
            Ok(steps) => steps,
            Err(err) => panic!("{err}"),
        };
        assert!(steps.iter().any(|step| step == "mock-receipt"));
    }

    #[test]
    fn canonical_bytes_change_when_a_field_moves() {
        let left = mock_plan(1_900_000_000);
        let mut right = left.clone();
        right.idempotency_key = "key-2".into();
        assert_ne!(left.canonical_bytes(), right.canonical_bytes());
        assert_eq!(left.plan_hash().len(), 64);
    }
}
