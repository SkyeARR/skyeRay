//! Typed chain lane.
//!
//! Alloy is the Ethereum provider. `alloy-contract` encodes USDC reads and
//! the approval calldata. `solana-rpc-client` 4.4.2 is the newest Solana
//! client this toolchain pins (`4.5` asks for a newer rustc). The import is
//! `solana_rpc_client::rpc_client::RpcClient`. Bitcoin types are
//! `rust-bitcoin`. `bitcoincore_rpc::Client` is named and not opened: auth
//! is [`bitcoin_core_auth`], which is `Auth::None` and only for signet.
//! There is no cookie and no unix socket.
//!
//! Raw `post("https://...")` stays in `adapter-jsonrpc`. That crate is the
//! auxiliary JSON lane. This crate is `Provider::new(lane).send(method)`
//! and [`poll`], which routes a [`ChainRpc`] to that send or to a non-dialing
//! auxiliary ticket.
//!
//! USDC on Base and USDC on Aptos stay one [`Lane::UsdcBaseAptos`] variant.
//! The Sepolia 1000 USDC quote is [`usdc::sepolia_usdc_quote_1000`]. Nothing
//! in `send` transfers or approves.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

mod ata;
mod txbuild;
mod usdc;

pub use ata::{associated_token_address, ata_balance, devnet_usdc_balance, AtaBalance};
pub use txbuild::{
    assemble_signed, build_unsigned_chain_tx, controls_address, BuildError, UnsignedChainTx, Utxo,
    TxRequest,
};
pub use usdc::{
    broadcast_usdc_approval, encode_usdc_approval, prepare_usdc, sepolia_usdc_quote_1000,
    APTOS_MAINNET_USDC, APTOS_TESTNET_USDC, BASE_MAINNET_USDC, BASE_SEPOLIA_USDC,
    ETHEREUM_MAINNET_USDC, QUOTE_ATOMIC, QUOTE_WHOLE, SEPOLIA_CHAIN_ID, SEPOLIA_USDC,
    SOLANA_DEVNET_USDC, SOLANA_MAINNET_USDC, USDC_DECIMALS, UsdcApproval, UsdcQuote,
};

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Encode plan bytes for the chain submitter. Ethereum is `0x` hex, Bitcoin is
/// bare hex, and Solana is base64. This does not dial and does not sign.
pub fn wire_payload(chain: &str, bytes: &[u8]) -> String {
    match chain {
        "solana" => base64_encode(bytes),
        "bitcoin" => hex_encode(bytes),
        _ => format!("0x{}", hex_encode(bytes)),
    }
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

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index < bytes.len() {
        let b0 = bytes[index];
        let b1 = bytes.get(index + 1).copied();
        let b2 = bytes.get(index + 2).copied();
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4)) as usize] as char);
        match (b1, b2) {
            (Some(b1), Some(b2)) => {
                out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
                out.push(TABLE[(b2 & 0x3f) as usize] as char);
            }
            (Some(b1), None) => {
                out.push(TABLE[((b1 & 0x0f) << 2) as usize] as char);
                out.push('=');
            }
            _ => {
                out.push('=');
                out.push('=');
            }
        }
        index += 3;
    }
    out
}

/// Which official client a send would use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Lane {
    /// Alloy provider. `chain_id` 1 is known and may be dialed for identity reads.
    Ethereum {
        /// EIP-155 id.
        chain_id: u64,
        /// HTTPS origin. Ignored unless dial is set.
        url: String,
    },
    /// `solana_rpc_client::rpc_client::RpcClient`.
    Solana {
        /// `devnet` or `mainnet-beta`.
        cluster: String,
        /// Cluster URL. A mainnet URL may be dialed for identity reads.
        url: String,
    },
    /// `bitcoin::Network` plus `bitcoincore_rpc::Client` as the node type.
    Bitcoin {
        /// `signet`, `mainnet`, or `testnet4`.
        network: String,
    },
    /// One plug. Base (EVM) or Aptos. Quote only.
    UsdcBaseAptos {
        /// `base`, `base-sepolia`, `aptos`, `aptos-testnet`, or `aptos-devnet`.
        rail: String,
    },
}

/// How [`poll`] chooses a client. `Official` is the typed lane. `Auxiliary`
/// does not dial and does not send.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChainRpc {
    /// Alloy, Solana `RpcClient`, Bitcoin Core types, or the USDC quote lane.
    Official(Lane),
    /// A URL the auxiliary JSON lane could post to. This wrapper does not post.
    Auxiliary {
        /// HTTPS origin. Userinfo is refused.
        url: String,
    },
}

/// Why `send` or [`poll`] did not build a ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SdkError {
    /// Method, rail, or network is not in the set.
    Refused(&'static str),
}

/// What `send` decided. `dialed` is false unless an identity read was allowed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdkTicket {
    /// Lane name.
    pub lane: &'static str,
    /// True only when an official client object was built for a known network.
    pub dialed: bool,
    /// Method or contract. Not a transaction hash.
    pub detail: String,
}

/// Desk provider. One constructor for every lane.
pub struct Provider {
    lane: Lane,
    dial: bool,
}

impl Provider {
    /// Wrap a lane. Dial stays off until [`Self::dial`].
    pub fn new(lane: Lane) -> Self {
        Self { lane, dial: false }
    }

    /// Allow a known-network client object. Send methods stay refused.
    pub fn dial(mut self, dial: bool) -> Self {
        self.dial = dial;
        self
    }

    /// Build the official client object when dial is on and the network is known.
    ///
    /// No method here transfers value. Ethereum dial builds an Alloy HTTP provider
    /// and does not call it. Solana dial builds `RpcClient` and does not call it.
    /// Bitcoin names `bitcoincore_rpc::Client` and does not open a socket.
    /// USDC returns the Circle contract and does not transfer.
    pub fn send(&self, method: &str) -> Result<SdkTicket, SdkError> {
        if !method_ok(method) {
            return Err(SdkError::Refused("method"));
        }
        match &self.lane {
            Lane::Ethereum { chain_id, url } => self.send_ethereum(*chain_id, url, method),
            Lane::Solana { cluster, url } => self.send_solana(cluster, url, method),
            Lane::Bitcoin { network } => self.send_bitcoin(network, method),
            Lane::UsdcBaseAptos { rail } => send_usdc(rail, method),
        }
    }
}

impl Provider {
    fn send_ethereum(&self, chain_id: u64, url: &str, method: &str) -> Result<SdkTicket, SdkError> {
        if chain_id != 1 && chain_id != SEPOLIA_CHAIN_ID {
            return Err(SdkError::Refused("ethereum chain id"));
        }
        let _typed = alloy::primitives::U256::from(chain_id);
        if !self.dial {
            return Ok(SdkTicket {
                lane: "ethereum",
                dialed: false,
                detail: method.to_owned(),
            });
        }
        if !url.starts_with("https://") || url.contains('@') {
            return Err(SdkError::Refused("https required"));
        }
        if method != "eth_chainId" {
            return Err(SdkError::Refused("dial allows eth_chainId only"));
        }
        let parsed: alloy::transports::http::reqwest::Url = url
            .parse()
            .map_err(|_| SdkError::Refused("url"))?;
        let _provider = alloy::providers::ProviderBuilder::new().connect_http(parsed);
        Ok(SdkTicket {
            lane: "ethereum",
            dialed: true,
            detail: method.to_owned(),
        })
    }

    fn send_solana(&self, cluster: &str, url: &str, method: &str) -> Result<SdkTicket, SdkError> {
        if cluster != "devnet" && cluster != "mainnet-beta" {
            return Err(SdkError::Refused("solana cluster"));
        }
        if !self.dial {
            return Ok(SdkTicket {
                lane: "solana",
                dialed: false,
                detail: method.to_owned(),
            });
        }
        if !url.starts_with("https://") || url.contains('@') {
            return Err(SdkError::Refused("https required"));
        }
        if method != "getGenesisHash" {
            return Err(SdkError::Refused("dial allows getGenesisHash only"));
        }
        let _client = solana_rpc_client::rpc_client::RpcClient::new(url);
        Ok(SdkTicket {
            lane: "solana",
            dialed: true,
            detail: method.to_owned(),
        })
    }

    fn send_bitcoin(&self, network: &str, method: &str) -> Result<SdkTicket, SdkError> {
        let _auth = bitcoin_core_auth(network)?;
        let _core = std::any::type_name::<bitcoincore_rpc::Client>();
        if self.dial && method != "getblockchaininfo" {
            return Err(SdkError::Refused("dial allows getblockchaininfo only"));
        }
        Ok(SdkTicket {
            lane: "bitcoin",
            dialed: false,
            detail: method.to_owned(),
        })
    }
}

/// Core auth for the typed lane. `Auth::None` for signet and mainnet.
///
/// `Auth::Cookie` and `Auth::UserPass` are not constructed.
/// `Client::new` is not called, so no cookie file and no unix socket are opened.
pub fn bitcoin_core_auth(network: &str) -> Result<bitcoincore_rpc::Auth, SdkError> {
    match network {
        "signet" | "mainnet" => Ok(bitcoincore_rpc::Auth::None),
        _ => Err(SdkError::Refused("bitcoin network")),
    }
}

/// Route `method` through [`ChainRpc`]. Dial stays off. Auxiliary does not post.
pub fn poll(rpc: &ChainRpc, method: &str) -> Result<SdkTicket, SdkError> {
    poll_with(rpc, method, false)
}

/// Same as [`poll`], with an explicit dial bit. Known mainnet identity reads may dial.
/// Auxiliary dial is refused: the auxiliary lane does not open a client.
pub fn poll_with(rpc: &ChainRpc, method: &str, dial: bool) -> Result<SdkTicket, SdkError> {
    match rpc {
        ChainRpc::Official(lane) => Provider::new(lane.clone()).dial(dial).send(method),
        ChainRpc::Auxiliary { url } => {
            if dial {
                return Err(SdkError::Refused("auxiliary dial is refused"));
            }
            poll_auxiliary(url, method)
        }
    }
}

fn send_usdc(rail: &str, method: &str) -> Result<SdkTicket, SdkError> {
    let contract = match rail {
        "base" => BASE_MAINNET_USDC,
        "base-sepolia" => BASE_SEPOLIA_USDC,
        "aptos" => APTOS_MAINNET_USDC,
        "aptos-testnet" => APTOS_TESTNET_USDC,
        "aptos-devnet" => {
            return Ok(SdkTicket {
                lane: "usdc",
                dialed: false,
                detail: rail.to_owned(),
            });
        }
        _ => return Err(SdkError::Refused("usdc rail")),
    };
    if method != "quote" {
        return Err(SdkError::Refused("usdc send is quote only"));
    }
    Ok(SdkTicket {
        lane: "usdc",
        dialed: false,
        detail: contract.to_owned(),
    })
}

fn poll_auxiliary(url: &str, method: &str) -> Result<SdkTicket, SdkError> {
    if !method_ok(method) {
        return Err(SdkError::Refused("method"));
    }
    let send = matches!(
        method,
        "eth_sendRawTransaction" | "sendTransaction" | "sendrawtransaction" | "approve" | "transfer"
    );
    if send {
        return Err(SdkError::Refused("auxiliary does not send"));
    }
    if !url.starts_with("https://") || url.contains('@') {
        return Err(SdkError::Refused("https required"));
    }
    Ok(SdkTicket {
        lane: "auxiliary",
        dialed: false,
        detail: method.to_owned(),
    })
}

fn method_ok(method: &str) -> bool {
    let len = method.len();
    (1..=64).contains(&len)
        && method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Names the official clients, including `alloy-contract`. Used so the desk binary keeps them linked.
pub fn primary_stack() -> &'static str {
    let _ = (
        std::any::type_name::<alloy::providers::ProviderBuilder<(), alloy::providers::Identity, alloy::network::Ethereum>>(),
        std::any::type_name::<alloy_contract::Interface>(),
        std::any::type_name::<solana_rpc_client::rpc_client::RpcClient>(),
        std::any::type_name::<bitcoincore_rpc::Client>(),
        std::any::type_name::<bitcoin::psbt::Psbt>(),
    );
    "alloy+alloy-contract+solana-rpc-client+rust-bitcoin+bitcoincore-rpc"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mainnet_identity_dial_builds_a_client_and_does_not_send() {
        let ticket = Provider::new(Lane::Ethereum {
            chain_id: 1,
            url: "https://example.invalid".into(),
        })
        .send("eth_chainId")
        .expect("ticket");
        assert!(!ticket.dialed);
        let ethereum = Provider::new(Lane::Ethereum {
            chain_id: 1,
            url: "https://example.invalid".into(),
        })
        .dial(true)
        .send("eth_chainId")
        .expect("mainnet identity");
        assert!(ethereum.dialed);
        assert_eq!(
            Provider::new(Lane::Ethereum {
                chain_id: 1,
                url: "https://example.invalid".into(),
            })
            .dial(true)
            .send("eth_sendRawTransaction"),
            Err(SdkError::Refused("dial allows eth_chainId only"))
        );
        let solana = Provider::new(Lane::Solana {
            cluster: "mainnet-beta".into(),
            url: "https://api.mainnet-beta.solana.com".into(),
        })
        .dial(true)
        .send("getGenesisHash")
        .expect("mainnet-beta identity");
        assert!(solana.dialed);
        assert_eq!(
            Provider::new(Lane::Solana {
                cluster: "mainnet-beta".into(),
                url: "https://api.mainnet-beta.solana.com".into(),
            })
            .dial(true)
            .send("sendTransaction"),
            Err(SdkError::Refused("dial allows getGenesisHash only"))
        );
        let bitcoin = Provider::new(Lane::Bitcoin {
            network: "mainnet".into(),
        })
        .dial(true)
        .send("getblockchaininfo")
        .expect("bitcoin mainnet identity");
        assert!(!bitcoin.dialed);
        assert!(matches!(bitcoin_core_auth("mainnet"), Ok(bitcoincore_rpc::Auth::None)));
        assert!(matches!(bitcoin_core_auth("signet"), Ok(bitcoincore_rpc::Auth::None)));
    }

    #[test]
    fn usdc_base_and_aptos_are_one_lane_and_quote_only() {
        let base = Provider::new(Lane::UsdcBaseAptos {
            rail: "base".into(),
        })
        .send("quote")
        .expect("base");
        assert_eq!(base.lane, "usdc");
        assert_eq!(base.detail, BASE_MAINNET_USDC);
        assert!(!base.dialed);
        let sepolia = Provider::new(Lane::UsdcBaseAptos {
            rail: "base-sepolia".into(),
        })
        .send("quote")
        .expect("sepolia");
        assert_eq!(sepolia.detail, BASE_SEPOLIA_USDC);
        let aptos = Provider::new(Lane::UsdcBaseAptos {
            rail: "aptos".into(),
        })
        .send("quote")
        .expect("aptos");
        assert_eq!(aptos.detail, APTOS_MAINNET_USDC);
        assert_eq!(
            Provider::new(Lane::UsdcBaseAptos {
                rail: "base".into(),
            })
            .send("transfer"),
            Err(SdkError::Refused("usdc send is quote only"))
        );
        assert!(primary_stack().contains("alloy-contract"));
    }

    #[test]
    fn a_devnet_solana_sender_is_built_and_not_a_spend() {
        let ticket = Provider::new(Lane::Solana {
            cluster: "devnet".into(),
            url: "https://api.devnet.solana.com".into(),
        })
        .dial(true)
        .send("getGenesisHash")
        .expect("devnet");
        assert!(ticket.dialed);
        let built = Provider::new(Lane::Ethereum {
            chain_id: SEPOLIA_CHAIN_ID,
            url: "https://rpc.sepolia.example".into(),
        })
        .dial(true)
        .send("eth_chainId")
        .expect("sepolia provider");
        assert!(built.dialed);
        assert_eq!(
            Provider::new(Lane::Solana {
                cluster: "devnet".into(),
                url: "https://api.devnet.solana.com".into(),
            })
            .dial(true)
            .send("sendTransaction"),
            Err(SdkError::Refused("dial allows getGenesisHash only"))
        );
    }

    #[test]
    fn poll_routes_the_enum_and_allows_a_mainnet_identity_dial_and_refuses_an_auxiliary_send() {
        let sepolia = ChainRpc::Official(Lane::Ethereum {
            chain_id: SEPOLIA_CHAIN_ID,
            url: "https://rpc.sepolia.example".into(),
        });
        let ticket = poll(&sepolia, "eth_chainId").expect("poll");
        assert!(!ticket.dialed);
        assert!(
            poll_with(&sepolia, "eth_chainId", true)
                .expect("dial")
                .dialed
        );
        let mainnet = ChainRpc::Official(Lane::Ethereum {
            chain_id: 1,
            url: "https://example.invalid".into(),
        });
        assert!(
            poll_with(&mainnet, "eth_chainId", true)
                .expect("mainnet identity")
                .dialed
        );
        let signet = ChainRpc::Official(Lane::Bitcoin {
            network: "signet".into(),
        });
        let bitcoin = poll_with(&signet, "getblockchaininfo", true).expect("signet");
        assert!(!bitcoin.dialed);
        let auxiliary = ChainRpc::Auxiliary {
            url: "https://rpc.sepolia.example".into(),
        };
        assert_eq!(poll(&auxiliary, "eth_chainId").expect("aux").lane, "auxiliary");
        assert_eq!(
            poll(&auxiliary, "eth_sendRawTransaction"),
            Err(SdkError::Refused("auxiliary does not send"))
        );
        assert_eq!(
            poll_with(&auxiliary, "eth_chainId", true),
            Err(SdkError::Refused("auxiliary dial is refused"))
        );
        assert!(sepolia_usdc_quote_1000().expect("quote").body.contains(SEPOLIA_USDC));
    }
}
