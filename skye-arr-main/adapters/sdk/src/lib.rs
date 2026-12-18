//! Typed chain lane.
//!
//! Alloy is the Ethereum provider. `solana-rpc-client` 4.4.2 is the newest
//! Solana client this toolchain can compile (`4.5` asks for rustc 1.99.1).
//! Bitcoin types are `rust-bitcoin`. `bitcoincore-rpc::Client` is the node
//! client and is not opened here: there is no cookie, and mainnet is refused.
//!
//! Raw `post("https://...")` stays in `adapter-jsonrpc`. That crate is the
//! auxiliary JSON lane for the desk and the order book. This crate is the
//! one `Provider::new(lane).send(method)` calls.
//!
//! USDC on Base and USDC on Aptos are one variant, [`Lane::UsdcBaseAptos`].
//! Circle's published contracts are constants. Nothing in `send` transfers them.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Circle USDC on Base mainnet (chain id 8453).
pub const BASE_MAINNET_USDC: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
/// Circle USDC on Base Sepolia (chain id 84532).
pub const BASE_SEPOLIA_USDC: &str = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
/// Circle USDC fungible-asset metadata on Aptos mainnet.
pub const APTOS_MAINNET_USDC: &str = "0xbae207659db88bea0cbead6da0ed00aac12edcdda169e591cd41c94180b46f3b";

/// Which official client a send would use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Lane {
    /// Alloy provider. `chain_id` 1 is known and is not dialed.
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
        /// Cluster URL. A mainnet URL is not dialed.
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

/// Why `send` did not build a ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SdkError {
    /// Method, rail, or network is not in the set.
    Refused(&'static str),
}

/// What `send` decided. `dialed` is false unless a testnet read was allowed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdkTicket {
    /// Lane name.
    pub lane: &'static str,
    /// True only when an official client object was built for a test network.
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

    /// Allow a testnet client object. Mainnet stays refused.
    pub fn dial(mut self, dial: bool) -> Self {
        self.dial = dial;
        self
    }

    /// Build the official client object when dial is on and the network is a testnet.
    ///
    /// No method here transfers value. Ethereum dial builds an Alloy HTTP provider
    /// and does not call it. Solana dial builds `HttpSender` and does not call it.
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
        if chain_id != 1 && chain_id != 11_155_111 {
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
        if chain_id == 1 {
            return Err(SdkError::Refused("mainnet dial is refused"));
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
        if cluster == "mainnet-beta" {
            return Err(SdkError::Refused("mainnet dial is refused"));
        }
        if !url.starts_with("https://") || url.contains('@') {
            return Err(SdkError::Refused("https required"));
        }
        if method != "getGenesisHash" {
            return Err(SdkError::Refused("dial allows getGenesisHash only"));
        }
        let _client = solana_rpc_client::http_sender::HttpSender::new(url);
        Ok(SdkTicket {
            lane: "solana",
            dialed: true,
            detail: method.to_owned(),
        })
    }

    fn send_bitcoin(&self, network: &str, method: &str) -> Result<SdkTicket, SdkError> {
        let typed = match network {
            "mainnet" => bitcoin::Network::Bitcoin,
            "signet" => bitcoin::Network::Signet,
            "testnet4" => bitcoin::Network::Testnet,
            _ => return Err(SdkError::Refused("bitcoin network")),
        };
        let _core = std::any::type_name::<bitcoincore_rpc::Client>();
        let _auth = bitcoincore_rpc::Auth::None;
        if self.dial && matches!(typed, bitcoin::Network::Bitcoin) {
            return Err(SdkError::Refused("mainnet dial is refused"));
        }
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

fn send_usdc(rail: &str, method: &str) -> Result<SdkTicket, SdkError> {
    let contract = match rail {
        "base" => BASE_MAINNET_USDC,
        "base-sepolia" => BASE_SEPOLIA_USDC,
        "aptos" => APTOS_MAINNET_USDC,
        "aptos-testnet" | "aptos-devnet" => {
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

fn method_ok(method: &str) -> bool {
    let len = method.len();
    (1..=64).contains(&len)
        && method
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Names the three official clients. Used so the desk binary keeps them linked.
pub fn primary_stack() -> &'static str {
    let _ = (
        std::any::type_name::<alloy::providers::ProviderBuilder<(), alloy::providers::Identity, alloy::network::Ethereum>>(),
        std::any::type_name::<solana_rpc_client::rpc_client::RpcClient>(),
        std::any::type_name::<bitcoincore_rpc::Client>(),
        std::any::type_name::<bitcoin::psbt::Psbt>(),
    );
    "alloy+solana-rpc-client+rust-bitcoin+bitcoincore-rpc"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loss_of_dial_does_not_build_a_mainnet_client() {
        let ticket = Provider::new(Lane::Ethereum {
            chain_id: 1,
            url: "https://example.invalid".into(),
        })
        .send("eth_chainId")
        .expect("ticket");
        assert!(!ticket.dialed);
        assert_eq!(
            Provider::new(Lane::Ethereum {
                chain_id: 1,
                url: "https://example.invalid".into(),
            })
            .dial(true)
            .send("eth_chainId"),
            Err(SdkError::Refused("mainnet dial is refused"))
        );
        assert_eq!(
            Provider::new(Lane::Solana {
                cluster: "mainnet-beta".into(),
                url: "https://api.mainnet-beta.solana.com".into(),
            })
            .dial(true)
            .send("getGenesisHash"),
            Err(SdkError::Refused("mainnet dial is refused"))
        );
        assert_eq!(
            Provider::new(Lane::Bitcoin {
                network: "mainnet".into(),
            })
            .dial(true)
            .send("getblockchaininfo"),
            Err(SdkError::Refused("mainnet dial is refused"))
        );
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
        assert!(primary_stack().contains("alloy"));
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
            chain_id: 11_155_111,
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
}
