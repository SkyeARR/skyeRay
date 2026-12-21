//! SPL associated-token address and the balance method name.
//!
//! Derivation uses `solana_pubkey` (`find` via `try_find_program_address`).
//! The helper does not open `RpcClient` and does not dial. A balance
//! figure is not invented here: the caller gets the account and the method.

use std::str::FromStr;

use solana_pubkey::Pubkey;

use crate::usdc::SOLANA_DEVNET_USDC;
use crate::SdkError;

/// SPL token program.
const TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
/// SPL associated-token program.
const ATA_PROGRAM: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// A balance read that has not been sent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AtaBalance {
    /// `devnet` or `mainnet-beta`.
    pub cluster: &'static str,
    /// Derived associated-token account.
    pub ata: String,
    /// Mint the account is for.
    pub mint: String,
    /// RPC method a later dial would use. This function does not call it.
    pub method: &'static str,
    /// Always false.
    pub dialed: bool,
}

/// Associated-token account for `owner` and `mint`. Base58. No RPC.
pub fn associated_token_address(owner: &str, mint: &str) -> Result<String, SdkError> {
    let owner = Pubkey::from_str(owner).map_err(|_| SdkError::Refused("owner"))?;
    let mint = Pubkey::from_str(mint).map_err(|_| SdkError::Refused("mint"))?;
    let token_program = Pubkey::from_str(TOKEN_PROGRAM).map_err(|_| SdkError::Refused("token program"))?;
    let ata_program = Pubkey::from_str(ATA_PROGRAM).map_err(|_| SdkError::Refused("ata program"))?;
    let (ata, _bump) = Pubkey::try_find_program_address(
        &[owner.as_ref(), token_program.as_ref(), mint.as_ref()],
        &ata_program,
    )
    .ok_or(SdkError::Refused("ata"))?;
    Ok(ata.to_string())
}

/// Devnet USDC associated-token balance request. Does not dial.
pub fn devnet_usdc_balance(owner: &str) -> Result<AtaBalance, SdkError> {
    ata_balance("devnet", owner, SOLANA_DEVNET_USDC)
}

/// Balance request for one cluster. `dialed` stays false.
pub fn ata_balance(cluster: &str, owner: &str, mint: &str) -> Result<AtaBalance, SdkError> {
    let cluster = match cluster {
        "devnet" => "devnet",
        "mainnet-beta" => "mainnet-beta",
        _ => return Err(SdkError::Refused("solana cluster")),
    };
    let ata = associated_token_address(owner, mint)?;
    Ok(AtaBalance {
        cluster,
        ata,
        mint: mint.to_owned(),
        method: "getTokenAccountBalance",
        dialed: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usdc_ata_is_stable_on_devnet_and_mainnet_without_dialing() {
        let owner = "11111111111111111111111111111111";
        let first = devnet_usdc_balance(owner).expect("ata");
        let second = devnet_usdc_balance(owner).expect("ata");
        assert_eq!(first, second);
        assert_eq!(first.method, "getTokenAccountBalance");
        assert!(!first.dialed);
        assert_eq!(first.cluster, "devnet");
        assert_ne!(first.ata, owner);
        assert!(first.ata.len() >= 32);
        let mainnet = ata_balance("mainnet-beta", owner, crate::usdc::SOLANA_MAINNET_USDC)
            .expect("mainnet ata");
        assert_eq!(mainnet.cluster, "mainnet-beta");
        assert!(!mainnet.dialed);
        assert_eq!(mainnet.method, "getTokenAccountBalance");
    }
}
