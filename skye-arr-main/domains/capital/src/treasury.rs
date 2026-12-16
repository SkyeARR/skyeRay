//! Deterministic treasury ledger. The model does not post entries.
//!
//! The owner signature admits funding. A treasury attestation is stored and
//! is not a vote. `unexplained_delta != 0` freezes new tickets. Treasury does
//! not co-sign a [`crate::live_capital::LiveCapital`] broadcast.

/// Owner-signed funding for one epoch. The signature is the owner's, not the model's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FundingRecord {
    /// Epoch this cap applies to.
    pub epoch: u64,
    /// Atomic units the owner funded.
    pub amount: u64,
    /// Per-epoch cap. Spend above this is refused.
    pub cap: u64,
    /// Owner signature bytes, hex. Empty is not a signature.
    pub owner_signature: String,
}

/// One balanced journal line. Debit and credit are atomic units.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JournalEntry {
    /// Epoch the line belongs to.
    pub epoch: u64,
    /// Debit.
    pub debit: u64,
    /// Credit.
    pub credit: u64,
    /// Stable memo. Not a model narrative.
    pub memo: String,
}

/// Re-derived ledger check.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reconciliation {
    /// Sum of owner-signed funding for the epoch.
    pub expected: u64,
    /// Sum of journal credits minus debits, saturating at zero on underflow.
    pub observed: u64,
    /// `observed as i128 - expected as i128`. Non-zero freezes the desk.
    pub unexplained_delta: i128,
    /// True when the delta is not zero.
    pub frozen: bool,
}

/// Why treasury refused a spend or a funding record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TreasuryError {
    /// Owner signature missing or not hex of at least 32 bytes.
    OwnerSignature,
    /// Cap is below the funded amount, or the spend would pass the cap.
    Cap,
    /// Reconciliation delta was not zero.
    Frozen,
    /// Journal line does not belong to the epoch.
    Epoch,
}

/// Accept funding only when the owner signed it. Treasury does not sign this.
pub fn admit_funding(record: &FundingRecord) -> Result<(), TreasuryError> {
    if !owner_signed(&record.owner_signature) {
        return Err(TreasuryError::OwnerSignature);
    }
    if record.amount > record.cap {
        return Err(TreasuryError::Cap);
    }
    Ok(())
}

/// Replay journal lines. A treasury attestation string is ignored on purpose.
pub fn reconcile(epoch: u64, funding: &[FundingRecord], journal: &[JournalEntry]) -> Result<Reconciliation, TreasuryError> {
    let mut expected: u64 = 0;
    for record in funding {
        if record.epoch != epoch {
            return Err(TreasuryError::Epoch);
        }
        admit_funding(record)?;
        expected = expected.saturating_add(record.amount);
    }
    let mut net: i128 = 0;
    for entry in journal {
        if entry.epoch != epoch {
            return Err(TreasuryError::Epoch);
        }
        net += i128::from(entry.credit);
        net -= i128::from(entry.debit);
    }
    let observed = u64::try_from(net).unwrap_or(0);
    let unexplained_delta = i128::from(observed) - i128::from(expected);
    Ok(Reconciliation {
        expected,
        observed,
        unexplained_delta,
        frozen: unexplained_delta != 0,
    })
}

/// Spend gate used by `run_plan`. Removing the cap comparison fails the unit test.
pub fn dispatch_spend(recon: &Reconciliation, spent: u64, spend: u64, cap: u64) -> Result<(), TreasuryError> {
    if recon.frozen {
        return Err(TreasuryError::Frozen);
    }
    if spent.saturating_add(spend) > cap {
        return Err(TreasuryError::Cap);
    }
    Ok(())
}

/// Treasury does not vote and does not co-sign.
pub fn treasury_votes() -> bool {
    false
}

fn owner_signed(signature: &str) -> bool {
    signature.len() >= 64 && signature.bytes().all(|byte| byte.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn funding(amount: u64, cap: u64) -> FundingRecord {
        FundingRecord {
            epoch: 1,
            amount,
            cap,
            owner_signature: "ab".repeat(32),
        }
    }

    #[test]
    fn unexplained_delta_freezes_and_the_cap_blocks_dispatch() {
        let balanced = reconcile(1, &[funding(10, 10)], &[JournalEntry {
            epoch: 1,
            debit: 0,
            credit: 10,
            memo: "fund".into(),
        }]).expect("balanced");
        assert_eq!(balanced.unexplained_delta, 0);
        assert!(!balanced.frozen);
        assert_eq!(dispatch_spend(&balanced, 8, 3, 10), Err(TreasuryError::Cap));
        assert!(dispatch_spend(&balanced, 8, 2, 10).is_ok());

        let short = reconcile(1, &[funding(10, 10)], &[JournalEntry {
            epoch: 1,
            debit: 0,
            credit: 9,
            memo: "short".into(),
        }]).expect("short");
        assert_ne!(short.unexplained_delta, 0);
        assert!(short.frozen);
        assert_eq!(dispatch_spend(&short, 0, 1, 10), Err(TreasuryError::Frozen));
        let replay = reconcile(1, &[funding(10, 10)], &[JournalEntry {
            epoch: 1,
            debit: 0,
            credit: 10,
            memo: "fund".into(),
        }]).expect("rederived");
        assert_eq!(replay, balanced);
    }

    #[test]
    fn treasury_attestation_is_not_an_owner_signature_or_a_vote() {
        let mut record = funding(1, 1);
        record.owner_signature.clear();
        assert_eq!(admit_funding(&record), Err(TreasuryError::OwnerSignature));
        assert!(!treasury_votes());
    }
}
