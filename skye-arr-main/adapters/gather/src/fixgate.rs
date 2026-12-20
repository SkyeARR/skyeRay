//! FIX 4.4, every message the QuickFIX dictionary names, via `fix44`.
//!
//! The generated enum is the codec. This module does not open a session and
//! does not encode an order. `admit_fix` refuses the order-entry `MsgType`s
//! even though the dictionary contains them. Heartbeat is encoded so the
//! codec is actually called, not only named.

use crate::GatherError;
use fix44::components::{StandardHeader, StandardHeaderRequired};
use fix44::messages::{Heartbeat, HeartbeatRequired};
use serde_fix::{UtcTimestamp, to_bytes};

/// Order-entry `MsgType`s. Status and market-data requests are not in this list.
const EXECUTION_MSG: &[&str] = &["D", "E", "F", "G", "q", "s", "t", "u", "AB", "AC"];

/// Every FIX 4.4 `MsgType`, in dictionary order. Length is 93.
pub fn fix44_msg_types() -> &'static [&'static str] {
    fix44::Message::MSG_TYPES
}

/// Allow a session or market-data message. Refuse an order.
pub fn admit_fix(msg_type: &str) -> Result<(), GatherError> {
    if !fix44_msg_types().contains(&msg_type) {
        return Err(GatherError::UnknownFix(msg_type.to_string()));
    }
    if EXECUTION_MSG.contains(&msg_type) {
        return Err(GatherError::ExecutionRefused(msg_type.to_string()));
    }
    Ok(())
}

/// A FIX 4.4 heartbeat. Checksum and body length are written by `serde_fix`.
pub fn encode_heartbeat(sender: &str, target: &str, seq: u64) -> Result<Vec<u8>, GatherError> {
    admit_fix("0")?;
    if !comp_id(sender) || !comp_id(target) || seq == 0 {
        return Err(GatherError::UnknownFix("heartbeat".into()));
    }
    let header = StandardHeader::new(StandardHeaderRequired {
        sender_comp_id: sender.into(),
        target_comp_id: target.into(),
        msg_seq_num: seq,
        sending_time: UtcTimestamp::now(),
    });
    let beat = Heartbeat::new(HeartbeatRequired { header });
    to_bytes(&fix44::Message::from(beat)).map_err(|err| GatherError::Page(err.to_string()))
}

fn comp_id(text: &str) -> bool {
    (1..=32).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dictionary_is_the_whole_fix_4_4_message_list() {
        let types = fix44_msg_types();
        assert_eq!(types.len(), 93);
        for msg_type in ["0", "1", "A", "V", "W", "X", "Y", "D", "F", "G"] {
            assert!(types.contains(&msg_type), "{msg_type}");
        }
        assert!(admit_fix("V").is_ok());
        assert!(admit_fix("W").is_ok());
        assert!(admit_fix("X").is_ok());
        assert!(matches!(
            admit_fix("D"),
            Err(GatherError::ExecutionRefused(_))
        ));
        assert!(matches!(admit_fix("ZZ"), Err(GatherError::UnknownFix(_))));
    }

    #[test]
    fn a_heartbeat_round_trips_and_an_order_is_not_encoded_here() {
        let bytes = encode_heartbeat("SKYE", "VENUE", 1).unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains("35=0"));
        assert!(text.contains("49=SKYE"));
        let back: fix44::Message = serde_fix::from_bytes_checked(&bytes).unwrap();
        assert!(matches!(back, fix44::Message::Heartbeat(_)));
        assert!(encode_heartbeat("SKYE", "VENUE", 0).is_err());
    }
}
