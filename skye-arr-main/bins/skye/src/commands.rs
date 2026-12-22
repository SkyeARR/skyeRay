//! Operator sentences for the desk commands.
//!
//! A flag still works. A sentence is the same command, not a second policy.
//! A sentence that asks to send is refused: a live send stays `--live`.

/// What a non-flag command line means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sentence {
    /// Canonical flag, including the leading dashes.
    Flag(&'static str),
    /// Boot the resident desk with broadcast held.
    StayOffline,
    /// The words asked to broadcast. Do not.
    RefuseLive,
}

/// Map a full command line that does not start with `-` onto one [`Sentence`].
pub(crate) fn sentence(raw: &str) -> Option<Sentence> {
    let text = normalize(raw);
    if text.is_empty() || text.starts_with('-') {
        return None;
    }
    Some(match text.as_str() {
        "health" | "how is the desk" | "are we ready" | "desk status" | "desk health" => {
            Sentence::Flag("--health")
        }
        "provision" | "check the hsm" | "is the token there" | "is the hsm provisioned" => {
            Sentence::Flag("--provision")
        }
        "reconcile" | "check the receipt" | "what happened to the transaction" => {
            Sentence::Flag("--reconcile")
        }
        "rotate keys" | "rotate the software key" => Sentence::Flag("--rotate-keys"),
        "dry run" | "practice the send" => Sentence::Flag("--dry-run"),
        "quote usdc" | "what is a thousand usdc" => Sentence::Flag("--usdc-quote"),
        "venue status" | "is the venue open" => Sentence::Flag("--venue-status"),
        "stay offline" | "do not send" | "hold the send" | "do not broadcast" => {
            Sentence::StayOffline
        }
        "send it" | "go live" | "broadcast now" | "send the transaction" => Sentence::RefuseLive,
        _ => return None,
    })
}

fn normalize(raw: &str) -> String {
    let mut out = String::new();
    for word in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        for ch in word.chars() {
            if ch == '?' || ch == '!' || ch == '.' || ch == ',' {
                continue;
            }
            out.push(ch.to_ascii_lowercase());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sentence_is_the_same_command_as_the_flag() {
        assert_eq!(
            sentence("How is the desk?"),
            Some(Sentence::Flag("--health"))
        );
        assert_eq!(
            sentence("check the hsm"),
            Some(Sentence::Flag("--provision"))
        );
        assert_eq!(sentence("do not send"), Some(Sentence::StayOffline));
        assert_eq!(sentence("go live"), Some(Sentence::RefuseLive));
        assert_eq!(sentence("--health"), None);
        assert_eq!(sentence("send something else"), None);
    }
}
