//! Operator sentences for the desk commands.
//!
//! The eight preferred commands are `SKYE RUN`, `RAY RUN`, `SKYE TRADE`,
//! `RAY TRADE`, `SKYE BUY`, `RAY BUY`, `SKYE SELL`, and `RAY SELL`.
//! A flag still works. A sentence is the same command, not a second policy.
//! None of the eight broadcasts. A live send stays `--live`.

/// What a non-flag command line means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sentence {
    /// Canonical flag, including the leading dashes.
    Flag(&'static str),
    /// `SKYE RUN` / `RAY RUN`. Resident desk. Not a broadcast.
    Run,
    /// `SKYE TRADE` / `RAY TRADE`. Dry-run the plan. Not a broadcast.
    Trade,
    /// `SKYE BUY` / `RAY BUY`. Dry-run a buy. Not a broadcast.
    Buy,
    /// `SKYE SELL` / `RAY SELL`. Dry-run a sell. Not a broadcast.
    Sell,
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
        "skye run" | "ray run" => Sentence::Run,
        "skye trade" | "ray trade" => Sentence::Trade,
        "skye buy" | "ray buy" => Sentence::Buy,
        "skye sell" | "ray sell" => Sentence::Sell,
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
    fn the_eight_desk_commands() {
        assert_eq!(sentence("SKYE RUN"), Some(Sentence::Run));
        assert_eq!(sentence("RAY RUN"), Some(Sentence::Run));
        assert_eq!(sentence("SKYE TRADE"), Some(Sentence::Trade));
        assert_eq!(sentence("RAY TRADE"), Some(Sentence::Trade));
        assert_eq!(sentence("SKYE BUY"), Some(Sentence::Buy));
        assert_eq!(sentence("RAY BUY"), Some(Sentence::Buy));
        assert_eq!(sentence("SKYE SELL"), Some(Sentence::Sell));
        assert_eq!(sentence("RAY SELL"), Some(Sentence::Sell));
        assert_eq!(sentence("run"), None);
        assert_eq!(sentence("skye send"), None);
    }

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
