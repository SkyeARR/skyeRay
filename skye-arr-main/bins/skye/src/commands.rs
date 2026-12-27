//! Operator sentences for the desk commands.
//!
//! `SKYE RUN` and `RAY RUN` boot the resident desk.
//! `SKYE TRADE`, `RAY TRADE`, `SKYE BUY`, `RAY BUY`, `SKYE SELL`, and `RAY SELL`
//! enter live mode. The signer, price, and cap still have to pass before a broadcast.
//! `SKYE HEALTH`, `SKYE BALANCE`, and `SKYE CHECK` dial. They do not send.

/// What a non-flag command line means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sentence {
    /// Canonical flag, including the leading dashes.
    Flag(&'static str),
    /// `SKYE RUN` / `RAY RUN`. Resident desk.
    Run,
    /// `SKYE TRADE` / `RAY TRADE`. Live plan.
    Trade,
    /// `SKYE BUY` / `RAY BUY`. Live buy.
    Buy,
    /// `SKYE SELL` / `RAY SELL`. Live sell.
    Sell,
    /// Boot the resident desk with broadcast held.
    StayOffline,
    /// The words asked to broadcast. Do not.
    RefuseLive,
    /// Delete the hold file. Do not broadcast.
    Release,
    /// An ops sentence. The verb is a `skyeray` word, not a desk send.
    Ops(&'static str),
}

/// Map a full command line that does not start with `-` onto one [`Sentence`].
pub(crate) fn sentence(raw: &str) -> Option<Sentence> {
    let text = normalize(raw);
    if text.is_empty() || text.starts_with('-') {
        return None;
    }
    Some(match text.as_str() {
        "run" | "skye run" | "ray run" => Sentence::Run,
        "trade" | "skye trade" | "ray trade" => Sentence::Trade,
        "buy" | "skye buy" | "ray buy" => Sentence::Buy,
        "sell" | "skye sell" | "ray sell" => Sentence::Sell,
        "hold" | "skye hold" | "ray hold" | "stay offline" | "do not send" | "hold the send"
        | "do not broadcast" => Sentence::StayOffline,
        "release" | "skye release" | "ray release" => Sentence::Release,
        "health" | "skye health" | "ray health" | "show health" | "how is the desk"
        | "are we ready" | "desk status" | "desk health" => Sentence::Flag("--health"),
        "balance" | "skye balance" | "ray balance" => Sentence::Flag("--balance"),
        "check" | "skye check" | "ray check" => Sentence::Flag("--check"),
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
        "send it" | "go live" | "broadcast now" | "send the transaction" => Sentence::RefuseLive,
        "build" | "build the tree" | "build it" => Sentence::Ops("build"),
        "check the tree" | "check the build" => Sentence::Ops("check"),
        "run the tests" | "test the tree" => Sentence::Ops("test"),
        "lint" | "lint the tree" => Sentence::Ops("lint"),
        "check the format" | "format check" => Sentence::Ops("fmt"),
        "watch the code" => Sentence::Ops("watchdog"),
        "reproduce the build" => Sentence::Ops("repro"),
        "dashboard" | "open the dashboard" | "open dashboard" => Sentence::Ops("dashboard"),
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
        assert_eq!(sentence("SKYE HEALTH"), Some(Sentence::Flag("--health")));
        assert_eq!(sentence("RAY BALANCE"), Some(Sentence::Flag("--balance")));
        assert_eq!(sentence("SKYE CHECK"), Some(Sentence::Flag("--check")));
        assert_eq!(sentence("run"), Some(Sentence::Run));
        assert_eq!(sentence("buy"), Some(Sentence::Buy));
        assert_eq!(sentence("hold"), Some(Sentence::StayOffline));
        assert_eq!(sentence("show health"), Some(Sentence::Flag("--health")));
        assert_eq!(sentence("release"), Some(Sentence::Release));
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
        assert_eq!(sentence("check the format"), Some(Sentence::Ops("fmt")));
        assert_eq!(sentence("watch the code"), Some(Sentence::Ops("watchdog")));
        assert_eq!(sentence("build the tree"), Some(Sentence::Ops("build")));
        assert_eq!(
            sentence("reproduce the build"),
            Some(Sentence::Ops("repro"))
        );
        assert_eq!(
            sentence("open the dashboard"),
            Some(Sentence::Ops("dashboard"))
        );
    }
}
