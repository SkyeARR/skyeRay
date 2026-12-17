#!/usr/bin/env python3
"""Token scout mirror. Rust is the authority (`session_cast::scout_attention`).

This file does not broadcast and it is not on the trading path.
Attention is parts per million. It does not clear the 10% profit gate.
"""


def scout_attention(seen_unix, busy_ppm, jump_ppm, dip_ppm):
    """Match `session_cast::scout_attention` with integers only."""
    if seen_unix == 0:
        return 0
    move_ppm = (jump_ppm + dip_ppm) // 2
    return move_ppm * busy_ppm // 1_000_000


def clears_ten_percent(gross, buy_in, send_fee, receive_fee, api, compute, token_spend):
    """Match `session_cast::clears_ten_percent`. A zero ledger does not clear."""
    all_in = buy_in + send_fee + receive_fee + api + compute + token_spend
    if all_in <= 0:
        return False
    net = gross - all_in if gross > all_in else 0
    return net * 100 >= all_in * 10


def main(argv):
    """Print one attention score: seen, busy, jump, dip."""
    if len(argv) != 5:
        raise SystemExit(2)
    seen, busy, jump, dip = (int(argv[i]) for i in range(1, 5))
    print(scout_attention(seen, busy, jump, dip))
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(main(sys.argv))
