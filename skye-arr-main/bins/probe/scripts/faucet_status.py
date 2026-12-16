import os
import sys

address = sys.argv[1] if len(sys.argv) > 1 else ""
proxy = os.environ.get("HTTPS_PROXY", "")
print(f"script=faucet-status")
print(f"proxy_set={bool(proxy)}")
print(f"address_len={len(address)}")
