import sys

address = sys.argv[1] if len(sys.argv) > 1 else ""
print("script=chain-tip")
print("fetched=no")
print(f"address_len={len(address)}")
