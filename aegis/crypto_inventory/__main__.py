"""CLI: python -m aegis.crypto_inventory <path> --output cbom.json"""
import argparse
import json
from aegis.crypto_inventory.scanner import scan_path, write_cbom

def main() -> int:
    parser = argparse.ArgumentParser(description="Build a read-only cryptographic inventory (CBOM).")
    parser.add_argument("target", help="Source/config file or directory to scan")
    parser.add_argument("--output", "-o", default="cbom.json", help="Output JSON path")
    args = parser.parse_args()
    document = scan_path(args.target)
    output = write_cbom(document, args.output)
    print(json.dumps({"output": str(output), **document["summary"]}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
