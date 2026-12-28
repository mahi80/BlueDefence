"""CLI: python -m aegis.crypto_inventory <path> --output cbom.json"""
import argparse
import json
from aegis.crypto_inventory.scanner import scan_path, write_cbom
from aegis.crypto_inventory.certificates import discover_certificates
from aegis.crypto_inventory.risk import prioritise_inventory
from aegis.crypto_inventory.dashboard import build_dashboard

def main() -> int:
    parser = argparse.ArgumentParser(description="Build a read-only cryptographic inventory (CBOM).")
    parser.add_argument("target", help="Source/config/certificate file or directory")
    parser.add_argument("--output", "-o", default="cbom.json", help="Output JSON path")
    parser.add_argument("--tls-host", help="Optionally assess one explicitly supplied TLS hostname")
    parser.add_argument("--tls-port", type=int, default=443)
    parser.add_argument("--asset-context", help="JSON file mapping CBOM bom-ref values to exposure, criticality and data_lifetime")
    args = parser.parse_args()
    document = scan_path(args.target)
    document["certificates"] = discover_certificates(args.target)
    asset_context = {}
    if args.asset_context:
        with open(args.asset_context, encoding="utf-8") as context_file:
            asset_context = json.load(context_file)
        if not isinstance(asset_context, dict):
            parser.error("--asset-context must contain a JSON object keyed by bom-ref")
    document = prioritise_inventory(document, asset_context)
    document["dashboard"] = build_dashboard(document)
    if args.tls_host:
        from aegis.crypto_inventory.tls import assess_tls_endpoint
        document["tls_endpoint"] = assess_tls_endpoint(args.tls_host, args.tls_port)
    output = write_cbom(document, args.output)
    print(json.dumps({"output": str(output), **document["summary"], "certificates": len(document["certificates"]), "tls_assessed": bool(args.tls_host)}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
