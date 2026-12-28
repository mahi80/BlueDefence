"""CLI: python -m aegis.crypto_inventory <path> --output cbom.json"""
import argparse
import json
import sys
from aegis.crypto_inventory.scanner import scan_path, write_cbom
from aegis.crypto_inventory.certificates import discover_certificates, CertificateDependencyError
from aegis.crypto_inventory.risk import prioritise_inventory
from aegis.crypto_inventory.dashboard import build_dashboard
from aegis.crypto_inventory.application_register import load_asset_register, build_application_register
from aegis.crypto_inventory.migration_plan import build_migration_plan

def main() -> int:
    parser = argparse.ArgumentParser(description="Build a read-only cryptographic inventory (CBOM).")
    parser.add_argument("target", help="Source/config/certificate file or directory")
    parser.add_argument("--output", "-o", default="cbom.json", help="Output JSON path")
    parser.add_argument("--tls-host", help="Optionally assess one explicitly supplied TLS hostname")
    parser.add_argument("--tls-port", type=int, default=443)
    parser.add_argument("--asset-context", help="JSON file mapping CBOM bom-ref values to exposure, criticality and data_lifetime")
    args = parser.parse_args()
    document = scan_path(args.target)
    warnings = []
    try:
        document["certificates"] = discover_certificates(args.target)
    except CertificateDependencyError as exc:
        document["certificates"] = []
        warnings.append(str(exc))
        print(f"warning: {exc}", file=sys.stderr)
    if warnings:
        document["warnings"] = warnings
    asset_context = {}
    if args.asset_context:
        with open(args.asset_context, encoding="utf-8") as context_file:
            asset_context = json.load(context_file)
        try:
            asset_context = load_asset_register(asset_context)
        except ValueError as exc:
            parser.error(str(exc))
    document = prioritise_inventory(document, asset_context)
    document["application_register"] = build_application_register(document["components"], asset_context)
    document["migration_plan"] = build_migration_plan(document["components"], asset_context)
    if args.tls_host:
        from aegis.crypto_inventory.tls import assess_tls_endpoint
        document["tls_endpoint"] = assess_tls_endpoint(args.tls_host, args.tls_port)
    document["dashboard"] = build_dashboard(document)
    output = write_cbom(document, args.output)
    print(json.dumps({"output": str(output), **document["summary"], "certificates": len(document["certificates"]), "tls_assessed": bool(args.tls_host), "warnings": len(warnings)}, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
