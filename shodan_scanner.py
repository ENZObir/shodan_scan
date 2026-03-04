#!/usr/bin/env python3
"""
Shodan Scanner - Script de recherche et d'analyse avec l'API Shodan
Usage: python shodan_scanner.py --help
"""
import os
import shodan
import argparse
import json
import sys
from datetime import datetime


API_KEY = os.environ.get('API_KEY')


def get_api():
    """Initialise et retourne l'objet API Shodan."""
    return shodan.Shodan(API_KEY)


def search(query: str, limit: int = 10):
    """Recherche des hôtes correspondant à une requête Shodan."""
    api = get_api()
    try:
        print(f"\n[*] Recherche: '{query}' (limite: {limit} résultats)\n")
        results = api.search(query, limit=limit)
        total = results["total"]
        print(f"[+] {total} résultats trouvés au total\n")
        print("-" * 60)

        for match in results["matches"]:
            ip = match.get("ip_str", "N/A")
            port = match.get("port", "N/A")
            org = match.get("org", "N/A")
            country = match.get("location", {}).get("country_name", "N/A")
            hostnames = match.get("hostnames", [])
            banner = match.get("data", "")[:200].replace("\n", " ")

            print(f"IP       : {ip}:{port}")
            print(f"Org      : {org}")
            print(f"Pays     : {country}")
            if hostnames:
                print(f"Hostnames: {', '.join(hostnames)}")
            print(f"Banner   : {banner}")
            print("-" * 60)

    except shodan.APIError as e:
        print(f"[!] Erreur API Shodan: {e}", file=sys.stderr)
        sys.exit(1)


def host_info(ip: str):
    """Récupère les informations détaillées d'un hôte par IP."""
    api = get_api()
    try:
        print(f"\n[*] Informations pour l'hôte: {ip}\n")
        host = api.host(ip)

        print(f"IP             : {host.get('ip_str')}")
        print(f"Organisation   : {host.get('org', 'N/A')}")
        print(f"Système d'exp. : {host.get('os', 'N/A')}")
        print(f"Pays           : {host.get('country_name', 'N/A')}")
        print(f"Ville          : {host.get('city', 'N/A')}")
        print(f"ASN            : {host.get('asn', 'N/A')}")
        print(f"Dernière màj   : {host.get('last_update', 'N/A')}")

        hostnames = host.get("hostnames", [])
        if hostnames:
            print(f"Hostnames      : {', '.join(hostnames)}")

        tags = host.get("tags", [])
        if tags:
            print(f"Tags           : {', '.join(tags)}")

        vulns = host.get("vulns", [])
        if vulns:
            print(f"\n[!] CVEs détectées ({len(vulns)}):")
            for cve in vulns:
                print(f"    - {cve}")

        print(f"\n[+] Ports ouverts:")
        for item in host.get("data", []):
            port = item.get("port")
            transport = item.get("transport", "tcp")
            product = item.get("product", "")
            version = item.get("version", "")
            print(f"    {port}/{transport}  {product} {version}".strip())

    except shodan.APIError as e:
        print(f"[!] Erreur API Shodan: {e}", file=sys.stderr)
        sys.exit(1)


def my_ip():
    """Affiche votre adresse IP publique selon Shodan."""
    api = get_api()
    try:
        ip = api.tools.myip()
        print(f"\n[+] Votre IP publique : {ip}")
    except shodan.APIError as e:
        print(f"[!] Erreur API Shodan: {e}", file=sys.stderr)
        sys.exit(1)


def account_info():
    """Affiche les informations du compte API Shodan."""
    api = get_api()
    try:
        info = api.info()
        print("\n[+] Informations du compte Shodan:")
        print(f"    Plan          : {info.get('plan', 'N/A')}")
        print(f"    Crédits query : {info.get('query_credits', 'N/A')}")
        print(f"    Crédits scan  : {info.get('scan_credits', 'N/A')}")
    except shodan.APIError as e:
        print(f"[!] Erreur API Shodan: {e}", file=sys.stderr)
        sys.exit(1)


def export_json(query: str, limit: int, output_file: str):
    """Exporte les résultats d'une recherche en JSON."""
    api = get_api()
    try:
        print(f"\n[*] Export JSON de '{query}' vers '{output_file}'...")
        results = api.search(query, limit=limit)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, default=str)
        print(f"[+] {len(results['matches'])} résultats exportés dans '{output_file}'")
    except shodan.APIError as e:
        print(f"[!] Erreur API Shodan: {e}", file=sys.stderr)
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="Shodan Scanner - Outil de recherche OSINT avec l'API Shodan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples:
  python shodan_scanner.py search "apache 2.4"
  python shodan_scanner.py search "port:22 country:FR" --limit 20
  python shodan_scanner.py host 8.8.8.8
  python shodan_scanner.py myip
  python shodan_scanner.py account
  python shodan_scanner.py export "nginx" --limit 50 --output resultats.json
        """,
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # Sous-commande: search
    p_search = subparsers.add_parser("search", help="Rechercher des hôtes")
    p_search.add_argument("query", help="Requête Shodan (ex: 'apache port:80')")
    p_search.add_argument("--limit", type=int, default=10, help="Nombre de résultats (défaut: 10)")

    # Sous-commande: host
    p_host = subparsers.add_parser("host", help="Infos détaillées sur une IP")
    p_host.add_argument("ip", help="Adresse IP cible")

    # Sous-commande: myip
    subparsers.add_parser("myip", help="Afficher votre IP publique")

    # Sous-commande: account
    subparsers.add_parser("account", help="Infos du compte API Shodan")

    # Sous-commande: export
    p_export = subparsers.add_parser("export", help="Exporter les résultats en JSON")
    p_export.add_argument("query", help="Requête Shodan")
    p_export.add_argument("--limit", type=int, default=100, help="Nombre de résultats (défaut: 100)")
    p_export.add_argument("--output", default=f"shodan_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                          help="Fichier de sortie JSON")

    args = parser.parse_args()

    if args.command == "search":
        search(args.query, args.limit)
    elif args.command == "host":
        host_info(args.ip)
    elif args.command == "myip":
        my_ip()
    elif args.command == "account":
        account_info()
    elif args.command == "export":
        export_json(args.query, args.limit, args.output)


if __name__ == "__main__":
    main()
