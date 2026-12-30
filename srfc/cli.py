import argparse
import json
import math
import sys
import urllib.parse
from pathlib import Path

from . import __version__
from .company import company_context
from .core import inventory, is_ip, normalize_host
from .cve import correlate_report
from .fingerprint import enrich_fingerprints
from .inventory_import import merge_inventory
from .normalize import merge_imported_findings
from .risk import enrich_findings, prioritize_cves
from .compare import apply_ownership, compare_reports
from .enrich import build_ip_inventory, enrich_report
from .nmap import enrich_services, find_nmap
from .report import export_reports, merge_brand, merge_reports, save_reports
from .web import enrich_web, normalize_url

RECON_LABELS = (
    "api", "app", "admin", "auth", "beta", "blog", "cdn", "cloud", "dashboard",
    "dev", "docs", "download", "edge", "git", "gitlab", "graphql", "help", "id",
    "identity", "iam", "images", "internal", "m", "mail", "manage", "mcp", "mobile",
    "monitor", "oauth", "openapi", "portal", "preview", "prod", "production",
    "sandbox", "search", "sftp", "shop", "smtp", "staging", "status", "support",
    "test", "web", "webhooks", "www",
)
RECON_PORTS = (
    "21,22,25,53,80,110,111,143,443,465,587,993,995,1433,1521,2049,2375,3000,"
    "3306,3389,5000,5432,5672,6379,8000,8080,8443,9000,9090,9200"
)


def parse_ports(value: str) -> list[int]:
    ports = set()
    try:
        for part in value.split(","):
            bounds = part.split("-")
            if len(bounds) == 1:
                start = end = int(bounds[0])
            elif len(bounds) == 2:
                start, end = map(int, bounds)
            else:
                raise ValueError
            if not 1 <= start <= end <= 65535:
                raise ValueError
            ports.update(range(start, end + 1))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("Use TCP ports such as 80,443,8000-8010 (1-65535)") from exc
    return sorted(ports)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="srfc",
        description="External surface inventory. Active checks require explicit authorization.",
    )
    parser.add_argument("--version", action="version", version=f"srfc {__version__}")
    parser.add_argument("targets", nargs="+", help="Owned/authorized domains or public IPs, not URLs/CIDRs")
    parser.add_argument("--active", action="store_true", help="Enable TCP and HTTP/TLS checks")
    parser.add_argument("--authorized", action="store_true", help="Confirm permission for active checks")
    parser.add_argument("--nmap", action="store_true", help="Use optional Nmap version-light identification on authorized TCP endpoints found open")
    parser.add_argument(
        "--cve", action="store_true",
        help="Correlate exact supported package fingerprints with OSV (requires internet and --nmap)",
    )
    parser.add_argument("--nmap-timeout", type=float, default=60, help="Nmap host timeout per batch, 1-600 seconds (default: 60; process grace: 5)")
    parser.add_argument("--include-discovered", action="store_true", help="Explicitly authorize active checks of discovered subdomains too")
    parser.add_argument(
        "--recon-wide", action="store_true",
        help="Use built-in DNS label discovery and a bounded common-port profile (requires --active --authorized)",
    )
    parser.add_argument("--ports", type=parse_ports, default=parse_ports("80,443"), help="TCP ports/ranges (default: 80,443)")
    parser.add_argument("--tls-ports", type=parse_ports, default=parse_ports("443,8443"), help="Ports to inspect as HTTPS (default: 443,8443)")
    parser.add_argument("--no-ct", action="store_true", help="Do not query crt.sh for public certificate names")
    parser.add_argument("--no-enrich", action="store_true", help="Skip Google Public DNS, RIPEstat and RDAP enrichment")
    parser.add_argument("--company", action="store_true", help="Collect domain RDAP and DMARC/MTA-STS/TLS-RPT DNS policies")
    parser.add_argument("--company-web", action="store_true", help="Also fetch up to five public HTTPS pages per seed for organization metadata and published role mailboxes")
    parser.add_argument("--web", action="store_true", help="Bounded same-origin login/link/form discovery; never submits forms")
    parser.add_argument("--web-url", action="append", default=[], help="Explicit HTTP(S) entry URL on a seed host (requires --web)")
    parser.add_argument("--web-max-pages", type=int, default=20, help="Maximum web discovery GET requests (10-200, default: 20)")
    parser.add_argument("--web-seconds", type=int, default=30, help="Total web discovery deadline (10-300 seconds, default: 30)")
    parser.add_argument(
        "--web-follow-links", action="store_true",
        help="Also GET generic same-origin links discovered in HTML (requires explicit web authorization)",
    )
    parser.add_argument("--wordlist", type=Path, help="Optional DNS labels, one per line; # comments supported")
    parser.add_argument("--max-hosts", type=int, default=100, help="Maximum hosts including seeds (default: 100)")
    parser.add_argument("--workers", type=int, default=8, help="Concurrent workers, 1-32 (default: 8)")
    parser.add_argument("--timeout", type=float, default=5, help="Per-socket timeout in seconds (default: 5)")
    parser.add_argument("-o", "--output", type=Path, default=Path("srfc-report"), help="Report directory (default: srfc-report)")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "lab":
        from .lab import main as lab_main
        return lab_main(argv[1:])
    if argv and argv[0] == "zap":
        from .lab import zap_main
        return zap_main(argv[1:])
    if argv and argv[0] == "verify":
        from .lab import verify_main
        return verify_main(argv[1:])
    if argv and argv[0] == "export":
        parser = argparse.ArgumentParser(
            prog="srfc export",
            description="Merge surface and DAST JSON into a shareable HTML, JSON, CSV and PDF report.",
        )
        parser.add_argument("report", type=Path, help="Base srfc report.json")
        parser.add_argument("--dast", type=Path, help="Optional DAST report.json to merge")
        parser.add_argument("--verify", type=Path, help="Optional manual verification report.json to merge")
        parser.add_argument(
            "--brand", type=Path,
            help="Optional web-discovery report.json from which to embed the public raster logo",
        )
        parser.add_argument("-o", "--output", type=Path, default=Path("srfc-export"))
        parser.add_argument("--no-pdf", action="store_true", help="Skip Chrome/Chromium PDF export")
        args = parser.parse_args(argv[1:])
        try:
            base = json.loads(args.report.read_text(encoding="utf-8"))
            if args.dast:
                additions = json.loads(args.dast.read_text(encoding="utf-8"))
                base = merge_reports(base, additions)
            if args.verify:
                additions = json.loads(args.verify.read_text(encoding="utf-8"))
                base = merge_reports(base, additions)
            if args.brand:
                branding = json.loads(args.brand.read_text(encoding="utf-8"))
                base = merge_brand(base, branding)
            export_reports(base, args.output, include_pdf=not args.no_pdf)
        except (OSError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
            parser.error(str(exc))
        print(f"HTML: {args.output / 'report.html'}")
        print(f"JSON: {args.output / 'report.json'}")
        print(f"IP inventory CSV: {args.output / 'ip-inventory.csv'}")
        if not args.no_pdf:
            print(f"PDF: {args.output / 'report.pdf'}")
        return 0
    if argv and argv[0] == "compare":
        parser = argparse.ArgumentParser(
            prog="srfc compare",
            description="Compare two srfc reports and classify new, resolved, and changed evidence.",
        )
        parser.add_argument("old", type=Path, help="Baseline report.json")
        parser.add_argument("new", type=Path, help="New report.json")
        parser.add_argument("--ownership", type=Path, help="Optional JSON owner mapping for findings")
        parser.add_argument("-o", "--output", type=Path, default=Path("srfc-comparison.json"))
        args = parser.parse_args(argv[1:])
        try:
            old = json.loads(args.old.read_text(encoding="utf-8"))
            new = json.loads(args.new.read_text(encoding="utf-8"))
            if args.ownership:
                apply_ownership(old, args.ownership)
                apply_ownership(new, args.ownership)
            comparison = compare_reports(old, new)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            atomic = args.output.with_suffix(args.output.suffix + ".tmp")
            atomic.write_text(json.dumps(comparison, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            atomic.replace(args.output)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            parser.error(str(exc))
        print(f"JSON: {args.output}")
        print(
            f"New: {len(comparison['findings']['new'])}; "
            f"resolved: {len(comparison['findings']['resolved'])}; "
            f"unchanged: {len(comparison['findings']['unchanged'])}"
        )
        return 0
    if argv and argv[0] == "import":
        parser = argparse.ArgumentParser(
            prog="srfc import",
            description="Import cloud/container inventory, SBOMs, and scanner findings.",
        )
        parser.add_argument("report", type=Path, help="Base srfc report.json")
        parser.add_argument("--cloud", action="append", nargs=2, metavar=("PROVIDER", "PATH"), default=[])
        parser.add_argument("--sbom", action="append", type=Path, default=[])
        parser.add_argument("--findings", action="append", nargs=2, metavar=("SOURCE", "PATH"), default=[])
        parser.add_argument("-o", "--output", type=Path, default=Path("srfc-imported"))
        args = parser.parse_args(argv[1:])
        try:
            report = json.loads(args.report.read_text(encoding="utf-8"))
            cloud = [(path, provider) for provider, path in args.cloud]
            merge_inventory(report, cloud_paths=cloud, sbom_paths=args.sbom)
            merge_imported_findings(report, [(source, path) for source, path in args.findings])
            export_reports(report, args.output, include_pdf=True)
        except (OSError, ValueError, json.JSONDecodeError, RuntimeError) as exc:
            parser.error(str(exc))
        print(f"JSON: {args.output / 'report.json'}")
        print(f"PDF: {args.output / 'report.pdf'}")
        return 0
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.active and not args.authorized:
        parser.error("--active requires --authorized: scan only assets you own or may assess")
    if args.include_discovered and not args.active:
        parser.error("--include-discovered requires --active")
    if args.recon_wide and not args.active:
        parser.error("--recon-wide requires --active --authorized")
    if args.recon_wide and args.wordlist:
        parser.error("--recon-wide cannot be combined with --wordlist; it already supplies a built-in profile")
    if args.nmap and not args.active:
        parser.error("--nmap requires --active --authorized")
    if args.cve and not args.nmap:
        parser.error("--cve requires --nmap because it correlates probed package versions")
    if args.web and not args.active:
        parser.error("--web requires --active --authorized")
    if args.web_url and not args.web:
        parser.error("--web-url requires --web")
    if not args.web and (args.web_max_pages != 20 or args.web_seconds != 30):
        parser.error("--web-max-pages and --web-seconds require --web")
    if args.web_follow_links and not args.web:
        parser.error("--web-follow-links requires --web")
    if args.web and (not 10 <= args.web_max_pages <= 200 or not 10 <= args.web_seconds <= 300):
        parser.error("--web-max-pages must be 10-200 and --web-seconds must be 10-300")
    if not 1 <= args.workers <= 32:
        parser.error("--workers must be between 1 and 32")
    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 120:
        parser.error("--timeout must be greater than 0 and at most 120")
    if not math.isfinite(args.nmap_timeout) or not 1 <= args.nmap_timeout <= 600:
        parser.error("--nmap-timeout must be between 1 and 600 seconds")
    try:
        seeds = list(dict.fromkeys(normalize_host(target) for target in args.targets))
        web_urls = [normalize_url(url) for url in args.web_url]
        if any(urllib.parse.urlsplit(url).hostname not in seeds for url in web_urls):
            parser.error("--web-url host must be an explicit seed target; redirects never authorize another origin")
        if args.web and not web_urls:
            web_urls = [normalize_url(f"https://[{seed}]/" if ":" in seed else f"https://{seed}/")
                        for seed in seeds]
        if not len(seeds) <= args.max_hosts <= 10000:
            parser.error("--max-hosts must cover all seed targets and be at most 10000")
        labels = list(RECON_LABELS) if args.recon_wide else []
        if args.wordlist:
            labels = list(dict.fromkeys(
                line.split("#", 1)[0].strip()
                for line in args.wordlist.read_text(encoding="utf-8").splitlines()
                if line.split("#", 1)[0].strip()
            ))
            for label in labels:
                normalize_host(f"{label}.example.com")
                if label.startswith(".") or label.endswith("."):
                    raise ValueError(f"Invalid wordlist label: {label!r}")
                for seed in seeds:
                    if not is_ip(seed):
                        normalize_host(f"{label}.{seed}")
        if args.recon_wide:
            args.include_discovered = True
            args.ports = parse_ports(RECON_PORTS)
            args.tls_ports = parse_ports("443,465,993,995,8443")
        nmap_executable = find_nmap() if args.nmap else None
    except (ValueError, OSError, UnicodeError) as exc:
        parser.error(str(exc))
    print(
        f"srfc: {'authorized active' if args.active else 'DNS + public sources only'}; "
        f"{len(seeds)} seed(s); max {args.max_hosts} hosts",
        file=sys.stderr,
    )
    try:
        def progress(message: str) -> None:
            print(f"srfc: {message}", file=sys.stderr)

        report = inventory(
            seeds, active=args.active, include_discovered=args.include_discovered,
            ports=args.ports, tls_ports=set(args.tls_ports), timeout=args.timeout,
            workers=args.workers, max_hosts=args.max_hosts, use_ct=not args.no_ct,
            labels=labels,
            progress=progress,
        )
        if nmap_executable:
            enrich_services(report, nmap_executable, args.nmap_timeout, progress)
        enrich_fingerprints(report)
        if args.cve:
            progress("Correlating versioned package fingerprints with OSV")
            correlate_report(report, args.timeout)
            progress("Enriching CVE matches with CISA KEV and FIRST EPSS")
            try:
                enrich_findings(report, args.timeout)
                prioritize_cves(report)
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                report["warnings"].append(f"Risk feed enrichment failed: {exc}")
        report["scope"]["public_enrichment"] = False
        report["dns_records"] = []
        report["ip_inventory"] = build_ip_inventory(report)
        report["summary"]["unique_public_ips"] = len(report["ip_inventory"])
        if not args.no_enrich:
            enrich_report(report, args.timeout, args.workers, progress)
        if args.company or args.company_web:
            company_context(report, args.timeout, args.company_web, progress)
        if args.web:
            enrich_web(
                report, list(dict.fromkeys(web_urls)), args.web_max_pages,
                args.web_seconds, args.web_follow_links,
            )
        save_reports(report, args.output)
    except KeyboardInterrupt:
        print("srfc: interrupted; no complete report produced", file=sys.stderr)
        return 130
    except OSError as exc:
        print(f"srfc: failed: {exc}", file=sys.stderr)
        return 1
    for warning in report["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"JSON: {args.output / 'report.json'}")
    print(f"HTML: {args.output / 'report.html'}")
    print(f"IP inventory CSV: {args.output / 'ip-inventory.csv'}")
    print(
        f"{report['summary']['candidates']} candidates; "
        f"{report['summary']['hosts_with_public_addresses']} hosts with public addresses; "
        + (
            f"{report['summary']['open_tcp_endpoints']} open / "
            f"{report['summary']['tcp_endpoints_checked']} checked TCP endpoints"
            if args.active else "active checks disabled"
        )
    )
    return 2 if report["warnings"] else 0
