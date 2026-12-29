import json
import re
import urllib.parse
from datetime import datetime, timezone
from html.parser import HTMLParser

from .core import PinnedHTTPSConnection, USER_AGENT, is_ip, normalize_host, resolve_host
from .enrich import SOURCE_ERRORS, fetch_json, query_dns


ROLE_MAILBOXES = {
    "info", "contact", "support", "help", "hello", "sales", "press", "media",
    "security", "abuse", "privacy", "legal", "dpo", "admin", "webmaster",
    "billing", "partners", "partnerships", "office", "enquiries", "inquiries",
    "dmarc", "tlsrpt",
}
EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})(?![\w.-])")
CONTACT_PATHS = {"contact", "contact-us", "about", "about-us", "company", "privacy", "legal"}
MAX_BODY = 512 * 1024


class PublicPage(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.title = []
        self.description = None
        self.organizations = []
        self.contacts = set()
        self.in_title = False
        self.script_type = None
        self.script = []
        self.ignored = 0

    def collect_contacts(self, text):
        for match in EMAIL.findall(text):
            email = match.lower()
            if email.split("@", 1)[0] in ROLE_MAILBOXES:
                self.contacts.add(email)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "title":
            self.in_title = True
        if tag == "meta" and attrs.get("name", "").lower() == "description":
            self.description = attrs.get("content", "")[:1000]
        if tag == "a":
            href = attrs.get("href", "")
            if href.lower().startswith("mailto:"):
                self.collect_contacts(urllib.parse.unquote(href[7:].split("?", 1)[0]))
            else:
                self.links.append(href)
        if tag in {"script", "style"}:
            self.ignored += 1
        if tag == "script":
            self.script_type = attrs.get("type", "").lower()
            self.script = []

    def handle_data(self, text):
        if self.in_title:
            self.title.append(text)
        if self.script_type == "application/ld+json":
            self.script.append(text)
        if not self.ignored:
            self.collect_contacts(text)

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        if tag == "script":
            if self.script_type == "application/ld+json":
                try:
                    data = json.loads("".join(self.script))
                except ValueError:
                    data = None
                self.collect_organizations(data)
            self.script_type = None
        if tag in {"script", "style"}:
            self.ignored = max(0, self.ignored - 1)

    def collect_organizations(self, data, depth=0):
        if depth > 20:
            return
        if isinstance(data, list):
            for item in data:
                self.collect_organizations(item, depth + 1)
        elif isinstance(data, dict):
            types = data.get("@type", [])
            types = types if isinstance(types, list) else [types]
            if "Organization" in types or "Corporation" in types:
                org = {
                    key: value[:1000] for key in ("name", "legalName", "url")
                    if isinstance((value := data.get(key)), str)
                }
                if org:
                    self.organizations.append(org)
                if isinstance(data.get("email"), str):
                    self.collect_contacts(data["email"])
            for value in data.values():
                if isinstance(value, (dict, list)):
                    self.collect_organizations(value, depth + 1)


def read_public_page(host, path, timeout):
    asset = resolve_host(host, ["public_website"])
    if not asset["addresses"]:
        raise ValueError(f"No public address for {host}: {asset['dns_error'] or 'excluded addresses'}")
    connection = PinnedHTTPSConnection(host, asset["addresses"][0], 443, timeout)
    try:
        connection.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "text/html,text/plain"})
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(f"HTTPS {response.status}; redirects are not followed")
        mime = response.headers.get_content_type()
        if mime not in {"text/html", "text/plain"}:
            raise ValueError(f"Unsupported content type: {mime}")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise ValueError("Compressed responses are not processed")
        body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise ValueError("Page exceeded 512 KiB; not parsed")
        charset = response.headers.get_content_charset() or "utf-8"
        try:
            return body.decode(charset, errors="replace")
        except LookupError as exc:
            raise ValueError(f"Unknown page encoding: {charset}") from exc
    finally:
        connection.close()


def domain_registration(host, timeout):
    url = f"https://rdap.org/domain/{urllib.parse.quote(host)}"
    result = {"domain": host, "source": url, "status": "ok"}
    try:
        data = fetch_json(url, timeout)
        if not isinstance(data.get("ldhName"), str) or normalize_host(data["ldhName"]) != host:
            raise ValueError("RDAP domain does not match the queried domain")
        result["registration_status"] = data.get("status", [])
        result["events"] = [
            {"action": row.get("eventAction"), "date": row.get("eventDate")}
            for row in data.get("events", []) if isinstance(row, dict)
        ]
        result["dnssec"] = data.get("secureDNS", {}).get("delegationSigned")
        result["nameservers"] = [
            row["ldhName"] for row in data.get("nameservers", [])
            if isinstance(row, dict) and isinstance(row.get("ldhName"), str)
        ]
        result["registrar"] = []
        for entity in data.get("entities", []):
            if not isinstance(entity, dict) or "registrar" not in entity.get("roles", []):
                continue
            card = entity.get("vcardArray", [])
            if len(card) == 2 and isinstance(card[1], list):
                result["registrar"].extend(
                    row[3] for row in card[1]
                    if isinstance(row, list) and len(row) == 4 and row[0] == "fn" and isinstance(row[3], str)
                )
    except SOURCE_ERRORS as exc:
        result.update({"status": "error", "error": str(exc)})
    return result


def company_context(report, timeout, website=False, progress=None):
    result = {"domain_registration": [], "mail_policies": [], "websites": [],
              "contacts": [], "organizations": [], "website_enabled": website}
    for host in report["scope"]["seeds"]:
        if is_ip(host):
            continue
        if progress:
            progress(f"Collecting domain registration and mail policies for {host}")
        result["domain_registration"].append(domain_registration(host, timeout))
        for name in (f"_dmarc.{host}", f"_mta-sts.{host}", f"_smtp._tls.{host}"):
            policy = query_dns(name, "TXT", timeout)
            result["mail_policies"].append(policy)
            for record in policy["records"]:
                if record["type"] != 16:
                    continue
                for contact in EMAIL.findall(record["data"]):
                    if contact.split("@", 1)[0].lower() in ROLE_MAILBOXES:
                        result["contacts"].append({
                            "email": contact.lower(), "source": policy["source"],
                            "confidence": "published_role_mailbox_not_verified",
                        })
        if not website:
            continue
        # Only the seed's HTTPS pages; no external links or redirects, no crawling.
        paths = ["/", "/.well-known/security.txt"]
        fetched = set()
        while paths and len(fetched) < 5:
            path = paths.pop(0)
            if path in fetched:
                continue
            fetched.add(path)
            url = f"https://{host}{path}"
            page = {"url": url, "status": "ok"}
            try:
                text = read_public_page(host, path, timeout)
                parser = PublicPage()
                parser.feed(text)
                page["title"] = " ".join("".join(parser.title).split())[:300]
                page["description"] = parser.description
                for contact in sorted(parser.contacts):
                    result["contacts"].append({
                        "email": contact, "source": url,
                        "confidence": "published_role_mailbox_not_verified",
                    })
                for org in parser.organizations:
                    result["organizations"].append({
                        **org, "source": url, "confidence": "website_self_declared",
                    })
                for href in parser.links:
                    link = urllib.parse.urlsplit(urllib.parse.urljoin(url, href))
                    if (link.scheme == "https" and link.hostname == host
                        and not link.username and not link.password and link.port in {None, 443}
                        and not link.query and link.path.strip("/").lower() in CONTACT_PATHS
                        and link.path not in fetched and link.path not in paths):
                        paths.append(link.path)
            except SOURCE_ERRORS as exc:
                page.update({"status": "error", "error": str(exc)})
            result["websites"].append(page)
    report["company"] = result
    report["scope"]["company_context"] = True
    report["scope"]["public_website_get"] = website
    for item in result["domain_registration"] + result["mail_policies"] + result["websites"]:
        if item["status"] == "error":
            report["warnings"].append(f"Company context {item.get('source', item.get('url'))}: {item['error']}")
    report["summary"]["published_role_mailboxes"] = len({item["email"] for item in result["contacts"]})
    report["limitations"].extend([
        "Company names from website metadata are self-declared; registrar and network holder are not the target company.",
        "Only explicitly published role mailboxes are retained; no personal email harvesting or guessed addresses.",
        "Website collection, if enabled, performs at most five HTTPS GET requests per seed without redirects.",
        "Missing DNS mail policies are observations, not a complete email security assessment.",
    ])
    report["finished_at"] = datetime.now(timezone.utc).isoformat()
