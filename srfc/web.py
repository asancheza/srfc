import base64
import http.client
import json
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import deque
from html.parser import HTMLParser

from .core import PinnedHTTPConnection, PinnedHTTPSConnection, normalize_host, resolve_host


BODY_LIMIT = 512 * 1024
SENSITIVE_ROUTE = re.compile(
    r"(?:logout|signout|delete|remove|destroy|checkout|payment|purchase|unsubscribe|"
    r"reset|recover|forgot)", re.I,
)
SENSITIVE_QUERY = re.compile(r"(?:token|secret|password|session|code|state|action|command|delete)", re.I)
AUTH_ROUTE = re.compile(r"(?:login|signin|sign-in|oauth|saml|authorize|sso)", re.I)
MARKDOWN_LINK = re.compile(r"\[[^\]\r\n]{1,200}\]\(([^)\s]{1,2048})\)")
PLAIN_URL = re.compile(r"https?://[^\s<>{}\[\]\"')]{1,2048}", re.I)
JS_ENDPOINTS = (
    ("GET", re.compile(r"""(?:fetch)\s*\(\s*["']([^"']{1,2048})["']""", re.I)),
    ("GET", re.compile(r"""(?:axios|get|XMLHttpRequest\.prototype\.open)\s*(?:\.get)?\s*\(\s*["']([^"']{1,2048})["']""", re.I)),
    ("POST", re.compile(r"""(?:axios|(?:\$\.)?)\.?(?:post)\s*\(\s*["']([^"']{1,2048})["']""", re.I)),
    ("UNKNOWN", re.compile(r"""(?:url|endpoint|graphqlEndpoint)\s*:\s*["']([^"']{1,2048})["']""", re.I)),
)
JS_API_PATH = re.compile(
    r"""["'](\/(?:api|graphql|rest|v\d+|search|cart|checkout|account|customer|session|login|register)[^"'` ]{0,2048})["']""",
    re.I,
)


def normalize_url(value: str) -> str:
    parts = urllib.parse.urlsplit(value)
    if len(value) > 8192 or parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        raise ValueError("Expected an HTTP(S) URL without embedded credentials")
    host = normalize_host(parts.hostname)
    port = parts.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid web port")
    authority = f"[{host}]" if ":" in host else host
    default = 443 if parts.scheme == "https" else 80
    if port and port != default:
        authority += f":{port}"
    if any(ord(char) < 32 for char in value) or "\\" in value:
        raise ValueError("Invalid URL characters")
    return urllib.parse.urlunsplit((parts.scheme, authority, parts.path or "/", parts.query, ""))


def origin(value: str) -> tuple:
    parts = urllib.parse.urlsplit(value)
    return parts.scheme, parts.hostname, parts.port or (443 if parts.scheme == "https" else 80)


def safe_url(value: str) -> str:
    parts = urllib.parse.urlsplit(normalize_url(value))
    path = "/".join(
        "[redacted]" if len(segment) > 32 or "@" in urllib.parse.unquote(segment) else segment
        for segment in parts.path.split("/")
    )
    query = urllib.parse.urlencode([
        (key if re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", key) else "parameter", "[redacted]")
        for key, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=100)
    ])
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, query, ""))


def _read_public_url(url: str, timeout: float) -> tuple[bytes, dict]:
    parts = urllib.parse.urlsplit(normalize_url(url))
    asset = resolve_host(parts.hostname, ["web_scope"])
    if not asset["addresses"]:
        raise OSError("No globally routable address for web target")
    address = asset["addresses"][0]
    port = parts.port or (443 if parts.scheme == "https" else 80)
    connection_type = PinnedHTTPSConnection if parts.scheme == "https" else PinnedHTTPConnection
    connection = connection_type(parts.hostname, address, port, timeout)
    try:
        connection.request("GET", urllib.parse.urlunsplit(("", "", parts.path, parts.query, "")),
                           headers={"User-Agent": "Mozilla/5.0", "Accept-Encoding": "identity"})
        response = connection.getresponse()
        body = response.read(BODY_LIMIT + 1)
        if len(body) > BODY_LIMIT:
            raise OSError("Web response exceeded 512 KiB")
        if response.getheader("Content-Encoding", "identity").lower() != "identity":
            raise OSError("Unsupported compressed web response")
        return body, {
            "status": response.status,
            "content_type": response.getheader("Content-Type", "").split(";")[0].lower(),
            "bytes": len(body), "location": response.getheader("Location"),
        }
    finally:
        connection.close()


def read_public_url(url: str, timeout: float) -> tuple[bytes, dict]:
    with tempfile.TemporaryFile() as output:
        try:
            process = subprocess.run(
                [sys.executable, "-m", "srfc.web"],
                input=json.dumps({"url": normalize_url(url), "timeout": timeout}).encode(),
                stdout=output, stderr=subprocess.DEVNULL, timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise OSError("Web fetch exceeded its wall-clock deadline") from exc
        if process.returncode:
            raise OSError("Web fetch failed")
        output.seek(0)
        data = output.read(BODY_LIMIT * 2 + 1)
        if len(data) > BODY_LIMIT * 2:
            raise OSError("Web fetch output exceeded its limit")
        result = json.loads(data)
        return base64.b64decode(result["body"], validate=True), result["metadata"]


def same_web_site(left, right):
    left_host = left[1]
    right_host = right[1]
    same_family = (
        left_host == right_host
        or left_host == f"www.{right_host}"
        or right_host == f"www.{left_host}"
    )
    left_port = left[2]
    right_port = right[2]
    secure_upgrade = left[0] == "http" and right[0] == "https" and left_port == 80 and right_port == 443
    return (
        same_family
        and not (left[0] == "https" and right[0] == "http")
        and (left_port == right_port or secure_upgrade)
    )


def is_auth_reference(url):
    parts = urllib.parse.urlsplit(url)
    return bool(AUTH_ROUTE.search(urllib.parse.unquote(parts.path)))


class LoginPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.templates = []
        self.forms = []
        self.scripts = []
        self.inline_scripts = []
        self.brand_candidates = []
        self.form = None
        self.script = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "link":
            rel = attrs.get("rel", "").lower().split()
            href = attrs.get("href")
            if href and any(value in rel for value in ("icon", "shortcut", "apple-touch-icon")):
                self.brand_candidates.append(("icon", href))
        elif tag == "img":
            source = attrs.get("src")
            alt = attrs.get("alt", "").lower()
            element_id = attrs.get("id", "").lower()
            classes = attrs.get("class", "").lower()
            if source and (
                "logo" in alt or "brand" in alt
                or "logo" in element_id or "brand" in element_id
                or "logo" in classes or "brand" in classes
            ):
                self.brand_candidates.append(("logo", source))
        if tag == "a" and len(self.links) < 300:
            ajax_template = attrs.get("data-ajax-load-template")
            link = attrs.get("href")
            if ajax_template and len(self.templates) < 100:
                self.templates.append(ajax_template)
            if link:
                self.links.append(link)
        elif tag == "script":
            self.script = True
            source = attrs.get("src")
            if source and len(self.scripts) < 100:
                self.scripts.append(source)
        elif tag == "form" and len(self.forms) < 20:
            method = attrs.get("method", "get").upper()
            self.form = {"action": attrs.get("action", ""), "method": method if method in {"GET", "POST"} else "OTHER",
                         "input_types": []}
            self.forms.append(self.form)
        elif tag == "input" and self.form is not None and len(self.form["input_types"]) < 100:
            kind = attrs.get("type", "text").lower()
            self.form["input_types"].append(kind if kind in {
                "text", "password", "email", "hidden", "submit", "button", "checkbox",
                "radio", "number", "tel", "url", "search", "file",
            } else "other")

    def handle_endtag(self, tag):
        if tag == "form":
            self.form = None
        elif tag == "script":
            self.script = False

    def handle_data(self, data):
        if self.script and len(self.inline_scripts) < 50 and data.strip():
            self.inline_scripts.append(data[:BODY_LIMIT])


def js_endpoints(text):
    found = []
    for method, pattern in JS_ENDPOINTS:
        found.extend((method, value) for value in pattern.findall(text))
    found.extend(("UNKNOWN", value) for value in JS_API_PATH.findall(text))
    unique = []
    seen = set()
    for method, value in found:
        identity = (method, value)
        if identity not in seen and len(unique) < 500:
            seen.add(identity)
            unique.append(identity)
    return unique


def useful_endpoint_path(url):
    path = urllib.parse.urlsplit(url).path.lower()
    return not (
        path.startswith(("/static/", "/assets/", "/_astro/", "/media/", "/fonts/", "/vendor/"))
        or path.endswith((".css", ".js", ".mjs", ".cjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ico"))
    )


def form_record(url, form, allowed):
    action = normalize_url(urllib.parse.urljoin(url, form["action"] or url))
    return {
        "url": safe_url(url), "action": safe_url(action), "method": form["method"],
        "input_types": form["input_types"], "submitted": False,
        "action_in_scope": origin(action) in allowed,
    }


def discover_site(
    seed: str, *, fetch=read_public_url, max_pages=20, depth=2, seconds=30,
    follow_links=False,
) -> dict:
    seed = normalize_url(seed)
    allowed = {origin(seed)}
    base = urllib.parse.urlunsplit((*urllib.parse.urlsplit(seed)[:2], "/", "", ""))
    queue = deque([(seed, 0), (urllib.parse.urljoin(base, "robots.txt"), 0),
                   (urllib.parse.urljoin(base, "sitemap.xml"), 0),
                   (urllib.parse.urljoin(base, "llms.txt"), 0),
                   (urllib.parse.urljoin(base, "llms-full.txt"), 0),
                   (urllib.parse.urljoin(base, "openapi.json"), 0),
                   (urllib.parse.urljoin(base, "swagger.json"), 0),
                   (urllib.parse.urljoin(base, "graphql"), 0)])
    result = {"seed": safe_url(seed), "pages": [], "logins": [], "external_auth": [],
              "external_links": [], "http_errors": [], "referenced_urls": [], "endpoints": [], "forms": [],
              "brand": None, "errors": [], "requests": 0, "limited": False, "_candidate_urls": []}
    visited = set()
    deadline = time.monotonic() + seconds

    def record_external(url, current):
        candidate = {
            "url": safe_url(url), "source": safe_url(current),
            "status": "external_reference_not_visited",
        }
        if candidate not in result["external_links"] and len(result["external_links"]) < 100:
            result["external_links"].append(candidate)

    def enqueue(raw, current, level, priority=False):
        try:
            raw_parts = urllib.parse.urlsplit(raw.strip())
            if raw_parts.scheme and raw_parts.scheme.lower() not in {"http", "https"}:
                return
            url = normalize_url(urllib.parse.urljoin(current, raw))
            linked_origin = origin(url)
            if linked_origin not in allowed:
                record_external(url, current)
                if is_auth_reference(url):
                    candidate = {"url": safe_url(url), "source": safe_url(current),
                                 "status": "external_reference_not_visited"}
                    if candidate not in result["external_auth"] and len(result["external_auth"]) < 100:
                        result["external_auth"].append(candidate)
                return
            if url not in result["_candidate_urls"] and len(result["_candidate_urls"]) < 10000:
                result["_candidate_urls"].append(url)
            parts = urllib.parse.urlsplit(url)
            keys = urllib.parse.parse_qs(parts.query, max_num_fields=100)
            if SENSITIVE_ROUTE.search(urllib.parse.unquote(parts.path)) or any(SENSITIVE_QUERY.search(k) for k in keys):
                return
            if level <= depth and url not in visited and (follow_links or priority):
                if len(queue) < max_pages * 4:
                    if priority:
                        queue.appendleft((url, level))
                    else:
                        queue.append((url, level))
                else:
                    result["limited"] = True
        except ValueError:
            result["errors"].append({"url": safe_url(current), "error": "Invalid linked URL omitted"})

    while queue and result["requests"] < max_pages and time.monotonic() < deadline:
        url, level = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        parts = urllib.parse.urlsplit(url)
        if SENSITIVE_ROUTE.search(urllib.parse.unquote(parts.path)):
            continue
        result["requests"] += 1
        try:
            body, metadata = fetch(url, min(5, max(0.1, deadline - time.monotonic())))
            if len(body) > BODY_LIMIT:
                raise OSError("Web response exceeded 512 KiB")
            page = {"url": safe_url(url), **{key: metadata[key] for key in ["status", "content_type", "bytes"]}}
            result["pages"].append(page)
            if metadata["status"] >= 400:
                result["http_errors"].append({
                    "url": safe_url(url), "status": metadata["status"],
                    "content_type": metadata["content_type"],
                })
            if 300 <= metadata["status"] < 400 and metadata.get("location"):
                try:
                    destination = normalize_url(urllib.parse.urljoin(url, metadata["location"]))
                    destination_origin = origin(destination)
                    if any(same_web_site(allowed_origin, destination_origin) for allowed_origin in allowed):
                        allowed.add(destination_origin)
                        enqueue(destination, url, level, priority=True)
                    elif is_auth_reference(destination):
                        result["external_auth"].append({
                            "url": safe_url(destination), "source": safe_url(url),
                            "status": "external_reference_not_visited",
                        })
                    else:
                        record_external(destination, url)
                except ValueError:
                    result["errors"].append({"url": safe_url(url), "error": "Invalid redirect omitted"})
                continue
            if not 200 <= metadata["status"] < 300:
                continue
            if metadata["content_type"] in {
                "image/png", "image/jpeg", "image/webp", "image/gif", "image/x-icon", "image/vnd.microsoft.icon",
            }:
                if len(body) <= 128 * 1024 and result["brand"] is None:
                    result["brand"] = {
                        "url": safe_url(url),
                        "content_type": metadata["content_type"],
                        "data": base64.b64encode(body).decode(),
                    }
                continue
            if "json" in metadata["content_type"]:
                try:
                    api_document = json.loads(body.decode("utf-8", errors="strict"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    api_document = None
                if isinstance(api_document, dict):
                    spec_paths = api_document.get("paths")
                    if isinstance(spec_paths, dict) and (
                        api_document.get("openapi") or api_document.get("swagger")
                    ):
                        for raw_path, methods in list(spec_paths.items())[:500]:
                            if not isinstance(raw_path, str) or not isinstance(methods, dict):
                                continue
                            for method in methods:
                                if method.lower() not in {"get", "post", "put", "patch", "delete", "options", "head"}:
                                    continue
                                endpoint_url = normalize_url(urllib.parse.urljoin(url, raw_path))
                                if origin(endpoint_url) not in allowed:
                                    continue
                                endpoint = {
                                    "url": safe_url(endpoint_url), "method": method.upper(),
                                    "source": safe_url(url), "kind": "openapi",
                                }
                                if endpoint not in result["endpoints"] and len(result["endpoints"]) < 1000:
                                    result["endpoints"].append(endpoint)
                                    if method.lower() == "get":
                                        enqueue(endpoint_url, url, level + 1, priority=True)
                    graphql_schema = (
                        ((api_document.get("data") or {}).get("__schema"))
                        if isinstance(api_document.get("data"), dict) else None
                    )
                    if graphql_schema:
                        endpoint = {
                            "url": safe_url(url), "method": "GET",
                            "source": safe_url(url), "kind": "graphql_schema",
                        }
                        if endpoint not in result["endpoints"]:
                            result["endpoints"].append(endpoint)
                continue
            if parts.path.endswith("robots.txt"):
                for line in body.decode("utf-8", errors="replace").splitlines():
                    if line.lower().startswith("sitemap:"):
                        enqueue(line.split(":", 1)[1].strip(), url, level + 1)
            elif "xml" in metadata["content_type"] or parts.path.endswith(".xml"):
                if b"<!DOCTYPE" in body.upper() or b"<!ENTITY" in body.upper():
                    raise ValueError("Sitemap entities and DTDs are forbidden")
                for element in ET.fromstring(body).iter():
                    if element.tag.rsplit("}", 1)[-1] == "loc" and element.text:
                        linked = normalize_url(urllib.parse.urljoin(url, element.text.strip()))
                        if origin(linked) in allowed:
                            safe = safe_url(linked)
                            if safe not in result["referenced_urls"] and len(result["referenced_urls"]) < 2000:
                                result["referenced_urls"].append(safe)
                            enqueue(linked, url, level + 1, priority=urllib.parse.urlsplit(linked).path.endswith(".xml"))
            elif parts.path.endswith(("llms.txt", "llms-full.txt")) or (
                metadata["content_type"].startswith("text/")
                and parts.path.endswith(".txt")
            ):
                text = body.decode("utf-8", errors="replace")
                candidates = MARKDOWN_LINK.findall(text) + PLAIN_URL.findall(text)
                for candidate in candidates[:500]:
                    linked = normalize_url(urllib.parse.urljoin(url, candidate))
                    if origin(linked) in allowed:
                        safe = safe_url(linked)
                        if safe not in result["referenced_urls"] and len(result["referenced_urls"]) < 500:
                            result["referenced_urls"].append(safe)
                        enqueue(linked, url, level + 1)
                    else:
                        record_external(linked, url)
            elif metadata["content_type"] in {"text/html", "application/xhtml+xml"}:
                parser = LoginPage()
                parser.feed(body.decode("utf-8", errors="replace"))
                candidates = sorted(
                    parser.brand_candidates,
                    key=lambda item: (
                        0 if urllib.parse.urlsplit(item[1]).path.lower().endswith((".png", ".webp", ".jpg", ".jpeg", ".gif", ".ico"))
                        else 1,
                        0 if item[0] == "logo" else 1,
                    ),
                )
                for _, candidate in reversed(candidates[:3]):
                    enqueue(candidate, url, level + 1, priority=True)
                for form in parser.forms:
                    record = form_record(url, form, allowed)
                    result["forms"].append(record)
                    if "password" in form["input_types"]:
                        result["logins"].append(record)
                    if form["method"] == "GET":
                        enqueue(form["action"] or url, url, level + 1, priority=True)
                for script in parser.scripts:
                    enqueue(script, url, level + 1, priority=True)
                for template in parser.templates:
                    enqueue(template, url, level + 1, priority=True)
                for link in parser.links:
                    enqueue(link, url, level + 1)
                for inline in parser.inline_scripts:
                    for method, endpoint in js_endpoints(inline):
                        linked = normalize_url(urllib.parse.urljoin(url, endpoint))
                        if origin(linked) in allowed and useful_endpoint_path(linked):
                            candidate = {
                                "url": safe_url(linked), "method": method,
                                "source": safe_url(url), "kind": "inline_javascript",
                            }
                            if candidate not in result["endpoints"] and len(result["endpoints"]) < 1000:
                                result["endpoints"].append(candidate)
                                enqueue(linked, url, level + 1, priority=True)
            elif (
                "javascript" in metadata["content_type"]
                or parts.path.lower().endswith((".js", ".mjs", ".cjs"))
            ):
                for method, endpoint in js_endpoints(body.decode("utf-8", errors="replace")):
                    try:
                        linked = normalize_url(urllib.parse.urljoin(url, endpoint))
                    except ValueError:
                        continue
                    if origin(linked) not in allowed or not useful_endpoint_path(linked):
                        continue
                    candidate = {
                        "url": safe_url(linked), "method": method,
                        "source": safe_url(url), "kind": "javascript",
                    }
                    if candidate not in result["endpoints"] and len(result["endpoints"]) < 1000:
                        result["endpoints"].append(candidate)
                        enqueue(linked, url, level + 1, priority=True)
        except (OSError, ValueError, http.client.HTTPException, ET.ParseError):
            result["errors"].append({"url": safe_url(url), "error": "Fetch or parse failed; response not retained"})
    result["limited"] = result["limited"] or bool(queue)
    return result


def enrich_web(
    report: dict, urls: list[str], max_pages: int = 20, seconds: int = 30,
    follow_links: bool = False,
) -> None:
    started = time.monotonic()
    sites = []
    requests = 0
    for url in urls:
        remaining = seconds - (time.monotonic() - started)
        if requests >= max_pages or remaining <= 0:
            report["warnings"].append("Web discovery reached its global request/time budget")
            break
        site = discover_site(
            url, max_pages=max_pages - requests, seconds=remaining,
            follow_links=follow_links,
        )
        site.pop("_candidate_urls", None)
        sites.append(site)
        report["sources"].append({"type": "web_discovery", "domain": urllib.parse.urlsplit(url).hostname,
                                  "status": "partial" if site["errors"] or site["limited"] else "ok"})
        requests += site["requests"]
        if site["errors"] or site["limited"]:
            report["warnings"].append(f"Web discovery incomplete for {site['seed']}")
    report["web"] = {"sites": sites, "requests": requests, "javascript": True}
    report["scope"]["web_discovery"] = {
        "max_requests": max_pages, "seconds": seconds, "depth": 2,
        "follow_generic_links": follow_links,
    }
    report["limitations"].append(
        "Web discovery sends bounded GET requests within each exact origin, never submits forms, "
        "and by default reads only seed, manifest, script and AJAX-template paths rather than arbitrary linked pages. "
        "It downloads but does not execute JavaScript. Same-origin JS may expose endpoints, but client-only workflows "
        "can remain undiscovered. Bodies and input values are not exported."
    )


if __name__ == "__main__":
    try:
        request = json.loads(sys.stdin.buffer.read(16384))
        body, metadata = _read_public_url(request["url"], request["timeout"])
        print(json.dumps({"body": base64.b64encode(body).decode(), "metadata": metadata}))
    except (OSError, ValueError, http.client.HTTPException):
        sys.exit(2)
