#!/usr/bin/env python3

import argparse
import asyncio
import json
import re
import socket
import time
from collections import defaultdict
from pathlib import Path
from urllib.parse import (
    urljoin,
    urlparse,
    parse_qs,
    urldefrag,
)

import aiohttp


# ============================================================
# CONFIGURATION
# ============================================================

USER_AGENT = "Authorized-Recon-Tool/2.0"

REQUEST_TIMEOUT = 15
CONCURRENCY = 10

MAX_SUBDOMAINS = 1000
MAX_ENDPOINTS_PER_DOMAIN = 3000

# Keep requests polite.
REQUEST_DELAY = 0.05

INTERESTING_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/swagger.json",
    "/openapi.json",
    "/swagger/v1/swagger.json",
    "/api",
    "/api/",
    "/graphql",
]

SKIP_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".zip",
    ".rar",
    ".7z",
    ".pdf",
}


# ============================================================
# GENERAL HELPERS
# ============================================================

def normalize_domain(value):
    value = value.strip()

    if not value:
        return None

    if "://" in value:
        parsed = urlparse(value)
        host = parsed.hostname
    else:
        # Remove accidental path.
        value = value.split("/")[0]
        host = value.split(":")[0]

    if not host:
        return None

    host = host.strip().lower().rstrip(".")

    return host


def normalize_url(url):
    url = url.strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    url, _ = urldefrag(url)

    parsed = urlparse(url)

    return parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        path=parsed.path or "/",
        fragment=""
    ).geturl()


def clean_url(url):
    try:
        url, _ = urldefrag(url)

        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return None

        if not parsed.hostname:
            return None

        path = parsed.path or "/"

        return parsed._replace(
            path=path,
            fragment=""
        ).geturl()

    except Exception:
        return None


def same_scope(url, root_domain):
    try:
        host = (urlparse(url).hostname or "").lower()

        return (
            host == root_domain
            or host.endswith("." + root_domain)
        )

    except Exception:
        return False


def get_path_extension(url):
    path = urlparse(url).path.lower()

    if "." not in path:
        return ""

    return "." + path.rsplit(".", 1)[-1]


def should_skip_url(url):
    extension = get_path_extension(url)

    return extension in SKIP_EXTENSIONS


def extract_parameters(url):
    try:
        query = urlparse(url).query

        if not query:
            return []

        return sorted(
            parse_qs(
                query,
                keep_blank_values=True
            ).keys()
        )

    except Exception:
        return []


# ============================================================
# DNS
# ============================================================

def resolve_host(host):
    """
    More reliable than gethostbyname().
    Uses getaddrinfo() and supports IPv4/IPv6.
    """

    addresses = set()

    try:
        results = socket.getaddrinfo(
            host,
            443,
            type=socket.SOCK_STREAM
        )

        for result in results:

            sockaddr = result[4]

            if sockaddr:
                addresses.add(
                    sockaddr[0]
                )

    except socket.gaierror:
        pass

    except Exception:
        pass

    return sorted(addresses)


# ============================================================
# CERTIFICATE TRANSPARENCY SUBDOMAIN DISCOVERY
# ============================================================

async def discover_subdomains(
    session,
    root_domain
):

    found = {
        root_domain
    }

    url = (
        "https://crt.sh/"
        "?q=%25."
        + root_domain
        + "&output=json"
    )

    try:

        async with session.get(
            url,
            timeout=aiohttp.ClientTimeout(
                total=25
            ),
            ssl=False
        ) as response:

            if response.status != 200:

                print(
                    f"[!] crt.sh returned HTTP "
                    f"{response.status}"
                )

                return found

            text = await response.text()

            try:
                data = json.loads(text)

            except json.JSONDecodeError:
                print(
                    "[!] crt.sh returned invalid JSON"
                )
                return found

            for item in data:

                names = item.get(
                    "name_value",
                    ""
                )

                for name in names.splitlines():

                    name = (
                        name
                        .strip()
                        .lower()
                        .rstrip(".")
                    )

                    if name.startswith("*."):
                        name = name[2:]

                    if (
                        name == root_domain
                        or name.endswith(
                            "." + root_domain
                        )
                    ):

                        if (
                            "*" not in name
                            and len(found)
                            < MAX_SUBDOMAINS
                        ):
                            found.add(name)

    except Exception as exc:

        print(
            "[!] Subdomain discovery error:",
            exc
        )

    return found


# ============================================================
# LIVE HOST CHECK
# ============================================================

async def check_live_host(
    session,
    host,
    semaphore
):

    async with semaphore:

        # Try HTTPS first.
        urls = [
            f"https://{host}/",
            f"http://{host}/",
        ]

        for url in urls:

            try:

                await asyncio.sleep(
                    REQUEST_DELAY
                )

                start = time.perf_counter()

                async with session.get(
                    url,
                    allow_redirects=True,
                    ssl=False
                ) as response:

                    elapsed = (
                        time.perf_counter()
                        - start
                    )

                    return {
                        "host": host,
                        "url": str(
                            response.url
                        ),
                        "status":
                            response.status,
                        "content_type":
                            response.headers.get(
                                "content-type",
                                ""
                            ),
                        "server":
                            response.headers.get(
                                "server",
                                ""
                            ),
                        "response_time":
                            round(
                                elapsed,
                                3
                            )
                    }

            except Exception:
                continue

    return None


async def find_live_hosts(
    hosts
):

    semaphore = asyncio.Semaphore(
        CONCURRENCY
    )

    timeout = aiohttp.ClientTimeout(
        total=REQUEST_TIMEOUT
    )

    connector = aiohttp.TCPConnector(
        limit=CONCURRENCY,
        ssl=False
    )

    results = []

    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers={
            "User-Agent": USER_AGENT
        }
    ) as session:

        tasks = [
            check_live_host(
                session,
                host,
                semaphore
            )
            for host in hosts
        ]

        for task in asyncio.as_completed(
            tasks
        ):

            result = await task

            if result:

                results.append(
                    result
                )

                print(
                    f"    [LIVE] "
                    f"{result['url']} "
                    f"[{result['status']}]"
                )

    # Remove duplicates.
    unique = {}

    for item in results:

        unique[
            item["host"]
        ] = item

    return list(
        unique.values()
    )


# ============================================================
# CONTENT FETCHING
# ============================================================

async def fetch(
    session,
    url,
    semaphore
):

    async with semaphore:

        try:

            await asyncio.sleep(
                REQUEST_DELAY
            )

            start = time.perf_counter()

            async with session.get(
                url,
                allow_redirects=True,
                ssl=False
            ) as response:

                content_type = (
                    response.headers.get(
                        "content-type",
                        ""
                    )
                )

                # Don't unnecessarily download binary data.
                if (
                    "text" in content_type.lower()
                    or
                    "javascript"
                    in content_type.lower()
                    or
                    "json"
                    in content_type.lower()
                    or
                    "xml"
                    in content_type.lower()
                ):

                    body = await response.text(
                        errors="ignore"
                    )

                    body = body[:500000]

                else:

                    body = ""

                elapsed = (
                    time.perf_counter()
                    - start
                )

                return {
                    "url": str(
                        response.url
                    ),
                    "status":
                        response.status,
                    "content_type":
                        content_type,
                    "headers":
                        dict(
                            response.headers
                        ),
                    "body":
                        body,
                    "response_time":
                        round(
                            elapsed,
                            3
                        )
                }

        except Exception:

            return None


# ============================================================
# LINK / ENDPOINT EXTRACTION
# ============================================================

def extract_html_links(
    base_url,
    body,
    root_domain
):

    discovered = set()

    patterns = [
        r'href\s*=\s*["\']([^"\']+)',
        r'src\s*=\s*["\']([^"\']+)',
        r'action\s*=\s*["\']([^"\']+)',
    ]

    for pattern in patterns:

        for value in re.findall(
            pattern,
            body,
            re.IGNORECASE
        ):

            try:

                absolute = urljoin(
                    base_url,
                    value
                )

                absolute = clean_url(
                    absolute
                )

                if not absolute:
                    continue

                if not same_scope(
                    absolute,
                    root_domain
                ):
                    continue

                if should_skip_url(
                    absolute
                ):
                    continue

                discovered.add(
                    absolute
                )

            except Exception:
                continue

    return discovered


def extract_js_endpoints(
    base_url,
    body,
    root_domain
):

    discovered = set()

    patterns = [

        # Absolute URLs.
        r'https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]+',

        # Relative API/path strings.
        r'["\'](\/[A-Za-z0-9_\-./?=&%:#]+)["\']',

        # Common fetch/axios style paths.
        r'(?:fetch|axios\.(?:get|post|put|delete|patch))'
        r'\s*\(\s*["\']([^"\']+)',
    ]

    for pattern in patterns:

        try:
            matches = re.findall(
                pattern,
                body,
                re.IGNORECASE
            )

        except Exception:
            continue

        for match in matches:

            if isinstance(
                match,
                tuple
            ):
                match = match[0]

            try:

                absolute = urljoin(
                    base_url,
                    match
                )

                absolute = clean_url(
                    absolute
                )

                if not absolute:
                    continue

                if not same_scope(
                    absolute,
                    root_domain
                ):
                    continue

                if should_skip_url(
                    absolute
                ):
                    continue

                discovered.add(
                    absolute
                )

            except Exception:
                continue

    return discovered


# ============================================================
# CRAWLER
# ============================================================

async def crawl_domain(
    session,
    start_urls,
    root_domain
):

    semaphore = asyncio.Semaphore(
        CONCURRENCY
    )

    queue = asyncio.Queue()

    discovered = set()
    visited = set()

    for url in start_urls:

        url = clean_url(url)

        if (
            url
            and
            same_scope(
                url,
                root_domain
            )
        ):

            discovered.add(url)

            await queue.put(url)

    endpoints = {}

    while (
        not queue.empty()
        and
        len(visited)
        < MAX_ENDPOINTS_PER_DOMAIN
    ):

        url = await queue.get()

        if url in visited:
            continue

        visited.add(url)

        result = await fetch(
            session,
            url,
            semaphore
        )

        if not result:
            continue

        final_url = clean_url(
            result["url"]
        )

        if not final_url:
            continue

        status = result["status"]

        # Only retain live/redirect responses.
        if not (
            200 <= status < 400
        ):
            continue

        endpoint = {
            "url": final_url,
            "status": status,
            "content_type":
                result["content_type"],
            "response_time":
                result["response_time"],
            "parameters":
                extract_parameters(
                    final_url
                )
        }

        endpoints[
            final_url
        ] = endpoint

        print(
            f"    [ENDPOINT] "
            f"{status} "
            f"{final_url}"
        )

        body = result["body"]

        content_type = (
            result["content_type"]
            .lower()
        )

        if not body:
            continue

        if (
            "html" in content_type
            or
            "javascript" in content_type
            or
            "json" in content_type
            or
            "text" in content_type
        ):

            links = extract_html_links(
                final_url,
                body,
                root_domain
            )

            links.update(
                extract_js_endpoints(
                    final_url,
                    body,
                    root_domain
                )
            )

            for link in links:

                if (
                    link not in discovered
                    and
                    len(discovered)
                    < MAX_ENDPOINTS_PER_DOMAIN
                ):

                    discovered.add(link)

                    await queue.put(
                        link
                    )

    return list(
        endpoints.values()
    )


# ============================================================
# PASSIVE SECURITY ANALYSIS
# ============================================================

async def analyze_endpoint(
    session,
    endpoint,
    semaphore
):

    findings = []

    url = endpoint["url"]

    async with semaphore:

        try:

            await asyncio.sleep(
                REQUEST_DELAY
            )

            async with session.get(
                url,
                allow_redirects=True,
                ssl=False
            ) as response:

                headers = {
                    key.lower(): value
                    for key, value
                    in response.headers.items()
                }

                # ------------------------------------------------
                # HTTPS
                # ------------------------------------------------

                if url.startswith(
                    "http://"
                ):

                    findings.append({
                        "severity": "MEDIUM",
                        "type":
                            "HTTP Endpoint",
                        "url": url,
                        "detail":
                            "Endpoint is accessible over HTTP."
                    })

                # ------------------------------------------------
                # Security headers
                # ------------------------------------------------

                security_headers = {
                    "strict-transport-security":
                        "HSTS",
                    "content-security-policy":
                        "Content-Security-Policy",
                    "x-content-type-options":
                        "X-Content-Type-Options",
                    "x-frame-options":
                        "X-Frame-Options",
                    "referrer-policy":
                        "Referrer-Policy",
                }

                for header, label in (
                    security_headers.items()
                ):

                    if header not in headers:

                        findings.append({
                            "severity": "LOW",
                            "type":
                                "Missing Security Header",
                            "url": url,
                            "detail":
                                f"{label} header is missing."
                        })

                # ------------------------------------------------
                # CORS
                # ------------------------------------------------

                cors = headers.get(
                    "access-control-allow-origin"
                )

                if cors == "*":

                    findings.append({
                        "severity": "MEDIUM",
                        "type":
                            "Permissive CORS",
                        "url": url,
                        "detail":
                            "Access-Control-Allow-Origin is *; review whether this is intentional."
                    })

                # ------------------------------------------------
                # Server information
                # ------------------------------------------------

                server = headers.get(
                    "server"
                )

                if server:

                    findings.append({
                        "severity": "INFO",
                        "type":
                            "Server Header",
                        "url": url,
                        "detail":
                            f"Server header exposed: {server}"
                    })

                # ------------------------------------------------
                # Cookies
                # ------------------------------------------------

                cookies = response.headers.getall(
                    "Set-Cookie",
                    []
                )

                for cookie in cookies:

                    lower = cookie.lower()

                    cookie_name = (
                        cookie.split(
                            "=",
                            1
                        )[0]
                        .strip()
                    )

                    if "secure" not in lower:

                        findings.append({
                            "severity": "LOW",
                            "type":
                                "Cookie Missing Secure",
                            "url": url,
                            "detail":
                                f"Cookie '{cookie_name}' does not declare Secure."
                        })

                    if "httponly" not in lower:

                        findings.append({
                            "severity": "LOW",
                            "type":
                                "Cookie Missing HttpOnly",
                            "url": url,
                            "detail":
                                f"Cookie '{cookie_name}' does not declare HttpOnly."
                        })

                    if "samesite" not in lower:

                        findings.append({
                            "severity": "LOW",
                            "type":
                                "Cookie Missing SameSite",
                            "url": url,
                            "detail":
                                f"Cookie '{cookie_name}' does not declare SameSite."
                        })

                # ------------------------------------------------
                # Interesting paths
                # ------------------------------------------------

                path = (
                    urlparse(url)
                    .path
                    .lower()
                )

                interesting = [
                    "/swagger",
                    "/openapi",
                    "/graphql",
                    "/debug",
                    "/actuator",
                    "/admin",
                    "/api/",
                ]

                for keyword in interesting:

                    if keyword in path:

                        findings.append({
                            "severity": "INFO",
                            "type":
                                "Interesting Endpoint",
                            "url": url,
                            "detail":
                                f"Potentially interesting endpoint discovered: {keyword}"
                        })

                        break

        except Exception:
            pass

    return findings


async def analyze_all(
    endpoints
):

    semaphore = asyncio.Semaphore(
        CONCURRENCY
    )

    timeout = aiohttp.ClientTimeout(
        total=REQUEST_TIMEOUT
    )

    connector = aiohttp.TCPConnector(
        limit=CONCURRENCY,
        ssl=False
    )

    findings = []

    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers={
            "User-Agent": USER_AGENT
        }
    ) as session:

        tasks = [
            analyze_endpoint(
                session,
                endpoint,
                semaphore
            )
            for endpoint in endpoints
        ]

        results = await asyncio.gather(
            *tasks
        )

        for result in results:

            findings.extend(
                result
            )

    # Deduplicate.
    unique = {}

    for finding in findings:

        key = (
            finding["severity"],
            finding["type"],
            finding["url"],
            finding["detail"]
        )

        unique[key] = finding

    return list(
        unique.values()
    )


# ============================================================
# PARAMETER INVENTORY
# ============================================================

def build_parameter_inventory(
    endpoints
):

    inventory = defaultdict(
        lambda: {
            "count": 0,
            "endpoints": []
        }
    )

    for endpoint in endpoints:

        url = endpoint["url"]

        for parameter in endpoint.get(
            "parameters",
            []
        ):

            inventory[
                parameter
            ]["count"] += 1

            inventory[
                parameter
            ]["endpoints"
            ].append(url)

    output = {}

    for parameter, data in inventory.items():

        output[parameter] = {
            "count":
                data["count"],
            "endpoints":
                sorted(
                    set(
                        data["endpoints"]
                    )
                )
        }

    return dict(
        sorted(
            output.items()
        )
    )


# ============================================================
# REPORT GENERATION
# ============================================================

def severity_rank(severity):

    return {
        "HIGH": 3,
        "MEDIUM": 2,
        "LOW": 1,
        "INFO": 0
    }.get(
        severity,
        0
    )


def build_report(
    domain,
    subdomains,
    dns_hosts,
    live_hosts,
    endpoints,
    parameters,
    findings
):

    findings = sorted(
        findings,
        key=lambda x:
            severity_rank(
                x["severity"]
            ),
        reverse=True
    )

    return {
        "tool":
            "Authorized Endpoint Recon 2.0",

        "target":
            domain,

        "generated_at":
            time.strftime(
                "%Y-%m-%d %H:%M:%S"
            ),

        "statistics": {
            "subdomains":
                len(subdomains),

            "dns_resolved_hosts":
                len(dns_hosts),

            "live_hosts":
                len(live_hosts),

            "live_endpoints":
                len(endpoints),

            "unique_parameters":
                len(parameters),

            "findings":
                len(findings)
        },

        "subdomains":
            sorted(subdomains),

        "dns_hosts":
            dns_hosts,

        "live_hosts":
            live_hosts,

        "endpoints":
            endpoints,

        "parameters":
            parameters,

        "findings":
            findings
    }


def html_escape(value):

    return (
        str(value)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def generate_html(
    report,
    output_file
):

    rows = ""

    for finding in report[
        "findings"
    ]:

        rows += f"""
<tr>
<td>
<span class="severity {html_escape(finding["severity"])}">
{html_escape(finding["severity"])}
</span>
</td>

<td>
{html_escape(finding["type"])}
</td>

<td>
<code>{html_escape(finding["url"])}</code>
</td>

<td>
{html_escape(finding["detail"])}
</td>
</tr>
"""

    endpoint_rows = ""

    for endpoint in report[
        "endpoints"
    ]:

        endpoint_rows += f"""
<tr>
<td>{endpoint["status"]}</td>

<td>
<code>{html_escape(endpoint["url"])}</code>
</td>

<td>
{html_escape(endpoint["content_type"])}
</td>

<td>
{html_escape(", ".join(endpoint["parameters"]))}
</td>
</tr>
"""

    parameter_rows = ""

    for parameter, data in (
        report["parameters"].items()
    ):

        parameter_rows += f"""
<tr>
<td>
<code>{html_escape(parameter)}</code>
</td>

<td>
{data["count"]}
</td>

<td>
{len(data["endpoints"])}
</td>
</tr>
"""

    subdomain_rows = ""

    for subdomain in report[
        "subdomains"
    ]:

        subdomain_rows += f"""
<tr>
<td>
<code>{html_escape(subdomain)}</code>
</td>
</tr>
"""

    html = f"""<!DOCTYPE html>
<html>
<head>

<meta charset="UTF-8">

<title>
Recon Report - {html_escape(report["target"])}
</title>

<style>

body {{
    font-family: Arial, sans-serif;
    background: #f5f5f5;
    margin: 0;
    padding: 25px;
}}

.container {{
    max-width: 1300px;
    margin: auto;
}}

.card {{
    background: white;
    padding: 20px;
    margin-bottom: 20px;
    border-radius: 10px;
    box-shadow: 0 2px 8px rgba(0,0,0,.08);
}}

h1 {{
    margin-top: 0;
}}

table {{
    width: 100%;
    border-collapse: collapse;
}}

th,
td {{
    padding: 9px;
    border-bottom: 1px solid #ddd;
    text-align: left;
    vertical-align: top;
}}

th {{
    background: #eee;
}}

code {{
    word-break: break-all;
}}

.severity {{
    font-weight: bold;
}}

.HIGH {{
    color: #b00020;
}}

.MEDIUM {{
    color: #c76b00;
}}

.LOW {{
    color: #806000;
}}

.INFO {{
    color: #555;
}}

.stats {{
    display: grid;
    grid-template-columns:
        repeat(auto-fit, minmax(160px, 1fr));
    gap: 12px;
}}

.stat {{
    padding: 15px;
    background: #eee;
    border-radius: 8px;
}}

.number {{
    font-size: 28px;
    font-weight: bold;
}}

</style>

</head>

<body>

<div class="container">

<div class="card">

<h1>
Authorized Recon Report
</h1>

<p>
<b>Target:</b>
{html_escape(report["target"])}
</p>

<p>
<b>Generated:</b>
{html_escape(report["generated_at"])}
</p>

</div>


<div class="card">

<h2>Statistics</h2>

<div class="stats">

<div class="stat">
<div class="number">
{report["statistics"]["subdomains"]}
</div>
Subdomains
</div>

<div class="stat">
<div class="number">
{report["statistics"]["dns_resolved_hosts"]}
</div>
DNS Hosts
</div>

<div class="stat">
<div class="number">
{report["statistics"]["live_hosts"]}
</div>
Live Hosts
</div>

<div class="stat">
<div class="number">
{report["statistics"]["live_endpoints"]}
</div>
Live Endpoints
</div>

<div class="stat">
<div class="number">
{report["statistics"]["unique_parameters"]}
</div>
Parameters
</div>

<div class="stat">
<div class="number">
{report["statistics"]["findings"]}
</div>
Findings
</div>

</div>

</div>


<div class="card">

<h2>Findings</h2>

<table>

<tr>
<th>Severity</th>
<th>Type</th>
<th>URL</th>
<th>Details</th>
</tr>

{rows}

</table>

</div>


<div class="card">

<h2>Live Endpoints</h2>

<table>

<tr>
<th>Status</th>
<th>URL</th>
<th>Content-Type</th>
<th>Parameters</th>
</tr>

{endpoint_rows}

</table>

</div>


<div class="card">

<h2>Parameters</h2>

<table>

<tr>
<th>Parameter</th>
<th>Occurrences</th>
<th>Endpoints</th>
</tr>

{parameter_rows}

</table>

</div>


<div class="card">

<h2>Subdomains</h2>

<table>

<tr>
<th>Subdomain</th>
</tr>

{subdomain_rows}

</table>

</div>

</div>

</body>
</html>
"""

    Path(
        output_file
    ).write_text(
        html,
        encoding="utf-8"
    )


# ============================================================
# SINGLE DOMAIN SCAN
# ============================================================

async def scan_domain(
    domain,
    output_directory
):

    print()
    print("=" * 65)
    print(
        f" TARGET: {domain}"
    )
    print("=" * 65)

    timeout = aiohttp.ClientTimeout(
        total=REQUEST_TIMEOUT
    )

    connector = aiohttp.TCPConnector(
        limit=CONCURRENCY,
        ssl=False
    )

    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers={
            "User-Agent": USER_AGENT
        }
    ) as session:

        # ----------------------------------------------------
        # Subdomains
        # ----------------------------------------------------

        print()
        print(
            "[1/6] Discovering subdomains..."
        )

        subdomains = await discover_subdomains(
            session,
            domain
        )

        print(
            f"[+] Subdomains discovered: "
            f"{len(subdomains)}"
        )

        # ----------------------------------------------------
        # DNS
        # ----------------------------------------------------

        print()
        print(
            "[2/6] Resolving DNS..."
        )

        dns_hosts = []

        for host in sorted(
            subdomains
        ):

            addresses = resolve_host(
                host
            )

            if addresses:

                dns_hosts.append({
                    "host": host,
                    "addresses":
                        addresses
                })

                print(
                    f"    [DNS] {host} "
                    f"-> {', '.join(addresses)}"
                )

        print(
            f"[+] DNS-resolved hosts: "
            f"{len(dns_hosts)}"
        )

        # ----------------------------------------------------
        # Live hosts
        # ----------------------------------------------------

        print()
        print(
            "[3/6] Checking live hosts..."
        )

        hosts = [
            item["host"]
            for item in dns_hosts
        ]

        live_hosts = await find_live_hosts(
            hosts
        )

        print(
            f"[+] Live hosts: "
            f"{len(live_hosts)}"
        )

        # ----------------------------------------------------
        # Seed URLs
        # ----------------------------------------------------

        start_urls = []

        for item in live_hosts:

            base = item["url"]

            parsed = urlparse(
                base
            )

            base = parsed._replace(
                path="/",
                params="",
                query="",
                fragment=""
            ).geturl()

            start_urls.append(
                base
            )

            for path in INTERESTING_PATHS:

                start_urls.append(
                    urljoin(
                        base,
                        path
                    )
                )

        # ----------------------------------------------------
        # Endpoint discovery
        # ----------------------------------------------------

        print()
        print(
            "[4/6] Discovering endpoints..."
        )

        endpoints = await crawl_domain(
            session,
            start_urls,
            domain
        )

        # Keep only successful/redirect endpoints.
        endpoints = [
            endpoint
            for endpoint in endpoints
            if 200 <= endpoint["status"] < 400
        ]

        # Deduplicate.
        unique_endpoints = {}

        for endpoint in endpoints:

            unique_endpoints[
                endpoint["url"]
            ] = endpoint

        endpoints = list(
            unique_endpoints.values()
        )

        print(
            f"[+] Live endpoints: "
            f"{len(endpoints)}"
        )

        # ----------------------------------------------------
        # Parameters
        # ----------------------------------------------------

        parameters = (
            build_parameter_inventory(
                endpoints
            )
        )

        print(
            f"[+] Unique parameters: "
            f"{len(parameters)}"
        )

        # ----------------------------------------------------
        # Passive checks
        # ----------------------------------------------------

        print()
        print(
            "[5/6] Running passive checks..."
        )

        findings = await analyze_all(
            endpoints
        )

        print(
            f"[+] Findings: "
            f"{len(findings)}"
        )

        # ----------------------------------------------------
        # Report
        # ----------------------------------------------------

        print()
        print(
            "[6/6] Generating report..."
        )

        report = build_report(
            domain,
            subdomains,
            dns_hosts,
            live_hosts,
            endpoints,
            parameters,
            findings
        )

    # --------------------------------------------------------
    # Save files
    # --------------------------------------------------------

    output_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    safe_name = re.sub(
        r"[^A-Za-z0-9._-]",
        "_",
        domain
    )

    json_file = (
        output_directory
        / f"{safe_name}.json"
    )

    html_file = (
        output_directory
        / f"{safe_name}.html"
    )

    json_file.write_text(
        json.dumps(
            report,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    generate_html(
        report,
        html_file
    )

    print()
    print(
        "[+] JSON report:",
        json_file
    )

    print(
        "[+] HTML report:",
        html_file
    )

    return report


# ============================================================
# TARGET LOADING
# ============================================================

def load_targets(args):

    targets = []

    if args.target:

        targets.extend(
            args.target
        )

    if args.input:

        path = Path(
            args.input
        )

        if not path.exists():

            raise FileNotFoundError(
                f"Target file not found: {path}"
            )

        for line in path.read_text(
            encoding="utf-8",
            errors="ignore"
        ).splitlines():

            line = line.strip()

            if (
                line
                and
                not line.startswith("#")
            ):

                targets.append(
                    line
                )

    normalized = []

    for target in targets:

        domain = normalize_domain(
            target
        )

        if domain:
            normalized.append(
                domain
            )

    # Deduplicate.
    return sorted(
        set(normalized)
    )


# ============================================================
# MAIN
# ============================================================

async def main():

    parser = argparse.ArgumentParser(
        description=(
            "Authorized endpoint, "
            "subdomain and parameter "
            "reconnaissance tool."
        )
    )

    parser.add_argument(
        "target",
        nargs="*",
        help=(
            "One or more authorized "
            "domains/URLs."
        )
    )

    parser.add_argument(
        "-i",
        "--input",
        help=(
            "Text file containing "
            "authorized targets, "
            "one per line."
        )
    )

    parser.add_argument(
        "-o",
        "--output",
        default="reports",
        help=(
            "Output directory "
            "(default: reports)"
        )
    )

    args = parser.parse_args()

    # argparse puts positional targets in args.target.
    args.target = args.target or []

    targets = load_targets(
        args
    )

    if not targets:

        parser.error(
            "No target supplied."
        )

    print()
    print("=" * 65)
    print(
        " AUTHORIZED ENDPOINT RECON 2.0"
    )
    print("=" * 65)

    print(
        f"Targets: {len(targets)}"
    )

    output_directory = Path(
        args.output
    )

    results = []

    for index, domain in enumerate(
        targets,
        start=1
    ):

        print()
        print(
            f"[{index}/{len(targets)}] "
            f"Starting {domain}"
        )

        try:

            result = await scan_domain(
                domain,
                output_directory
            )

            results.append(
                result
            )

        except KeyboardInterrupt:

            print(
                "\n[!] Scan stopped."
            )

            break

        except Exception as exc:

            print(
                f"[!] Error scanning "
                f"{domain}: {exc}"
            )

    # --------------------------------------------------------
    # Combined summary
    # --------------------------------------------------------

    summary = {
        "tool":
            "Authorized Endpoint Recon 2.0",

        "targets":
            targets,

        "completed":
            len(results),

        "results": []
    }

    for report in results:

        summary["results"].append({
            "target":
                report["target"],
            "statistics":
                report["statistics"]
        })

    summary_file = (
        output_directory
        / "summary.json"
    )

    output_directory.mkdir(
        parents=True,
        exist_ok=True
    )

    summary_file.write_text(
        json.dumps(
            summary,
            indent=2
        ),
        encoding="utf-8"
    )

    print()
    print("=" * 65)
    print(
        " SCAN COMPLETE"
    )
    print("=" * 65)

    for report in results:

        stats = report[
            "statistics"
        ]

        print()
        print(
            f"Target: {report['target']}"
        )

        print(
            f"  Subdomains : "
            f"{stats['subdomains']}"
        )

        print(
            f"  DNS hosts  : "
            f"{stats['dns_resolved_hosts']}"
        )

        print(
            f"  Live hosts : "
            f"{stats['live_hosts']}"
        )

        print(
            f"  Endpoints  : "
            f"{stats['live_endpoints']}"
        )

        print(
            f"  Parameters : "
            f"{stats['unique_parameters']}"
        )

        print(
            f"  Findings   : "
            f"{stats['findings']}"
        )

    print()
    print(
        "[+] Reports directory:",
        output_directory
    )

    print(
        "[+] Combined summary:",
        summary_file
    )

    print()


if __name__ == "__main__":

    try:

        asyncio.run(
            main()
        )

    except KeyboardInterrupt:

        print(
            "\n[!] Stopped by user."
        )
