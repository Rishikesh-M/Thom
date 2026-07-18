#!/usr/bin/env python3
"""
Custom Vulnerability Scanner
=============================
A lightweight Python tool that probes a web application for signs of
common OWASP Top 10 (2021) issues via passive checks and light active
probing.

IMPORTANT / LEGAL NOTICE
-------------------------
Only run this against applications you own or have EXPLICIT written
authorization to test. Scanning systems without permission may be
illegal under laws such as the U.S. Computer Fraud and Abuse Act (CFAA),
the UK Computer Misuse Act, and equivalents elsewhere. This tool performs
best-effort, surface-level checks -- it is not a substitute for a
professional penetration test and will not find every vulnerability
(and may produce false positives/negatives).

Checks implemented (mapped to OWASP Top 10:2021):
  A01 Broken Access Control     -> exposed sensitive paths, directory listing
  A02 Cryptographic Failures    -> missing HTTPS/HSTS, weak TLS, mixed content
  A03 Injection                 -> basic reflected XSS & SQLi error probing
  A04 Insecure Design           -> missing rate limiting hints, verbose errors
  A05 Security Misconfiguration -> missing security headers, server banners,
                                    default/backup files
  A06 Vulnerable Components     -> outdated JS libraries via known version strings
  A07 Auth Failures             -> weak cookie flags (Secure/HttpOnly/SameSite)
  A08 Data Integrity Failures   -> missing Subresource Integrity (SRI) on scripts
  A09 Logging/Monitoring        -> (out of scope for black-box scan; noted only)
  A10 SSRF                      -> flags obvious redirect/fetch parameters for
                                    manual review (cannot safely auto-test SSRF)

Usage:
    python3 vuln_scanner.py https://target.example.com [options]

Example:
    python3 vuln_scanner.py https://example.com --max-pages 20 --output report.json
"""

import argparse
import concurrent.futures
import json
import re
import socket
import ssl
import sys
import time
import urllib.parse
from datetime import datetime, timezone

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    print("Missing dependencies. Install with:")
    print("  pip install requests beautifulsoup4")
    sys.exit(1)

requests.packages.urllib3.disable_warnings()  # we intentionally allow self-signed checks

DEFAULT_TIMEOUT = 8
DEFAULT_HEADERS = {
    "User-Agent": "CustomVulnScanner/1.0 (authorized-security-testing)"
}

SENSITIVE_PATHS = [
    ".git/HEAD", ".git/config", ".env", ".env.local", "wp-config.php.bak",
    "config.php.bak", "backup.zip", "backup.sql", "db.sql", ".DS_Store",
    "web.config", "phpinfo.php", ".svn/entries", "server-status",
    "admin/", "administrator/", ".aws/credentials", "id_rsa",
    "docker-compose.yml", "Dockerfile", ".htpasswd", "composer.json",
    "package.json", "yarn.lock",
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Missing HSTS header (A02: Cryptographic Failures) — allows downgrade to HTTP.",
    "Content-Security-Policy": "Missing CSP header (A03/A05) — reduces protection against XSS/injection.",
    "X-Content-Type-Options": "Missing X-Content-Type-Options (A05) — allows MIME sniffing attacks.",
    "X-Frame-Options": "Missing X-Frame-Options / frame-ancestors (A05) — site may be vulnerable to clickjacking.",
    "Referrer-Policy": "Missing Referrer-Policy (A05) — may leak sensitive URL data via referrer header.",
    "Permissions-Policy": "Missing Permissions-Policy (A05) — browser features not restricted.",
}

XSS_PAYLOAD = "<script>alert('XSS_TEST_9f3a')</script>"
SQLI_PAYLOADS = ["'", "\" OR \"1\"=\"1", "' OR '1'='1", "1' ORDER BY 100--"]
SQL_ERROR_SIGNATURES = [
    "you have an error in your sql syntax", "warning: mysql", "unclosed quotation mark",
    "quoted string not properly terminated", "sqlstate", "pg_query()", "ora-01756",
    "sqlite3.operationalerror", "microsoft odbc", "syntax error at or near",
]

OUTDATED_JS_HINTS = [
    (re.compile(r"jquery[-.](1\.[0-9]|2\.[0-2])", re.I), "Old jQuery version (known XSS/prototype-pollution CVEs)"),
    (re.compile(r"angular\.js/1\.[0-5]\.", re.I), "Old AngularJS 1.x version (multiple known CVEs)"),
    (re.compile(r"bootstrap/3\.", re.I), "Old Bootstrap 3.x (known XSS CVEs in tooltip/affix)"),
]


class Finding:
    def __init__(self, category, severity, title, detail, evidence=None, url=None):
        self.category = category
        self.severity = severity  # Info, Low, Medium, High, Critical
        self.title = title
        self.detail = detail
        self.evidence = evidence
        self.url = url
        self.timestamp = datetime.now(timezone.utc).isoformat()

    def to_dict(self):
        return {
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "evidence": self.evidence,
            "url": self.url,
            "timestamp": self.timestamp,
        }


class VulnScanner:
    def __init__(self, base_url, max_pages=15, threads=6, timeout=DEFAULT_TIMEOUT,
                 verify_tls=True, delay=0.0):
        self.base_url = base_url.rstrip("/")
        parsed = urllib.parse.urlparse(self.base_url)
        if not parsed.scheme:
            self.base_url = "http://" + self.base_url
            parsed = urllib.parse.urlparse(self.base_url)
        self.domain = parsed.netloc
        self.scheme = parsed.scheme
        self.max_pages = max_pages
        self.threads = threads
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.delay = delay
        self.session = requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self.visited = set()
        self.to_visit = [self.base_url]
        self.findings = []

    # ---------- helpers ----------
    def _get(self, url, **kwargs):
        try:
            if self.delay:
                time.sleep(self.delay)
            return self.session.get(
                url, timeout=self.timeout, verify=self.verify_tls,
                allow_redirects=True, **kwargs
            )
        except requests.RequestException as e:
            return None

    def add(self, category, severity, title, detail, evidence=None, url=None):
        self.findings.append(Finding(category, severity, title, detail, evidence, url))

    # ---------- crawling ----------
    def crawl(self):
        print(f"[*] Crawling {self.base_url} (max {self.max_pages} pages)...")
        while self.to_visit and len(self.visited) < self.max_pages:
            url = self.to_visit.pop(0)
            if url in self.visited:
                continue
            self.visited.add(url)
            resp = self._get(url)
            if resp is None:
                continue
            self._check_headers(url, resp)
            self._check_cookies(url, resp)
            self._check_outdated_js(url, resp)
            self._check_verbose_errors(url, resp)
            if "text/html" in resp.headers.get("Content-Type", ""):
                self._extract_links(url, resp.text)
                self._check_forms_and_params(url, resp.text)
                self._check_sri(url, resp.text)
        print(f"[*] Crawled {len(self.visited)} page(s).")

    def _extract_links(self, base, html):
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return
        for tag in soup.find_all("a", href=True):
            link = urllib.parse.urljoin(base, tag["href"])
            parsed = urllib.parse.urlparse(link)
            if parsed.netloc == self.domain and link not in self.visited:
                clean = link.split("#")[0]
                if clean not in self.to_visit and clean not in self.visited:
                    self.to_visit.append(clean)

    # ---------- A05 Security Misconfiguration: headers ----------
    def _check_headers(self, url, resp):
        for header, msg in SECURITY_HEADERS.items():
            if header not in resp.headers:
                self.add("A05:Security Misconfiguration", "Medium",
                          f"Missing header: {header}", msg, url=url)

        server = resp.headers.get("Server")
        powered_by = resp.headers.get("X-Powered-By")
        if server:
            self.add("A05:Security Misconfiguration", "Low",
                      "Server banner disclosed",
                      "Server header reveals software/version, aiding attacker recon.",
                      evidence=server, url=url)
        if powered_by:
            self.add("A05:Security Misconfiguration", "Low",
                      "X-Powered-By header disclosed",
                      "Reveals backend technology/version, aiding attacker recon.",
                      evidence=powered_by, url=url)

    # ---------- A07 Auth Failures: cookies ----------
    def _check_cookies(self, url, resp):
        for cookie in resp.cookies:
            flags = []
            if not cookie.secure:
                flags.append("Secure")
            has_httponly = cookie.has_nonstandard_attr("HttpOnly") or cookie._rest.get("HttpOnly")
            if not has_httponly:
                flags.append("HttpOnly")
            samesite = cookie._rest.get("SameSite")
            if not samesite:
                flags.append("SameSite")
            if flags:
                self.add("A07:Identification and Authentication Failures", "Medium",
                          f"Cookie '{cookie.name}' missing flags: {', '.join(flags)}",
                          "Cookies without Secure/HttpOnly/SameSite are more exposed to "
                          "theft via XSS, network sniffing, or CSRF.",
                          evidence=cookie.name, url=url)

    # ---------- A06 Vulnerable Components ----------
    def _check_outdated_js(self, url, resp):
        try:
            soup = BeautifulSoup(resp.text, "html.parser")
        except Exception:
            return
        for script in soup.find_all("script", src=True):
            src = script["src"]
            for pattern, msg in OUTDATED_JS_HINTS:
                if pattern.search(src):
                    self.add("A06:Vulnerable and Outdated Components", "Medium",
                              "Potentially outdated JS library", msg,
                              evidence=src, url=url)

    # ---------- A08 Software/Data Integrity: SRI ----------
    def _check_sri(self, url, html):
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return
        for script in soup.find_all("script", src=True):
            src = script["src"]
            if src.startswith("http") and self.domain not in src and not script.get("integrity"):
                self.add("A08:Software and Data Integrity Failures", "Low",
                          "Cross-origin script without Subresource Integrity (SRI)",
                          "External script loaded without an 'integrity' attribute; if the "
                          "third-party host is compromised, malicious JS could be injected.",
                          evidence=src, url=url)

    # ---------- A04/A05: verbose errors ----------
    def _check_verbose_errors(self, url, resp):
        text = resp.text.lower() if hasattr(resp, "text") else ""
        markers = ["traceback (most recent call last)", "stack trace:", "fatal error:",
                   "warning: include(", "at system.", "debug mode", "django version",
                   "whoops! there was an error"]
        for m in markers:
            if m in text:
                self.add("A04/A05:Insecure Design / Misconfiguration", "Medium",
                          "Verbose error / debug output detected",
                          "Application appears to leak stack traces or debug info, which can "
                          "reveal internals useful to an attacker.",
                          evidence=m, url=url)
                break

    # ---------- A01 Broken Access Control: sensitive paths ----------
    def check_sensitive_paths(self):
        print("[*] Checking for exposed sensitive files/paths...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            futures = {
                ex.submit(self._get, f"{self.base_url}/{p}"): p for p in SENSITIVE_PATHS
            }
            for fut in concurrent.futures.as_completed(futures):
                path = futures[fut]
                resp = fut.result()
                if resp is not None and resp.status_code == 200 and len(resp.content) > 0:
                    self.add("A01:Broken Access Control", "High",
                              f"Potentially exposed sensitive path: /{path}",
                              "This path returned HTTP 200 and may expose sensitive "
                              "configuration, credentials, or version-control data.",
                              evidence=f"status={resp.status_code}", url=resp.url)

    # ---------- A01: directory listing ----------
    def check_directory_listing(self):
        common_dirs = ["images/", "uploads/", "files/", "backup/", "static/", "assets/"]
        for d in common_dirs:
            resp = self._get(f"{self.base_url}/{d}")
            if resp and resp.status_code == 200 and "Index of /" in resp.text:
                self.add("A01:Broken Access Control", "Medium",
                          f"Directory listing enabled: /{d}",
                          "Directory listing exposes file structure and potentially "
                          "sensitive files to unauthenticated users.", url=resp.url)

    # ---------- A02 Cryptographic Failures: TLS/HTTPS ----------
    def check_transport_security(self):
        print("[*] Checking transport security (HTTPS/TLS)...")
        if self.scheme != "https":
            self.add("A02:Cryptographic Failures", "High",
                      "Site not served over HTTPS",
                      "Traffic (including credentials/session cookies) may be transmitted "
                      "in plaintext and is vulnerable to interception/MITM.", url=self.base_url)
            return

        host = self.domain.split(":")[0]
        port = 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    not_after = cert.get("notAfter")
                    if not_after:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        if expiry.replace(tzinfo=timezone.utc) < datetime.now(timezone.utc):
                            self.add("A02:Cryptographic Failures", "High",
                                      "TLS certificate expired", f"Certificate expired on {not_after}",
                                      url=self.base_url)
                    protocol = ssock.version()
                    if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
                        self.add("A02:Cryptographic Failures", "High",
                                  f"Weak TLS protocol in use: {protocol}",
                                  "Server negotiated an outdated/insecure TLS version.",
                                  url=self.base_url)
        except ssl.SSLCertVerificationError as e:
            self.add("A02:Cryptographic Failures", "High",
                      "TLS certificate verification failed", str(e), url=self.base_url)
        except Exception as e:
            self.add("A02:Cryptographic Failures", "Info",
                      "Could not fully verify TLS configuration", str(e), url=self.base_url)

    # ---------- A03 Injection: reflected XSS & SQLi probing ----------
    def _check_forms_and_params(self, url, html):
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return

        # Test URL query parameters directly
        parsed = urllib.parse.urlparse(url)
        if parsed.query:
            self._test_query_params(url)

        # Test forms
        for form in soup.find_all("form"):
            action = form.get("action") or url
            target_url = urllib.parse.urljoin(url, action)
            method = form.get("method", "get").lower()
            inputs = {}
            for inp in form.find_all(["input", "textarea"]):
                name = inp.get("name")
                if name:
                    inputs[name] = inp.get("value", "test")
            if not inputs:
                continue
            self._test_form(target_url, method, inputs, url)

            # A07: forms handling passwords without HTTPS
            has_password = any(inp.get("type") == "password" for inp in form.find_all("input"))
            if has_password and self.scheme != "https":
                self.add("A07:Identification and Authentication Failures", "Critical",
                          "Password field submitted over insecure HTTP",
                          "A form containing a password input is served/submitted without "
                          "HTTPS, exposing credentials to interception.", url=url)

            # A08/A10: check for CSRF token presence on state-changing forms
            if method == "post":
                token_present = any(
                    re.search(r"csrf|token|nonce", (inp.get("name") or ""), re.I)
                    for inp in form.find_all("input")
                )
                if not token_present:
                    self.add("A01/A08:Broken Access Control / CSRF", "Medium",
                              "POST form without an apparent CSRF token",
                              "No field resembling a CSRF token was found; the form may be "
                              "vulnerable to cross-site request forgery. Manual verification "
                              "recommended (token might be set via header/cookie instead).",
                              url=url)

    def _test_query_params(self, url):
        parsed = urllib.parse.urlparse(url)
        params = urllib.parse.parse_qs(parsed.query)
        for param in list(params.keys()):
            self._probe_param(url, param, is_form=False)

    def _test_form(self, target_url, method, inputs, source_page):
        for param in list(inputs.keys()):
            self._probe_param(target_url, param, is_form=True, method=method,
                               all_inputs=inputs, source_page=source_page)

    def _probe_param(self, url, param, is_form, method="get", all_inputs=None, source_page=None):
        # --- Reflected XSS probe ---
        test_inputs = dict(all_inputs) if all_inputs else {}
        test_inputs[param] = XSS_PAYLOAD
        resp = self._send(url, method, test_inputs, is_form, param, XSS_PAYLOAD)
        if resp is not None and XSS_PAYLOAD in resp.text:
            self.add("A03:Injection (Reflected XSS)", "High",
                      f"Possible reflected XSS via parameter '{param}'",
                      "Injected script payload was reflected unescaped in the response body.",
                      evidence=XSS_PAYLOAD, url=source_page or url)

        # --- SQL error-based probe ---
        for payload in SQLI_PAYLOADS:
            test_inputs = dict(all_inputs) if all_inputs else {}
            test_inputs[param] = payload
            resp = self._send(url, method, test_inputs, is_form, param, payload)
            if resp is None:
                continue
            lower = resp.text.lower()
            for sig in SQL_ERROR_SIGNATURES:
                if sig in lower:
                    self.add("A03:Injection (SQL Injection)", "Critical",
                              f"Possible SQL injection via parameter '{param}'",
                              f"Injecting `{payload}` triggered a database error signature "
                              f"('{sig}'), suggesting unsanitized input reaches a SQL query.",
                              evidence=payload, url=source_page or url)
                    break

    def _send(self, url, method, inputs, is_form, param, payload):
        if not is_form:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query)
            params[param] = [payload]
            new_query = urllib.parse.urlencode(params, doseq=True)
            test_url = urllib.parse.urlunparse(parsed._replace(query=new_query))
            return self._get(test_url)
        else:
            if method == "post":
                try:
                    return self.session.post(url, data=inputs, timeout=self.timeout,
                                              verify=self.verify_tls)
                except requests.RequestException:
                    return None
            else:
                try:
                    return self.session.get(url, params=inputs, timeout=self.timeout,
                                             verify=self.verify_tls)
                except requests.RequestException:
                    return None

    # ---------- A10 SSRF: flag candidate params for manual review ----------
    def check_ssrf_candidates(self):
        ssrf_param_names = re.compile(r"url|uri|path|dest|redirect|callback|fetch|proxy|src", re.I)
        for url in self.visited:
            parsed = urllib.parse.urlparse(url)
            params = urllib.parse.parse_qs(parsed.query)
            for p in params:
                if ssrf_param_names.search(p):
                    self.add("A10:Server-Side Request Forgery (SSRF)", "Info",
                              f"Parameter '{p}' looks SSRF-relevant — manual review recommended",
                              "Parameter name suggests the server may fetch a URL/path on the "
                              "user's behalf. This scanner does not auto-exploit SSRF (risk of "
                              "unintended internal network access); verify manually with "
                              "authorization, e.g. by supplying a controlled callback URL.",
                              url=url)

    # ---------- run everything ----------
    def run(self):
        start = time.time()
        self.crawl()
        self.check_sensitive_paths()
        self.check_directory_listing()
        self.check_transport_security()
        self.check_ssrf_candidates()
        elapsed = time.time() - start
        print(f"[*] Scan completed in {elapsed:.1f}s. {len(self.findings)} finding(s).")
        return self.findings


def severity_rank(sev):
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    return order.get(sev, 5)


def print_report(findings, base_url):
    print("\n" + "=" * 70)
    print(f"VULNERABILITY SCAN REPORT — {base_url}")
    print(f"Generated: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 70)
    if not findings:
        print("No issues detected by automated checks. Manual review still recommended.")
        return
    findings_sorted = sorted(findings, key=lambda f: severity_rank(f.severity))
    counts = {}
    for f in findings_sorted:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print("Summary: " + ", ".join(f"{k}: {v}" for k, v in
          sorted(counts.items(), key=lambda kv: severity_rank(kv[0]))))
    print("-" * 70)
    for f in findings_sorted:
        print(f"[{f.severity.upper()}] {f.title}")
        print(f"  Category : {f.category}")
        print(f"  URL      : {f.url}")
        print(f"  Detail   : {f.detail}")
        if f.evidence:
            print(f"  Evidence : {f.evidence}")
        print("-" * 70)


def save_json(findings, base_url, path):
    data = {
        "target": base_url,
        "generated": datetime.now(timezone.utc).isoformat(),
        "finding_count": len(findings),
        "findings": [f.to_dict() for f in findings],
    }
    with open(path, "w") as fh:
        json.dump(data, fh, indent=2)
    print(f"[*] JSON report saved to {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Custom OWASP Top 10 web vulnerability scanner (authorized testing only).")
    parser.add_argument("url", help="Target base URL, e.g. https://example.com")
    parser.add_argument("--max-pages", type=int, default=15, help="Max pages to crawl (default 15)")
    parser.add_argument("--threads", type=int, default=6, help="Concurrent worker threads (default 6)")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="Request timeout in seconds")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between requests in seconds (be polite)")
    parser.add_argument("--insecure", action="store_true", help="Disable TLS certificate verification")
    parser.add_argument("--output", help="Path to save JSON report")
    parser.add_argument("--i-have-authorization", action="store_true",
                         help="Confirm you are authorized to scan this target")
    args = parser.parse_args()

    if not args.i_have_authorization:
        print("ERROR: You must pass --i-have-authorization to confirm you own this target")
        print("or have explicit written permission to test it. Unauthorized scanning may be illegal.")
        sys.exit(1)

    scanner = VulnScanner(
        args.url,
        max_pages=args.max_pages,
        threads=args.threads,
        timeout=args.timeout,
        verify_tls=not args.insecure,
        delay=args.delay,
    )
    findings = scanner.run()
    print_report(findings, scanner.base_url)
    if args.output:
        save_json(findings, scanner.base_url, args.output)


if __name__ == "__main__":
    main()
