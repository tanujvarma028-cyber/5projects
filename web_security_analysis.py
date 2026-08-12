"""
Project 4: TestFire Web Security Analysis
Target: http://testfire.net/ (Altoro Mutual - intentionally vulnerable demo bank)

Goal: Passive + light active checks for common web vulnerabilities:
  - Missing security headers (CSP, X-Frame-Options, X-Content-Type-Options, HSTS)
  - Basic reflected XSS probe on the search feature
  - Basic SQL injection probe on the search feature
  - Server/technology fingerprinting via headers

IMPORTANT: Only run active probes (XSS/SQLi payloads) against systems you
have permission to test. testfire.net is a public IBM demo app built for
this exact purpose.
"""

import requests

BASE_URL = "http://testfire.net"
SEARCH_URL = f"{BASE_URL}/search.jsp"

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Strict-Transport-Security",
    "X-XSS-Protection",
]

XSS_PAYLOAD = "<script>alert(1)</script>"
SQLI_PAYLOADS = ["' OR '1'='1", "1' UNION SELECT NULL--"]


def check_security_headers():
    print("[*] Checking HTTP security headers...")
    resp = requests.get(BASE_URL)
    for header in SECURITY_HEADERS:
        status = resp.headers.get(header, "MISSING")
        print(f"  {header}: {status}")

    print("\n[*] Server fingerprint:")
    print(f"  Server: {resp.headers.get('Server', 'not disclosed')}")
    print(f"  X-Powered-By: {resp.headers.get('X-Powered-By', 'not disclosed')}")


def check_reflected_xss():
    print("\n[*] Testing search parameter for reflected XSS...")
    resp = requests.get(SEARCH_URL, params={"query": XSS_PAYLOAD})
    if XSS_PAYLOAD in resp.text:
        print("  [!] Potential reflected XSS: payload echoed back unescaped")
    else:
        print("  No unescaped reflection detected (payload may be filtered)")


def check_sql_injection():
    print("\n[*] Testing search parameter for SQL injection indicators...")
    for payload in SQLI_PAYLOADS:
        resp = requests.get(SEARCH_URL, params={"query": payload})
        lowered = resp.text.lower()
        indicators = ["sql", "syntax", "odbc", "jdbc", "database error"]
        if any(ind in lowered for ind in indicators):
            print(f"  [!] Possible SQL error leakage with payload: {payload}")
        else:
            print(f"  No obvious SQL error leakage with payload: {payload}")


def main():
    check_security_headers()
    check_reflected_xss()
    check_sql_injection()
    print("\n[*] Analysis complete. Manually verify any [!] flags before reporting.")


if __name__ == "__main__":
    main()
