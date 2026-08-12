"""
Project 1: TestFire Login Analysis
Target: http://testfire.net/ (Altoro Mutual - intentionally vulnerable demo bank)

Goal: Analyze the login mechanism for basic security weaknesses such as:
  - Missing rate limiting / account lockout
  - Verbose error messages (username enumeration)
  - Missing CSRF tokens
  - Cookie security flags (HttpOnly, Secure, SameSite)
  - Response time differences (timing attacks on valid vs invalid usernames)

IMPORTANT: Only test applications you have explicit permission to test.
testfire.net is a public, intentionally vulnerable demo app provided for
security training, so it's safe to use for learning purposes.
"""

import requests
import time

BASE_URL = "http://testfire.net"
LOGIN_URL = f"{BASE_URL}/doLogin"

# Candidate usernames/passwords to demonstrate enumeration / brute force detection
TEST_USERS = ["admin", "jsmith", "invaliduser123"]
TEST_PASSWORD = "wrongpassword"


def check_cookie_flags(session):
    print("[*] Checking cookie security flags...")
    resp = session.get(BASE_URL)
    for cookie in session.cookies:
        flags = []
        if not cookie.secure:
            flags.append("Missing Secure flag")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            flags.append("Missing HttpOnly flag")
        print(f"  Cookie: {cookie.name} -> {'OK' if not flags else ', '.join(flags)}")


def test_login_timing(session):
    print("\n[*] Testing response timing for valid vs invalid usernames...")
    for user in TEST_USERS:
        start = time.time()
        session.post(LOGIN_URL, data={"uid": user, "passw": TEST_PASSWORD})
        elapsed = time.time() - start
        print(f"  User: {user:20s} Response time: {elapsed:.3f}s")


def test_rate_limiting(session, attempts=5):
    print(f"\n[*] Sending {attempts} rapid failed login attempts to check for lockout...")
    for i in range(1, attempts + 1):
        resp = session.post(LOGIN_URL, data={"uid": "admin", "passw": f"wrong{i}"})
        print(f"  Attempt {i}: status={resp.status_code}, length={len(resp.text)}")


def main():
    session = requests.Session()
    check_cookie_flags(session)
    test_login_timing(session)
    test_rate_limiting(session)
    print("\n[*] Analysis complete. Review results manually for:")
    print("    - Identical error messages regardless of valid/invalid username")
    print("    - No lockout after repeated failed attempts")
    print("    - Missing cookie security flags")


if __name__ == "__main__":
    main()
