"""
Project 5: Home Cybersecurity Checklist
A guided, interactive checklist tool that walks through common home-network
and personal-device security best practices, then generates a report of
what's covered and what needs attention.

No special libraries required - pure Python standard library.
"""

CHECKLIST = {
    "Router & Network": [
        "Changed default router admin username/password",
        "Router firmware is up to date",
        "WiFi uses WPA3 (or WPA2 at minimum), not WEP/open",
        "WiFi password is strong (12+ chars, not a dictionary word)",
        "Guest network enabled and separated from main devices",
        "Remote router management is disabled",
        "UPnP is disabled unless specifically needed",
    ],
    "Devices": [
        "All devices have OS security updates applied",
        "Antivirus/anti-malware installed on Windows/Android devices",
        "Screen lock (PIN/biometric) enabled on phones and laptops",
        "Unused Bluetooth/WiFi is turned off when not needed",
    ],
    "Accounts & Passwords": [
        "Unique passwords used per account (no reuse)",
        "Password manager in use",
        "Multi-factor authentication (MFA) enabled on email and banking",
        "Recovery email/phone number is up to date",
    ],
    "Backups & Data": [
        "Regular backups of important files (cloud or external drive)",
        "Backups tested for restore at least once",
        "Sensitive files encrypted at rest",
    ],
    "Awareness": [
        "Familiar with recognizing phishing emails/links",
        "Comfortable verifying sender before clicking links/attachments",
        "Aware of what to do if a device is lost/stolen (remote wipe, etc.)",
    ],
}


def run_checklist():
    results = {}
    print("=== Home Cybersecurity Checklist ===")
    print("Answer y/n for each item.\n")

    for category, items in CHECKLIST.items():
        print(f"-- {category} --")
        results[category] = []
        for item in items:
            answer = input(f"  {item}? (y/n): ").strip().lower()
            results[category].append((item, answer == "y"))
        print()

    return results


def generate_report(results):
    total = 0
    passed = 0
    lines = ["===== Home Cybersecurity Report =====\n"]

    for category, items in results.items():
        lines.append(f"\n{category}:")
        for item, ok in items:
            total += 1
            if ok:
                passed += 1
            status = "[OK]" if ok else "[NEEDS ATTENTION]"
            lines.append(f"  {status} {item}")

    score = round((passed / total) * 100) if total else 0
    lines.append(f"\nOverall Security Score: {passed}/{total} ({score}%)")

    report_text = "\n".join(lines)
    with open("home_security_report.txt", "w") as f:
        f.write(report_text)

    print(report_text)
    print("\n[*] Report saved to home_security_report.txt")


def main():
    results = run_checklist()
    generate_report(results)


if __name__ == "__main__":
    main()
