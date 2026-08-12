# CYBER-2 — Sabhiq

Starter implementations for all 5 projects. Language: **Python** (project 2 also
includes a Bash script, since system auditing is native shell territory).

## Setup

```bash
pip install requests scapy --break-system-packages
```

## Projects

| # | Folder | Run |
|---|--------|-----|
| 1 | `1_TestFire_Login_Analysis` | `python login_analysis.py` |
| 2 | `2_Linux_System_Security_Audit` | `sudo bash linux_audit.sh` |
| 3 | `3_Network_Traffic_Analysis` | `sudo python traffic_analysis.py` |
| 4 | `4_TestFire_Web_Security_Analysis` | `python web_security_analysis.py` |
| 5 | `5_Home_Cybersecurity_Checklist` | `python home_checklist.py` |

## Notes

- Projects 1 & 4 target **testfire.net**, IBM's public intentionally-vulnerable
  demo banking app — safe and legal to test against for training purposes.
- Project 2 needs `sudo` to read `/etc/shadow` and list all SUID files properly.
- Project 3 needs `sudo`/root (or `sudo setcap cap_net_raw+eip $(which python3)`)
  for live packet capture. You can also point it at an existing `.pcap` file
  by setting `PCAP_FILE` in the script — no root needed for that path.
- Project 5 has no external dependencies — pure Python standard library.
- Every script is a **starting point**: fill in your own findings, screenshots,
  and written analysis (per whatever your assignment/report format requires)
  after running each one.
