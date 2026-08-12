#!/bin/bash
#
# Project 2: Linux System Security Audit
# Run with: sudo bash linux_audit.sh
#
# Performs a basic local security audit and writes findings to audit_report.txt

REPORT="audit_report.txt"
echo "===== Linux Security Audit Report =====" > "$REPORT"
echo "Generated: $(date)" >> "$REPORT"
echo "" >> "$REPORT"

section() {
    echo "" >> "$REPORT"
    echo "----- $1 -----" >> "$REPORT"
}

section "System Info"
uname -a >> "$REPORT"

section "Logged in Users"
who >> "$REPORT"

section "Users with UID 0 (root privileges)"
awk -F: '($3 == 0) {print $1}' /etc/passwd >> "$REPORT"

section "Users with empty passwords"
awk -F: '($2 == "") {print $1}' /etc/shadow 2>>"$REPORT" >> "$REPORT" \
    || echo "  (requires root to read /etc/shadow)" >> "$REPORT"

section "SUID/SGID Files (potential privilege escalation vectors)"
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null >> "$REPORT"

section "World-Writable Files"
find / -xdev -type f -perm -0002 2>/dev/null | head -50 >> "$REPORT"

section "Open Network Ports"
if command -v ss >/dev/null; then
    ss -tulpn >> "$REPORT"
else
    netstat -tulpn >> "$REPORT"
fi

section "Installed Firewall Status"
if command -v ufw >/dev/null; then
    ufw status verbose >> "$REPORT"
elif command -v firewall-cmd >/dev/null; then
    firewall-cmd --state >> "$REPORT"
else
    echo "  No common firewall tool detected" >> "$REPORT"
fi

section "Cron Jobs (root and system-wide)"
echo "-- /etc/crontab --" >> "$REPORT"
cat /etc/crontab 2>/dev/null >> "$REPORT"
echo "-- /etc/cron.d/ --" >> "$REPORT"
ls -la /etc/cron.d/ 2>/dev/null >> "$REPORT"

section "SSH Configuration Check"
if [ -f /etc/ssh/sshd_config ]; then
    grep -E "^PermitRootLogin|^PasswordAuthentication|^Port" /etc/ssh/sshd_config >> "$REPORT"
else
    echo "  sshd_config not found" >> "$REPORT"
fi

section "Failed Login Attempts (last 20)"
if [ -f /var/log/auth.log ]; then
    grep "Failed password" /var/log/auth.log | tail -20 >> "$REPORT"
elif [ -f /var/log/secure ]; then
    grep "Failed password" /var/log/secure | tail -20 >> "$REPORT"
else
    echo "  Auth log not found" >> "$REPORT"
fi

echo "" >> "$REPORT"
echo "===== Audit Complete. See $REPORT =====" 
cat "$REPORT"
