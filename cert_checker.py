#!/usr/bin/env python3
"""SSL Certificate Expiration Checker

Usage:
  python cert_checker.py                           # Run all checks from certs_config.json
  python cert_checker.py domains.csv               # Import CSV then run
  python cert_checker.py --import-csv domains.csv  # Same via explicit flag
  python cert_checker.py --import-txt domains.txt  # Import TXT then run
  python cert_checker.py --config custom.json      # Use a different config file
  python cert_checker.py --warn-days 90            # Warning threshold (default: 60)
  python cert_checker.py --crit-days 14            # Critical threshold (default: 30)
  python cert_checker.py --threads 20              # Concurrent checks (default: 10)
  python cert_checker.py --no-report               # Skip HTML report generation
  python cert_checker.py --no-email                # Skip email even if email_config.json exists
  python cert_checker.py --email-test              # Send a test email and exit
"""

import ssl
import socket
import json
import datetime
import argparse
import csv
import sys
import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from dataclasses import dataclass
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed

from cryptography import x509
from cryptography.hazmat.backends import default_backend

DEFAULT_CONFIG = "certs_config.json"
DEFAULT_WARN_DAYS = 60
DEFAULT_CRIT_DAYS = 30
DEFAULT_THREADS = 10
DEFAULT_PORT = 443


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class CheckTarget:
    domain: str
    port: int
    label: str
    ip: Optional[str] = None  # None means resolve via DNS


@dataclass
class CertResult:
    domain: str
    port: int
    label: str
    target: str
    check_type: str
    subject_cn: Optional[str]
    issuer: Optional[str]
    not_before: Optional[str]
    not_after: Optional[str]
    days_remaining: Optional[int]
    san: Optional[list]
    error: Optional[str]
    status: str  # OK | WARNING | CRITICAL | ERROR


# ---------------------------------------------------------------------------
# Core cert-checking logic
# ---------------------------------------------------------------------------

def _parse_binary_cert(der_bytes: bytes):
    """Parse a DER-encoded cert using cryptography library. Returns (subject_cn, issuer, not_before, not_after, san_list)."""
    cert = x509.load_der_x509_certificate(der_bytes, default_backend())

    try:
        subject_cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    except IndexError:
        subject_cn = "Unknown"

    try:
        org = cert.issuer.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)
        issuer_str = org[0].value if org else cert.issuer.get_attributes_for_oid(
            x509.oid.NameOID.COMMON_NAME)[0].value
    except (IndexError, Exception):
        issuer_str = "Unknown"

    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_list = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        san_list = []

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc

    return subject_cn, issuer_str, not_before, not_after, san_list


def check_cert(target: CheckTarget, warn_days: int, crit_days: int) -> CertResult:
    connect_host = target.ip if target.ip else target.domain
    check_type = f"IP ({target.ip})" if target.ip else "DNS"

    try:
        context = ssl.create_default_context()
        if target.ip:
            # Connect to a raw IP — disable hostname validation but keep SNI
            # so the server still presents the correct virtual-host certificate.
            # We use CERT_NONE and parse the binary cert manually with cryptography.
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

        with socket.create_connection((connect_host, target.port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=target.domain) as ssock:
                der_bytes = ssock.getpeercert(binary_form=True)
                subject_cn, issuer_str, not_before, not_after, san_list = _parse_binary_cert(der_bytes)

                now = datetime.datetime.now(datetime.timezone.utc)
                days_remaining = (not_after - now).days

                if days_remaining <= crit_days:
                    status = "CRITICAL"
                elif days_remaining <= warn_days:
                    status = "WARNING"
                else:
                    status = "OK"

                return CertResult(
                    domain=target.domain,
                    port=target.port,
                    label=target.label,
                    target=connect_host,
                    check_type=check_type,
                    subject_cn=subject_cn,
                    issuer=issuer_str,
                    not_before=not_before.strftime("%Y-%m-%d"),
                    not_after=not_after.strftime("%Y-%m-%d"),
                    days_remaining=days_remaining,
                    san=list(san_list[:8]),
                    error=None,
                    status=status,
                )

    except Exception as exc:
        return CertResult(
            domain=target.domain,
            port=target.port,
            label=target.label,
            target=connect_host,
            check_type=check_type,
            subject_cn=None,
            issuer=None,
            not_before=None,
            not_after=None,
            days_remaining=None,
            san=None,
            error=str(exc),
            status="ERROR",
        )


# ---------------------------------------------------------------------------
# Config helpers
# ---------------------------------------------------------------------------

def load_config(path: str) -> list:
    p = Path(path)
    if not p.exists():
        return []
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def save_config(path: str, config: list) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2)
    print(f"  Config saved -> {path}")


def config_to_targets(config: list) -> list[CheckTarget]:
    targets = []
    for entry in config:
        domain = entry.get("domain", "").strip()
        port = int(entry.get("port", DEFAULT_PORT))
        for check in entry.get("checks", []):
            label = check.get("label", "DNS Check")
            ip = check.get("ip") or None
            targets.append(CheckTarget(domain=domain, port=port, label=label, ip=ip))
    return targets


def find_or_create_entry(config: list, domain: str, port: int) -> dict:
    for entry in config:
        if entry["domain"] == domain and int(entry.get("port", DEFAULT_PORT)) == port:
            return entry
    entry = {"domain": domain, "port": port, "checks": []}
    config.append(entry)
    return entry


def add_check_if_missing(checks: list, label: str, ip: Optional[str]) -> bool:
    for c in checks:
        if c.get("label") == label and (c.get("ip") or None) == ip:
            return False
    checks.append({"label": label, "ip": ip})
    return True


# ---------------------------------------------------------------------------
# CSV / TXT import
# ---------------------------------------------------------------------------

def import_csv(filepath: str, config: list) -> int:
    """
    Expected CSV columns (header row required):
      domain, port, label, ip
    - port defaults to 443 if blank
    - label defaults to 'DNS Check' if blank
    - ip   leave blank for a DNS check, provide an IP for a direct IP check

    Example:
      domain,port,label,ip
      example.com,443,Cloudflare DNS,
      example.com,443,Origin Server,203.0.113.10
      shop.example.com,443,,
    """
    added = 0
    with open(filepath, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            domain = row.get("domain", "").strip()
            if not domain:
                continue
            port = int(row.get("port", DEFAULT_PORT) or DEFAULT_PORT)
            label = row.get("label", "").strip() or "DNS Check"
            ip = row.get("ip", "").strip() or None

            entry = find_or_create_entry(config, domain, port)
            if add_check_if_missing(entry["checks"], label, ip):
                added += 1
                print(f"  + {domain}:{port}  [{label}]  ip={ip or 'DNS'}")
    return added


def import_txt(filepath: str, config: list) -> int:
    """
    One domain per line, optionally with port (domain:port).
    Creates a single DNS check per domain.

    Example:
      example.com
      shop.example.com:8443
      api.example.com
    """
    added = 0
    with open(filepath, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                domain, port_str = line.rsplit(":", 1)
                port = int(port_str)
            else:
                domain = line
                port = DEFAULT_PORT

            entry = find_or_create_entry(config, domain.strip(), port)
            if add_check_if_missing(entry["checks"], "DNS Check", None):
                added += 1
                print(f"  + {domain}:{port}  [DNS Check]")
    return added


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------

STATUS_COLOR = {
    "OK": "#22c55e",
    "WARNING": "#f59e0b",
    "CRITICAL": "#ef4444",
    "ERROR": "#6b7280",
}

STATUS_BG = {
    "OK": "#f0fdf4",
    "WARNING": "#fffbeb",
    "CRITICAL": "#fef2f2",
    "ERROR": "#f9fafb",
}


def generate_report(results: list[CertResult], warn_days: int, crit_days: int) -> str:
    now = datetime.datetime.now()
    timestamp = now.strftime("%Y-%m-%d %H:%M:%S")
    filename = f"cert_report_{now.strftime('%Y%m%d_%H%M%S')}.html"

    total = len(results)
    ok_count = sum(1 for r in results if r.status == "OK")
    warn_count = sum(1 for r in results if r.status == "WARNING")
    crit_count = sum(1 for r in results if r.status == "CRITICAL")
    err_count = sum(1 for r in results if r.status == "ERROR")

    sorted_results = sorted(
        results,
        key=lambda r: (
            {"CRITICAL": 0, "WARNING": 1, "ERROR": 2, "OK": 3}[r.status],
            r.days_remaining if r.days_remaining is not None else 9999,
        ),
    )

    def badge(status: str) -> str:
        color = STATUS_COLOR[status]
        return (
            f'<span style="background:{color};color:#fff;padding:2px 10px;'
            f'border-radius:12px;font-size:12px;font-weight:600">{status}</span>'
        )

    def row_html(r: CertResult) -> str:
        bg = STATUS_BG[r.status]
        days_cell = (
            f'<span style="font-weight:700;color:{STATUS_COLOR[r.status]}">'
            f"{r.days_remaining} days</span>"
            if r.days_remaining is not None
            else "<em>N/A</em>"
        )
        san_str = ", ".join(r.san) if r.san else ""
        error_str = f'<br><small style="color:#ef4444">{r.error}</small>' if r.error else ""
        return f"""
        <tr style="background:{bg};border-bottom:1px solid #e5e7eb">
          <td style="padding:10px 14px;font-weight:600">{r.domain}:{r.port}</td>
          <td style="padding:10px 14px">{r.label}</td>
          <td style="padding:10px 14px">{r.check_type}</td>
          <td style="padding:10px 14px">{badge(r.status)}</td>
          <td style="padding:10px 14px">{days_cell}</td>
          <td style="padding:10px 14px">{r.not_after or "<em>N/A</em>"}{error_str}</td>
          <td style="padding:10px 14px;font-size:13px">{r.subject_cn or ""}</td>
          <td style="padding:10px 14px;font-size:13px">{r.issuer or ""}</td>
          <td style="padding:10px 14px;font-size:12px;color:#6b7280">{san_str}</td>
        </tr>"""

    rows_html = "\n".join(row_html(r) for r in sorted_results)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>SSL Certificate Report — {timestamp}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: #f1f5f9; color: #1e293b; }}
    .header {{ background: linear-gradient(135deg, #1e293b 0%, #334155 100%);
               color: #fff; padding: 28px 40px; }}
    .header h1 {{ font-size: 24px; font-weight: 700; margin-bottom: 4px; }}
    .header .sub {{ font-size: 14px; color: #94a3b8; }}
    .container {{ max-width: 1400px; margin: 0 auto; padding: 28px 40px; }}
    .cards {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
              gap: 16px; margin-bottom: 28px; }}
    .card {{ background: #fff; border-radius: 10px; padding: 20px;
             box-shadow: 0 1px 3px rgba(0,0,0,.08); text-align: center; }}
    .card .num {{ font-size: 36px; font-weight: 700; }}
    .card .lbl {{ font-size: 13px; color: #64748b; margin-top: 4px; }}
    .card.ok .num {{ color: #22c55e; }}
    .card.warn .num {{ color: #f59e0b; }}
    .card.crit .num {{ color: #ef4444; }}
    .card.err .num {{ color: #6b7280; }}
    .filters {{ display: flex; gap: 8px; margin-bottom: 16px; flex-wrap: wrap;
                align-items: center; }}
    .filters label {{ font-size: 13px; color: #64748b; margin-right: 4px; }}
    .filter-btn {{ padding: 5px 14px; border-radius: 20px; border: 1px solid #e2e8f0;
                   background: #fff; cursor: pointer; font-size: 13px;
                   transition: all .15s; }}
    .filter-btn.active {{ background: #1e293b; color: #fff; border-color: #1e293b; }}
    .filter-btn:hover:not(.active) {{ background: #f8fafc; }}
    .search {{ padding: 6px 12px; border: 1px solid #e2e8f0; border-radius: 6px;
               font-size: 13px; outline: none; margin-left: auto; width: 220px; }}
    .search:focus {{ border-color: #94a3b8; }}
    .table-wrap {{ background: #fff; border-radius: 10px;
                   box-shadow: 0 1px 3px rgba(0,0,0,.08); overflow: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
    thead tr {{ background: #f8fafc; }}
    th {{ padding: 11px 14px; text-align: left; font-size: 12px; font-weight: 600;
          color: #64748b; text-transform: uppercase; letter-spacing: .5px;
          border-bottom: 2px solid #e5e7eb; white-space: nowrap; cursor: pointer;
          user-select: none; }}
    th:hover {{ color: #1e293b; }}
    th::after {{ content: " ↕"; opacity: .3; }}
    th.asc::after {{ content: " ↑"; opacity: 1; }}
    th.desc::after {{ content: " ↓"; opacity: 1; }}
    tr:hover td {{ filter: brightness(.97); }}
    .footer {{ text-align: center; font-size: 12px; color: #94a3b8; margin-top: 24px;
               padding-bottom: 32px; }}
    @media(max-width:700px){{ .container{{ padding:16px; }} .header{{ padding:20px 16px; }} }}
  </style>
</head>
<body>
  <div class="header">
    <h1>SSL Certificate Expiration Report</h1>
    <div class="sub">Generated {timestamp} &nbsp;|&nbsp;
      Warning threshold: {warn_days} days &nbsp;|&nbsp;
      Critical threshold: {crit_days} days
    </div>
  </div>

  <div class="container">
    <div class="cards">
      <div class="card"><div class="num">{total}</div><div class="lbl">Total Checks</div></div>
      <div class="card ok"><div class="num">{ok_count}</div><div class="lbl">OK</div></div>
      <div class="card warn"><div class="num">{warn_count}</div><div class="lbl">Warning (&le;{warn_days}d)</div></div>
      <div class="card crit"><div class="num">{crit_count}</div><div class="lbl">Critical (&le;{crit_days}d)</div></div>
      <div class="card err"><div class="num">{err_count}</div><div class="lbl">Errors</div></div>
    </div>

    <div class="filters">
      <label>Filter:</label>
      <button class="filter-btn active" onclick="filterTable('ALL')">All</button>
      <button class="filter-btn" onclick="filterTable('CRITICAL')">Critical</button>
      <button class="filter-btn" onclick="filterTable('WARNING')">Warning</button>
      <button class="filter-btn" onclick="filterTable('OK')">OK</button>
      <button class="filter-btn" onclick="filterTable('ERROR')">Error</button>
      <input class="search" id="searchBox" type="text" placeholder="Search domain / label…"
             oninput="searchTable()">
    </div>

    <div class="table-wrap">
      <table id="certTable">
        <thead>
          <tr>
            <th onclick="sortTable(0)">Domain</th>
            <th onclick="sortTable(1)">Label</th>
            <th onclick="sortTable(2)">Check Type</th>
            <th onclick="sortTable(3)">Status</th>
            <th onclick="sortTable(4)">Days Left</th>
            <th onclick="sortTable(5)">Expiry Date</th>
            <th onclick="sortTable(6)">Subject CN</th>
            <th onclick="sortTable(7)">Issuer</th>
            <th>SANs</th>
          </tr>
        </thead>
        <tbody id="tableBody">
          {rows_html}
        </tbody>
      </table>
    </div>
    <div class="footer">SSL Certificate Checker &mdash; {total} checks completed</div>
  </div>

  <script>
    let currentFilter = 'ALL';
    let sortCol = -1, sortDir = 1;

    function filterTable(status) {{
      currentFilter = status;
      document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
      event.target.classList.add('active');
      applyFilters();
    }}

    function searchTable() {{ applyFilters(); }}

    function applyFilters() {{
      const q = document.getElementById('searchBox').value.toLowerCase();
      const rows = document.querySelectorAll('#tableBody tr');
      rows.forEach(row => {{
        const cells = row.querySelectorAll('td');
        const statusText = cells[3] ? cells[3].innerText.trim() : '';
        const matchFilter = currentFilter === 'ALL' || statusText === currentFilter;
        const matchSearch = !q || row.innerText.toLowerCase().includes(q);
        row.style.display = matchFilter && matchSearch ? '' : 'none';
      }});
    }}

    function sortTable(col) {{
      const table = document.getElementById('certTable');
      const headers = table.querySelectorAll('th');
      if (sortCol === col) {{ sortDir *= -1; }}
      else {{ sortCol = col; sortDir = 1; }}
      headers.forEach((h, i) => {{
        h.classList.remove('asc', 'desc');
        if (i === col) h.classList.add(sortDir === 1 ? 'asc' : 'desc');
      }});
      const tbody = document.getElementById('tableBody');
      const rows = Array.from(tbody.querySelectorAll('tr'));
      rows.sort((a, b) => {{
        const aVal = a.querySelectorAll('td')[col]?.innerText.trim() || '';
        const bVal = b.querySelectorAll('td')[col]?.innerText.trim() || '';
        const aNum = parseFloat(aVal); const bNum = parseFloat(bVal);
        if (!isNaN(aNum) && !isNaN(bNum)) return (aNum - bNum) * sortDir;
        return aVal.localeCompare(bVal) * sortDir;
      }});
      rows.forEach(r => tbody.appendChild(r));
    }}
  </script>
</body>
</html>"""

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html)

    return filename


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------

EMAIL_CONFIG_FILE = "email_config.json"


def load_email_config(path: str = EMAIL_CONFIG_FILE) -> Optional[dict]:
    p = Path(path)
    if not p.exists():
        return None
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def _email_row(r: CertResult) -> str:
    color = STATUS_COLOR[r.status]
    days_str = f"{r.days_remaining} days" if r.days_remaining is not None else "N/A"
    return (
        f"<tr>"
        f"<td style='padding:8px 12px;border-bottom:1px solid #e5e7eb;font-weight:600'>{r.domain}:{r.port}</td>"
        f"<td style='padding:8px 12px;border-bottom:1px solid #e5e7eb'>{r.label}</td>"
        f"<td style='padding:8px 12px;border-bottom:1px solid #e5e7eb'>{r.check_type}</td>"
        f"<td style='padding:8px 12px;border-bottom:1px solid #e5e7eb'>"
        f"<span style='background:{color};color:#fff;padding:2px 8px;border-radius:10px;"
        f"font-size:12px;font-weight:600'>{r.status}</span></td>"
        f"<td style='padding:8px 12px;border-bottom:1px solid #e5e7eb;font-weight:700;color:{color}'>{days_str}</td>"
        f"<td style='padding:8px 12px;border-bottom:1px solid #e5e7eb'>{r.not_after or r.error or ''}</td>"
        f"</tr>"
    )


def build_email_html(
    alert_results: list[CertResult],
    all_results: list[CertResult],
    warn_days: int,
    crit_days: int,
) -> str:
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    crit = [r for r in alert_results if r.status == "CRITICAL"]
    warn = [r for r in alert_results if r.status == "WARNING"]
    rows = "".join(_email_row(r) for r in alert_results)
    total = len(all_results)
    ok_count = sum(1 for r in all_results if r.status == "OK")

    return f"""
<html><body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;
  background:#f1f5f9;margin:0;padding:20px">
<div style="max-width:700px;margin:0 auto">
  <div style="background:linear-gradient(135deg,#1e293b,#334155);color:#fff;
    padding:24px 28px;border-radius:10px 10px 0 0">
    <h2 style="margin:0 0 4px">SSL Certificate Alert</h2>
    <div style="color:#94a3b8;font-size:13px">{now}</div>
  </div>
  <div style="background:#fff;padding:24px 28px;border-radius:0 0 10px 10px;
    box-shadow:0 2px 8px rgba(0,0,0,.08)">
    <p style="margin:0 0 16px;color:#374151">
      <strong>{len(alert_results)}</strong> certificate(s) need attention
      ({len(crit)} critical, {len(warn)} warning) out of {total} total checks ({ok_count} OK).
    </p>
    <table style="width:100%;border-collapse:collapse;font-size:14px">
      <thead>
        <tr style="background:#f8fafc">
          <th style="padding:8px 12px;text-align:left;font-size:12px;color:#64748b;
            text-transform:uppercase;border-bottom:2px solid #e5e7eb">Domain</th>
          <th style="padding:8px 12px;text-align:left;font-size:12px;color:#64748b;
            text-transform:uppercase;border-bottom:2px solid #e5e7eb">Label</th>
          <th style="padding:8px 12px;text-align:left;font-size:12px;color:#64748b;
            text-transform:uppercase;border-bottom:2px solid #e5e7eb">Check</th>
          <th style="padding:8px 12px;text-align:left;font-size:12px;color:#64748b;
            text-transform:uppercase;border-bottom:2px solid #e5e7eb">Status</th>
          <th style="padding:8px 12px;text-align:left;font-size:12px;color:#64748b;
            text-transform:uppercase;border-bottom:2px solid #e5e7eb">Days Left</th>
          <th style="padding:8px 12px;text-align:left;font-size:12px;color:#64748b;
            text-transform:uppercase;border-bottom:2px solid #e5e7eb">Expiry</th>
        </tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>
    <p style="margin:20px 0 0;font-size:12px;color:#94a3b8">
      Thresholds: Warning &le;{warn_days} days &nbsp;|&nbsp; Critical &le;{crit_days} days
    </p>
  </div>
</div>
</body></html>"""


def send_email(
    cfg: dict,
    alert_results: list[CertResult],
    all_results: list[CertResult],
    warn_days: int,
    crit_days: int,
    test_mode: bool = False,
) -> None:
    crit_count = sum(1 for r in alert_results if r.status == "CRITICAL")
    warn_count = sum(1 for r in alert_results if r.status == "WARNING")

    if test_mode:
        subject = "[TEST] SSL Certificate Checker - test email"
    elif crit_count and warn_count:
        subject = f"[ALERT] SSL Certs: {crit_count} CRITICAL, {warn_count} WARNING"
    elif crit_count:
        subject = f"[CRITICAL] SSL Certs: {crit_count} certificate(s) expiring imminently"
    else:
        subject = f"[WARNING] SSL Certs: {warn_count} certificate(s) expiring soon"

    msg = MIMEMultipart("alternative")
    msg["Subject"] = subject
    msg["From"] = cfg["from_addr"]
    msg["To"] = ", ".join(cfg["to_addrs"])

    html_body = build_email_html(alert_results, all_results, warn_days, crit_days)
    msg.attach(MIMEText(html_body, "html"))

    host = cfg["smtp_host"]
    port = int(cfg.get("smtp_port", 587))
    user = cfg.get("smtp_user", "")
    password = cfg.get("smtp_password", "")
    use_ssl = cfg.get("use_ssl", False)  # True = port 465 style, False = STARTTLS

    print(f"\n  Sending email via {host}:{port} -> {cfg['to_addrs']}")
    try:
        if use_ssl:
            with smtplib.SMTP_SSL(host, port, timeout=15) as server:
                if user:
                    server.login(user, password)
                server.sendmail(cfg["from_addr"], cfg["to_addrs"], msg.as_string())
        else:
            with smtplib.SMTP(host, port, timeout=15) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                if user:
                    server.login(user, password)
                server.sendmail(cfg["from_addr"], cfg["to_addrs"], msg.as_string())
        print("  Email sent successfully.")
    except Exception as exc:
        print(f"  ERROR sending email: {exc}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="SSL Certificate Expiration Checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    p.add_argument(
        "files",
        nargs="*",
        metavar="FILE",
        help="CSV or TXT file(s) to import before running (auto-detected by extension)",
    )
    p.add_argument("--config", default=DEFAULT_CONFIG, help="Path to JSON config file")
    p.add_argument("--import-csv", metavar="FILE", help="Import domains from a CSV file")
    p.add_argument("--import-txt", metavar="FILE", help="Import domains from a TXT file")
    p.add_argument("--warn-days", type=int, default=DEFAULT_WARN_DAYS,
                   help=f"Days-remaining warning threshold (default: {DEFAULT_WARN_DAYS})")
    p.add_argument("--crit-days", type=int, default=DEFAULT_CRIT_DAYS,
                   help=f"Days-remaining critical threshold (default: {DEFAULT_CRIT_DAYS})")
    p.add_argument("--threads", type=int, default=DEFAULT_THREADS,
                   help=f"Concurrent check threads (default: {DEFAULT_THREADS})")
    p.add_argument("--no-report", action="store_true", help="Skip HTML report generation")
    p.add_argument("--no-email", action="store_true",
                   help="Skip email even if email_config.json exists")
    p.add_argument("--email-test", action="store_true",
                   help="Send a test email using email_config.json and exit")
    p.add_argument("--import-only", action="store_true",
                   help="Import domains and save config, then exit without checking")
    return p


def _import_file(filepath: str, config: list) -> int:
    """Dispatch to CSV or TXT importer based on file extension."""
    ext = Path(filepath).suffix.lower()
    if ext == ".csv":
        return import_csv(filepath, config)
    elif ext in (".txt", ".text"):
        return import_txt(filepath, config)
    else:
        print(f"  Unsupported file type '{ext}' — skipping {filepath}")
        return 0


def main() -> None:
    args = build_parser().parse_args()

    # --- Email test mode: send a dummy alert and exit ---
    if args.email_test:
        email_cfg = load_email_config()
        if not email_cfg:
            print(f"ERROR: {EMAIL_CONFIG_FILE} not found. Create it first.")
            sys.exit(1)
        dummy = CertResult(
            domain="test.example.com", port=443, label="Test Check",
            target="test.example.com", check_type="DNS",
            subject_cn="test.example.com", issuer="Test CA",
            not_before="2025-01-01", not_after="2026-04-30",
            days_remaining=7, san=[], error=None, status="CRITICAL",
        )
        send_email(email_cfg, [dummy], [dummy], args.warn_days, args.crit_days, test_mode=True)
        return

    config = load_config(args.config)

    # --- Import phase ---
    # Collect all input files: positional args first, then explicit flags
    import_queue: list[tuple[str, str]] = []
    for f in args.files:
        import_queue.append(("auto", f))
    if args.import_csv:
        import_queue.append(("csv", args.import_csv))
    if args.import_txt:
        import_queue.append(("txt", args.import_txt))

    total_added = 0
    for mode, filepath in import_queue:
        if not Path(filepath).exists():
            print(f"\n  ERROR: File not found — {filepath}")
            sys.exit(1)
        print(f"\nImporting: {filepath}")
        if mode == "csv":
            n = import_csv(filepath, config)
        elif mode == "txt":
            n = import_txt(filepath, config)
        else:
            n = _import_file(filepath, config)
        print(f"  {n} new check(s) added.")
        total_added += n

    if total_added > 0:
        save_config(args.config, config)

    if args.import_only:
        return

    # --- Check phase ---
    targets = config_to_targets(config)
    if not targets:
        print(
            f"\nNo targets found in {args.config}.\n"
            "Pass a CSV or TXT file directly:  python cert_checker.py domains.csv\n"
            "Or use --import-csv / --import-txt flags.\n"
            "See import_example.csv and import_example.txt for format reference."
        )
        sys.exit(0)

    print(f"\nChecking {len(targets)} target(s) with {args.threads} thread(s)...\n")

    results: list[CertResult] = []
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {
            executor.submit(check_cert, t, args.warn_days, args.crit_days): t
            for t in targets
        }
        for future in as_completed(futures):
            result = future.result()
            icon = {"OK": "OK", "WARNING": "! ", "CRITICAL": "!!", "ERROR": "XX"}[result.status]
            days_str = (
                f"{result.days_remaining}d" if result.days_remaining is not None else "ERR"
            )
            print(
                f"  [{icon}] {result.domain}:{result.port}"
                f"  {result.label:<25}"
                f"  {result.status:<8}"
                f"  {days_str:>6}  {result.not_after or result.error or ''}"
            )
            results.append(result)

    # --- Summary ---
    crit = [r for r in results if r.status == "CRITICAL"]
    warn = [r for r in results if r.status == "WARNING"]
    err = [r for r in results if r.status == "ERROR"]

    print(f"\n{'-'*60}")
    print(f"  Total: {len(results)}  |  "
          f"OK: {len(results)-len(crit)-len(warn)-len(err)}  |  "
          f"Warning: {len(warn)}  |  "
          f"Critical: {len(crit)}  |  "
          f"Error: {len(err)}")

    if crit:
        print(f"\n  CRITICAL ({len(crit)}):")
        for r in sorted(crit, key=lambda x: x.days_remaining):
            print(f"    {r.domain}:{r.port}  [{r.label}]  -{r.days_remaining} days ({r.not_after})")

    if warn:
        print(f"\n  WARNING ({len(warn)}):")
        for r in sorted(warn, key=lambda x: x.days_remaining):
            print(f"    {r.domain}:{r.port}  [{r.label}]  -{r.days_remaining} days ({r.not_after})")

    if err:
        print(f"\n  ERRORS ({len(err)}):")
        for r in err:
            print(f"    {r.domain}:{r.port}  [{r.label}]  -{r.error}")

    # --- Report ---
    if not args.no_report:
        report_path = generate_report(results, args.warn_days, args.crit_days)
        print(f"\n  Report saved -> {report_path}")
        try:
            os.startfile(report_path)
        except Exception:
            pass

    # --- Email ---
    if not args.no_email:
        email_cfg = load_email_config()
        if email_cfg:
            notify_statuses = set(email_cfg.get("notify_on", ["CRITICAL", "WARNING"]))
            alert_results = sorted(
                [r for r in results if r.status in notify_statuses],
                key=lambda r: (
                    {"CRITICAL": 0, "WARNING": 1}.get(r.status, 2),
                    r.days_remaining if r.days_remaining is not None else 9999,
                ),
            )
            if alert_results:
                send_email(email_cfg, alert_results, results, args.warn_days, args.crit_days)
            else:
                print("\n  Email: no alerts to send (all certs OK).")
        else:
            print(f"\n  Email: {EMAIL_CONFIG_FILE} not found, skipping.")
            print("  Copy email_config.example.json to email_config.json and fill in your SMTP details.")

    print()


if __name__ == "__main__":
    # When double-clicked on Windows, run from the script's own directory so
    # certs_config.json and other relative files are always found.
    os.chdir(Path(__file__).parent)

    try:
        main()
    except Exception as exc:
        print(f"\nUnexpected error: {exc}")
    finally:
        # Keep the console window open so output can be read after double-clicking.
        try:
            input("\nPress Enter to exit...")
        except EOFError:
            pass  # Running non-interactively (piped/redirected); skip the pause.
