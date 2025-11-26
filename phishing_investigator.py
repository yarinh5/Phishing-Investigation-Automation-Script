#!/usr/bin/env python3
import argparse
import base64
import datetime
import json
import os
import re
import sys
from email import policy
from email.parser import Parser
from typing import Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

import requests


def read_text_from_file_or_stdin(path: Optional[str]) -> str:
  if path and path != "-":
    with open(path, "r", encoding="utf-8", errors="replace") as f:
      return f.read()
  # Read from stdin
  return sys.stdin.read()


def parse_email_headers(header_text: str):
  parser = Parser(policy=policy.default)
  # We only have headers; ensure a trailing newline to parse correctly.
  if not header_text.endswith("\n"):
    header_text += "\n"
  return parser.parsestr(header_text)


def extract_source_ip(received_headers: List[str]) -> Optional[str]:
  """
  Heuristic: walk from oldest to newest Received header (list reversed),
  and return the first public IPv4 found.
  """
  if not received_headers:
    return None

  # Regex for IPv4 address, rough validation.
  ipv4_re = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
  # Oldest is last, so iterate reversed
  for header in reversed(received_headers):
    ips = ipv4_re.findall(header)
    for ip in ips:
      if is_public_ipv4(ip):
        return ip
  # Fallback: if none public, return first found IPv4
  for header in reversed(received_headers):
    ips = ipv4_re.findall(header)
    if ips:
      return ips[0]
  return None


def is_public_ipv4(ip: str) -> bool:
  # Simple private/reserved space checks
  private_blocks = [
      ("10.",),
      ("172.", range(16, 32)),
      ("192.168.",),
      ("127.",),
      ("169.254.",),
  ]
  parts = ip.split(".")
  if len(parts) != 4:
    return False
  try:
    octets = [int(p) for p in parts]
  except ValueError:
    return False
  # 0.0.0.0 or 255.255.255.255
  if ip == "0.0.0.0" or ip == "255.255.255.255":
    return False
  # Private/reserved
  if ip.startswith("10."):
    return False
  if ip.startswith("192.168."):
    return False
  if ip.startswith("127."):
    return False
  if ip.startswith("169.254."):
    return False
  if ip.startswith("172."):
    try:
      second = int(parts[1])
      if 16 <= second <= 31:
        return False
    except Exception:
      return False
  return True


def parse_authentication_results(headers_obj) -> Dict[str, Optional[str]]:
  """
  Try to infer SPF and DKIM results from standard headers.
  """
  auth_results = " ".join(headers_obj.get_all("Authentication-Results", []))
  arc_auth_results = " ".join(headers_obj.get_all("ARC-Authentication-Results", []))
  received_spf = " ".join(headers_obj.get_all("Received-SPF", []))

  spf_result = parse_spf_from_auth_results(auth_results) or parse_spf_from_auth_results(arc_auth_results)
  if not spf_result:
    spf_result = parse_spf_from_received_spf(received_spf)

  dkim_result = parse_dkim_from_auth_results(auth_results) or parse_dkim_from_auth_results(arc_auth_results)

  return {
      "spf": spf_result,
      "dkim": dkim_result,
  }


def parse_spf_from_auth_results(ar_value: str) -> Optional[str]:
  # Example: "spf=pass smtp.mailfrom=example.com"
  m = re.search(r"spf=(pass|fail|softfail|neutral|temperror|permerror|none)", ar_value, re.IGNORECASE)
  return m.group(1).lower() if m else None


def parse_dkim_from_auth_results(ar_value: str) -> Optional[str]:
  # Example: "dkim=pass header.i=@example.com"
  m = re.search(r"dkim=(pass|fail|neutral|temperror|permerror|none)", ar_value, re.IGNORECASE)
  return m.group(1).lower() if m else None


def parse_spf_from_received_spf(value: str) -> Optional[str]:
  # Example: "pass (google.com: domain of ... ) receiver=...;"
  m = re.search(r"\b(pass|fail|softfail|neutral|temperror|permerror|none)\b", value, re.IGNORECASE)
  return m.group(1).lower() if m else None


def extract_urls_from_text(text: str) -> List[str]:
  if not text:
    return []
  # Basic http/https URL regex
  url_re = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
  urls = url_re.findall(text)
  # Unique preserve order
  seen = set()
  result = []
  for u in urls:
    if u not in seen:
      seen.add(u)
      result.append(u)
  return result


def decode_url(url: str) -> str:
  """
  Decode percent encoding and punycode for readability, keep scheme and port.
  """
  try:
    parts = urlsplit(url)
    # Handle punycode in host (netloc may have userinfo and port)
    userinfo_host_port = parts.netloc
    userinfo = ""
    host_port = userinfo_host_port
    if "@" in userinfo_host_port:
      userinfo, host_port = userinfo_host_port.split("@", 1)
    host = host_port
    port = ""
    if ":" in host_port and not host_port.endswith("]"):
      # IPv6 might contain colons; naive split only for IPv4/hostnames with port
      host, port = host_port.rsplit(":", 1)
    try:
      # Decode punycode if needed
      host_decoded = host.encode("ascii").decode("idna")
    except Exception:
      host_decoded = host
    netloc_decoded = ""
    if userinfo:
      netloc_decoded += f"{userinfo}@"
    netloc_decoded += host_decoded
    if port:
      netloc_decoded += f":{port}"

    path_decoded = unquote(parts.path)
    query_decoded = unquote(parts.query)
    fragment_decoded = unquote(parts.fragment)
    return urlunsplit((parts.scheme, netloc_decoded, path_decoded, query_decoded, fragment_decoded))
  except Exception:
    return url


def vt_url_id(url: str) -> str:
  # VT uses urlsafe base64 without padding
  raw = url.encode("utf-8")
  b64 = base64.urlsafe_b64encode(raw).decode("ascii")
  return b64.strip("=")


def vt_get_url_report(url: str, api_key: Optional[str]) -> Optional[Dict]:
  if not api_key:
    return None
  try:
    url_id = vt_url_id(url)
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        headers={"x-apikey": api_key},
        timeout=15,
    )
    if resp.status_code == 404:
      return {"error": "No VT report found"}
    resp.raise_for_status()
    data = resp.json()
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    return {
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "harmless": stats.get("harmless"),
        "undetected": stats.get("undetected"),
        "link": f"https://www.virustotal.com/gui/url/{url_id}",
    }
  except Exception as e:
    return {"error": f"VT error: {e}"}


def vt_get_ip_report(ip: str, api_key: Optional[str]) -> Optional[Dict]:
  if not api_key:
    return None
  try:
    resp = requests.get(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": api_key},
        timeout=15,
    )
    if resp.status_code == 404:
      return {"error": "No VT report found"}
    resp.raise_for_status()
    data = resp.json()
    stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
    rep = data.get("data", {}).get("attributes", {}).get("reputation")
    return {
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "harmless": stats.get("harmless"),
        "undetected": stats.get("undetected"),
        "reputation": rep,
        "link": f"https://www.virustotal.com/gui/ip-address/{ip}",
    }
  except Exception as e:
    return {"error": f"VT error: {e}"}


def abuseipdb_check_ip(ip: str, api_key: Optional[str]) -> Optional[Dict]:
  if not api_key:
    return None
  try:
    headers = {"Key": api_key, "Accept": "application/json"}
    resp = requests.get(
        "https://api.abuseipdb.com/api/v2/check",
        params={"ipAddress": ip, "maxAgeInDays": 90},
        headers=headers,
        timeout=15,
    )
    resp.raise_for_status()
    data = resp.json().get("data", {})
    return {
        "abuseConfidenceScore": data.get("abuseConfidenceScore"),
        "totalReports": data.get("totalReports"),
        "lastReportedAt": data.get("lastReportedAt"),
        "isp": data.get("isp"),
        "countryCode": data.get("countryCode"),
        "link": f"https://www.abuseipdb.com/check/{ip}",
    }
  except Exception as e:
    return {"error": f"AbuseIPDB error: {e}"}


def generate_markdown_report(
    meta: Dict[str, Optional[str]],
    source_ip: Optional[str],
    auth: Dict[str, Optional[str]],
    urls: List[str],
    decoded_urls: List[str],
    vt_ip: Optional[Dict],
    abuse_ip: Optional[Dict],
    vt_urls: Dict[str, Optional[Dict]],
) -> str:
  ts = datetime.datetime.utcnow().strftime("%Y-%m-%d %H:%M:%SZ")
  lines: List[str] = []
  lines.append(f"# Phishing Investigation Report")
  lines.append("")
  lines.append(f"- Generated (UTC): {ts}")
  lines.append("")
  lines.append("## Mail Metadata")
  lines.append(f"- From: {meta.get('from') or 'N/A'}")
  lines.append(f"- To: {meta.get('to') or 'N/A'}")
  lines.append(f"- Subject: {meta.get('subject') or 'N/A'}")
  lines.append(f"- Date: {meta.get('date') or 'N/A'}")
  lines.append("")

  lines.append("## Source IP")
  lines.append(f"- Detected Source IP: {source_ip or 'N/A'}")
  if vt_ip:
    lines.append("- VirusTotal (IP):")
    if "error" in vt_ip:
      lines.append(f"  - Error: {vt_ip['error']}")
    else:
      lines.append(f"  - Malicious: {vt_ip.get('malicious')}, Suspicious: {vt_ip.get('suspicious')}, Harmless: {vt_ip.get('harmless')}, Undetected: {vt_ip.get('undetected')}, Reputation: {vt_ip.get('reputation')}")
      if vt_ip.get("link"):
        lines.append(f"  - Link: {vt_ip['link']}")
  if abuse_ip:
    lines.append("- AbuseIPDB:")
    if "error" in abuse_ip:
      lines.append(f"  - Error: {abuse_ip['error']}")
    else:
      lines.append(f"  - Abuse Confidence: {abuse_ip.get('abuseConfidenceScore')}, Total Reports: {abuse_ip.get('totalReports')}, Country: {abuse_ip.get('countryCode')}, ISP: {abuse_ip.get('isp')}")
      if abuse_ip.get("lastReportedAt"):
        lines.append(f"  - Last Reported: {abuse_ip.get('lastReportedAt')}")
      if abuse_ip.get("link"):
        lines.append(f"  - Link: {abuse_ip['link']}")
  lines.append("")

  lines.append("## Authentication Results")
  lines.append(f"- SPF: {auth.get('spf') or 'N/A'}")
  lines.append(f"- DKIM: {auth.get('dkim') or 'N/A'}")
  lines.append("")

  lines.append("## URLs Found")
  if not urls:
    lines.append("- None")
  else:
    for raw, dec in zip(urls, decoded_urls):
      if raw == dec:
        lines.append(f"- {raw}")
      else:
        lines.append(f"- {raw}")
        lines.append(f"  - Decoded: {dec}")
      vt = vt_urls.get(raw)
      if vt is not None:
        if "error" in vt:
          lines.append(f"  - VirusTotal: {vt['error']}")
        else:
          lines.append(f"  - VirusTotal → Malicious: {vt.get('malicious')}, Suspicious: {vt.get('suspicious')}, Harmless: {vt.get('harmless')}, Undetected: {vt.get('undetected')}")
          if vt.get("link"):
            lines.append(f"    - Link: {vt['link']}")
  lines.append("")

  lines.append("## Notes")
  lines.append("- This report is generated automatically from provided headers.")
  lines.append("- Results may be partial if API keys were not provided.")
  lines.append("")

  return "\n".join(lines)


def main():
  parser = argparse.ArgumentParser(
      description="Phishing Investigation Automation Script (Tier 1 helper)",
      formatter_class=argparse.ArgumentDefaultsHelpFormatter,
  )
  parser.add_argument(
      "--headers",
      "-H",
      help="Path to file with raw email headers, or '-' to read from stdin",
      required=True,
  )
  parser.add_argument(
      "--body",
      "-B",
      help="Optional path to email body text (for URL extraction)",
      default=None,
  )
  parser.add_argument(
      "--vt-api-key",
      help="VirusTotal API key (or set VT_API_KEY env var)",
      default=os.getenv("VT_API_KEY"),
  )
  parser.add_argument(
      "--abuseipdb-api-key",
      help="AbuseIPDB API key (or set ABUSEIPDB_API_KEY env var)",
      default=os.getenv("ABUSEIPDB_API_KEY"),
  )
  parser.add_argument(
      "--out",
      "-o",
      help="Output report file path (.md). If not set, writes to ./report-<timestamp>.md",
      default=None,
  )
  args = parser.parse_args()

  header_text = read_text_from_file_or_stdin(args.headers)
  headers_obj = parse_email_headers(header_text)

  received_headers = headers_obj.get_all("Received", []) or []
  source_ip = extract_source_ip(received_headers)

  auth = parse_authentication_results(headers_obj)

  # Extract metadata
  meta = {
      "from": headers_obj.get("From"),
      "to": headers_obj.get("To"),
      "subject": headers_obj.get("Subject"),
      "date": headers_obj.get("Date"),
  }

  # Extract URLs from headers and optional body
  headers_joined = "\n".join(
      [f"{k}: {v}" for (k, v) in headers_obj.items()]
  )
  urls = extract_urls_from_text(headers_joined)
  if args.body:
    try:
      body_text = read_text_from_file_or_stdin(args.body)
      urls += extract_urls_from_text(body_text)
    except Exception:
      pass
  # Unique preserve order
  uniq_urls: List[str] = []
  seen = set()
  for u in urls:
    if u not in seen:
      seen.add(u)
      uniq_urls.append(u)
  urls = uniq_urls
  decoded_urls = [decode_url(u) for u in urls]

  # Threat intel lookups
  vt_ip = vt_get_ip_report(source_ip, args.vt_api_key) if source_ip else None
  abuse_ip = abuseipdb_check_ip(source_ip, args.abuseipdb_api_key) if source_ip else None
  vt_urls: Dict[str, Optional[Dict]] = {}
  for u in urls:
    vt_urls[u] = vt_get_url_report(u, args.vt_api_key)

  report_md = generate_markdown_report(
      meta=meta,
      source_ip=source_ip,
      auth=auth,
      urls=urls,
      decoded_urls=decoded_urls,
      vt_ip=vt_ip,
      abuse_ip=abuse_ip,
      vt_urls=vt_urls,
  )

  # Determine output path
  if args.out:
    out_path = args.out
  else:
    ts = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    out_path = os.path.join(os.getcwd(), f"report-{ts}.md")
  with open(out_path, "w", encoding="utf-8") as f:
    f.write(report_md)

  # Also print a short summary to stdout
  print("Investigation summary:")
  print(f"- From: {meta.get('from') or 'N/A'}")
  print(f"- Subject: {meta.get('subject') or 'N/A'}")
  print(f"- Source IP: {source_ip or 'N/A'}")
  print(f"- SPF: {auth.get('spf') or 'N/A'} | DKIM: {auth.get('dkim') or 'N/A'}")
  print(f"- URLs found: {len(urls)}")
  print(f"- Report written to: {out_path}")


if __name__ == "__main__":
  main()


