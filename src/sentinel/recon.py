"""F-1: liệt kê subdomain, probe tuỳ chọn, danh sách để người điều hành duyệt.

Nguồn: apex; bruteforce DNS (danh sách ngắn, hoặc top 5000 SecLists nếu có và
nguồn thụ động cho < 5 host); hoán vị từ nhãn đã thấy; crt.sh (--ct-logs, gửi
tên miền cho bên thứ ba); subfinder/amass nếu có trên PATH và bật --subfinder/--amass.
Wildcard DNS phát hiện bằng 3 tên ngẫu nhiên. `--probe` gửi đúng MỘT GET / tới
mỗi host có địa chỉ public (qua guard), lấy status/title/tech và loại host
redirect ra ngoài domain. Mọi host mặc định `approved: false`.
Chưa làm: dnsx (dùng resolver của hệ thống), passive DNS.
"""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
from urllib.parse import quote, urljoin, urlsplit
from urllib.request import Request, urlopen

from src.engine.authorization import ExecutionAuthorization, engine_session
from src.engine.pinned_transport import EngineTransport
from src.engine.scope_file import normalize_hostname

ROOT = Path(__file__).resolve().parents[2]
WORDLIST = ROOT / "knowledge" / "wordlists" / "subdomains_core.txt"
SECLISTS_DNS = "Discovery/DNS/subdomains-top1million-5000.txt"
WILDCARD_PROBES = 3     # T-1.x
AFFIXES = ("dev", "staging", "test", "uat", "api", "admin", "internal", "v2")   # [TN] hoán vị
_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return sorted({info[4][0] for info in infos})


def non_public(addresses):
    return [a for a in addresses if not ipaddress.ip_address(a.split("%")[0]).is_global]


def ct_log_names(domain, timeout=30):
    url = "https://crt.sh/?q=" + quote("%." + domain) + "&output=json"
    with urlopen(Request(url, headers={"User-Agent": "sentinel-recon"}), timeout=timeout) as response:
        rows = json.loads(response.read(20 * 1024 ** 2))
    return {name.strip().lower().lstrip("*.") for row in rows for name in row.get("name_value", "").split("\n")}


def subfinder_names(domain, timeout=180):
    binary = shutil.which("subfinder")
    if binary is None:
        raise FileNotFoundError("subfinder is not on PATH")
    done = subprocess.run([binary, "-silent", "-d", domain], capture_output=True, text=True, timeout=timeout)
    return {line.strip().lower() for line in done.stdout.splitlines() if line.strip()}


def amass_names(domain, timeout=300):
    binary = shutil.which("amass")
    if binary is None:
        raise FileNotFoundError("amass is not on PATH")
    done = subprocess.run([binary, "enum", "-passive", "-silent", "-d", domain],
                          capture_output=True, text=True, timeout=timeout)
    return {line.strip().lower() for line in done.stdout.splitlines() if line.strip()}


def permutations(names, domain, limit=500):
    labels = sorted({n[: -len(domain) - 1] for n in names if n.endswith("." + domain)})
    out = []
    for label in labels:
        if "." in label:
            continue
        for affix in AFFIXES:
            if affix not in label:
                out += [f"{label}-{affix}.{domain}", f"{affix}-{label}.{domain}"]
    return [n for n in dict.fromkeys(out) if n not in names][:limit]


def enumerate_hosts(domain, *, log, wordlist=None, ct_logs=False, subfinder=False, amass=False, permute=True,
                    seclists_dir=None, resolver=resolve, workers=20, limit=20000):
    domain = normalize_hostname(domain)
    names = {domain: {"apex"}}

    def add(found, source):
        for name in found:
            if name == domain or name.endswith("." + domain):
                names.setdefault(name, set()).add(source)

    if ct_logs:
        try:
            add(ct_log_names(domain), "ct_logs")
        except Exception:
            log.exception("recon", "ct_logs_failed", domain=domain)
    if subfinder:
        try:
            add(subfinder_names(domain), "subfinder")
        except (OSError, subprocess.SubprocessError):
            log.exception("recon", "subfinder_failed", domain=domain)
    if amass:
        try:
            add(amass_names(domain), "amass")
        except (OSError, subprocess.SubprocessError):
            log.exception("recon", "amass_failed", domain=domain)
    source = Path(wordlist or WORDLIST)
    if not wordlist and seclists_dir and len(names) < 5 and (Path(seclists_dir) / SECLISTS_DNS).is_file():
        source = Path(seclists_dir) / SECLISTS_DNS   # thiếu dữ liệu thụ động: dùng top 5000
    words = [w.strip().lower() for w in source.read_text(encoding="utf-8", errors="replace").splitlines()
             if w.strip() and not w.startswith("#")][:limit]
    add([f"{w}.{domain}" for w in words], "dns_wordlist")
    probes = [resolver(f"{secrets.token_hex(8)}.{domain}") for _ in range(WILDCARD_PROBES)]
    wildcard = set().union(*map(set, probes)) if all(probes) else set()
    if wildcard:
        log.warning("recon", "wildcard_dns", domain=domain, addresses=sorted(wildcard))
    answers = {}

    def lookup(batch):
        with ThreadPoolExecutor(max_workers=workers) as pool:
            answers.update(zip(batch, pool.map(resolver, batch)))

    lookup(sorted(names))
    if permute and not wildcard:
        extra = permutations([n for n, a in answers.items() if a], domain)
        add(extra, "permutation")
        lookup(extra)
    hosts = []
    for name in sorted(names):
        addresses = answers.get(name)
        if not addresses:
            continue
        guessed = names[name] <= {"dns_wordlist", "permutation"}
        if wildcard and set(addresses) <= wildcard and name != domain and guessed:
            continue   # chỉ "tồn tại" nhờ wildcard
        try:
            host = normalize_hostname(name)
        except ValueError:
            log.debug("recon", "invalid_name", name=name)
            continue
        flags = (["non_public_ip"] if non_public(addresses) else []) \
            + (["wildcard_dns"] if wildcard and set(addresses) <= wildcard else [])
        hosts.append({"url": f"https://{host}/", "host": host, "addresses": addresses,
                      "sources": sorted(names[name]), "flags": flags, "approved": False,
                      "excluded": "non_public_ip" if "non_public_ip" in flags else None})
        log.info("recon", "host", name=host, addresses=addresses, flags=flags)
    log.info("recon", "done", domain=domain, tried=len(names), found=len(hosts))
    return hosts


def probe_hosts(hosts, domain, *, log, rate=2.0, timeout=8.0, known_techs=None, tls_ca_file=None):
    """Một GET / cho mỗi host public. Điểm = 0.4 API + 0.3 tech lạ + 0.3 không parked."""
    known = set(known_techs or ())
    for row in hosts:
        if "non_public_ip" in row["flags"]:
            continue
        target = row["url"]
        grant = ExecutionAuthorization.for_direct_target(row["host"], 443, row["addresses"], rate_ceiling=rate)
        config = {"http_max_requests": 1, "http_rate_limit": rate, "http_timeout_seconds": timeout,
                  "pipeline_timeout_seconds": timeout * 2}
        with engine_session(config, grant):
            result = EngineTransport(target.rstrip("/"), tls_ca_file=tls_ca_file).fetch_result(
                target, timeout=timeout)
        status = result.get("status_code")
        headers = {k.lower(): v for k, v in result.get("headers", {}).items()}
        title = _TITLE.search(result.get("body") or "")
        techs = [v.split("/")[0].lower() for v in (headers.get("server"), headers.get("x-powered-by")) if v]
        location = headers.get("location")
        outside = False
        if status and 300 <= status < 400 and location:
            away = urlsplit(urljoin(target, location)).hostname or ""
            outside = away != domain and not away.endswith("." + domain)
        api = "json" in headers.get("content-type", "") or row["host"].startswith(("api.", "api-"))
        rare = any(t not in known for t in techs)
        row.update(status=status, title=" ".join(title.group(1).split())[:120] if title else "", tech=techs,
                   priority=round(0.4 * api + 0.3 * rare + 0.3 * bool(status and not outside), 2))
        if outside:
            row["excluded"] = "redirects_outside_domain"
        log.info("recon", "probe", name=row["host"], status=status, tech=techs, priority=row["priority"],
                 excluded=row.get("excluded"))
    return sorted(hosts, key=lambda r: (bool(r.get("excluded")), -r.get("priority", 0), r["host"]))
