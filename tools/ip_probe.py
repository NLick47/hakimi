#!/usr/bin/env python3

from __future__ import annotations

import argparse
import concurrent.futures
import ipaddress
import json
import ssl
import statistics
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

DEFAULT_DOH = [
    {"name": "Piku Relay", "url": "https://pic-relay.cyou/dns-query"},
    {
        "name": "CleanBrowsing Security",
        "url": "https://doh.cleanbrowsing.org/doh/security-filter/",
        "bootstrapIp": "185.228.168.9",
    },
    {
        "name": "Applied Privacy",
        "url": "https://doh.applied-privacy.net/query",
        "bootstrapIp": "146.255.56.98",
    },
    {
        "name": "DeCloudUs",
        "url": "https://dns.decloudus.com/dns-query",
        "bootstrapIp": "46.224.208.209",
    },
]

REPORT_NAME = "hakimi-ip-probe-report.md"
SUGGEST_NAME = "hakimi-ip-probe-suggest.json"
USER_IPS_NAME = "hakimi-user-ips.txt"


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def normalize_ip(value: str) -> str | None:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except Exception:
        return None


def normalized_host(value: str) -> str:
    host = value.strip().rstrip(".")
    if host.startswith("*."):
        return "www." + host[2:]
    return host


def hostname_for_query(value: str) -> str:
    return normalized_host(value)


def load_config(path: str) -> dict[str, Any]:
    if path == "-":
        data = json.load(sys.stdin)
    else:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)

    if isinstance(data, list):
        data = {"version": 1, "targets": data}
    if not isinstance(data, dict):
        raise ValueError("probe config must be an object or a list of targets")
    if int(data.get("version", 1)) != 1:
        raise ValueError(f"unsupported probe config version: {data.get('version')}")

    targets = data.get("targets")
    if not isinstance(targets, list) or not targets:
        raise ValueError("probe config has no targets")
    return data


def dns_wire_query(host: str, qtype: int) -> bytes:
    import random
    import struct

    packet = struct.pack(">HHHHHH", random.randint(0, 0xFFFF), 0x0100, 1, 0, 0, 0)
    for label in host.rstrip(".").split("."):
        raw = label.encode("idna")
        packet += bytes([len(raw)]) + raw
    return packet + b"\x00" + struct.pack(">HH", qtype, 1)


def parse_dns_wire_ips(payload: bytes, include_ipv6: bool) -> set[str]:
    if len(payload) < 12:
        return set()
    import struct

    _, flags, question_count, answer_count, _, _ = struct.unpack(">HHHHHH", payload[:12])
    if flags & 0x000F:
        return set()
    position = 12

    def skip_name(offset: int) -> int:
        jumps = 0
        while offset < len(payload):
            length = payload[offset]
            if length & 0xC0 == 0xC0:
                return offset + 2
            if length == 0:
                return offset + 1
            offset += 1 + length
            jumps += 1
            if jumps > 128:
                break
        return offset

    for _ in range(question_count):
        position = skip_name(position)
        position += 4

    found: set[str] = set()
    for _ in range(answer_count):
        position = skip_name(position)
        if position + 10 > len(payload):
            break
        record_type, record_class, _, rdlength = struct.unpack(
            ">HHIH", payload[position : position + 10]
        )
        position += 10
        data = payload[position : position + rdlength]
        position += rdlength
        if record_class != 1:
            continue
        if record_type == 1 and rdlength == 4:
            found.add(str(ipaddress.ip_address(data)))
        elif record_type == 28 and rdlength == 16 and include_ipv6:
            found.add(str(ipaddress.ip_address(data)))
    return found


def doh_wire_query(url: str, host: str, include_ipv6: bool, timeout: float) -> set[str]:
    import base64

    found: set[str] = set()
    for qtype in [1] + ([28] if include_ipv6 else []):
        wire = dns_wire_query(host, qtype)
        encoded = base64.urlsafe_b64encode(wire).decode("ascii").rstrip("=")
        request = urllib.request.Request(
            url + "?dns=" + encoded,
            headers={
                "accept": "application/dns-message",
                "content-type": "application/dns-message",
                "user-agent": "hakimi-ip-probe/1.0",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                found |= parse_dns_wire_ips(response.read(), include_ipv6)
        except Exception:
            pass
    return found


def doh_query(url: str, host: str, include_ipv6: bool, timeout: float, depth: int = 0) -> set[str]:
    if depth > 4:
        return set()
    found = doh_wire_query(url, host, include_ipv6, timeout)
    if found:
        return found

    types = ["A"] + (["AAAA"] if include_ipv6 else [])
    found: set[str] = set()

    for typ in types:
        query = url + "?" + urllib.parse.urlencode({"name": host, "type": typ})
        req = urllib.request.Request(
            query,
            headers={
                "accept": "application/dns-json",
                "user-agent": "hakimi-ip-probe/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                payload = json.load(response)
        except Exception:
            continue

        for answer in payload.get("Answer", []):
            record_type = answer.get("type")
            data = str(answer.get("data", "")).rstrip(".")
            if record_type == 1:
                ip = normalize_ip(data)
                if ip and ipaddress.ip_address(ip).version == 4:
                    found.add(ip)
            elif record_type == 28 and include_ipv6:
                ip = normalize_ip(data)
                if ip:
                    found.add(ip)
            elif record_type == 5:
                found |= doh_query(url, hostname_for_query(data), include_ipv6, timeout, depth + 1)

    return found


def doh_endpoints_from_config(config: dict[str, Any]) -> list[dict[str, Any]]:
    for holder in (config, config.get("catalogs")):
        if not isinstance(holder, dict):
            continue
        for key in ("doh", "dohEndpoints", "doh_servers"):
            value = holder.get(key)
            if isinstance(value, list) and value:
                return [item for item in value if isinstance(item, (dict, str))]
    return list(DEFAULT_DOH)


def doh_endpoint_url(endpoint: Any) -> str | None:
    if isinstance(endpoint, str):
        return endpoint
    if isinstance(endpoint, dict):
        url = endpoint.get("url") or endpoint.get("uri") or endpoint.get("endpoint")
        return str(url) if url else None
    return None


def resolve_doh(
    host: str,
    endpoints: list[Any],
    include_ipv6: bool,
    timeout: float,
    workers: int,
) -> set[str]:
    result: set[str] = set()
    urls = [url for url in (doh_endpoint_url(item) for item in endpoints) if url]
    if not urls:
        return result
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(workers, len(urls))) as pool:
        futures = [
            pool.submit(doh_query, url, hostname_for_query(host), include_ipv6, timeout)
            for url in urls
        ]
        for future in futures:
            try:
                result |= future.result()
            except Exception:
                pass
    return result


def handshake(ip: str, sni: str | None, timeout: float, insecure: bool) -> float | None:
    import socket

    started = time.perf_counter()
    context = ssl.create_default_context()
    if insecure:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    raw = None
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        tls = context.wrap_socket(raw, server_hostname=sni)
        elapsed = (time.perf_counter() - started) * 1000.0
        tls.close()
        return elapsed
    except Exception:
        return None
    finally:
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass


MAX_CANDIDATES = 48
MAX_SEED_SUBNETS = 2

COMMON_LAST_OCTETS = [
    1, 2, 17, 18, 19, 20, 65, 66, 67, 83, 84, 85,
    100, 101, 102, 103, 113, 114, 115, 132, 133, 134, 135, 136, 137, 138, 139, 149, 150,
    155, 156, 161, 162, 167, 170, 177, 199, 200, 225, 226, 232, 238, 241, 249,
]


def expand_subnet_ips(seed_ips: Iterable[str], max_subnets: int = MAX_SEED_SUBNETS) -> set[str]:
    octets = COMMON_LAST_OCTETS
    out: set[str] = set()
    prefixes: list[str] = []
    for value in seed_ips:
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            continue
        if addr.version != 4:
            continue
        parts = str(addr).split(".")
        prefix = ".".join(parts[:3])
        if prefix not in prefixes:
            prefixes.append(prefix)
    buckets = [[f"{prefix}.{last}" for last in octets] for prefix in prefixes[:max_subnets]]
    for index in range(max((len(bucket) for bucket in buckets), default=0)):
        for bucket in buckets:
            if index < len(bucket):
                out.add(bucket[index])
    return out


def parse_manual_ip(value: Any) -> tuple[str | None, str | None, str | None]:
    if isinstance(value, str):
        return normalize_ip(value), None, None
    if not isinstance(value, dict):
        return None, None, None
    ip = normalize_ip(str(value.get("ip", "")))
    site = value.get("site")
    domain = value.get("domain")
    if not domain and isinstance(value.get("domains"), list) and value["domains"]:
        domain = value["domains"][0]
    return ip, str(site) if site else None, str(domain) if domain else None


def apply_manual_ips(target: dict[str, Any], manual: list[dict[str, Any]]) -> list[str]:
    site = str(target.get("site", ""))
    domain = str(target.get("domain", ""))
    out: list[str] = []
    for item in manual:
        ip, manual_site, manual_domain = item["parsed"]
        if not ip:
            continue
        if manual_site and manual_site != site:
            continue
        if manual_domain and normalized_host(manual_domain) != normalized_host(domain):
            continue
        out.append(ip)
    return out


def normalize_sni(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    if text == "<no SNI>":
        return None
    text = text.rstrip(".")
    return text or None


def hakimi_sni_ladder(domain: str, configured: list[str], explicit: list[str] | None) -> list[str | None]:
    out: list[str | None] = []

    def push(value: str | None) -> None:
        if value not in out:
            out.append(value)

    if explicit is not None:
        if not explicit:
            push(None)
        for host in explicit:
            push(normalize_sni(host))
        return out

    for candidate in configured:
        push(normalize_sni(candidate))
    push(None)
    push(domain + ".")
    push(normalize_sni(domain))
    return out


def route_probes(meta: dict[str, Any], config: dict[str, Any]) -> list[dict[str, Any]]:

    target = meta["raw"]
    domain = meta["domain"]
    global_candidates = [str(x) for x in config.get("fakeSniCandidates", [])]
    advanced = config.get("advanced")
    if isinstance(advanced, dict):
        value = advanced.get("fakeSniCandidates", advanced.get("fakeSniCandidates"))
        if isinstance(value, list) and value:
            global_candidates = [str(x) for x in value]

    explicit_snis = target.get("probeSnis") or target.get("probeSni")
    if isinstance(explicit_snis, str):
        explicit_snis = [explicit_snis]
    elif not isinstance(explicit_snis, list):
        explicit_snis = None

    route = target.get("route") or target.get("defaultRoute")
    attempts = None
    if isinstance(route, dict):
        attempts = route.get("attempts")
    if not isinstance(attempts, list) or not attempts:
        if not explicit_snis:
            steps = [
                *[
                    {"mode": "sni", "sni": normalize_sni(s), "approx": True}
                    for s in ["cloudflare-ech.com", "g.cn"]
                ],
                {"mode": "sni", "sni": domain + ".", "approx": False},
                {"mode": "sni", "sni": None, "approx": False},
                {"mode": "sni", "sni": domain, "approx": False},
            ]
        else:
            steps = [
                {"mode": "sni", "sni": normalize_sni(s), "approx": False}
                for s in explicit_snis
            ]
        return steps

    steps: list[dict[str, Any]] = []
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        mode = str(attempt.get("mode", "")).lower()
        if mode == "direct":
            steps.append({"mode": "direct", "sni": domain, "approx": False})
        elif mode == "ech":
            source = str(attempt.get("ech", "shared")).lower()
            sources = ["own", "shared"] if source == "shared" else [source]
            for ech_source in sources:
                outer = domain if ech_source == "own" else "cloudflare-ech.com"
                steps.append(
                    {
                        "mode": f'ech:{ech_source}',
                        "sni": outer,
                        "approx": True,
                        "echSource": ech_source,
                    }
                )
        elif mode == "sni":
            hosts = attempt.get("sni")
            if hosts is None:
                hosts = explicit_snis
            if isinstance(hosts, str):
                hosts = [hosts]
            if not isinstance(hosts, list) or not hosts:
                hosts = None
            for sni in hakimi_sni_ladder(domain, global_candidates, hosts):
                steps.append({"mode": "sni", "sni": sni, "approx": False})
    return steps


def probe_sni_label(sni: str | None) -> str:
    return "<no SNI>" if sni is None else sni


def candidates_for_target(
    target: dict[str, Any],
    manual: list[dict[str, Any]],
    cli_manual: list[str],
    cli_manual_site: str | None,
    doh_endpoints: list[Any],
    include_ipv6: bool,
    use_doh: bool,
    doh_timeout: float,
    workers: int,
) -> tuple[list[str], dict[str, Any], list[str]]:
    warnings: list[str] = []
    domain = str(target.get("domain", "")).strip()
    if not domain:
        warnings.append("target has no domain; skipped")
        return [], {}, warnings

    raw_ips: list[Any] = []
    raw_ips.extend(target.get("ips") or [])
    raw_ips.extend(target.get("extraIps") or [])
    raw_ips.extend(apply_manual_ips(target, manual))

    parsed_manual = [
        {"parsed": (ip, cli_manual_site, None), "ip": ip, "site": cli_manual_site, "domain": None}
        for ip in cli_manual
    ]
    raw_ips.extend(apply_manual_ips(target, parsed_manual))

    current_raw = target.get("ips") or []
    current: list[str] = []
    for value in current_raw:
        ip = normalize_ip(str(value))
        if ip:
            current.append(ip)
        else:
            warnings.append(f"{domain}: invalid current IP ignored: {value}")

    candidates: set[str] = set(current)
    for value in raw_ips:
        ip = normalize_ip(str(value))
        if ip:
            candidates.add(ip)
        else:
            warnings.append(f"{domain}: invalid candidate ignored: {value}")

    resolved: set[str] = set()
    if use_doh and target.get("doh", True):
        resolved = resolve_doh(domain, doh_endpoints, include_ipv6, doh_timeout, workers)
        candidates |= resolved
    seed_ips = sorted(candidates | resolved, key=lambda ip: ipaddress.ip_address(ip))
    candidates |= expand_subnet_ips(seed_ips)
    if len(candidates) > MAX_CANDIDATES:
        ordered = sorted(candidates, key=lambda ip: ipaddress.ip_address(ip))
        candidates = set(ordered[:MAX_CANDIDATES])

    probe_snis = target.get("probeSnis")
    if not isinstance(probe_snis, list) or not probe_snis:
        probe_snis = [target.get("probeSni") or normalized_host(domain)]
    probe_snis = [str(sni) for sni in probe_snis if str(sni)]
    if not probe_snis:
        probe_snis = [normalized_host(domain)]

    meta = {
        "site": str(target.get("site", "")),
        "domain": normalized_host(domain),
        "probeSni": probe_snis[0],
        "probeSnis": probe_snis,
        "maxIps": int(target.get("maxIps", 16)),
        "currentIps": current,
        "seedIps": sorted(resolved),
        "raw": target,
    }
    return sorted(candidates, key=lambda ip: (ipaddress.ip_address(ip).version, ip)), meta, warnings


def probe_target(
    meta: dict[str, Any],
    candidates: list[str],
    rounds: int,
    timeout: float,
    insecure: bool,
    workers: int,
    config: dict[str, Any],
) -> dict[str, Any]:
    steps = route_probes(meta, config)
    if not steps:
        steps = [{"mode": "direct", "sni": meta["domain"], "approx": False}]
    step_labels = [
        f"{'直连' if step['mode'] == 'direct' else 'ECH自有' if step['mode'] == 'ech:own' else 'ECH共享' if step['mode'] == 'ech:shared' else 'SNI'}:{probe_sni_label(step['sni'])}{'（近似）' if step['approx'] else ''}"
        for step in steps
    ]
    scores: dict[str, dict[str, Any]] = {}

    def one(ip: str) -> tuple[str, dict[str, Any]]:
        scan_timeout = min(timeout, 1.2)
        chosen_step = None
        for step in steps:
            step_insecure = (
                insecure
                or bool(step.get("approx"))
                or (step.get("sni") is not None and step.get("sni") != meta["domain"])
            )
            value = handshake(ip, step["sni"], scan_timeout, step_insecure)
            if value is not None:
                chosen_step = step
                break
        if chosen_step is None:
            return ip, {
                "success": 0,
                "rounds": len(steps),
                "medianMs": None,
                "minMs": None,
                "maxMs": None,
                "steps": step_labels,
                "bestMode": None,
                "bestModeMedianMs": None,
                "byMode": {},
            }
        step_insecure = (
            insecure
            or bool(chosen_step.get("approx"))
            or (chosen_step.get("sni") is not None and chosen_step.get("sni") != meta["domain"])
        )
        samples: list[float] = []
        for _ in range(rounds):
            value = handshake(ip, chosen_step["sni"], timeout, step_insecure)
            if value is not None:
                samples.append(value)
        if not samples:
            return ip, {
                "success": 0,
                "rounds": rounds,
                "medianMs": None,
                "minMs": None,
                "maxMs": None,
                "steps": step_labels,
                "bestMode": None,
                "bestModeMedianMs": None,
                "byMode": {},
            }
        median = statistics.median(samples)
        return ip, {
            "success": len(samples),
            "rounds": rounds,
            "medianMs": round(median, 1),
            "minMs": round(min(samples), 1),
            "maxMs": round(max(samples), 1),
            "steps": step_labels,
            "bestMode": chosen_step["mode"],
            "bestModeMedianMs": round(median, 1),
            "byMode": {
                chosen_step["mode"]: {
                    "success": len(samples),
                    "medianMs": round(median, 1),
                }
            },
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for ip, score in pool.map(one, candidates):
            scores[ip] = score
    return {"meta": meta, "scores": scores}


def is_node_unique(domain: str) -> bool:
    host = normalized_host(domain)
    return host == "googlevideo.com" or host.endswith(".googlevideo.com")


def summarize(
    probed: dict[str, Any],
    min_success: int,
    max_add_ms: float,
    config: dict[str, Any],
) -> dict[str, Any]:
    meta = probed["meta"]
    scores = probed["scores"]
    domain = meta["domain"]
    current = set(meta["currentIps"])

    def alive(ip: str) -> bool:
        return scores.get(ip, {}).get("success", 0) >= min_success

    current_alive = [ip for ip in meta["currentIps"] if alive(ip)]
    current_dead = [ip for ip in meta["currentIps"] if not alive(ip)]

    current_best = None
    for ip in current_alive:
        med = scores[ip]["medianMs"]
        if med is not None:
            current_best = med if current_best is None else min(current_best, med)

    new_alive = []
    for ip, score in scores.items():
        if ip in current or not alive(ip):
            continue
        med = score["medianMs"]
        if med is None:
            continue
        if current_best is None:
            if med <= max_add_ms:
                new_alive.append((med, ip))
        elif med < current_best * 0.9:
            new_alive.append((med, ip))

    new_alive.sort()
    add = [ip for _, ip in new_alive]

    if is_node_unique(domain):
        add = []

    final = []
    seen: set[str] = set()
    for _, ip in sorted(
        [(scores[ip]["medianMs"] or 999999.0, ip) for ip in current_alive]
    ):
        if ip not in seen:
            final.append(ip)
            seen.add(ip)
    for ip in add:
        if ip not in seen:
            final.append(ip)
            seen.add(ip)
    final = final[: int(meta["maxIps"])]

    return {
        "site": meta["site"],
        "domain": domain,
        "probeSni": meta["probeSni"],
        "probeSnis": meta.get("probeSnis", [meta["probeSni"]]),
        "steps": route_probes(meta, config),
        "maxIps": int(meta["maxIps"]),
        "currentIps": meta["currentIps"],
        "aliveIps": sorted(
            [ip for ip, score in scores.items() if alive(ip)],
            key=lambda ip: scores[ip]["medianMs"] or 999999.0,
        ),
        "deadIps": sorted([ip for ip, score in scores.items() if not alive(ip)]),
        "currentDeadIps": current_dead,
        "addIps": add,
        "finalIps": final,
        "scores": scores,
        "warnings": ["节点唯一域名：不生成手动 IP 建议"] if is_node_unique(domain) else [],
    }


def report_text(suggest: dict[str, Any]) -> str:
    lines = [
        "# hakimi IP 探测报告",
        "",
        f"- 生成时间：{suggest['generatedAt']}",
        f"- 探测轮数：{suggest['options']['rounds']}",
        f"- 存活阈值：{suggest['options']['minSuccess']}/{suggest['options']['rounds']}",
        f"- 输出：{'控制台' if not suggest['options']['outDir'] else suggest['options']['outDir']}",
        "",
    ]
    for target in suggest["targets"]:
        domain = target["domain"]
        lines.extend(
            [
                f"## {domain}",
                "",
                f"- 站点：{target['site'] or '-'}",
                f"- SNI：{', '.join(target.get('probeSnis') or [target['probeSni']])}",
                f"- 探测步骤：{', '.join(str(x) for x in target.get('steps', []))}",
                f"- 当前 IP：{len(target['currentIps'])}",
                f"- 存活：{len(target['aliveIps'])}",
                f"- 建议新增：{len(target['addIps'])}",
                "",
            ]
        )
        if target["addIps"]:
            lines.append("### 建议新增")
            lines.append("")
            for ip in target["addIps"]:
                score = target["scores"][ip]
                lines.append(f"- `{ip}` {score['medianMs']}ms {score['success']}/{score['rounds']}")
            lines.append("")

        if target["currentDeadIps"]:
            lines.append("### 当前目录中的失效 IP")
            lines.append("")
            for ip in target["currentDeadIps"]:
                lines.append(f"- `{ip}`")
            lines.append("")

        if target["warnings"]:
            lines.append("### 注意")
            lines.append("")
            for warning in target["warnings"]:
                lines.append(f"- {warning}")
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def user_ips_text(suggest: dict[str, Any]) -> str:
    lines = ["# 由 hakimi IP 探测生成"]
    for target in suggest["targets"]:
        ips = target["addIps"]
        if not ips:
            continue
        lines.append(f"{target['domain']} {', '.join(ips)}")
    return "\n".join(lines) + "\n"


def guess_snis(domain: str, explicit: list[str] | None) -> list[str | None]:
    if explicit:
        return [normalize_sni(value) for value in explicit]
    host = normalized_host(domain)
    out: list[str | None] = []
    for value in ["cloudflare-ech.com", "g.cn", host + ".", None, host]:
        if value not in out:
            out.append(value)
    return out


def standalone_config(domains: list[str], args: argparse.Namespace) -> dict[str, Any]:
    config: dict[str, Any] = {"version": 1, "doh": list(DEFAULT_DOH)}
    targets: list[dict[str, Any]] = []
    for raw in domains:
        host = normalized_host(raw)
        if not host or "*" in host:
            continue
        snis = guess_snis(host, args.sni)
        target = {
            "site": "cli",
            "domain": host,
            "probeSni": probe_sni_label(snis[0]),
            "probeSnis": [probe_sni_label(sni) for sni in snis],
            "ips": [],
            "extraIps": [],
            "maxIps": 16,
            "doh": not args.no_doh,
            "standalone": True,
        }
        targets.append(target)
    if not targets:
        raise ValueError("no valid domains supplied")
    config["targets"] = targets
    return config


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="独立 IP 探测：直接输入域名，输出可粘贴到 hakimi 的手动 IP 文本。"
    )
    parser.add_argument("domains", nargs="+", help="要探测的域名，例如 duckduckgo.com www.google.com")
    parser.add_argument("--sni", action="append", default=[], help="指定 SNI，可重复")
    parser.add_argument("--manual-ip", action="append", default=[], help="手动加入 IP，可重复")
    parser.add_argument("--verbose", action="store_true", help="打印完整技术报告")
    parser.add_argument("--out-dir", help="写入报告文件，而不是打印到控制台")
    args = parser.parse_args(argv)
    args.rounds = 3
    args.timeout = 2.0
    args.doh_timeout = 8.0
    args.workers = 64
    args.min_success = 1
    args.max_add_ms = 1500.0
    args.no_doh = False
    args.include_ipv6 = False
    args.insecure = False
    args.manual_site = None
    args.doh_url = None

    if args.rounds < 1:
        parser.error("--rounds must be >= 1")
    if args.workers < 1:
        parser.error("--workers must be >= 1")
    min_success = min(args.min_success, args.rounds)

    try:
        config = standalone_config(args.domains, args)
    except Exception as error:
        print(f"输入无效：{error}", file=sys.stderr)
        return 2

    doh_endpoints = (
        [{"url": url} for url in args.doh_url]
        if args.doh_url
        else doh_endpoints_from_config(config)
    )

    manual: list[dict[str, Any]] = []
    warnings: list[str] = []
    cli_manual: list[str] = []
    for value in args.manual_ip:
        ip = normalize_ip(value)
        if not ip:
            warnings.append(f"忽略无效 IP：{value}")
        else:
            cli_manual.append(ip)

    probed = []
    for target in config["targets"]:
        candidates, meta, target_warnings = candidates_for_target(
            target=target,
            manual=manual,
            cli_manual=cli_manual,
            cli_manual_site=args.manual_site,
            doh_endpoints=doh_endpoints,
            include_ipv6=args.include_ipv6,
            use_doh=not args.no_doh,
            doh_timeout=args.doh_timeout,
            workers=args.workers,
        )
        warnings.extend(target_warnings)
        if not candidates:
            continue
        probed.append(
            probe_target(
                meta,
                candidates,
                args.rounds,
                args.timeout,
                args.insecure,
                args.workers,
                config,
            )
        )

    targets = [summarize(item, min_success, args.max_add_ms, config) for item in probed]
    out_dir = Path(args.out_dir).expanduser() if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    suggest = {
        "version": 1,
        "generatedAt": now_iso(),
        "options": {
            "rounds": args.rounds,
            "minSuccess": min_success,
            "timeoutSec": args.timeout,
            "dohEnabled": not args.no_doh,
            "includeIpv6": args.include_ipv6,
            "insecure": args.insecure,
            "maxAddMs": args.max_add_ms,
            "outDir": str(out_dir) if out_dir else None,
        },
        "warnings": warnings,
        "targets": targets,
    }

    if out_dir:
        report_path = out_dir / REPORT_NAME
        suggest_path = out_dir / SUGGEST_NAME
        user_ips_path = out_dir / USER_IPS_NAME
        report_path.write_text(report_text(suggest), encoding="utf-8")
        suggest_path.write_text(json.dumps(suggest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        user_ips_path.write_text(user_ips_text(suggest), encoding="utf-8")
        print(f"已探测域名：{len(targets)}")
        print(f"报告：{report_path}")
        print(f"建议：{suggest_path}")
        print(f"手动 IP：{user_ips_path}")
        if warnings:
            print(f"提醒：{len(warnings)} 条，详见 {suggest_path}", file=sys.stderr)
    else:
        if args.verbose:
            print(report_text(suggest), end="")
        else:
            for target in targets:
                add = target["addIps"]
                if add:
                    print(f"{target['domain']}: {', '.join(add)}")
                else:
                    print(f"{target['domain']}: no candidate")
        print("\n=== 手动 IP（可直接粘贴到 hakimi） ===")
        print(user_ips_text(suggest), end="")
        if warnings:
            for warning in warnings:
                print(f"提醒：{warning}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
