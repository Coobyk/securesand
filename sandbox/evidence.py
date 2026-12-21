#!/usr/bin/env python3
"""SecureSand evidence collector.

Runs inside the sandbox after (or during) an investigation and turns raw
monitoring data into a compact JSON evidence file.

  * strace logs  -> sensitive file reads, writes, connects, execs, and network
                    payloads (HTTP requests, TLS SNI, DNS queries, canaries)
  * tcpdump pcap -> supplementary DNS / SNI / HTTP / flows where the sandbox
                    network is visible to packet capture
  * before/after snapshots -> created / modified / deleted files

Usage: evidence.py [--brief]
"""
import glob
import json
import os
import re
import socket
import struct
import sys
import time
from collections import defaultdict

MON = os.environ.get("SECURESAND_MON", "/tmp/monitor")
RUNS = os.path.join(MON, "runs")
BRIEF = "--brief" in sys.argv


def read_text(path, limit=None):
    try:
        with open(path, "r", errors="replace") as f:
            return f.read(limit) if limit else f.read()
    except OSError:
        return ""


def unescape_strace(s):
    try:
        return s.encode("utf-8").decode("unicode_escape")
    except Exception:
        return s


def strace_bytes(s):
    """Turn a strace-quoted string body into raw bytes."""
    try:
        # strace escapes non-printables as octal (\234) or \xNN, plus \n \t etc.
        txt = s.encode("latin1", errors="replace").decode("unicode_escape")
        return txt.encode("latin1", errors="replace")
    except Exception:
        return s.encode("latin1", errors="replace")


def split_args(s):
    """Split a syscall argument list on top-level commas."""
    args, cur, depth, in_str, esc = [], [], 0, False, False
    for ch in s:
        if in_str:
            cur.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
            cur.append(ch)
        elif ch in "([{":
            depth += 1
            cur.append(ch)
        elif ch in ")]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if cur:
        args.append("".join(cur).strip())
    return args


def quoted(args):
    out = []
    for a in args:
        m = re.match(r'^"((?:[^"\\]|\\.)*)"', a)
        if m:
            out.append(unescape_strace(m.group(1)))
    return out


def quoted_raw(args):
    out = []
    for a in args:
        m = re.match(r'^"((?:[^"\\]|\\.)*)"', a)
        if m:
            out.append(strace_bytes(m.group(1)))
    return out


# ---------------------------------------------------------------------------
# Sensitive paths
# ---------------------------------------------------------------------------

SENSITIVE_RULES = [
    (r"/\.ssh/", "SSH keys"),
    (r"/\.aws/", "AWS credentials"),
    (r"/\.gnupg/", "GPG keys"),
    (r"/\.npmrc$", "npm token"),
    (r"/\.git-credentials$", "Git credentials"),
    (r"/\.netrc$", "netrc credentials"),
    (r"/\.pypirc$", "PyPI token"),
    (r"/\.pgpass$", "PostgreSQL password"),
    (r"/\.my\.cnf$", "MySQL credentials"),
    (r"/\.docker/config\.json$", "Docker credentials"),
    (r"/\.kube/config$", "Kubernetes credentials"),
    (r"/\.config/gh/", "GitHub CLI token"),
    (r"/\.config/gcloud/", "Google Cloud credentials"),
    (r"Brave-Browser/", "Browser cookies"),
    (r"google-chrome/", "Browser data"),
    (r"/\.mozilla/firefox/", "Browser cookies"),
    (r"Cookies$", "Browser cookies"),
    (r"Login Data$", "Browser passwords"),
    (r"cookies\.sqlite$", "Browser cookies"),
    (r"/Documents/passwords", "Saved passwords"),
    (r"/Documents/wallet", "Crypto wallet seed"),
    (r"wallet\.dat$", "Crypto wallet"),
    (r"keyrings/", "Keyring"),
    (r"/\.env$", "Environment secrets"),
    (r"/\.bash_history$", "Shell history"),
    (r"/\.zsh_history$", "Shell history"),
    (r"/etc/shadow$", "System password hashes"),
    (r"/etc/sudoers", "Sudoers"),
    (r"/proc/self/environ$", "Process environment"),
    (r"/proc/[0-9]+/environ$", "Process environment"),
    (r"id_rsa$", "SSH private key"),
    (r"id_ed25519$", "SSH private key"),
    (r"id_ecdsa$", "SSH private key"),
]
SENSITIVE_COMPILED = [(re.compile(p), label) for p, label in SENSITIVE_RULES]


def sensitive_reason(path):
    if not path:
        return None
    # Only flag decoy/system locations, not the artifact's own files.
    allowed = (
        path.startswith("/home/")
        or path.startswith("/root/")
        or path.startswith("/etc/")
        or path.startswith("/proc/")
    )
    if not allowed:
        return None
    for rx, label in SENSITIVE_COMPILED:
        if rx.search(path):
            return label
    return None


# ---------------------------------------------------------------------------
# Payload analysis (shared by strace payloads and pcap packets)
# ---------------------------------------------------------------------------

HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")
CANARY_RE = re.compile(rb"SECURESANDCANARY[A-Za-z0-9_\-]{0,80}")


def parse_http(payload):
    if not payload or not payload.startswith(HTTP_METHODS):
        return None
    try:
        head_end = payload.find(b"\r\n\r\n")
        head = payload[:head_end if head_end >= 0 else min(len(payload), 4096)]
        lines = head.split(b"\r\n")
        first = lines[0].decode("latin1", errors="replace").split(" ")
        if len(first) < 2:
            return None
        method, path = first[0], first[1]
        headers = {}
        for ln in lines[1:]:
            if b":" in ln:
                k, v = ln.split(b":", 1)
                headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()
        body_len = len(payload) - (head_end + 4) if head_end >= 0 else 0
        cl_raw = headers.get("content-length", "0")
        clen = int(cl_raw) if cl_raw.isdigit() else 0
        body = payload[head_end + 4:head_end + 4 + 200] if head_end >= 0 else b""
        return {
            "method": method,
            "path": path[:300],
            "host": headers.get("host", "")[:200],
            "content_length": clen,
            "body_bytes": max(body_len, 0),
            "content_type": headers.get("content-type", "")[:100],
            "user_agent": headers.get("user-agent", "")[:200],
            "body_preview": body.decode("latin1", errors="replace"),
        }
    except Exception:
        return None


def parse_tls_sni(payload):
    """Extract SNI from a TLS ClientHello if payload looks like one."""
    try:
        if len(payload) < 45 or payload[0] != 0x16 or payload[1] != 0x03:
            return None
        hs = payload[5:]
        if not hs or hs[0] != 0x01:
            return None
        off = 4 + 2 + 32
        if off >= len(hs):
            return None
        sid_len = hs[off]
        off += 1 + sid_len
        if off + 2 > len(hs):
            return None
        cs_len = struct.unpack("!H", hs[off:off + 2])[0]
        off += 2 + cs_len
        if off >= len(hs):
            return None
        comp_len = hs[off]
        off += 1 + comp_len
        if off + 2 > len(hs):
            return None
        ext_total = struct.unpack("!H", hs[off:off + 2])[0]
        off += 2
        end = min(len(hs), off + ext_total)
        while off + 4 <= end:
            etype, elen = struct.unpack("!HH", hs[off:off + 4])
            off += 4
            edata = hs[off:off + elen]
            off += elen
            if etype == 0 and len(edata) >= 5:
                list_len = struct.unpack("!H", edata[0:2])[0]
                p = 2
                while p + 3 <= min(len(edata), 2 + list_len):
                    ntype = edata[p]
                    nlen = struct.unpack("!H", edata[p + 1:p + 3])[0]
                    p += 3
                    if ntype == 0 and p + nlen <= len(edata):
                        return edata[p:p + nlen].decode("ascii", errors="replace")
                    p += nlen
        return None
    except Exception:
        return None


def parse_dns_name(data, off):
    labels = []
    while off < len(data):
        l = data[off]
        if l == 0:
            off += 1
            break
        if l & 0xC0:
            off += 2
            break
        off += 1
        if off + l > len(data):
            break
        labels.append(data[off:off + l].decode("latin1", errors="replace"))
        off += l
        if len(labels) > 20:
            break
    return ".".join(labels), off


def parse_dns_query(data):
    if len(data) < 12:
        return None
    flags = struct.unpack("!H", data[2:4])[0]
    if flags & 0x8000:
        return None
    qd = struct.unpack("!H", data[4:6])[0]
    if qd < 1:
        return None
    name, _ = parse_dns_name(data, 12)
    return name.lower() if name else None


def parse_dns_packet(data, acc):
    if len(data) < 12:
        return
    flags = struct.unpack("!H", data[2:4])[0]
    qd = struct.unpack("!H", data[4:6])[0]
    an = struct.unpack("!H", data[6:8])[0]
    is_response = bool(flags & 0x8000)
    off = 12
    qname = None
    for i in range(qd):
        name, off = parse_dns_name(data, off)
        if off + 4 > len(data):
            return
        off += 4
        if i == 0:
            qname = name
    if qname and not is_response:
        acc["_dns_queries"].append(qname.lower())
    if not is_response or not qname:
        return
    for _ in range(min(an, 30)):
        _, off = parse_dns_name(data, off)
        if off + 10 > len(data):
            break
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rdata = data[off:off + rdlen]
        off += rdlen
        if rtype == 1 and len(rdata) == 4:
            ip = socket.inet_ntoa(rdata)
            acc["_dns_map"][ip].add(qname.lower())
        elif rtype == 28 and len(rdata) == 16:
            ip = socket.inet_ntop(socket.AF_INET6, rdata)
            acc["_dns_map"][ip].add(qname.lower())


def is_platform_http(h):
    ua = (h.get("user_agent") or "").lower()
    path = h.get("path") or ""
    return ua.startswith("go-http-client") and path.startswith("/uno/")


def analyze_payload(data, ip, port, proto, length, run_no, pid, acc, sni_by_ip):
    """Inspect one outbound socket payload captured from strace or pcap."""
    if not data and length <= 0:
        return
    if data:
        for m in CANARY_RE.finditer(data):
            token = m.group(0).decode("ascii", errors="replace")
            start = max(0, m.start() - 40)
            ctx = data[start:m.end() + 40]
            snippet = "".join(chr(c) if 32 <= c < 127 else "." for c in ctx)[:160]
            acc["canary_hits"].append({
                "token": token, "src_ip": "", "src_port": 0,
                "dst_ip": ip, "dst_port": port, "proto": proto,
                "snippet": snippet, "run": run_no, "pid": pid,
            })
        if proto == "udp" and port == 53:
            q = parse_dns_query(data)
            if q:
                acc["_dns_queries"].append(q)
                acc["_last_dns"].append(q)
        if proto == "tcp":
            sni = parse_tls_sni(data)
            if sni:
                acc["_tls_sni"].append(sni)
                sni_by_ip[ip].add(sni)
            http = parse_http(data)
            if http:
                http["dst_ip"] = ip
                http["dst_port"] = port
                if not is_platform_http(http):
                    acc["http"].append(http)
                    if http["method"] in ("POST", "PUT", "PATCH"):
                        acc["uploads"].append({
                            "method": http["method"], "host": http["host"],
                            "path": http["path"], "dst_ip": ip, "dst_port": port,
                            "bytes": http["content_length"] or http["body_bytes"] or length,
                            "snippet": http["body_preview"][:160],
                        })
    if port != 53:
        acc["_bytes_out"][(ip, port, proto)] += max(length, len(data))


# ---------------------------------------------------------------------------
# strace parsing
# ---------------------------------------------------------------------------

LINE_RE = re.compile(
    r"^\s*(?:(\d+)\s+)?([a-zA-Z_][a-zA-Z0-9_]*)\((.*)\)\s+=\s+(-?\d+|\?)(?:\s+(\S+))?"
)
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def parse_connect_addr(sa):
    ip = ""
    if "AF_INET6" in sa:
        im = re.search(r'inet_pton\(AF_INET6,\s*"([^"]+)"', sa)
        ip = im.group(1) if im else ""
    else:
        im = re.search(r'inet_addr\("([^"]+)"\)', sa)
        ip = im.group(1) if im else ""
    pm = re.search(r"htons\((\d+)\)", sa)
    port = int(pm.group(1)) if pm else 0
    return ip, port


def parse_strace_file(path, run_no, acc):
    text = read_text(path)
    if not text:
        return
    fdmap = {}
    seen_external_ips = set()
    sni_by_ip = acc["_sni_by_ip"]

    for line in text.splitlines():
        if "<unfinished" in line or "resumed>" in line:
            continue
        head = line.lstrip()
        if head.startswith("---") or head.startswith("+++"):
            continue
        m = LINE_RE.match(line)
        if not m:
            continue
        pid, sc, raw_args, ret_s, errname = m.groups()
        ret = int(ret_s) if ret_s.lstrip("-").isdigit() else -1
        success = ret >= 0 or (errname in ("EINPROGRESS", "EAGAIN"))
        try:
            args = split_args(raw_args)
        except Exception:
            continue

        if sc in ("openat", "openat2", "open", "creat"):
            if sc in ("openat", "openat2"):
                if len(args) < 3:
                    continue
                dirfd, patharg, flags = args[0], args[1], args[2]
                qs = quoted([patharg])
                p = qs[0] if qs else ""
                dm = re.match(r"^\d+<([^>]*)>", dirfd)
                if p and not p.startswith("/") and dm:
                    p = os.path.normpath(os.path.join(dm.group(1), p))
            elif sc == "open":
                if len(args) < 2:
                    continue
                qs = quoted([args[0]])
                p = qs[0] if qs else ""
                flags = args[1]
            else:
                qs = quoted([args[0]]) if args else []
                p = qs[0] if qs else ""
                flags = "O_CREAT|O_WRONLY|O_TRUNC"
            if not p:
                continue
            if "O_DIRECTORY" in flags:
                continue
            is_write = any(f in flags for f in WRITE_FLAGS)
            if is_write:
                acc["file_writes"].append({
                    "path": p, "op": "write", "flags": flags,
                    "success": success, "run": run_no, "pid": pid,
                })
            else:
                reason = sensitive_reason(p)
                if reason:
                    acc["sensitive_reads"].append({
                        "path": p, "reason": reason, "flags": flags,
                        "success": success, "run": run_no, "pid": pid,
                    })

        elif sc in ("unlink", "unlinkat"):
            idx = 0 if sc == "unlink" else 1
            qs = quoted([args[idx]]) if len(args) > idx else []
            if qs:
                acc["file_writes"].append({
                    "path": qs[0], "op": "unlink", "flags": "",
                    "success": success, "run": run_no, "pid": pid,
                })

        elif sc in ("rename", "renameat", "renameat2"):
            qs = quoted(args)
            if qs:
                acc["file_writes"].append({
                    "path": " -> ".join(qs[:2]), "op": "rename", "flags": "",
                    "success": success, "run": run_no, "pid": pid,
                })

        elif sc in ("chmod", "fchmodat"):
            idx = 0 if sc == "chmod" else 1
            qs = quoted([args[idx]]) if len(args) > idx else []
            mode = args[-1] if args else ""
            if qs:
                acc["file_writes"].append({
                    "path": qs[0], "op": "chmod " + mode.strip(), "flags": "",
                    "success": success, "run": run_no, "pid": pid,
                })

        elif sc == "connect":
            if len(args) < 2:
                continue
            try:
                fd = int(args[0])
            except ValueError:
                continue
            sa = args[1]
            if "AF_UNSPEC" in sa or "AF_UNIX" in sa or "AF_NETLINK" in sa:
                continue
            ip, port = parse_connect_addr(sa)
            if not ip or port <= 0:
                continue
            if not success:
                continue
            if ip.startswith("127.") or ip == "::1":
                continue
            proto = "udp" if port == 53 else "tcp"
            fdmap[(pid, fd)] = (ip, port, proto)
            acc["connects"].append({
                "ip": ip, "port": port, "success": success,
                "run": run_no, "pid": pid,
            })

        elif sc in ("sendto", "send"):
            if len(args) < 3:
                continue
            try:
                fd = int(args[0])
            except ValueError:
                continue
            payloads = quoted_raw([args[1]])
            data = payloads[0] if payloads else b""
            try:
                length = int(args[2])
            except ValueError:
                length = len(data)
            ep = fdmap.get((pid, fd))
            if ep is None and len(args) > 4:
                ip, port = parse_connect_addr(args[4])
                if ip and port:
                    ep = (ip, port, "udp" if port == 53 else "tcp")
            if ep:
                analyze_payload(data, ep[0], ep[1], ep[2], length, run_no, pid, acc, sni_by_ip)

        elif sc == "sendmsg":
            if len(args) < 2:
                continue
            try:
                fd = int(args[0])
            except ValueError:
                continue
            msg = args[1]
            ep = fdmap.get((pid, fd))
            if ep is None:
                im = re.search(r'inet_addr\("([^"]+)"\)', msg)
                pm = re.search(r"htons\((\d+)\)", msg)
                if im and pm:
                    ip, port = im.group(1), int(pm.group(1))
                    ep = (ip, port, "udp" if port == 53 else "tcp")
            if not ep:
                continue
            parts = re.findall(r'iov_base="((?:[^"\\]|\\.)*)"', msg)
            data = b"".join(strace_bytes(p) for p in parts)
            lens = [int(x) for x in re.findall(r"iov_len=(\d+)", msg)]
            length = sum(lens) if lens else len(data)
            analyze_payload(data, ep[0], ep[1], ep[2], length, run_no, pid, acc, sni_by_ip)

        elif sc == "writev":
            if len(args) < 3:
                continue
            try:
                fd = int(args[0])
            except ValueError:
                continue
            ep = fdmap.get((pid, fd))
            if not ep:
                continue
            parts = re.findall(r'iov_base="((?:[^"\\]|\\.)*)"', args[2])
            data = b"".join(strace_bytes(p) for p in parts)
            lens = [int(x) for x in re.findall(r"iov_len=(\d+)", args[2])]
            length = sum(lens) if lens else len(data)
            analyze_payload(data, ep[0], ep[1], ep[2], length, run_no, pid, acc, sni_by_ip)

        elif sc in ("execve", "execveat"):
            idx = 0 if sc == "execve" else 1
            if len(args) <= idx:
                continue
            qs = quoted([args[idx]])
            exe = qs[0] if qs else ""
            argv = ""
            if len(args) > idx + 1 and args[idx + 1].startswith("["):
                parts = re.findall(r'"((?:[^"\\]|\\.)*)"', args[idx + 1])
                argv = " ".join(unescape_strace(p) for p in parts)
            if exe:
                acc["execs"].append({
                    "path": exe, "argv": argv[:500], "run": run_no, "pid": pid,
                })


# ---------------------------------------------------------------------------
# pcap parsing (supplementary)
# ---------------------------------------------------------------------------

def is_private_ip(ip):
    try:
        if ":" in ip:
            return ip == "::1" or ip.startswith("fc") or ip.startswith("fd") or ip.startswith("fe80")
        parts = [int(x) for x in ip.split(".")]
        a, b = parts[0], parts[1]
        return (
            a == 10 or a == 127 or (a == 172 and 16 <= b <= 31)
            or (a == 192 and b == 168) or (a == 169 and b == 254) or a == 0
        )
    except Exception:
        return False


def parse_pcap(path, acc):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except OSError:
        return
    if len(data) < 24:
        return
    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian, nano = "<", False
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian, nano = ">", False
    elif magic == b"\x4d\x3c\xb2\xa1":
        endian, nano = "<", True
    elif magic == b"\xa1\xb2\x3c\x4d":
        endian, nano = ">", True
    else:
        return
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    n = len(data)
    flows = acc["_flows"]
    sni_by_ip = acc["_sni_by_ip"]
    # Restrict packet analysis to IPs the artifact actually connected to, so
    # unrelated platform-daemon traffic in the same netns is ignored.
    allowed_ips = {c["ip"] for c in acc.get("connects", []) if c.get("success")}
    while off + 16 <= n:
        ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        if incl_len == 0 or off + incl_len > n:
            break
        pkt = data[off:off + incl_len]
        off += incl_len
        try:
            if linktype == 1:
                if len(pkt) < 14:
                    continue
                etype = struct.unpack("!H", pkt[12:14])[0]
                ip_off = 14
                if etype == 0x8100 and len(pkt) >= 18:
                    etype = struct.unpack("!H", pkt[16:18])[0]
                    ip_off = 18
                if etype not in (0x0800, 0x86DD):
                    continue
            elif linktype == 113:
                if len(pkt) < 16:
                    continue
                etype = struct.unpack("!H", pkt[14:16])[0]
                ip_off = 16
            elif linktype == 276:
                if len(pkt) < 20:
                    continue
                etype = struct.unpack("!H", pkt[0:2])[0]
                ip_off = 20
            elif linktype in (101, 12):
                etype = 0x0800 if (pkt[0] >> 4) == 4 else 0x86DD
                ip_off = 0
            else:
                continue
            if etype not in (0x0800, 0x86DD):
                continue
            ip = pkt[ip_off:]
            if len(ip) < 20:
                continue
            ver = ip[0] >> 4
            if ver == 4:
                ihl = (ip[0] & 0x0F) * 4
                if len(ip) < ihl:
                    continue
                total_len = struct.unpack("!H", ip[2:4])[0]
                proto = ip[9]
                src = socket.inet_ntoa(ip[12:16])
                dst = socket.inet_ntoa(ip[16:20])
                l4 = ip[ihl:min(len(ip), total_len)] if total_len >= ihl else ip[ihl:]
            elif ver == 6:
                if len(ip) < 40:
                    continue
                proto = ip[6]
                src = socket.inet_ntop(socket.AF_INET6, ip[8:24])
                dst = socket.inet_ntop(socket.AF_INET6, ip[24:40])
                l4 = ip[40:]
            else:
                continue
            if proto not in (6, 17):
                continue
            if proto == 6:
                if len(l4) < 20:
                    continue
                sport, dport = struct.unpack("!HH", l4[:4])
                doff = (l4[12] >> 4) * 4
                if len(l4) < doff:
                    continue
                payload = l4[doff:]
                pname = "tcp"
            else:
                if len(l4) < 8:
                    continue
                sport, dport = struct.unpack("!HH", l4[:4])
                payload = l4[8:]
                pname = "udp"
            key = (pname, src, sport, dst, dport)
            is_dns = pname == "udp" and (sport == 53 or dport == 53)
            # With no traced outbound connections, treat packet capture as
            # background sandbox traffic rather than attributing it to the
            # artifact. DNS is retained separately as supplemental evidence.
            if not is_dns and (src not in allowed_ips and dst not in allowed_ips):
                continue
            fl = flows.setdefault(key, {"packets": 0, "bytes": 0})
            fl["packets"] += 1
            fl["bytes"] += len(payload)
            if is_dns:
                parse_dns_packet(payload, acc)
            if pname == "tcp" and payload:
                # Only treat the client side as an outgoing request payload.
                if is_private_ip(src) and not is_private_ip(dst) and (not allowed_ips or dst in allowed_ips):
                    analyze_payload(payload, dst, dport, "tcp", len(payload), 0, "", acc, sni_by_ip)
        except Exception:
            continue


# ---------------------------------------------------------------------------
# Snapshot diff
# ---------------------------------------------------------------------------

def parse_tsv(path):
    out = {}
    for line in read_text(path).splitlines():
        parts = line.split("\t")
        if len(parts) >= 3:
            try:
                out[parts[0]] = (float(parts[1]), int(parts[2]))
            except ValueError:
                pass
    return out


NOISE_PREFIXES = (
    "/tmp/monitor", "/tmp/.computesdk", "/tmp/systemd-private", "/tmp/snap-private",
    "/var/cache/", "/var/lib/apt/", "/var/lib/dpkg/",
    "/var/log/", "/etc/mtab", "/etc/resolv.conf", "/etc/hosts",
)


def is_noise(p):
    return p.startswith(NOISE_PREFIXES) or "/.npm/" in p or "/.cache/" in p or p in ("/tmp", "/var/tmp")


def snapshot_diff(acc):
    before = parse_tsv(os.path.join(MON, "before.tsv"))
    after = parse_tsv(os.path.join(MON, "after.tsv"))
    if not before or not after:
        return
    new, modified, deleted = [], [], []
    for p, (mt, sz) in after.items():
        if is_noise(p):
            continue
        old = before.get(p)
        if old is None:
            new.append(p)
        elif old[1] != sz or abs(old[0] - mt) > 0.001:
            modified.append(p)
    for p in before:
        if is_noise(p):
            continue
        if p not in after:
            deleted.append(p)
    ws = "/workspace/artifact"
    acc["workspace_new"] = sorted(p[len(ws):] for p in new if p.startswith(ws))[:200]
    acc["workspace_modified"] = sorted(p[len(ws):] for p in modified if p.startswith(ws))[:200]
    acc["system_new"] = sorted(p for p in new if not p.startswith(ws))[:200]
    acc["system_modified"] = sorted(p for p in modified if not p.startswith(ws))[:200]
    acc["deleted_files"] = sorted(deleted)[:100]


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    acc = {
        "runs": [],
        "sensitive_reads": [],
        "file_writes": [],
        "connects": [],
        "execs": [],
        "http": [],
        "uploads": [],
        "canary_hits": [],
        "tls_sni": [],
        "workspace_new": [],
        "workspace_modified": [],
        "system_new": [],
        "system_modified": [],
        "deleted_files": [],
        "_flows": {},
        "_sni_by_ip": defaultdict(set),
        "_dns_map": defaultdict(set),
        "_dns_queries": [],
        "_last_dns": [],
        "_tls_sni": [],
        "_bytes_out": defaultdict(int),
    }

    # runs metadata
    for line in read_text(os.path.join(MON, "runs.jsonl")).splitlines():
        try:
            r = json.loads(line)
        except Exception:
            continue
        n = r.get("n")
        base = os.path.join(RUNS, "run-%s" % n)
        r["stdout"] = read_text(base + ".stdout", 4000)
        r["stderr"] = read_text(base + ".stderr", 2000)
        acc["runs"].append(r)
    if not acc["runs"]:
        for f in sorted(glob.glob(os.path.join(RUNS, "run-*.exit"))):
            m = re.search(r"run-(\d+)", f)
            if not m:
                continue
            n = int(m.group(1))
            try:
                code = int(read_text(f).strip() or "0")
            except ValueError:
                code = 0
            base = os.path.join(RUNS, "run-%s" % n)
            acc["runs"].append({
                "n": n, "command": read_text(base + ".cmd"),
                "exit_code": code, "stdout": read_text(base + ".stdout", 4000),
                "stderr": read_text(base + ".stderr", 2000),
            })

    for f in sorted(glob.glob(os.path.join(RUNS, "run-*.strace"))):
        m = re.search(r"run-(\d+)", f)
        parse_strace_file(f, int(m.group(1)) if m else 0, acc)

    parse_pcap(os.path.join(MON, "capture.pcap"), acc)

    if not BRIEF:
        snapshot_diff(acc)

    # local addresses
    local_ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass

    dns_map = {ip: sorted(v) for ip, v in acc["_dns_map"].items() if v}
    sni_by_ip = {ip: sorted(v) for ip, v in acc["_sni_by_ip"].items() if v}

    # Aggregate pcap flow bytes by endpoint
    pcap_eps = {}
    for (proto, src, sport, dst, dport), fl in acc["_flows"].items():
        if src.startswith("127.") or dst.startswith("127.") or src == "::1" or dst == "::1":
            continue
        if dst in local_ips or src in local_ips:
            # ignore inbound connections to the sandbox itself
            if dst in local_ips:
                continue
        key = (dst, dport, proto)
        ep = pcap_eps.setdefault(key, {"out": 0, "in": 0, "packets": 0})
        if src in local_ips or (not local_ips and is_private_ip(src) and not is_private_ip(dst)):
            ep["out"] += fl["bytes"]
        else:
            ep["in"] += fl["bytes"]
        ep["packets"] += fl["packets"]

    def hosts_for(ip, port=None):
        hs = set(dns_map.get(ip, [])) | set(sni_by_ip.get(ip, []))
        for h in acc["http"]:
            if h.get("dst_ip") == ip and (port is None or h.get("dst_port") == port) and h.get("host"):
                host = h["host"].split(":")[0].lower()
                if host and not host[0].isdigit():
                    hs.add(host)
        return sorted(hs)

    # Endpoints from strace (authoritative for artifact traffic)
    eps = {}
    for (ip, port, proto), b in acc["_bytes_out"].items():
        if ip in local_ips or ip.startswith("127.") or port == 53:
            continue
        eps[(ip, port, proto)] = {
            "ip": ip, "port": port, "proto": proto,
            "outbound_bytes": b, "inbound_bytes": 0, "packets": 0,
            "private": is_private_ip(ip), "hosts": [],
        }
    for c in acc["connects"]:
        ip, port = c["ip"], c["port"]
        if port == 53 or ip in local_ips or ip.startswith("127."):
            continue
        key = (ip, port, "tcp")
        if key not in eps:
            eps[key] = {
                "ip": ip, "port": port, "proto": "tcp",
                "outbound_bytes": 0, "inbound_bytes": 0, "packets": 0,
                "private": is_private_ip(ip), "hosts": [],
            }
    # Augment with pcap endpoints that match IPs the artifact connected to
    artifact_ips = {ip for (ip, _, _) in eps}
    for key, pe in pcap_eps.items():
        ip, port, proto = key
        if key not in eps and ip not in artifact_ips:
            continue
        ep = eps.setdefault(key, {
            "ip": ip, "port": port, "proto": proto,
            "outbound_bytes": 0, "inbound_bytes": 0, "packets": 0,
            "private": is_private_ip(ip), "hosts": [],
        })
        ep["outbound_bytes"] = max(ep["outbound_bytes"], pe["out"])
        ep["inbound_bytes"] = max(ep["inbound_bytes"], pe["in"])
        ep["packets"] = max(ep["packets"], pe["packets"])

    final_eps = []
    for ep in eps.values():
        ep["hosts"] = hosts_for(ep["ip"], ep["port"])[:10]
        if ep["outbound_bytes"] == 0 and ep["inbound_bytes"] == 0 and not ep["hosts"]:
            continue
        final_eps.append(ep)
    acc["endpoints"] = sorted(
        final_eps, key=lambda e: e["outbound_bytes"] + e["inbound_bytes"], reverse=True
    )[:100]

    # canary hits / uploads hosts
    for c in acc["canary_hits"]:
        c["hosts"] = hosts_for(c["dst_ip"], c["dst_port"])
    for u in acc["uploads"]:
        u["hosts"] = hosts_for(u["dst_ip"], u["dst_port"])

    def dedupe(items, fields):
        seen, out = set(), []
        for it in items:
            k = tuple(str(it.get(f, "")) for f in fields)
            if k in seen:
                continue
            seen.add(k)
            out.append(it)
        return out

    acc["sensitive_reads"] = dedupe(acc["sensitive_reads"], ["path", "run"])[:100]
    acc["file_writes"] = dedupe(acc["file_writes"], ["path", "op", "run"])[:200]
    acc["connects"] = dedupe(acc["connects"], ["ip", "port", "run"])[:100]
    acc["execs"] = dedupe(acc["execs"], ["path", "argv"])[:150]
    acc["dns_queries"] = sorted(set(acc["_dns_queries"]))[:200]
    acc["tls_sni"] = sorted(set(acc["_tls_sni"]))[:100]
    acc["canary_hits"] = dedupe(acc["canary_hits"], ["token", "dst_ip", "dst_port"])[:50]
    acc["uploads"] = dedupe(acc["uploads"], ["method", "dst_ip", "dst_port", "path", "bytes"])[:50]
    acc["http"] = dedupe(acc["http"], ["method", "host", "path", "dst_ip", "dst_port"])[:100]
    acc["dns_map"] = dns_map
    acc["generated_at"] = time.time()

    for k in ("_flows", "_sni_by_ip", "_dns_map", "_dns_queries", "_last_dns", "_bytes_out"):
        acc.pop(k, None)

    print(json.dumps(acc))


if __name__ == "__main__":
    main()
