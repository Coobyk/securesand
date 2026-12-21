#!/usr/bin/env python3
"""SecureSand static scanner.

Inspects the fetched artifact inside the sandbox (before anything is run) and
writes a compact JSON summary to /tmp/monitor/static.json:

  * file inventory, README, manifest previews
  * suspicious code patterns with file/line evidence
  * extracted URLs and a best-guess kind + run suggestion

Usage: static_scan.py [artifact_dir]
"""
import json
import os
import re
import sys

MON = os.environ.get("SECURESAND_MON", "/tmp/monitor")
ART = sys.argv[1] if len(sys.argv) > 1 else "/workspace/artifact"

SKIP_DIRS = {".git", "node_modules", "target", "dist", "build", ".venv", "venv", "__pycache__", ".next", ".cache"}
MAX_FILES = 600
MAX_READ = 128 * 1024
MAX_TOTAL = 6 * 1024 * 1024

PATTERNS = [
    ("remote_pipe_shell", "critical", "execution",
     "Pipes a remote download straight into a shell",
     r"(?i)\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
    ("remote_pipe_interpreter", "high", "execution",
     "Pipes a remote download into an interpreter",
     r"(?i)\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|node|php)\b"),
    ("base64_pipe_exec", "critical", "obfuscation",
     "Decodes base64 and pipes it into a shell",
     r"(?i)base64\s+(-d|--decode|-D)[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b"),
    ("base64_exec", "high", "obfuscation",
     "Decodes and executes an encoded payload",
     r"(?i)(base64\s+(-d|--decode|-D)|xxd\s+-r|openssl\s+enc\s+-d)[^\n]*(eval|exec|bash\b|sh\b|\|\s*(ba)?sh)"),
    ("eval_usage", "low", "obfuscation",
     "Uses eval/exec to run generated code",
     r"(?i)\b(eval|exec)\s*\(?['\"$`]"),
    ("sensitive_access", "high", "data",
     "References credential or personal-data files",
     r"(?i)(\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.npmrc|\.git-credentials|\.netrc|Cookies|Login Data|cookies\.sqlite|wallet\.dat|wallet-seed|keyrings|/etc/shadow|/proc/self/environ|\.docker/config\.json|\.kube/config|gcloud/credentials|passwords\.txt)"),
    ("cloud_metadata", "critical", "data",
     "Targets the cloud instance metadata service",
     r"(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure\.com|100\.100\.100\.200)"),
    ("exfil_domains", "high", "network",
     "References a known exfiltration / webhook service",
     r"(?i)(webhook\.site|discord(app)?\.com/api/webhooks|pastebin\.com|transfer\.sh|ngrok\.io|ngrok-free\.app|api\.telegram\.org|telegram\.org/bot|requestbin|pipedream\.net|interact\.sh|oast\.(pro|fun|me|live)|burpcollaborator|canarytokens|hookbin|beeceptor)"),
    ("reverse_shell", "high", "execution",
     "Looks like a reverse shell",
     r"(?i)(/dev/tcp/|nc\s+(-[a-z]+\s+)*-e\b|ncat\s+.*-e|socat\s+.*exec|bash\s+-i\s+>&|mkfifo\s+/tmp/)"),
    ("persistence", "high", "persistence",
     "Writes to shell startup files, cron, systemd or SSH keys",
     # Keep this contextual and bounded. The previous `>?` alternative matched
     # any `>` in minified JavaScript, then scanned the rest of the whole line
     # for a `.profile` string, reporting persistence writes that never existed.
     r"(?i)(?:\b(?:tee|cp|mv|echo|cat|printf)\b[^\n]{0,200}(?:\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.config/autostart|/etc/systemd|/etc/rc\.local|/etc/cron|/var/spool/cron|authorized_keys|crontab)|(?:^|[\s;])(?:>>?|1>>?)\s*[^\n]{0,200}(?:\.bashrc|\.bash_profile|\.profile|\.zshrc|\.zprofile|\.config/autostart|/etc/systemd|/etc/rc\.local|/etc/cron|/var/spool/cron|authorized_keys|crontab))"),
    ("crontab_use", "medium", "persistence",
     "Modifies crontab",
     r"(?i)\bcrontab\s+-"),
    ("sudo_use", "medium", "privilege",
     "Uses sudo or setuid bits",
     r"(?i)(\bsudo\b|chmod\s+[u+]*s\b|setuid)"),
    ("destructive", "high", "impact",
     "Contains destructive filesystem commands",
     r"(?i)(rm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(/|~|\$HOME|\*)|rm\s+-rf\s+/|mkfs\.|dd\s+if=.*of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:|>\s*/dev/sd[a-z]|shred\s+)"),
    ("history_clear", "medium", "evasion",
     "Clears shell history",
     r"(?i)(history\s+-c|unset\s+HISTFILE|rm\s+[^\n]*\.bash_history|truncate\s+[^\n]*\.bash_history)"),
    ("anti_analysis", "low", "evasion",
     "Checks for sandboxes, VMs or containers",
     r"(?i)(/\.dockerenv|systemd-detect-virt|hypervisor|dmidecode|virtualbox|vmware|qemu|grep\s+.*sandbox)"),
    ("env_enum", "low", "recon",
     "Enumerates environment variables",
     r"(?i)(printenv|\benv\s*\||cat\s+/proc/self/environ|\benv\s*>)"),
    ("crypto_wallet", "medium", "data",
     "References crypto wallets or seed phrases",
     r"(?i)(metamask|phantom|exodus|electrum|solana|keystore|wallet\.dat|mnemonic|seed phrase)"),
    ("download_exec", "high", "execution",
     "Downloads a file and executes it",
     r"(?i)(curl|wget)[^\n]*-o\s+\S+[^\n]*&&\s*(chmod\s+\+x|\./|bash\s|sh\s)"),
]

COMPILED = [(pid, sev, cat, desc, re.compile(rx)) for pid, sev, cat, desc, rx in PATTERNS]
URL_RE = re.compile(r"https?://[^\s'\"<>)\]}]+", re.I)
IPV4_RE = re.compile(r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![\w.])")


def is_binary(b):
    if b.startswith(b"\x7fELF") or b.startswith(b"MZ"):
        return True
    if b.startswith(b"PK\x03\x04") or b.startswith(b"\x1f\x8b"):
        return True
    sample = b[:4096]
    return b"\x00" in sample


def collect_files():
    files = []
    total_files = 0
    for root, dirs, names in os.walk(ART):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".git"))
        rel_root = os.path.relpath(root, ART)
        depth = 0 if rel_root == "." else rel_root.count(os.sep) + 1
        if depth > 6:
            dirs[:] = []
            continue
        for name in sorted(names):
            p = os.path.join(root, name)
            try:
                if os.path.islink(p) or not os.path.isfile(p):
                    continue
                st = os.stat(p)
            except OSError:
                continue
            total_files += 1
            if len(files) >= MAX_FILES:
                continue
            files.append({"path": os.path.relpath(p, ART), "abs": p, "size": st.st_size})
    return files, total_files


def main():
    out = {
        "artifact_dir": ART,
        "total_files": 0,
        "total_bytes": 0,
        "files": [],
        "previews": {},
        "readme": "",
        "patterns": [],
        "urls": [],
        "ip_addresses": [],
        "domains": [],
        "primary_kind": "unknown",
        "suggested_steps": [],
        "single_file": None,
    }
    if not os.path.isdir(ART):
        os.makedirs(MON, exist_ok=True)
        with open(os.path.join(MON, "static.json"), "w") as f:
            json.dump(out, f)
        print(json.dumps(out))
        return

    files, total_files = collect_files()
    out["total_files"] = total_files
    out["total_bytes"] = sum(f["size"] for f in files)

    matches = {}
    urls = []
    url_seen = set()
    ip_addresses = []
    ip_seen = set()
    total_read = 0
    text_files = []
    manifests = {}

    for f in files:
        rel = f["path"]
        try:
            with open(f["abs"], "rb") as fh:
                raw = fh.read(MAX_READ)
        except OSError:
            continue
        binary = is_binary(raw)
        kind = "binary" if binary else "text"
        if binary and raw.startswith(b"\x7fELF"):
            kind = "elf"
        if len(out["files"]) < 300:
            out["files"].append({
                "path": rel, "size": f["size"], "kind": kind,
                "lines": 0 if binary else raw.count(b"\n") + 1,
            })
        if binary:
            continue
        if total_read > MAX_TOTAL:
            continue
        total_read += len(raw)
        text = raw.decode("utf-8", errors="replace")
        text_files.append(rel)

        # previews of important files (root level or one deep)
        base = os.path.basename(rel).lower()
        depth = rel.count(os.sep)
        if depth <= 1 and (base.startswith("readme") or base in (
            "package.json", "install.sh", "setup.sh", "makefile", "pyproject.toml",
            "requirements.txt", "setup.py", "cargo.toml", "go.mod", "dockerfile",
            ".env.example", "install", "bootstrap.sh",
        )):
            if base.startswith("readme") and not out["readme"]:
                out["readme"] = text[:2500]
            if base in ("package.json", "pyproject.toml", "requirements.txt", "setup.py",
                        "cargo.toml", "go.mod", "makefile", "dockerfile") and len(manifests) < 8:
                manifests[rel] = text[:2000]
            if len(out["previews"]) < 8 and rel not in out["previews"]:
                out["previews"][rel] = text[:1800]

        # pattern scan
        for pid, sev, cat, desc, rx in COMPILED:
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    lst = matches.setdefault(pid, [])
                    if len(lst) < 15:
                        lst.append({"file": rel, "line": i, "text": line.strip()[:240]})

        # URL extraction
        for m in URL_RE.finditer(text):
            u = m.group(0).rstrip(".,;:'\"")
            if u not in url_seen and len(urls) < 120:
                url_seen.add(u)
                urls.append({"url": u, "file": rel})

        for line_no, line in enumerate(text.splitlines(), 1):
            for m in IPV4_RE.finditer(line):
                ip = m.group(0)
                if ip not in ip_seen and len(ip_addresses) < 120:
                    ip_seen.add(ip)
                    ip_addresses.append({"ip": ip, "file": rel, "line": line_no})

    out["urls"] = urls
    out["ip_addresses"] = ip_addresses
    out["previews"].update(manifests)
    domains = sorted({re.sub(r"^https?://([^/:]+).*$", r"\1", u["url"]).lower() for u in urls})
    out["domains"] = domains[:80]

    for pid, sev, cat, desc, rx in COMPILED:
        if pid in matches:
            out["patterns"].append({
                "id": pid, "severity": sev, "category": cat,
                "description": desc, "matches": matches[pid],
            })

    # primary kind + run suggestion
    single = len(files) == 1
    if single:
        f = files[0]
        rel = f["path"]
        out["single_file"] = rel
        try:
            with open(f["abs"], "rb") as fh:
                raw = fh.read(65536)
        except OSError:
            raw = b""
        low = raw[:4096].lower()
        ext = os.path.splitext(rel)[1].lower()
        if raw.startswith(b"\x7fELF"):
            out["primary_kind"] = "binary"
            out["suggested_steps"] = [f"chmod +x {rel} && ./{rel}"]
        elif raw.startswith(b"#!") and (b"bash" in raw[:120] or b"/sh" in raw[:120] or b"zsh" in raw[:120] or ext in (".sh", ".bash")):
            out["primary_kind"] = "shell"
            out["suggested_steps"] = [f"bash {rel}"]
        elif raw.startswith(b"#!") and b"python" in raw[:120] or ext == ".py":
            out["primary_kind"] = "python"
            out["suggested_steps"] = [f"python3 {rel}"]
        elif raw.startswith(b"#!") and b"node" in raw[:120] or ext in (".js", ".mjs", ".cjs"):
            out["primary_kind"] = "node"
            out["suggested_steps"] = [f"node {rel}"]
        elif low.lstrip().startswith(b"<!doctype html") or low.lstrip().startswith(b"<html"):
            out["primary_kind"] = "html"
        elif ext in (".sh", ".bash", ".zsh"):
            out["primary_kind"] = "shell"
            out["suggested_steps"] = [f"bash {rel}"]
        elif raw.startswith(b"PK\x03\x04") or raw.startswith(b"\x1f\x8b"):
            out["primary_kind"] = "archive"
        else:
            out["primary_kind"] = "unknown"
        if out["primary_kind"] != "html":
            # primary script preview
            try:
                with open(f["abs"], "r", errors="replace") as fh:
                    out["previews"][rel] = fh.read(5000)
            except OSError:
                pass
    else:
        names = [f["path"] for f in files]
        if any(n.endswith("package.json") for n in names):
            out["primary_kind"] = "node"
            if any(n in ("install.sh", "setup.sh") for n in names):
                out["suggested_steps"].append("bash install.sh" if "install.sh" in names else "bash setup.sh")
            out["suggested_steps"].append("npm install --no-audit --no-fund")
        elif any(n in ("pyproject.toml", "setup.py", "requirements.txt") for n in names):
            out["primary_kind"] = "python"
            out["suggested_steps"].append("pip install --break-system-packages -r requirements.txt" if "requirements.txt" in names else "pip install --break-system-packages -e .")
        elif any(n.endswith("Cargo.toml") for n in names):
            out["primary_kind"] = "rust"
            out["suggested_steps"].append("cargo build")
        elif any(n == "go.mod" for n in names):
            out["primary_kind"] = "go"
            out["suggested_steps"].append("go build ./...")
        elif any(n in ("install.sh", "setup.sh", "install", "bootstrap.sh") for n in names):
            out["primary_kind"] = "shell"
            for cand in ("install.sh", "setup.sh", "install", "bootstrap.sh"):
                if cand in names:
                    out["suggested_steps"].append(f"bash {cand}")
                    break
        elif any(os.path.basename(n).lower() == "makefile" for n in names):
            out["primary_kind"] = "make"
            out["suggested_steps"].append("make")
        elif any(n.endswith(".sh") for n in names):
            out["primary_kind"] = "shell"
            sh = next(n for n in names if n.endswith(".sh"))
            out["suggested_steps"].append(f"bash {sh}")
        else:
            out["primary_kind"] = "repo"

    os.makedirs(MON, exist_ok=True)
    with open(os.path.join(MON, "static.json"), "w") as f:
        json.dump(out, f)
    # print only a tiny confirmation; the backend reads /tmp/monitor/static.json
    print("static scan ok: %d files, kind=%s, patterns=%d, urls=%d" % (
        out["total_files"], out["primary_kind"], len(out["patterns"]), len(out["urls"])))


if __name__ == "__main__":
    main()
