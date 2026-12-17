#!/usr/bin/env python3
"""Build the ready-to-use Veinium (VNM) mining kits.

Outputs (to --out, default ./out):
  veinium-mining-scripts-windows.zip   one .bat per algo / miner (double-click after editing 3 lines)
  veinium-mining-scripts-linux.tar.gz  one .sh per algo / miner
  veinium-mining-scripts-macos.tar.gz  cpuminer-opt scripts (no GPU miners exist for macOS)
  veinium-asic-settings.txt            the three fields to type in an ASIC web panel
  veinium-pool-operator-kit.zip        Miningcore AuxPoW module patches, coin definition, example config, guides
  SHA256SUMS-mining.txt                sha256 of every file above (sign it with tools/sign)

The kits do not bundle any miner binary: each script checks that the miner is present and prints the official
download page otherwise. Usage: python -I build_kit.py --out <dir> [--operator-src D:/VEIN/chain/miningcore-veinium]
"""
import argparse
import hashlib
import io
import json
import os
import subprocess
import tarfile
import time
import zipfile

VERSION = "2026-12-17"
HOST = "veinpool.fr"

# Parent pools on VeinPool that carry Veinium merged mining from the mainnet launch (2027-01-02 17:00 UTC).
# port_small = low starting difficulty (CPU / GPU / small rigs), port_big = ASIC / farm port.
PARENTS = {
    "sha256d": dict(parent="Bitcoin (BTC) or Bitcoin Cash (BCH)", ticker="BTC", addr="YOUR_BTC_ADDRESS",
                    port_small=3600, port_big=3602, hw="ASIC (Antminer S19/S21, Whatsminer M30/M50/M60, ...)"),
    "scrypt":  dict(parent="Litecoin (LTC) or Dogecoin (DOGE)", ticker="LTC", addr="YOUR_LTC_ADDRESS",
                    port_small=3620, port_big=3622, hw="ASIC (Antminer L7/L9, Elphapex DG1/DG Home, VolcMiner D1, ...)"),
    "x11":     dict(parent="Dash (DASH)", ticker="DASH", addr="YOUR_DASH_ADDRESS",
                    port_small=3810, port_big=3811, hw="ASIC (Antminer D9, iBeLink, ...)"),
    "groestl": dict(parent="Groestlcoin (GRS)", ticker="GRS", addr="YOUR_GRS_ADDRESS",
                    port_small=3800, port_big=3801, hw="GPU / CPU"),
    "kawpow":  dict(parent="Ravencoin (RVN)", ticker="RVN", addr="YOUR_RVN_ADDRESS",
                    port_small=3080, port_big=3081, hw="GPU (NVIDIA / AMD)"),
}
ALT_PARENTS = {"sha256d": ("Bitcoin Cash (BCH)", 3610, 3612), "scrypt": ("Dogecoin (DOGE)", 3630, 3632)}

MINERS = {
    "cpuminer": dict(name="cpuminer-opt (JayDDee)", url="https://github.com/JayDDee/cpuminer-opt/releases",
                     win="cpuminer-opt\\cpuminer-avx2.exe", nix="./cpuminer"),
    "trex": dict(name="T-Rex (NVIDIA)", url="https://github.com/trexminer/T-Rex/releases",
                 win="t-rex\\t-rex.exe", nix="./t-rex"),
    "srb": dict(name="SRBMiner-MULTI (AMD / NVIDIA)", url="https://github.com/doktor83/SRBMiner-Multi/releases",
                win="SRBMiner-Multi\\SRBMiner-MULTI.exe", nix="./SRBMiner-MULTI"),
}

# (file stem, algo, miner, argument template). {POOL} {USER} {PASS} are filled by the script at run time.
JOBS = [
    ("mine-scrypt-cpu",    "scrypt",  "cpuminer", "-a scrypt -o {POOL} -u {USER} -p {PASS}"),
    ("mine-sha256d-cpu",   "sha256d", "cpuminer", "-a sha256d -o {POOL} -u {USER} -p {PASS}"),
    ("mine-x11-cpu",       "x11",     "cpuminer", "-a x11 -o {POOL} -u {USER} -p {PASS}"),
    ("mine-groestl-cpu",   "groestl", "cpuminer", "-a groestl -o {POOL} -u {USER} -p {PASS}"),
    ("mine-kawpow-nvidia", "kawpow",  "trex",     "-a kawpow -o {POOL} -u {USER} -p {PASS}"),
    ("mine-kawpow-amd",    "kawpow",  "srb",      "--algorithm kawpow --pool {POOL} --wallet {USER} --password {PASS}"),
]

README = """Veinium (VNM) mining scripts ({version})
==========================================

Veinium is merged-mined: you keep mining your usual coin (Litecoin, Bitcoin, Dash, Groestlcoin, Ravencoin, ...)
and earn VNM on top, with the same hardware, the same power and the same hash rate.

1. Create a Veinium wallet: https://wallet.veinium.org (write the 24 recovery words on paper, never share them).
   Copy your VNM address (mainnet addresses start with "V").
2. Pick the script for your algorithm and hardware:
{table}
3. Open the script in a text editor (Windows: right-click > Edit; Linux/macOS: nano <file>) and fill in:
     PARENT_ADDRESS  your address of the parent coin (the coin you already mine)
     VNM_ADDRESS     your Veinium address (V...)
     WORKER          any name for this machine (letters and digits)
4. Download the miner from its official page (the script tells you which one and where) and put it next to the script.
5. Run the script (Windows: double-click; Linux/macOS: chmod +x <file> && ./<file>).

What the script sends to the pool:
  user      = <PARENT_ADDRESS>.<WORKER>
  password  = x;vnm=<VNM_ADDRESS>
That password field is the only difference with normal mining. Without ";vnm=..." you simply mine the parent coin.

ASIC owners: no script is needed, see veinium-asic-settings.txt (three fields in the miner's web panel).

Pools: the scripts point at VeinPool ({host}). Any other pool that enables Veinium merged mining works the same way:
change POOL. Pool operators: see https://veinium.org/pool-integration/

Mainnet blocks are valid from 2027-01-02 17:00 UTC. Check your balance on the pool page and in your wallet.
Coinbase rewards mature after 100 blocks. Verify this kit: SHA256SUMS-mining.txt is signed with the Veinium
release key (https://veinium.org/downloads/).
"""


def bat(stem, algo, miner, args):
    p, m = PARENTS[algo], MINERS[miner]
    alt = ALT_PARENTS.get(algo)
    alt_line = f"REM   {alt[0]}: stratum+tcp://{HOST}:{alt[1]}  (ASIC/farm: {alt[2]})\r\n" if alt else ""
    a = args.replace("{POOL}", "%POOL%").replace("{USER}", "%PARENT_ADDRESS%.%WORKER%").replace("{PASS}", '"x;vnm=%VNM_ADDRESS%"')
    return (
        f"@echo off\r\n"
        f"REM ===== Veinium (VNM) merged mining - {algo} - {m['name']} =====\r\n"
        f"REM You mine {p['parent']} and earn VNM on top. Edit the 3 lines below, save, double-click.\r\n"
        f"REM Pools for {algo} on VeinPool:\r\n"
        f"REM   {p['parent'].split(' or ')[0]}: stratum+tcp://{HOST}:{p['port_small']}  (ASIC/farm: {p['port_big']})\r\n"
        f"{alt_line}"
        f"REM Encrypted (TLS): add 10000 to the port and use stratum+ssl://\r\n"
        f"\r\n"
        f"set PARENT_ADDRESS={p['addr']}\r\n"
        f"set VNM_ADDRESS=YOUR_VNM_ADDRESS\r\n"
        f"set WORKER=rig1\r\n"
        f"\r\n"
        f"set POOL=stratum+tcp://{HOST}:{p['port_small']}\r\n"
        f"set MINER={m['win']}\r\n"
        f"\r\n"
        f"cd /d \"%~dp0\"\r\n"
        f"title Veinium {algo} - %WORKER%\r\n"
        f"echo %PARENT_ADDRESS% | findstr /b /c:\"YOUR_\" >nul && goto :edit\r\n"
        f"echo %VNM_ADDRESS% | findstr /b /c:\"YOUR_\" >nul && goto :edit\r\n"
        f"echo %VNM_ADDRESS% | findstr /b /r /c:\"[Vt]\" >nul || goto :badvnm\r\n"
        f"if not exist \"%MINER%\" goto :nominer\r\n"
        f"echo Mining {algo}: %PARENT_ADDRESS%.%WORKER% + VNM %VNM_ADDRESS%\r\n"
        f":loop\r\n"
        f"\"%MINER%\" {a}\r\n"
        f"echo Miner stopped, restarting in 10 seconds (close this window to stop)...\r\n"
        f"timeout /t 10 >nul\r\n"
        f"goto :loop\r\n"
        f"\r\n"
        f":edit\r\n"
        f"echo Open this file with Notepad (right-click ^> Edit) and fill in PARENT_ADDRESS and VNM_ADDRESS first.\r\n"
        f"pause & exit /b 1\r\n"
        f":badvnm\r\n"
        f"echo VNM_ADDRESS must be a Veinium address (it starts with V). Create one at https://wallet.veinium.org\r\n"
        f"pause & exit /b 1\r\n"
        f":nominer\r\n"
        f"echo Miner not found: %MINER%\r\n"
        f"echo Download {m['name']} from {m['url']}\r\n"
        f"echo and unzip it next to this script (or change the MINER line).\r\n"
        f"pause & exit /b 1\r\n"
    )


def sh(stem, algo, miner, args, macos=False):
    p, m = PARENTS[algo], MINERS[miner]
    alt = ALT_PARENTS.get(algo)
    alt_line = f"#   {alt[0]}: stratum+tcp://{HOST}:{alt[1]}  (ASIC/farm: {alt[2]})\n" if alt else ""
    a = args.replace("{POOL}", '"$POOL"').replace("{USER}", '"$PARENT_ADDRESS.$WORKER"').replace("{PASS}", '"x;vnm=$VNM_ADDRESS"')
    build = ("# macOS: build cpuminer-opt from source (see its README, 'Building on macOS'), then copy the binary here.\n"
             if macos else "")
    return (
        "#!/usr/bin/env bash\n"
        f"# ===== Veinium (VNM) merged mining - {algo} - {m['name']} =====\n"
        f"# You mine {p['parent']} and earn VNM on top. Edit the 3 lines below, then: chmod +x {stem}.sh && ./{stem}.sh\n"
        f"# Pools for {algo} on VeinPool:\n"
        f"#   {p['parent'].split(' or ')[0]}: stratum+tcp://{HOST}:{p['port_small']}  (ASIC/farm: {p['port_big']})\n"
        f"{alt_line}"
        "# Encrypted (TLS): add 10000 to the port and use stratum+ssl://\n"
        f"{build}"
        "\n"
        f"PARENT_ADDRESS=\"{p['addr']}\"\n"
        "VNM_ADDRESS=\"YOUR_VNM_ADDRESS\"\n"
        "WORKER=\"rig1\"\n"
        "\n"
        f"POOL=\"stratum+tcp://{HOST}:{p['port_small']}\"\n"
        f"MINER=\"{m['nix']}\"\n"
        "\n"
        "cd \"$(dirname \"$0\")\" || exit 1\n"
        "case \"$PARENT_ADDRESS$VNM_ADDRESS\" in *YOUR_*) echo \"Edit this file first: fill in PARENT_ADDRESS and VNM_ADDRESS.\"; exit 1;; esac\n"
        "case \"$VNM_ADDRESS\" in V*|t*) ;; *) echo \"VNM_ADDRESS must be a Veinium address (starts with V). Create one at https://wallet.veinium.org\"; exit 1;; esac\n"
        "if [ ! -x \"$MINER\" ]; then\n"
        f"  echo \"Miner not found: $MINER\"\n"
        f"  echo \"Download {m['name']} from {m['url']} and put it next to this script (or change MINER).\"\n"
        "  exit 1\n"
        "fi\n"
        f"echo \"Mining {algo}: $PARENT_ADDRESS.$WORKER + VNM $VNM_ADDRESS\"\n"
        "while true; do\n"
        f"  \"$MINER\" {a}\n"
        "  echo \"Miner stopped, restarting in 10 seconds (Ctrl+C to stop)...\"\n"
        "  sleep 10\n"
        "done\n"
    )


def asic_txt():
    out = [f"Veinium (VNM) merged mining - ASIC settings ({VERSION})", "=" * 56, "",
           "In your miner's web panel (Miner Configuration / Pools), pool 1:", ""]
    for algo in ("sha256d", "scrypt", "x11"):
        p = PARENTS[algo]
        out += [f"[{algo}] {p['hw']} - you mine {p['parent']}",
                f"  URL       stratum+tcp://{HOST}:{p['port_big']}",
                f"  Worker    <your {p['ticker']} address>.<rig name>     e.g. {p['addr']}.L7-01",
                "  Password  x;vnm=<your VNM address>                 e.g. x;vnm=V...", ""]
        if algo in ALT_PARENTS:
            n, s, b = ALT_PARENTS[algo]
            out += [f"  ({n}: port {b}, worker = your {n.split('(')[1][:-1]} address)", ""]
    out += ["Save & Apply. The miner keeps mining the parent coin exactly as before; VNM is credited on top.",
            "No firmware change is needed. Use pool 2/3 as backups if you like (same fields).",
            "Get a VNM address: https://wallet.veinium.org", ""]
    return "\n".join(out)


def add(zf_or_tf, name, data, mode=0o644):
    data = data.encode() if isinstance(data, str) else data
    if isinstance(zf_or_tf, zipfile.ZipFile):
        zi = zipfile.ZipInfo(name, date_time=(2026, 12, 17, 0, 0, 0))
        zi.external_attr = (mode & 0xFFFF) << 16
        zi.compress_type = zipfile.ZIP_DEFLATED
        zf_or_tf.writestr(zi, data)
    else:
        ti = tarfile.TarInfo(name)
        ti.size, ti.mode, ti.mtime = len(data), mode, 1797465600
        zf_or_tf.addfile(ti, io.BytesIO(data))


def table(ext):
    rows = []
    for stem, algo, miner, _ in JOBS:
        rows.append(f"     {stem}.{ext:<4} {PARENTS[algo]['parent']:<38} {MINERS[miner]['name']}")
    return "\n".join(rows)


def build_operator(src, zf):
    root = "veinium-pool-operator-kit/"
    for f in ("OPERATOR.md", "DESIGN.md", "coins-veinium.json"):
        text = open(os.path.join(src, f), encoding="utf-8").read()
        if f == "OPERATOR.md":  # section 7 is VeinPool's internal porting plan, not operator documentation
            i, j = text.find("\n## 7."), text.find("\n## 8.")
            if i > 0 and j > i:
                text = text[:i] + text[j:]
        add(zf, root + f, text)
    up = os.path.join(src, "upstream")
    base = subprocess.run(["git", "-C", up, "merge-base", "HEAD", "origin/master"], capture_output=True, text=True).stdout.strip()
    if not base:
        raise SystemExit("cannot find the upstream merge-base")
    # a plain diff (no commit headers: no author names or e-mail addresses are published)
    patch = subprocess.run(["git", "-C", up, "diff", "--binary", f"{base}..HEAD"], capture_output=True, check=True).stdout
    add(zf, root + "miningcore-veinium-auxpow.diff", patch)
    add(zf, root + "UPSTREAM.txt", f"Apply on https://github.com/oliverw/miningcore at commit {base}:\n"
        f"  git checkout -b veinium-auxpow {base}\n  git apply miningcore-veinium-auxpow.diff\n"
        "Then follow OPERATOR.md. License: MIT (same as Miningcore).\n")
    add(zf, root + "config.example.json", json.dumps(EXAMPLE_CONFIG, indent=2) + "\n")
    # optional leak guard: one forbidden string per line in the file named by VEINIUM_PRIVATE_PATTERNS (kept outside the repo)
    pf = os.environ.get("VEINIUM_PRIVATE_PATTERNS", "")
    private = [l.strip().encode() for l in open(pf, encoding="utf-8") if l.strip()] if pf else []
    private += [b"@gmail", b"D:\\", b"C:\\Users"]
    for blob in (patch, json.dumps(EXAMPLE_CONFIG).encode()):
        for p in private:
            if p in blob:
                raise SystemExit(f"operator kit would leak {p!r}: refusing")


EXAMPLE_CONFIG = {
    "_comment": "Excerpt: a Litecoin parent pool with Veinium (VNM) as an aux chain (OPERATOR.md section 3). "
                "Merge into your config.json. Miners put their VNM address in the stratum password: x;vnm=V...",
    "pools": [{
        "id": "ltc1", "enabled": True, "coin": "litecoin", "address": "<LTC pool address>",
        "rewardRecipients": [{"address": "<LTC fee address>", "percentage": 1.0}],
        "daemons": [{"host": "127.0.0.1", "port": 9332, "user": "ltc", "password": "<ltc rpc password>"}],
        "auxChains": [{
            "coin": "veinium-scrypt",
            "address": "<Veinium pool payout address V...>",
            "daemons": [{"host": "127.0.0.1", "port": 7741, "user": "vnm", "password": "<vnm rpc password>"}],
            "pollInterval": 2000,
            "chainId": 22094,
            "paymentProcessing": {"enabled": True, "minimumPayment": 1, "minimumConfirmations": 100},
        }],
        "ports": {"3333": {"difficulty": 1024, "varDiff": {"minDiff": 256, "targetTime": 15, "retargetTime": 90, "variancePercent": 30}}},
        "paymentProcessing": {"enabled": True, "minimumPayment": 0.01, "payoutScheme": "PPLNS", "payoutSchemeConfig": {"factor": 2.0}},
    }],
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="out")
    ap.add_argument("--operator-src", default="")
    o = ap.parse_args()
    os.makedirs(o.out, exist_ok=True)
    made = []

    name = "veinium-mining-scripts-windows.zip"
    with zipfile.ZipFile(os.path.join(o.out, name), "w") as z:
        add(z, "veinium-mining/README.txt", README.format(version=VERSION, table=table("bat"), host=HOST).replace("\n", "\r\n"))
        for stem, algo, miner, args in JOBS:
            add(z, f"veinium-mining/{stem}.bat", bat(stem, algo, miner, args))
    made.append(name)

    for plat, mac in (("linux", False), ("macos", True)):
        name = f"veinium-mining-scripts-{plat}.tar.gz"
        jobs = [j for j in JOBS if not (mac and j[2] != "cpuminer")]
        with tarfile.open(os.path.join(o.out, name), "w:gz", format=tarfile.PAX_FORMAT) as t:
            add(t, "veinium-mining/README.txt", README.format(version=VERSION, table=table("sh"), host=HOST))
            for stem, algo, miner, args in jobs:
                add(t, f"veinium-mining/{stem}.sh", sh(stem, algo, miner, args, mac), 0o755)
        made.append(name)

    name = "veinium-asic-settings.txt"
    open(os.path.join(o.out, name), "w", newline="\n").write(asic_txt())
    made.append(name)

    if o.operator_src:
        name = "veinium-pool-operator-kit.zip"
        with zipfile.ZipFile(os.path.join(o.out, name), "w") as z:
            build_operator(o.operator_src, z)
        made.append(name)

    with open(os.path.join(o.out, "SHA256SUMS-mining.txt"), "w", newline="\n") as f:
        for n in made:
            f.write(hashlib.sha256(open(os.path.join(o.out, n), "rb").read()).hexdigest() + "  " + n + "\n")
    print("\n".join(made))


if __name__ == "__main__":
    main()
