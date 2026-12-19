"""Repeat real requests on an isolated profile. Leave the desktop TUN untouched."""
import argparse
import concurrent.futures
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check
import manage


def run(port, transfer):
    targets = {
        "gla": ("https://www.gla.ac.uk/", 200),
        "google": ("https://www.google.com/generate_204", 204),
        "youtube": ("https://www.youtube.com/generate_204", 204),
        "apple": ("https://captive.apple.com/hotspot-detect.html", 200),
        "cn": ("https://www.baidu.com/", 200),
    }
    if transfer:
        targets["1MB"] = ("https://speed.cloudflare.com/__down?bytes=1000000", 200)
    with concurrent.futures.ThreadPoolExecutor(max_workers=9) as pool:
        tests = {"https": pool.submit(check.trace, port), "udp": pool.submit(check.stun, port)}
        for name, (url, _) in targets.items():
            tests[name] = pool.submit(check.request, port, url, 20)
        passed = []
        errors = []
        for name, task in tests.items():
            try:
                result = task.result()
                if name == "https":
                    ok = result[0] in check.CAMPUS and result[1] == "GB"
                elif name == "udp":
                    ok = result in check.CAMPUS
                else:
                    ok = result[0] == targets[name][1]
                    if name == "1MB":
                        ok &= len(result[1]) == 1000000
                if ok:
                    passed.append(name)
                else:
                    errors.append(name + "=" + (str(result[0]) if name in targets else "exit"))
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                errors.append(name + "=" + type(exc).__name__)
    state = manage.status()
    print(time.strftime("%H:%M:%S"), "PASS", ",".join(passed), "FAIL", ",".join(errors) or "-",
          state.get("transport"), state.get("stage"), state.get("health"),
          "reconnects", state.get("reconnects"), "recoveries", state.get("recoveries"),
          "device write errors", state.get("write_errors", 0), flush=True)
    return len(passed), len(tests)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--interval", type=int, default=60)
    parser.add_argument("--transfers", type=int, default=0, help="number of 1 MB transfer checks")
    args = parser.parse_args()
    if not (1 <= args.rounds <= 60 and 20 <= args.interval <= 300 and 0 <= args.transfers <= 10):
        parser.error("Use 1–60 rounds, intervals of 20–300 seconds and up to 10 transfers.")
    if not manage.locked() or not manage.has_device():
        raise SystemExit("Start the Mac session first.")
    session = manage.status()["id"]
    good = total = 0
    with check.isolated() as (port, ctrl, log, dns):
        for i in range(args.rounds):
            if not manage.locked() or manage.status().get("id") != session:
                raise SystemExit("Session changed, stopping.")
            start = time.monotonic()
            n, count = run(port, i < args.transfers)
            good += n
            total += count
            if i + 1 < args.rounds:
                time.sleep(max(0, start + args.interval - time.monotonic()))
        lines = log.read_text().splitlines()
        print("Mihomo school interface errors:", sum("interface not found" in line for line in lines))
    print("SUMMARY", good, "/", total, flush=True)
    return int(good != total)


if __name__ == "__main__":
    sys.exit(main())
