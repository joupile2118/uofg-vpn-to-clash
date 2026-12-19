"""Exercise Mihomo's actual policy matches without reloading Clash Verge."""
from pathlib import Path
import concurrent.futures as futures
import os
import socket
import subprocess
import sys
import time
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check
import tunnel


def probe(port, host):
    return check.request(port, "https://" + host, timeout=10)[0]


def run(offline):
    if not offline and not check.manage.has_device():
        raise SystemExit("Start the native VPN first or use --offline.")
    assert not any(n == "utun60001" for _, n in socket.if_nameindex())
    with check.isolated(missing=offline) as (port, ctrl, log, dns):
        cfg = check.api(ctrl, "configs")
        group = check.api(ctrl, "proxies")["proxies"][check.GROUP]
        assert group["now"] == check.NODE and group["all"] == [check.NODE, "DIRECT"]
        assert cfg["mode"] == "rule" and not cfg["tun"]["enable"]
        print("Isolated Mihomo /", "absent school interface" if offline else "school utun88",
              "default group", group["now"], "IPv6", cfg["ipv6"], flush=True)
        tests = ["captive.apple.com/hotspot-detect.html", "www.baidu.com/", "1.1.1.1/cdn-cgi/trace",
                 "login.microsoftonline.com/common/v2.0/.well-known/openid-configuration",
                 "gucsasa1.cent.gla.ac.uk/", "www.gla.ac.uk/", "www.cloudflare.com/cdn-cgi/trace"]
        results = {}
        with futures.ThreadPoolExecutor(max_workers=8) as pool:
            tasks = {pool.submit(probe, port, host): host for host in tests}
            for task in futures.as_completed(tasks):
                host = tasks[task]
                results[host] = task.result()
                print(host.split('/')[0], results[host], flush=True)
        if not offline:
            print("Testing real TCP and UDP via a separate instance.")
            print("Result", check.check_port(port), flush=True)
        time.sleep(.4)
        lines = log.read_text().splitlines()
        print("Route evidence:")
        for line in sorted({line.split(" --> ")[-1].strip('"') for line in lines
                            if " --> " in line and " using " in line}):
            print(line.split(" using ")[0][:110], "using", line.split(" using ")[-1][:75])
        print("Interface missing events", sum("interface not found" in line for line in lines))
        if offline:
            for host in (tests[2], tests[5], tests[6]):
                if results[host] != 0:
                    raise AssertionError("unexpected connection through an absent school interface")
        return results


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] not in (["--offline"], ["--online"]):
        raise SystemExit("--offline / --online")
    run(sys.argv[1] == "--offline")
