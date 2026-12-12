#!/usr/bin/env python3
"""guardian.py - Part 1 WATCH"""
import csv
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime


import yaml
from netmiko import ConnectHandler


PLAYBOOK = "deploy_golden.yaml"
INVENTORY = "inventory.yaml"
DESIRED_STATE = "desired_state.yaml"
MAX_WORKERS = None

CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",
               "expected", "actual", "status", "action"]



def load_policy():
    with open(DESIRED_STATE) as f:
        policy = yaml.safe_load(f)
    policy["npm_xyz"] = str(policy["npm_xyz"]).zfill(3)
    return policy


def load_inventory():
    with open(INVENTORY) as f:
        data = yaml.safe_load(f)
    found = {}


    def walk(node, inherited, group):
        node = node or {}
        gvars = {**inherited, **(node.get("vars") or {})}
        for hname, hvars in (node.get("hosts") or {}).items():
            found[hname] = {"group": group, "vars": {**gvars, **(hvars or {})}}
        for gname, gnode in (node.get("children") or {}).items():
            walk(gnode, gvars, gname)


    if "all" in data:
        walk(data["all"], {}, "all")
    else:
        for gname, gnode in data.items():
            walk(gnode, {}, gname)

    devices = []
    for name, info in found.items():
        v = info["vars"]
        g = info["group"].lower()
        if "router" in g:
            role = "router"
        elif "switch" in g:
            role = "switch"
        else:
            role = "router" if name.upper().startswith("R") else "switch"
        params = {
            "device_type": "cisco_ios",
            "host": v.get("ansible_host", name),
            "username": v.get("ansible_user"),
            "password": v.get("ansible_password"),
            "timeout": 15,
        }
        if v.get("ansible_become_password"):
            params["secret"] = v["ansible_become_password"]
        devices.append({"name": name, "role": role, "netmiko": params})
    return devices



def _res(code, item, expected, actual, ok):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": "COMPLIANT" if ok else "DRIFT"}


def check_hostname(conn, name, xyz):
    expected = f"{name}-{xyz}"
    prompt = conn.find_prompt().rstrip("#>").strip()
    ok = prompt == expected
    return _res("GS-01", "hostname", expected,
                prompt if ok else f"renamed to {prompt}", ok)


def check_syslog(conn, ip):
    out = conn.send_command("show running-config | include ^logging")
    ok = re.search(rf"^logging\s+(host\s+)?{re.escape(ip)}\b", out, re.M) is not None
    return _res("GS-02", "syslog", f"logging host {ip}",
                "present" if ok else "missing", ok)


def check_loopback(conn, lb):
    name = lb["name"]
    expected = "up + ip + description"
    out = conn.send_command(f"show running-config interface {name}")
    if f"interface {name}".lower() not in out.lower():
        return _res("GS-03", name, expected, "missing", False)
    problems = []
    if re.search(r"^\s*shutdown\s*$", out, re.M):
        problems.append("shutdown")
    m = re.search(r"^\s*ip address\s+(\S+)\s+(\S+)", out, re.M)
    if not m:
        problems.append("no ip address")
    elif (m.group(1), m.group(2)) != (str(lb["ip"]), str(lb["mask"])):
        problems.append(f"ip changed to {m.group(1)} {m.group(2)}")
    d = re.search(r"^\s*description\s+(.+?)\s*$", out, re.M)
    if not d:
        problems.append("description missing")
    elif d.group(1) != lb["description"]:
        problems.append(f"description changed to {d.group(1)}")
    return _res("GS-03", name, expected, "; ".join(problems) or "OK", not problems)

def check_vlan(conn, vlan):
    vid, vname = vlan["id"], vlan["name"]
    out = conn.send_command(f"show vlan id {vid}")
    m = re.search(rf"^\s*{vid}\s+(\S+)", out, re.M)
    if not m or "not found" in out.lower():
        return _res("GS-04", f"VLAN {vid}", vname, "missing", False)
    actual = m.group(1)
    return _res("GS-04", f"VLAN {vid}", vname,
                actual if actual == vname else f"renamed to {actual}", actual == vname)



def poll_device(dev, policy):
    """Worker tidak boleh raise: error dikembalikan sebagai hasil."""
    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            if dev["netmiko"].get("secret"):
                conn.enable()
            checks = [check_hostname(conn, dev["name"], policy["npm_xyz"]),
                      check_syslog(conn, str(policy["syslog_server"]))]
            if dev["role"] == "router":
                checks.append(check_loopback(conn, policy["router_policy"]["loopback"]))
            else:
                checks.append(check_vlan(conn, policy["switch_policy"]["critical_vlan"]))
        return {"name": dev["name"], "role": dev["role"], "checks": checks, "error": None}
    except Exception as e:
        msg = (str(e).strip().splitlines() or [""])[0]
        return {"name": dev["name"], "role": dev["role"], "checks": [],
                "error": f"{type(e).__name__}: {msg}"[:150]}



def poll_all(devices, policy):
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=MAX_WORKERS or len(devices)) as pool:
        results = list(pool.map(lambda d: poll_device(d, policy), devices))
    return results, time.time() - t0


def flatten(results, policy):
    lb = policy["router_policy"]["loopback"]["name"]
    vid = policy["switch_policy"]["critical_vlan"]["id"]
    rows = []
    for r in results:
        if r["error"]:
            third = ("GS-03", lb) if r["role"] == "router" else ("GS-04", f"VLAN {vid}")
            for code, item in [("GS-01", "hostname"), ("GS-02", "syslog"), third]:
                rows.append({"device": r["name"], "code": code, "item": item,
                             "expected": "reachable", "actual": r["error"],
                             "status": "UNREACHABLE"})
        else:
            for c in r["checks"]:
                rows.append({"device": r["name"], **c})
    return rows


def run_ansible(hosts):
    """jalankan playbook hanya untuk perangkat yang drift"""
    cmd = ["ansible-playbook", "-i", INVENTORY, PLAYBOOK, "--limit", ",".join(hosts)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return cmd, -1, "TIMEOUT after 300s"
    except FileNotFoundError:
        return cmd, -1, "ansible-playbook not found"
    if "PLAY RECAP" in p.stdout:
        recap = "PLAY RECAP" + p.stdout.split("PLAY RECAP")[-1]
    else:
        recap = "\n".join((p.stdout + p.stderr).strip().splitlines()[:10])
    return cmd, p.returncode, recap.strip()


def report(path, text):
    with open(path, "a", encoding="utf-8") as f:
        f.write(text + "\n")


def count_incidents(path):
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as f:
        return len(re.findall(r"^## Incident #", f.read(), re.M))


def main():
    policy = load_policy()
    xyz = policy["npm_xyz"]
    interval = policy["guardian"]["poll_interval"]
    max_attempts = policy["guardian"]["max_heal_attempts"]
    devices = load_inventory()

    csv_path = f"monitoring_log_{xyz}.csv"
    report_path = f"incident_report_{xyz}.md"
    if not os.path.exists(csv_path) or os.path.getsize(csv_path) == 0:
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(CSV_COLUMNS)
    if not os.path.exists(report_path):
        report(report_path, f"# Incident Report - GUARDIAN-{xyz}\n")

    incident_no = count_incidents(report_path)
    incident = None
    cycle = 0
    names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")

    try:
        while True:
            cycle += 1
            cycle_start = datetime.now()
            ts = cycle_start.strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{ts}] === cycle {cycle} ===")

            results, elapsed = poll_all(devices, policy)
            rows = flatten(results, policy)
            drift = [r for r in rows if r["status"] == "DRIFT"]
            unreachable = [r["name"] for r in results if r["error"]]

            for r in rows:
                if r["status"] == "COMPLIANT":
                    print(f"  [OK]    {r['device']} {r['code']} {r['item']}")
                elif r["status"] == "DRIFT":
                    print(f"  [DRIFT] {r['device']} {r['code']} {r['item']}: "
                          f"expected {r['expected']}, actual {r['actual']}")
            for r in results:
                if r["error"]:
                    print(f"  [UNREACHABLE] {r['name']}: {r['error']}")
            print(f"  polled {len(devices)} devices in {elapsed:.1f}s")

            actions = {}

            if drift:
                if incident is None:
                    incident_no += 1
                    incident = {"id": incident_no, "start": cycle_start,
                                "attempts": 0, "escalated": False,
                                "keys": set()}
                    lines = [f"## Incident #{incident_no} - detected {ts}",
                             "| Device | Code | Item | Actual |",
                             "|---|---|---|---|"]
                    for r in drift:
                        lines.append(f"| {r['device']} | {r['code']} | "
                                     f"{r['item']} | {r['actual']} |")
                    report(report_path, "\n".join(lines) + "\n")
                    incident["keys"] |= {(r["device"], r["code"]) for r in drift}


                if incident["attempts"] < max_attempts:
                    incident["attempts"] += 1
                    n = incident["attempts"]
                    hosts = sorted({r["device"] for r in drift})
                    limit = ",".join(hosts)
                    print(f"  [AUTO-HEAL] attempt {n}/{max_attempts}: "
                          f"{PLAYBOOK} --limit {limit}")
                    cmd, rc, recap = run_ansible(hosts)
                    for line in recap.splitlines():
                        print("    " + line)
                    report(report_path, f"### Remediation attempt {n}")
                    report(report_path, " ".join(cmd) + f" -> exit {rc}")
                    report(report_path, "```\n" + recap + "\n```\n")
                    action = "TRIGGER_ANSIBLE"
                else:
                    print("  [ESCALATE] auto-heal limit reached, waiting for human")
                    if not incident["escalated"]:
                        incident["escalated"] = True
                        report(report_path, f"### Escalation ({ts})")
                        report(report_path, f"Still drifting after {max_attempts} "
                                            "remediation attempts.\n")
                    action = "ESCALATE_HUMAN"
                for r in drift:
                    actions[(r["device"], r["code"])] = action
            elif incident is not None and not unreachable:
                ttr = round((cycle_start - incident["start"]).total_seconds())
                print(f"  [RECOVERED] incident #{incident['id']} closed, "
                      f"time to recover {ttr}s")
                report(report_path, f"### Verified recovered ({ts})")
                report(report_path, f"Time to recover: {ttr} s after "
                                    f"{incident['attempts']} attempt(s).\n")
                for key in incident["keys"]:
                    actions[key] = "VERIFIED_RECOVERED"
                incident = None

            with open(csv_path, "a", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                for r in rows:
                    act = actions.get((r["device"], r["code"]), "NONE")
                    w.writerow([ts, cycle, r["device"], r["code"], r["item"],
                                r["expected"], r["actual"], r["status"], act])
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped by user")


if __name__ == "__main__":
    main()
