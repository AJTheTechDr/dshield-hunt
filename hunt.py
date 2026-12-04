#!/usr/bin/env python3
"""
hunt.py - Hunt through DShield honeypot logs (web honeypot, Cowrie SSH/Telnet, firewall).

Modes:
  ip <address>      Every record for one source IP across web, Cowrie, and firewall logs
  r2s               Every React2Shell (CVE-2025-55182) exploit attempt, grouped by source IP
  top [N]           Every source IP with more than N hits (default 150) across all logs
  cowrie <address>  Deep dive on one IP's Cowrie SSH/Telnet sessions, credentials, and commands

Options:
  --logdir DIR   Read logs from DIR (for example a backup copy) instead of the default sensor paths
  --out DIR      Write reports to DIR (default: ~/hunt_reports)
  --tz ZONE      Time zone of the web honeypot timestamps (default: America/New_York)

All times in the reports are UTC. Web honeypot times are converted from --tz, which handles
daylight saving changes. Cowrie times are already UTC, and firewall times are epoch seconds.

Requires Python 3.9 or newer and only the standard library.
Written with help from an AI assistant (Claude) and tested on a DShield sensor.
"""
import argparse, csv, glob, json, os, re, sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

W = 150
R2S = re.compile(r'\$1:__proto__:then|"status":"resolved_model"|\$1:constructor:constructor')
COWRIE_PORTS = {2222: "ssh", 2223: "telnet", 22: "ssh", 23: "telnet"}

def find(logdir, names):
    """Return log files matching the patterns, either inside logdir or in the default sensor paths."""
    if logdir:
        pats = [os.path.join(logdir, n) for n in names]
    else:
        default = {"webhoneypot*.json": ["/srv/log/webhoneypot*.json", "/srv/db/webhoneypot*.json"],
                   "cowrie.json*": ["/srv/cowrie/var/log/cowrie/cowrie.json*"],
                   "dshield.log*": ["/var/log/dshield.log*"]}
        pats = [p for n in names for p in default[n]]
    return sorted({f for p in pats for f in glob.glob(p)})

def cut(s, n=W):
    s = str(s).replace("\n", "\\n").replace("\r", "\\r")
    return s if len(s) <= n else s[:n] + "~"

def records(paths):
    for p in paths:
        try:
            fh = open(p, errors="replace")
        except OSError as e:
            print("cannot read %s: %s" % (p, e), file=sys.stderr); continue
        with fh:
            for line in fh:
                line = line.strip().rstrip(",")
                if not line.startswith("{"): continue
                try: r = json.loads(line)
                except ValueError: continue
                if isinstance(r, dict): yield p, r

class Clock:
    """Normalizes every timestamp to a UTC string like 2026-11-07T17:59:56Z."""
    def __init__(self, tz): self.tz = ZoneInfo(tz)
    def web(self, t):
        try:
            d = datetime.fromisoformat(str(t).replace("Z", "+00:00"))
            if d.tzinfo is None: d = d.replace(tzinfo=self.tz)
            return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError: return ""
    def cowrie(self, t):
        try: return datetime.fromisoformat(str(t).replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except ValueError: return ""
    @staticmethod
    def epoch(e):
        try: return datetime.fromtimestamp(int(e), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (ValueError, OverflowError, OSError): return ""

SESSION_PROTO = {}
def proto(r):
    """Return ssh or telnet for a Cowrie event, using the port, the protocol field, or the session's connect event."""
    p = COWRIE_PORTS.get(r.get("dst_port")) or r.get("protocol")
    if p and r.get("session"): SESSION_PROTO[r["session"]] = p
    return p or SESSION_PROTO.get(r.get("session"), "unknown")

class Reports:
    def __init__(self, out, src):
        self.out = os.path.expanduser(out); os.makedirs(self.out, exist_ok=True); self.files = []; self.src = src
    def write(self, name, lines):
        path = os.path.join(self.out, name)
        with open(path, "w") as fh: fh.write("\n".join(lines) + "\n")
        self.files.append((path, len(lines)))
    def csv(self, name, header, rows):
        path = os.path.join(self.out, name)
        with open(path, "w", newline="") as fh:
            w = csv.writer(fh); w.writerow(header); w.writerows(sorted(rows))
        self.files.append((path, len(rows)))
    def done(self):
        print("Reports written to %s (all times UTC)" % self.out)
        for p, n in self.files: print("  %6d lines  %s" % (n, os.path.basename(p)))
        print("Sources: " + self.src)
        print("View one at a time with: cat <file>   or scroll with: less -S <file>   (q quits)")

def mode_ip(ip, a, clk, rep):
    tag = ip.replace(".", "_"); days = defaultdict(Counter); lines, bodies, rows = [], Counter(), []
    urls, uas, meth, ev = Counter(), Counter(), Counter(), Counter(); times = []
    for p, r in records(a.web):
        if r.get("sip") != ip: continue
        t = clk.web(r.get("time")); days[t[:10]]["web"] += 1; times.append(t)
        urls[r.get("url")] += 1; uas[r.get("useragent")] += 1; meth[r.get("method")] += 1
        if r.get("data"): bodies[str(r.get("data"))] += 1
        lines.append("%s WEB    %s %s | %s" % (t, r.get("method"), cut(r.get("url"), 60), cut(r.get("useragent"), 40)))
        rows.append([t, "web", r.get("method"), r.get("url"), r.get("useragent"), r.get("data")])
    for p, r in records(a.cowrie):
        if r.get("src_ip") != ip: continue
        t = clk.cowrie(r.get("timestamp")); pr = proto(r); days[t[:10]][pr] += 1; times.append(t); e = r.get("eventid", ""); ev[e] += 1
        detail = r.get("input") or (("%s/%s" % (r.get("username"), r.get("password"))) if "login" in e else r.get("version") or r.get("url") or "")
        lines.append("%s %-6s %s %s" % (t, pr.upper(), e.replace("cowrie.", ""), cut(detail, 80)))
        rows.append([t, pr, e, detail, r.get("session"), ""])
    fw, fwt = Counter(), []
    pat = re.compile(r'(?<![\d.])SRC=%s(?![\d.])' % re.escape(ip))
    for p in a.fw:
        try:
            with open(p, errors="replace") as fh:
                for line in fh:
                    if pat.search(line):
                        m = re.search(r'DPT=(\d+)', line); fw[m.group(1) if m else "?"] += 1
                        t = Clock.epoch(line.split(" ", 1)[0]); fwt.append(t)
        except OSError: pass
    times = sorted(x for x in times if x); fwt = sorted(x for x in fwt if x)
    s = ["IP %s: every record in the available logs (UTC)" % ip,
         "Web requests: %d   SSH events: %d   Telnet events: %d   Firewall lines: %d" % (
             sum(c["web"] for c in days.values()), sum(c["ssh"] for c in days.values()), sum(c["telnet"] for c in days.values()), sum(fw.values())),
         "First seen: %s   Last seen: %s   Active days: %d" % (times[0] if times else "-", times[-1] if times else "-", len(days))]
    if fwt: s.append("Firewall first: %s   last: %s" % (fwt[0], fwt[-1]))
    s += ["", "%-12s %6s %6s %7s" % ("DATE (UTC)", "WEB", "SSH", "TELNET")]
    s += ["%-12s %6d %6d %7d" % (d, days[d]["web"], days[d]["ssh"], days[d]["telnet"]) for d in sorted(days)]
    s += ["", "Methods: " + ", ".join("%s=%d" % kv for kv in meth.most_common()), "", "URLs:"] + ["  %5d  %s" % (n, cut(u, 100)) for u, n in urls.most_common(20)]
    s += ["", "User agents:"] + ["  %5d  %s" % (n, cut(u, 110)) for u, n in uas.most_common(10)]
    if ev: s += ["", "Cowrie event types:"] + ["  %5d  %s" % (n, e) for e, n in ev.most_common()]
    if fw: s += ["", "Firewall destination ports:"] + ["  %5d  %s" % (n, port) for port, n in fw.most_common(15)]
    b = ["Distinct request bodies from %s (%d), shown in full" % (ip, len(bodies))]
    for body, n in bodies.most_common(10): b += ["", "=== seen %d times ===" % n, body]
    rep.write("ip_%s_1_summary.txt" % tag, s); rep.write("ip_%s_2_timeline.txt" % tag, sorted(lines)); rep.write("ip_%s_3_bodies.txt" % tag, b)
    rep.csv("ip_%s_all.csv" % tag, ["time_utc", "log", "method_or_event", "url_or_detail", "useragent_or_session", "body"], rows)

def mode_r2s(a, clk, rep):
    days, ips, paths, first, last, uas, sample, rows = defaultdict(Counter), Counter(), Counter(), {}, {}, defaultdict(Counter), {}, []
    for p, r in records(a.web):
        if not R2S.search(str(r.get("data", ""))): continue
        ip, t = r.get("sip", "?"), clk.web(r.get("time"))
        days[t[:10]][ip] += 1; ips[ip] += 1; paths[r.get("url")] += 1; uas[ip][r.get("useragent")] += 1
        first[ip] = min(first.get(ip, t), t); last[ip] = max(last.get(ip, t), t); sample.setdefault(ip, r)
        rows.append([t, ip, r.get("method"), r.get("url"), r.get("useragent")])
    s = ["React2Shell (CVE-2025-55182) requests in the web honeypot logs (UTC)",
         "Total: %d requests from %d source IPs on %d days" % (sum(ips.values()), len(ips), len(days)), "",
         "%-12s %6s %5s  %s" % ("DATE (UTC)", "HITS", "IPS", "IPS SEEN")]
    s += ["%-12s %6d %5d  %s" % (d, sum(days[d].values()), len(days[d]), cut(" ".join(sorted(days[d])), 90)) for d in sorted(days)]
    s += ["", "Paths targeted:"] + ["  %5d  %s" % (n, cut(u, 100)) for u, n in paths.most_common(15)]
    i = ["%-16s %6s %5s  %-20s  %-20s  %s" % ("SOURCE IP", "HITS", "DAYS", "FIRST SEEN", "LAST SEEN", "TOP USER AGENT")]
    for ip, n in ips.most_common():
        i.append("%-16s %6d %5d  %-20s  %-20s  %s" % (ip, n, sum(1 for d in days if days[d][ip]), first[ip], last[ip], cut(uas[ip].most_common(1)[0][0], 45)))
    sm = ["One full sample request per source IP (first seen)"]
    for ip, _ in ips.most_common(10): sm += ["", "=== %s ===" % ip, json.dumps(sample[ip], indent=2)]
    rep.write("r2s_1_summary.txt", s); rep.write("r2s_2_ips.txt", i); rep.write("r2s_3_samples.txt", sm)
    rep.csv("r2s_all.csv", ["time_utc", "src_ip", "method", "url", "useragent"], rows)

def mode_top(n, a, clk, rep):
    web, ssh, tel, days, first, last = Counter(), Counter(), Counter(), defaultdict(set), {}, {}
    urls, uas, logins = defaultdict(Counter), defaultdict(Counter), defaultdict(Counter)
    def seen(ip, t):
        if not t: return
        days[ip].add(t[:10]); first[ip] = min(first.get(ip, t), t); last[ip] = max(last.get(ip, t), t)
    for p, r in records(a.web):
        ip = r.get("sip")
        if not ip: continue
        web[ip] += 1; seen(ip, clk.web(r.get("time"))); urls[ip][r.get("url")] += 1; uas[ip][r.get("useragent")] += 1
    for p, r in records(a.cowrie):
        ip, e = r.get("src_ip"), r.get("eventid", "")
        if not ip: continue
        if e == "cowrie.session.connect": (tel if proto(r) == "telnet" else ssh)[ip] += 1
        if e.startswith("cowrie.login."): logins[ip]["%s/%s" % (r.get("username"), r.get("password"))] += 1
        seen(ip, clk.cowrie(r.get("timestamp")))
    tot = Counter({ip: web[ip] + ssh[ip] + tel[ip] for ip in set(web) | set(ssh) | set(tel)})
    big = [(ip, c) for ip, c in tot.most_common() if c > n]
    s = ["Source IPs with more than %d hits (web requests + SSH and Telnet connections): %d" % (n, len(big)), "",
         "%-16s %6s %6s %6s %6s %5s  %-10s  %-10s  %s" % ("SOURCE IP", "TOTAL", "WEB", "SSH", "TELNET", "DAYS", "FIRST", "LAST", "TOP USER AGENT")]
    for ip, c in big:
        ua = uas[ip].most_common(1)[0][0] if uas[ip] else "-"
        s.append("%-16s %6d %6d %6d %6d %5d  %-10s  %-10s  %s" % (ip, c, web[ip], ssh[ip], tel[ip], len(days[ip]), first[ip][:10], last[ip][:10], cut(ua, 40)))
    d = []
    for ip, c in big:
        dl = sorted(days[ip]); d += ["", "=== %s  total %d  days %s ===" % (ip, c, ", ".join(dl[:12]) + (" ..." if len(dl) > 12 else ""))]
        d += ["  %5d  %s" % (k, cut(u, 100)) for u, k in urls[ip].most_common(8)]
        if logins[ip]: d += ["  Credentials: " + cut(", ".join("%s x%d" % kv for kv in logins[ip].most_common(8)), 120)]
    rep.write("top_1_list.txt", s); rep.write("top_2_details.txt", d)

def mode_cowrie(ip, a, clk, rep):
    tag = ip.replace(".", "_")
    ev, ok, bad, cmds, dls, vers, hassh, ports, dur = Counter(), Counter(), Counter(), Counter(), [], Counter(), Counter(), Counter(), []
    days = defaultdict(Counter); sess = defaultdict(lambda: {"cmds": [], "login": None, "start": None, "proto": None}); times = []
    for p, r in records(a.cowrie):
        if r.get("src_ip") != ip: continue
        e, t, s = r.get("eventid", ""), clk.cowrie(r.get("timestamp")), r.get("session")
        ev[e] += 1; times.append(t); d = t[:10]
        if e == "cowrie.session.connect":
            days[d]["connects"] += 1; ports["%s (%s)" % (r.get("dst_port"), proto(r))] += 1; sess[s]["start"] = t; sess[s]["proto"] = proto(r)
        elif e == "cowrie.login.success":
            c = "%s/%s" % (r.get("username"), r.get("password")); ok[c] += 1; days[d]["success"] += 1; sess[s]["login"] = c
        elif e == "cowrie.login.failed": bad["%s/%s" % (r.get("username"), r.get("password"))] += 1; days[d]["failed"] += 1
        elif e == "cowrie.command.input": cmds[r.get("input")] += 1; days[d]["commands"] += 1; sess[s]["cmds"].append(r.get("input"))
        elif e.startswith("cowrie.session.file_"): dls.append((t, e.replace("cowrie.session.", ""), r.get("url") or r.get("filename"), r.get("shasum")))
        elif e == "cowrie.client.version": vers[r.get("version")] += 1
        elif e == "cowrie.client.kex": hassh[r.get("hassh")] += 1
        elif e == "cowrie.session.closed":
            try: dur.append(float(r.get("duration", 0)))
            except (TypeError, ValueError): pass
    times = sorted(t for t in times if t)
    s1 = ["Cowrie SSH/Telnet deep dive for %s (UTC)" % ip,
          "First: %s   Last: %s" % (times[0] if times else "-", times[-1] if times else "-"),
          "Connections: %d  Failed logins: %d  Logins granted: %d  Commands: %d  File events: %d" % (ev["cowrie.session.connect"], sum(bad.values()), sum(ok.values()), sum(cmds.values()), len(dls)),
          "Session length: avg %.1fs, max %.1fs" % ((sum(dur) / len(dur)) if dur else 0, max(dur) if dur else 0),
          "Ports (protocol): " + ", ".join("%s=%d" % kv for kv in ports.most_common()),
          "Note: Cowrie may grant logins on purpose (see auth_class in cowrie.cfg), so a granted login is not proof the password works anywhere.", "",
          "%-12s %9s %8s %8s %9s" % ("DATE (UTC)", "CONNECTS", "FAILED", "GRANTED", "COMMANDS")]
    s1 += ["%-12s %9d %8d %8d %9d" % (d, c["connects"], c["failed"], c["success"], c["commands"]) for d, c in sorted(days.items())]
    s1 += ["", "SSH client versions (SSH only):"] + ["  %6d  %s" % (n, v) for v, n in vers.most_common(5)]
    s1 += ["", "HASSH fingerprints (SSH only):"] + ["  %6d  %s" % (n, h) for h, n in hassh.most_common(5)]
    s2 = ["Credentials used by %s" % ip, "", "GRANTED (user/password):"] + ["  %6d  %s" % (n, c) for c, n in ok.most_common(15)]
    s2 += ["", "TOP FAILED (user/password):"] + ["  %6d  %s" % (n, c) for c, n in bad.most_common(15)]
    s3 = ["Commands typed after login by %s (%d distinct)" % (ip, len(cmds))] + ["  %6d  %s" % (n, cut(c, 140)) for c, n in cmds.most_common(40)]
    s3 += ["", "File downloads and uploads (%d):" % len(dls)] + ["  %s %s %s %s" % (t, k, cut(u, 60), h) for t, k, u, h in dls[:20]]
    ex = [k for k, v in sess.items() if v["cmds"]] or [k for k, v in sess.items() if v["login"]]
    s4 = ["Example sessions (%d had commands)" % len([k for k, v in sess.items() if v["cmds"]])]
    for k in ex[:3]:
        v = sess[k]; s4 += ["", "=== session %s  %s  start %s  login %s ===" % (k, v["proto"], v["start"], v["login"])] + ["  $ " + cut(c, 150) for c in v["cmds"][:25]]
    for name, lines in (("1_summary", s1), ("2_creds", s2), ("3_commands", s3), ("4_sessions", s4)):
        rep.write("cowrie_%s_%s.txt" % (tag, name), lines)

def main(argv=None):
    ap = argparse.ArgumentParser(description="Hunt through DShield honeypot logs. All report times are UTC.")
    ap.add_argument("--logdir", help="folder holding webhoneypot*.json, cowrie.json*, and dshield.log* (for example a backup)")
    ap.add_argument("--out", default="~/hunt_reports", help="report folder (default ~/hunt_reports)")
    ap.add_argument("--tz", default="America/New_York", help="time zone of web honeypot timestamps (default America/New_York)")
    sub = ap.add_subparsers(dest="mode", required=True)
    sub.add_parser("ip").add_argument("address")
    sub.add_parser("r2s")
    sub.add_parser("top").add_argument("n", nargs="?", type=int, default=150)
    sub.add_parser("cowrie").add_argument("address")
    a = ap.parse_args(argv)
    a.web = find(a.logdir, ["webhoneypot*.json"]); a.cowrie = find(a.logdir, ["cowrie.json*"]); a.fw = find(a.logdir, ["dshield.log*"])
    if not (a.web or a.cowrie or a.fw):
        sys.exit("No logs found. Check --logdir, or run with sudo if the sensor's log folders need it.")
    src = "%d web files, %d Cowrie files, %d firewall files%s" % (len(a.web), len(a.cowrie), len(a.fw), (" from " + a.logdir) if a.logdir else "")
    clk, rep = Clock(a.tz), Reports(a.out, src)
    if a.mode == "ip": mode_ip(a.address, a, clk, rep)
    elif a.mode == "r2s": mode_r2s(a, clk, rep)
    elif a.mode == "top": mode_top(a.n, a, clk, rep)
    elif a.mode == "cowrie": mode_cowrie(a.address, a, clk, rep)
    rep.done()

if __name__ == "__main__":
    main()
