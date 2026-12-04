# hunt.py: a log hunter for DShield honeypots

hunt.py searches every log a DShield honeypot sensor keeps (the web honeypot, Cowrie SSH and Telnet, and the DShield firewall log) in one pass, and it writes short report files you can read one screen at a time. I built it during my SANS.edu Internet Storm Center internship, when finding interesting activity by hand was taking too long.

The script was written with help from an AI assistant (Claude), and I tested and used it on my own DShield sensor.

## What it needs

- A DShield honeypot sensor, such as one running on a Raspberry Pi
- Python 3.9 or newer, using only the standard library
- `sudo`, if your user can't read the sensor's log folders

## Quick start

Back up your logs first, because the sensor deletes old files. On my sensor, the web logs kept about 33 days and Cowrie kept about 10.

```bash
mkdir -p ~/hunt_backup
sudo cp -p /srv/log/webhoneypot_*.json /srv/cowrie/var/log/cowrie/cowrie.json* /var/log/dshield.log* ~/hunt_backup/
sudo chown -R $USER ~/hunt_backup
```

Then run any mode against the backup:

```bash
python3 hunt.py --logdir ~/hunt_backup top 150          # who hit the sensor the most
python3 hunt.py --logdir ~/hunt_backup ip 203.0.113.5     # everything one IP did
python3 hunt.py --logdir ~/hunt_backup r2s                # every React2Shell exploit attempt
python3 hunt.py --logdir ~/hunt_backup cowrie 203.0.113.5 # one IP's SSH and Telnet sessions
```

Without `--logdir`, the script reads the live sensor paths: `/srv/log`, `/srv/db`, `/srv/cowrie/var/log/cowrie`, and `/var/log`.

Reports go to `~/hunt_reports`. Change that with `--out`. Read them one at a time with `cat`, or scroll through them with `less -S`, so nothing scrolls off the screen.

## The four modes

| Mode | What it answers | Reports it writes |
|---|---|---|
| `top [N]` | Which IPs hit the sensor more than N times, split into web, SSH, and Telnet, with the days each was active? | `top_1_list.txt`, `top_2_details.txt` |
| `ip <address>` | What did one IP do across every log, day by day? | a summary, a full timeline, every request body in full, and a CSV |
| `r2s` | Who sent React2Shell (CVE-2025-55182) payloads, how often, and what each one sent? | a per-day summary, a per-IP table, one full sample per IP, and a CSV |
| `cowrie <address>` | What did one IP do over SSH and Telnet: credentials, commands, and downloads? | a summary, credentials, commands, and example sessions |

## Things that caught me out, which the script now handles

- **Time zones.** The web honeypot logs the sensor's local time, while Cowrie and the firewall log UTC. The script converts everything to UTC, including the daylight saving change. Set `--tz` if your sensor isn't on US Eastern time.
- **Truncated payloads.** My first triage script cut long request bodies short, and that hid a full reverse-shell payload behind what looked like a short probe. The `ip` mode now writes every body in full.
- **Honeypot "successful" logins.** Cowrie can grant logins on purpose. Check `auth_class` in `cowrie.cfg`; mine was `AuthRandom`. A granted login doesn't prove a password works anywhere.
- **SSH versus Telnet.** Cowrie logs both protocols. DShield forwards port 22 to 2222 (SSH) and port 23 to 2223 (Telnet), and the script labels each one.
- **Log rotation.** Old files disappear, so back them up before you start an investigation, and point `--logdir` at the backup so your numbers don't change.
- **File ownership.** If you ever run the script with `sudo`, root will own the report folder. Run `sudo chown -R $USER ~/hunt_reports` to take it back.

## Limits

- The `r2s` mode looks only for the React2Shell signature. Other exploits need their own patterns.
- Hit counts depend on which logs your sensor still has.
- Reputation data, such as ISC, AbuseIPDB, and VirusTotal, isn't included. Look up the IPs the reports surface by hand.

## License

MIT. See LICENSE.
