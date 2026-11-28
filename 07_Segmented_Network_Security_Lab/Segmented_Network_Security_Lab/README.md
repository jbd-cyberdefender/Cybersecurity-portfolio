# Segmented Network Security Lab

A home-lab SOC build: a segmented network behind an OPNsense firewall, Suricata watching the traffic, Kali attacking it, and Microsoft Sentinel collecting the evidence. Built solo in VMware Workstation as an interview-ready portfolio project.

**What's inside:** three isolated network zones, custom firewall rules between them, five attacks launched and detected, three custom Suricata signatures, and every detection correlated in a real SIEM.

---

## Architecture

| Zone | Subnet | Purpose | VMs |
|---|---|---|---|
| LAN | `172.16.0.0/24` | Existing corporate network | Windows 11 (client), Windows Server 2025 (AD DC) |
| SERVERS | `10.10.20.0/24` | Exposed services | Ubuntu Server (`10.10.20.10`) — SSH, Apache, log forwarder |
| ATTACKER | `10.10.30.0/24` | Isolated attack box | Kali Linux (DHCP) |
| WAN | VMware NAT | Internet uplink | OPNsense only |

OPNsense (`172.16.0.254` on LAN) sits at the center and routes between all three zones. Four NICs, one per zone:

| Physical NIC | OPNsense Interface | IP |
|---|---|---|
| em0 | WAN | DHCP from VMware NAT |
| em1 | LAN | `172.16.0.254/24` |
| em2 | SERVERS | `10.10.20.1/24` |
| em3 | ATTACKER | `10.10.30.1/24` |

Suricata runs inline on OPNsense watching the SERVERS and ATTACKER interfaces. Alerts ship out over syslog to Ubuntu Server, which forwards them on to Microsoft Sentinel via Azure Arc.

![Final interface layout confirmed on the OPNsense console](screenshots/phase7-opnsense-final-topology-confirmed.png)
*All four interfaces live: LAN, SERVERS, and ATTACKER on their own subnets, WAN pulling an address from VMware's NAT.*

---

## Phase 1 — Building the firewall and the segments

OPNsense got four virtual NICs, one per zone, and each VM's network adapter was pointed at the matching VMware LAN Segment. The existing LAN (Windows 11 + the AD domain controller) stayed exactly as it was — only its gateway changed, from the DC to OPNsense — so the domain never had to be rebuilt around the lab.

Interface assignment ran into the first real snag: the console offered `vtnet0`-style names, but this hardware profile uses Intel's older `em` driver, so the real device names were `em0`–`em3`. Once that was sorted, LAN, SERVERS, and ATTACKER all came up with static addresses, and DHCP was enabled only on the ATTACKER segment (SERVERS stays static and predictable, since firewall rules and Suricata's HOME_NET both depend on it).

![OPNsense console showing all four interfaces assigned and addressed](screenshots/phase1-opnsense-console-interfaces-assigned.png)

![Ubuntu Server confirmed on its static SERVERS address](screenshots/phase1-ubuntu-server-static-ip-confirmed.png)

![Kali confirmed on a DHCP-leased ATTACKER address](screenshots/phase1-kali-dhcp-ip-confirmed.png)

---

## Phase 2 — NAT and firewall rules between zones

Default-deny, then explicit allows — the same model a real segmented network uses. The working policy:

- **LAN → SERVERS:** SSH (22) and HTTP (80) only
- **LAN → internet:** open (DNS, HTTP/S for updates)
- **SERVERS → LAN:** blocked and logged — a compromised server shouldn't be able to reach clients or the DC
- **ATTACKER → SERVERS:** SSH and HTTP only, modeling "exposed services"
- **ATTACKER → LAN:** a narrow, deliberate exception allowing DNS, Kerberos, LDAP, SMB, and RPC to the domain controller — just enough surface to run an AD enumeration attack against it later. In a real network this would never be allowed; here it's there on purpose so Phase 5 has something to attack.
- **ATTACKER → internet:** blocked, so nothing in the attack box can phone home

Each rule lives on the interface the traffic *enters on*, not the one it's headed toward — a detail that took some debugging to get straight, especially for outbound ICMP (ping kept getting caught by the default-deny block even when HTTP/HTTPS worked fine, which turned out to be correct behavior, not a bug).

![Firewall rule allowing the attacker zone into the exposed web/SSH service](screenshots/phase2-firewall-rule-attacker-to-servers-http.png)

![Full rule set on the SERVERS interface](screenshots/phase2-firewall-rules-servers-tab.png)

![Full rule set on the ATTACKER interface](screenshots/phase2-firewall-rules-attacker-tab.png)

---

## Phase 3 — Suricata

Suricata runs in IDS mode (alert-only, no blocking) across the SERVERS and ATTACKER interfaces, with HOME_NET covering all three internal subnets and promiscuous mode on — necessary in a virtualized setup for the sensor to see traffic that isn't addressed directly to it. The ET Open ruleset (scan, policy, dns, attack-response categories) is loaded and current.

![Suricata configuration: promiscuous mode, both monitored interfaces, and HOME_NET covering all three subnets](screenshots/phase3-suricata-settings-homenet-promisc.png)

### The eve.json bug

Suricata was running, capturing packets, and loading rules correctly, but the local alert log (`eve.json`) stayed at 0 bytes no matter what crossed the wire, a confirmed, independently-reported bug in this exact OPNsense 26.7 / Suricata 8.0.6 combination, not a configuration mistake. The fix was switching `eve-log` output from local file (`type: regular`) to `type: syslog`, which routes alert data straight to Ubuntu Server over the network instead of writing it to a file that silently never gets touched. That also turned out to line up perfectly with Phase 4's SIEM-forwarding requirement anyway. Alerts were finally flowing to my alerts tab. These alerts were generated after running the attacks in Phase 5.

![Suricata Alerts confirmed firing against the port scan](screenshots/phase3-suricata-alerts-portscan-confirmed.png)


---

## Phase 4 — Shipping logs to Microsoft Sentinel

OPNsense is FreeBSD, so it can't run the Azure Monitor Agent directly. Ubuntu Server is the forwarder: OPNsense sends Suricata and firewall logs to it over syslog (UDP 514), Ubuntu's `rsyslog` receives them, and the Azure Arc agent on Ubuntu ships them into the same Log Analytics workspace (`soc-lab`) that Sentinel watches.

Azure Arc onboarding had its own snag, the generated PowerShell script failed on a missing executable path and a malformed `--resource-group` argument on the first attempt. Re-running the install with the corrected path and quoting resolved it.

![Azure Arc onboarding error hit and resolved during setup](screenshots/troubleshooting-azure-arc-onboarding-error.png)

Once Ubuntu was Arc-connected and the Syslog solution + Data Collection Rule were in place, Suricata's alerts started landing in Sentinel as queryable log rows.

![First confirmed query finding Suricata events in Sentinel's Syslog table](screenshots/phase4-sentinel-syslog-query-suricata.png)

---

## Phase 5 — Attacks from Kali

Five attacks, each crossing a zone boundary so the firewall rules and Suricata both had something to see:

| # | Attack | Command | Target |
|---|---|---|---|
| 1 | Port scan | `nmap -sS -Pn 10.10.20.10` | Ubuntu Server |
| 2 | SSH brute force | `hydra -l jbbpm -P rockyou.txt ssh://10.10.20.10` | Ubuntu Server |
| 3 | HTTP/service recon | `nmap -sV --script http-title,http-headers 10.10.20.10` | Ubuntu Server |
| 4 | DNS tunneling (simulated) | `dig <random-subdomain>.exfil.lab @172.16.0.1` in a loop | Domain controller DNS |
| 5 | AD enumeration | `enum4linux -a 172.16.0.1` | Domain controller |

![Port scan against Ubuntu Server showing SSH and HTTP open, followed by the Hydra SSH brute-force attempt starting](screenshots/phase5-attack1-nmap-portscan-and-attack2-hydra-start.png)

![Service/version recon confirming OpenSSH 10.2p1 and Apache 2.4.66](screenshots/phase5-attack3-nmap-nse-http-recon.png)

![DNS tunneling simulation: random subdomains queried against the DC in a loop](screenshots/phase5-attack4-dns-tunnel-dig-command.png)

![DNS tunneling query response and timing detail](screenshots/phase5-attack4-dns-tunnel-dig-output.png)

![enum4linux enumerating the domain controller over SMB — usernames, RID range, and domain info pulled with no credentials](screenshots/phase5-attack5-enum4linux-ad-enumeration.png)

---

## Phase 6 — Custom Suricata rules and detection evidence

Beyond the stock ET Open rules, a few custom signatures were written for this environment specifically,including a pipeline-test ICMP rule to confirm the whole alert-to-Sentinel chain was working end-to-end before trusting more complex rules. Every attack in Phase 5 was confirmed detected by querying Sentinel directly against the Syslog table, correlating source IP, destination, and timestamp:

![SSH brute-force detected: 18 failed auth attempts from one source inside a 5-minute window](screenshots/phase6-sentinel-detection-ssh-bruteforce.png)

![Port scan detected via the ET SCAN Nmap User-Agent signature](screenshots/phase6-sentinel-detection-portscan-local.png)

![Same port-scan detection, confirmed in the full Sentinel workspace](screenshots/phase6-sentinel-detection-portscan-full.png)

![HTTP/NSE service-recon traffic detected and distinguished from the plain port scan](screenshots/phase6-sentinel-detection-http-nmap-nse.png)

![DNS tunneling simulation detected: 30 DNS connections to the DC inside one 5-minute bin — a clear volumetric anomaly](screenshots/phase6-sentinel-detection-dns-tunneling.png)

The custom ICMP pipeline-test rule, confirmed firing from the attacker zone, proof the whole detection chain (Suricata → syslog → Ubuntu → Sentinel) works before trusting any of the more complex rules built on top of it:

![Custom LAB ICMP rule firing, confirmed in the Suricata Alerts view](screenshots/phase6-suricata-alerts-custom-icmp-rule.png)

---

## Phase 7 — Packet capture and traffic analysis

Wireshark captured the raw traffic on Kali during the attacks, filtered down to isolate each attack's signature at the packet level:

![SYN-only packets from the port scan, isolated with tcp.flags.syn==1 && tcp.flags.ack==0](screenshots/phase7-wireshark-syn-scan-filtered.png)
*A fast burst of SYNs with no completed handshake — the fingerprint of a SYN scan.*

![I/O graph showing the SSH brute-force attempt as a sharp traffic spike on port 22](screenshots/phase7-wireshark-io-graph-ssh-bruteforce.png)
*Hydra's rapid-fire connection attempts show up as a single sharp spike against an otherwise flat baseline — a pattern that's obvious at a glance and easy to alert on.*

---

## Lessons learned / interview talking points

A few things from this build are worth bringing up directly in an interview, because they show real troubleshooting rather than a scripted walkthrough:

- **Diagnosed a platform-level logging bug** (Suricata 8.0.6 on OPNsense 26.7 never writes to `eve.json` locally, despite the engine correctly capturing and processing traffic) by checking process state, packet counters, file permissions, and the raw config, then found independent confirmation of the same bug reported by another user online, and routed around it with syslog forwarding instead of waiting for a fix.
- **Firewall direction rules aren't symmetric** — a rule's tab decides which interface the traffic is entering on, not which way it's "really" going, and getting that backwards (as happened briefly on one rule) silently breaks the policy instead of erroring out.
- **ICMP being blocked isn't necessarily a bug.** Ping failing between zones while HTTP/HTTPS worked fine was initially mistaken for broken connectivity; it was actually the firewall policy working exactly as designed, since ICMP was never in the allow list.
- **A segmented network only secures what's *between* segments.** Traffic between the Windows 11 client and the domain controller — both on the same LAN segment — never crosses OPNsense, so Suricata has zero visibility into it. That's a known, explainable limitation of a perimeter-only architecture, and the fix (Sysmon, a SPAN port, or host-based EDR) is a natural "what I'd improve" answer.
- **Allowing ATTACKER → DC on specific AD ports was a deliberate, narrow lab exception** to make Phase 5's AD-enumeration attack possible — never something to defend as a real-world pattern, but a good demonstration of understanding *why* it would be wrong outside a lab.

---

## Repo structure

```
Segmented_Network_Security_Lab/
├── README.md              ← this file
└── screenshots/           ← all evidence, named by phase
```

> **Before pushing this repo anywhere public:** a couple of the Sentinel screenshots show a real tenant name and an `@umsystem.edu` email address in the top-right corner of the Azure portal chrome. Worth cropping or blurring those corners out if this goes up on GitHub or gets shared outside an interview setting.
