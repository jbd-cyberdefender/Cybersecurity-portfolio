# Incident Report — Automated Response to Credential-Access Attack

**Framework:** NIST SP 800-61 Rev. 2 (Computer Security Incident Handling Guide)
**Environment:** Isolated home SOC lab (`joshdomain.com`)
**Author:** Joshua Bassey-Duke
**Report date:** 2026-12-24
**Classification:** Lab exercise — simulated attack against author-owned infrastructure

---

## 1. Executive summary

On the dates below, a simulated adversary operating from an isolated attacker subnet (`10.10.30.194`) launched a sequence of credential-access attacks — SMB and RDP brute force, password spraying, and SMB share enumeration — against a domain-joined Windows 11 workstation (`CLIENT1`, `172.16.0.100`). A persistence scenario (backdoor local administrator) was also modeled.

Microsoft Sentinel detected the activity through four hand-authored KQL analytics rules. A Logic App SOAR playbook (`PB-SOAR-AutoResponse`) responded automatically: it **enriched the incident** with logon telemetry, **blocked the attacker IP** on the victim host's firewall, and **requested analyst approval** before disabling the compromised account. The compromised account was disabled on approval.

**Outcome:** the attack was contained. Automated containment (incident → IP blocked) completed in **~3.5 minutes with no analyst involvement**, versus a measured **7.5-minute** manual baseline. No protected accounts or infrastructure IPs were affected, confirming the guardrails worked as designed.

| Field | Value |
|---|---|
| Incident type | Credential access / brute force / password spray (+ modeled persistence) |
| Severity | High (successful spray resulted in account compromise) |
| Source IP | `10.10.30.194` (attacker VLAN) |
| Target | `CLIENT1` (`172.16.0.100`), domain `joshdomain.com` |
| Detection source | Microsoft Sentinel analytics rules (D1–D4) |
| Containment | Host-firewall IP block (auto) + account disable (approval-gated) |
| Status | Resolved / closed |

---

## 2. Preparation

Controls and telemetry in place **before** the incident:

- **Network segmentation.** OPNsense firewall separates the attacker VLAN from the victim network (`172.16.0.0/24`). Only temporary, explicit allow rules (TCP 3389, 445, 88) were opened for the exercise.
- **Centralized logging.** Azure Monitor Agent on `CLIENT1` and `DC01` ships Windows security events to the `SOC-Lab` Log Analytics workspace via a Data Collection Rule, landing in the `SecurityEvent` table.
- **Audit policy.** Advanced audit policies (Logon/Logoff, Account Management, Process Creation) pushed from `DC01` via GPO, ensuring event IDs 4624/4625/4720/4732/4740/4769/4776 are generated.
- **Detection content.** Four analytics rules (D1–D4) deployed with entity mapping (IP, Account, Host) and `LAB -` title prefixes.
- **Response automation.** Logic App playbook, Automation Account with two PowerShell 5.1 runbooks, and a Hybrid Runbook Worker (`lab-workers`) on `CLIENT1`.
- **Least privilege.** Dedicated `soar-svc` service account with a single delegated AD permission (write `userAccountControl` on `OU=_USERS`); no Domain Admin rights.
- **Guardrails.** Protected-IP list (`172.16.0.254`, `172.16.0.100`) and protected-account list (`Administrator`, `soar-svc`, `josh`, `joshb`) hard-coded into the runbooks.

---

## 3. Detection & analysis

### 3.1 Detection

| Detection | Logic | Fires on |
|---|---|---|
| **D1 — Brute force** | ≥10 failed logons (4625) from one external IP | SMB/RDP password guessing |
| **D2 — Password spray** | ≥5 distinct accounts failed (4625) from one external IP | Spray across many accounts |
| **D3 — Successful spray** | D2 pattern + a successful logon (4624) from same IP | **Account compromise** |
| **D4 — Backdoor admin** | Account created (4720) + added to group (4732) on same SID | Persistence via new admin |

All IP-based detections exclude the trusted internal subnet (`172.16.0.0/24`) and noise sources (`-`, `127.0.0.1`, `::1`) **before** aggregation, so only the external attacker surfaces.

### 3.2 Analysis (automated enrichment)

When an incident was raised, the playbook ran a follow-up query and posted the evidence to the incident as a comment:

- Failed vs successful logon counts from the source IP
- Count and set of distinct accounts targeted
- First-seen / last-seen timestamps

**Example enrichment findings (representative run):**

| Field | Value |
|---|---|
| Source IP | `10.10.30.194` |
| Failed logons (4625) | (from telemetry) |
| Successful logons (4624) | ≥1 → **compromise confirmed** |
| Distinct accounts targeted | ≥5 → spray pattern |
| Accounts targeted | `testuser1`, `labuser`, `svc-sql`, `administrator`, ... |

> The successful logon from an IP that had just failed against ≥5 distinct accounts confirmed this was a **successful password spray**, not benign failed sign-ins — escalating the incident to High and justifying account disable.

### 3.3 Indicators of compromise (IOCs)

| Type | Indicator |
|---|---|
| Source IP | `10.10.30.194` |
| Event signature | Burst of 4625 across multiple `TargetUserName` from one `IpAddress` |
| Event signature | 4624 (LogonType 3/10) from the same IP shortly after |
| Persistence signature | 4720 followed by 4732 on the same SID |
| Tooling artifacts | SMB sessions to `ADMIN$`, `C$`, `IPC$` |

---

## 4. Containment, eradication & recovery

### 4.1 Containment (automated, reversible)

The playbook invoked `Block-AttackerIP` on the Hybrid Worker, creating an inbound block rule on `CLIENT1`:

```
BLOCKED: 10.10.30.194 inbound on CLIENT1 (rule: SOAR-Block-10.10.30.194-<incident>)
```

![Block runbook output](screenshots/Runbook_blockAttackerIP-worked.png)
*Automated containment: attacker IP blocked on CLIENT1 with no analyst action.*

- **Fully automatic** — no analyst action, because a host-firewall rule is low-risk and trivially reversible.
- **Guardrail verified:** when the detection logic briefly surfaced an internal address, the runbook logged `SKIPPED: 172.16.0.100 is a protected/management IP` and created no rule — proving the protected-IP control works.

![Protected-IP guardrail firing](screenshots/blockip-runbook-skips-protectedIP.png)
*Protected-IP guardrail: the runbook refuses to block infrastructure/the host itself.*

### 4.2 Eradication (approval-gated, destructive)

For the compromised account, the playbook sent an **approval email**. On **Approve**, `Disable-LabUser` disabled the account:

```
DISABLED local account: testuser (incident: <incident>)
```

![Approval email](screenshots/Approval-request.png)
*Human-in-the-loop approval requested before any account is disabled.*

![Disable runbook output](screenshots/disable-user-works.png)
*On approval, the compromised account is disabled.*

![Protected-account guardrail firing](screenshots/diableuser-skips-protected-account.png)
*Protected-account guardrail: protected identities are skipped, not disabled.*

- **Human-in-the-loop** — account disable can lock out a legitimate user, so it requires explicit approval.
- On **Reject**, the playbook instead posts a comment recording the analyst's decision; no account is disabled.
- **Guardrail verified:** protected accounts are skipped (`SKIPPED: <name> is a protected account`).
- **Least privilege verified:** domain disables execute as `soar-svc`, which can modify only `userAccountControl` in `OU=_USERS`.

### 4.3 Recovery

- Re-enable test accounts disabled during the exercise.
- Remove `SOAR-Block-*` firewall rules from `CLIENT1`.
- Remove temporary OPNsense allow rules (3389, 445, 88).
- Confirm no residual backdoor accounts remain (review 4720/4732).
- Close test incidents in Sentinel.

---

## 5. Post-incident activity (lessons learned)

### 5.1 What worked

- End-to-end automation fired with **zero analyst clicks** from detection to containment.
- Guardrails (protected IPs/accounts) prevented collateral damage and were observed skipping protected targets.
- The automated/human split correctly matched action risk to approval requirement.
- Enrichment gave the analyst decision-ready evidence on the incident itself.

### 5.2 What to improve

| Gap | Improvement |
|---|---|
| Up-to-5-min detection latency (scheduled rules) | Convert D3/D4 to **near-real-time** rules |
| ~3.5-min containment (Hybrid Worker queue latency) | Move block action to **cloud-hosted runbook / Azure Function** → seconds |
| Account branch iterates all account entities | Source only the **compromised** account via KQL (4624 from attacker IP) |
| Repeat attacks merge into open incident | Tune alert grouping / re-trigger logic |
| Email-only approval | Add Teams/Slack notification alongside approval |

### 5.3 Response-time metrics

| Phase | Manual | Automated |
|---|---|---|
| Detection latency | — | up to 5 min (scheduled cadence) |
| Containment (incident → IP blocked) | 7 min 30 sec | ~3 min 29 sec (runbook logic <1 s; remainder is worker queue latency) |
| Analyst effort | 7.5 min hands-on | 0 min |

---

## 6. Timeline (representative)

| Time | Event |
|---|---|
| T+0 | Attacker (`10.10.30.194`) begins SMB/RDP brute force and spray against `CLIENT1` |
| T+0 | `CLIENT1` emits 4625/4624 events; AMA ships to `SOC-Lab` |
| ≤ T+5 min | Analytics rule (D1/D2/D3) matches; Sentinel raises `LAB -` incident |
| T+5 min | Automation rule fires `PB-SOAR-AutoResponse` |
| +seconds | Enrichment query runs; evidence comment posted to incident |
| 03:25:23 | `Block-AttackerIP` job created on Hybrid Worker |
| 03:28:52 | Job completes — attacker IP blocked on `CLIENT1` |
| +approval | Analyst approves; `Disable-LabUser` disables compromised account |
| Later | Recovery: rules removed, accounts re-enabled, incident closed |

---

## 7. MITRE ATT&CK mapping

| Tactic | Technique | ID | In this incident |
|---|---|---|---|
| Credential Access | Brute Force: Password Guessing | T1110.001 | SMB/RDP brute force |
| Credential Access | Brute Force: Password Spraying | T1110.003 | Spray across ≥5 accounts |
| Credential Access | Steal/Forge Kerberos: Kerberoasting | T1558.003 | Attempted (SPN target disabled) |
| Lateral Movement | Remote Services: SMB/Admin Shares | T1021.002 | Share enumeration (`ADMIN$`,`C$`,`IPC$`) |
| Persistence | Create Account: Local Account | T1136.001 | Modeled in D4 |
| Persistence / Priv-Esc | Account Manipulation | T1098 | Backdoor added to Administrators (D4) |

---

## Appendix A — Evidence (screenshots)

Detection & analysis:

![Password spray detected](screenshots/detected-password-spray.png)
*Spray detection (D2).*

![Successful spray detected](screenshots/success-spray-detected.png)
*Successful-spray / compromise detection (D3).*

![Enrichment comment](screenshots/comment-from-playbook.png)
*Auto-posted evidence comment on the incident.*

Response & guardrails (shown inline in Sections 4.1–4.2): `Runbook_blockAttackerIP-worked.png`, `blockip-runbook-skips-protectedIP.png`, `Approval-request.png`, `disable-user-works.png`, `diableuser-skips-protected-account.png`.

Manual baseline (for the metrics in Section 5.3): `manual-incident-detection.png`, `manual-query-to-investigate-and-get-context.png`, `manual-block-ip.png`.

---

*Prepared following NIST SP 800-61 Rev. 2. All activity was simulated against author-owned lab infrastructure.*
