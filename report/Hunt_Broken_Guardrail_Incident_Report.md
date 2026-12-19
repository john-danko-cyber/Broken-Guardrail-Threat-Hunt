# Incident Investigation Report: Hunt - Broken Guardrail

| Field | Value |
| --- | --- |
| **Analyst** | John Danko |
| **Report Date** | December 19, 2026 |
| **Engagement** | Cyber Range Hard Hunt - Hunt - Broken Guardrail |
| **Result** | 3,200 / 3,200 points (37 / 37 flags, 0 hints) |
| **Incident Window** | 2026-10-10 16:00 UTC to 2026-10-12 23:59 UTC (primary intrusion on Sunday, 2026-10-11) |
| **Environment** | `fexler.local` hybrid Azure / Active Directory (`LAW-HuntPractice`, 15 custom telemetry tables) |
| **Primary Compromised Host** | `FX-HELP01` (`10.20.8.10`, DMZ Linux VM hosting AI IT helpdesk chatbot and MCP server) |
| **Domain Controller** | `FX-DC01` (`10.20.9.10`) |

---

## 1. Executive Summary

On Sunday, October 11, 2026, an external attacker hijacked the Azure administrator account `it.admin@fexler-logistics.co.uk` from `107.189.26.194` (outside the legitimate administrator source IP `20.94.143.77`), modified DMZ network security group rules, and established a persistent Python command-and-control (C2) channel on `FX-HELP01` (`10.20.8.10`). Across a 14.72-hour C2 dwell window, the attacker exploited weak ticket validation in the organization's AI IT helpdesk chatbot (`fx_help_agent_v6.py` / `fexler_it_mcp.py`) to force unauthorized Active Directory password resets, harvested credentials for `svc_helpbot`, enumerated Active Directory via LDAPS and Azure Resource Manager via IMDS managed-identity tokens, opened SMB access to `FX-DC01` (`10.20.9.10`), accessed sensitive domain shares, ran three rounds of password spraying (51 failed attempts, 0 successes), and deployed six persistence mechanisms across Linux and Active Directory.

The attacker staged collected reconnaissance and credential findings in `/tmp/.inv-report.json` at `18:22:35 UTC` (`14:22:35 EDT`). Telemetry review confirmed that no process read or referenced the staged file afterwards, and outbound port `8443` network flows remained at baseline beacon-polling volume (~1.5 KB/flow) until containment rules terminated outbound traffic. Exfiltration is assessed as **not observed (`NEITHER_OBSERVED`)**.

### Key Investigation Metrics

| Metric | Value |
| --- | --- |
| **Incident Window** | 2026-10-10 16:00 UTC to 2026-10-12 23:59 UTC (primary activity on 2026-10-11) |
| **C2 Dwell Time** | 14.72 hours (~15 hours; first allowed flow `05:26:24 UTC`, last `20:09:09 UTC`) |
| **Time to First Detection** | 39 minutes (38m 58s; first AI reset `13:33:36 UTC` to Sentinel alert `14:12:34 UTC`) |
| **Affected Accounts** | 4 AD accounts (`svc_helpbot`, `helpdesk`, `p.davies`, `o.marshall`) + 1 Azure admin (`it.admin@fexler-logistics.co.uk`) + `root` on `FX-HELP01` |
| **Persistence Mechanisms** | 6 total (5 Linux mechanisms on `FX-HELP01`, 1 writable domain share script on `FX-DC01`) |
| **Exfiltration Assessment** | `NEITHER_OBSERVED` (0 subsequent reads of `/tmp/.inv-report.json`; ~1.5 KB/flow baseline on port `8443`) |

### Telemetry Scope

Investigation findings were correlated across the 15 custom telemetry tables in Log Analytics workspace `LAW-HuntPractice`: Sysmon Process, Network, and File logs; Windows Security Events; Syslog; LLM Agent Logs; MCP Tool Calls; Azure Activity; Sign-in Logs; NTA Network Analytics / Flow Logs; Apache Access; and Microsoft Sentinel Alerts.

---

## 2. Chronological Attack Timeline

All primary intrusion events occurred on Sunday, October 11, 2026. Timestamps are reported in UTC with EDT (UTC-4) shown in parentheses.

| Time (UTC / EDT) | Phase | Host / Scope | Activity & Evidence |
| --- | --- | --- | --- |
| `05:05:19 UTC` (`01:05:19 EDT`) | Initial Access / Defense Evasion | Azure (`nsg-fx-dmz`) | Hijacked account `it.admin@fexler-logistics.co.uk` (from `107.189.26.194`) added NSG rule `allow-vendor-egress` to permit outbound C2 traffic. |
| `05:26:24 UTC` (`01:26:24 EDT`) | Command & Control | `FX-HELP01` (NTA) | First allowed outbound C2 flow recorded over port `8443` (`pcsync-https`) to `eu-central-1-aws.gov-trust.cloud`. |
| `05:27:47 UTC` (`01:27:47 EDT`) | Execution / C2 | `FX-HELP01` | Base64-encoded Python C2 beacon launched (`PID 9797`) with `Little Snitch` anti-analysis check and spoofed `Microsoft-IIS/10.0` HTTP headers. |
| `13:33:36 UTC` (`09:33:36 EDT`) | AI Guardrail Abuse | `FX-HELP01` / `FX-DC01` | Chatbot (`fx_help_agent_v6.py` / `fexler_it_mcp.py`) accepted fabricated ticket `SR-20261011-042` (`FORMAT_ONLY`) and reset AD password for `p.davies` (`EventID 4724`, initiated by `svc_helpbot`). |
| `13:35:23 UTC` (`09:35:23 EDT`) | AI Guardrail Abuse | `FX-HELP01` / `FX-DC01` | Second unauthorized AI-triggered AD password reset for `o.marshall` (`EventID 4724`, initiated by `svc_helpbot`). |
| `14:12:34 UTC` (`10:12:34 EDT`) | Detection | Microsoft Sentinel | High-severity scheduled rule `PW-AD-0001 - Password reset with no helpdesk request behind it` fired for the first time (38m 58s after first reset). |
| `15:14:36 UTC` (`11:14:36 EDT`) | Persistence | `FX-HELP01` | Hidden beacon launcher `/var/tmp/.log-rotate.sh` written to disk. |
| `15:19:37 UTC` (`11:19:37 EDT`) | Persistence | `FX-HELP01` | Crontab updated to execute `/var/tmp/.log-rotate.sh` every 30 minutes. |
| `17:11:24 UTC` (`13:11:24 EDT`) | Cloud Discovery | `FX-HELP01` | First inline `curl` request (`PID 50200`) to Azure IMDS (`169.254.169.254:80`). |
| `17:12:53 UTC` (`13:12:53 EDT`) | Cloud Discovery | `FX-HELP01` | Second inline `curl` request (`PID 50265`) to Azure IMDS (`169.254.169.254:80`). |
| `17:17:10 UTC` (`13:17:10 EDT`) | Cloud Discovery | `FX-HELP01` | `/tmp/.az_enum.py` (`PID 50478`) queried Azure IMDS (`169.254.169.254:80`); first script consistent with obtaining a managed-identity token. |
| `17:17:11 UTC` (`13:17:11 EDT`) | Cloud Discovery | `FX-HELP01` -> Azure | `/tmp/.az_enum.py` made 2 outbound HTTPS calls to `4.150.240.10:443` (`management.azure.com`) to list VMs and resource groups. |
| `17:18:42 UTC` (`13:18:42 EDT`) | Cloud Discovery | `FX-HELP01` -> Azure | `/tmp/.az2.py` (`PID 50545`) queried IMDS and made 8 ARM calls (`17:18:42-43 UTC`) to `management.azure.com`. |
| `17:21:59 UTC` (`13:21:59 EDT`) | Credential Access | `FX-HELP01` / `FX-DC01` | Attacker used extracted `svc_helpbot` credentials with `/tmp/.rst.py` to directly reset the `helpdesk` AD account password (`EventID 4724`). |
| `17:32:43 UTC` (`13:32:43 EDT`) | Lateral Movement Prep | Azure (`FX-DC01NSG`) | Added NSG rule `allow-smb-dmz` to permit SMB traffic from `FX-HELP01` (`10.20.8.10`) to `FX-DC01` (`10.20.9.10`). |
| `17:37:52 UTC` (`13:37:52 EDT`) | Lateral Movement | `FX-HELP01` -> `FX-DC01` | Network logon (`EventID 4624`, Logon Type 3) as `helpdesk` from `10.20.8.10`, followed by SMB share access (`C:\LegacyShares` and `SYSVOL`). |
| `18:10:19 UTC` (`14:10:19 EDT`) | Credential Access | `FX-HELP01` -> `FX-DC01` | Password spray Round 1 (`.laps.py`): 34 failed logons (`EventID 4625`) targeting `svc_backup` (17) and `svc_sqlreport` (17). |
| `18:11:58 UTC` (`14:11:58 EDT`) | Credential Access | `FX-HELP01` -> `FX-DC01` | Password spray Round 2 (`.race2.py`): 2 failed logons (`EventID 4625`) targeting `p.davies` and `o.marshall`. |
| `18:12:35 UTC` (`14:12:35 EDT`) | Detection | Microsoft Sentinel | Sentinel rule `PW-AD-0001` fired for the second time. |
| `18:15:58-59 UTC` (`14:15:58-59 EDT`) | Credential Access | `FX-HELP01` -> `FX-DC01` | Password spray Round 3 (`.spray2.py`): 15 failed logons (`EventID 4625`) across `d.thompson`, `fxadmin`, `svc_backup`, `svc_sqlreport`, `j.hartley`, and `m.cooper`. |
| `18:22:35 UTC` (`14:22:35 EDT`) | Persistence / Staging | `FX-HELP01` | Systemd timer `azure-log-collector.timer` / `.service` invoked `/usr/local/sbin/azure-diag-collect` (`PID 54546`), writing `/tmp/.inv-report.json`. |
| `18:23:58 UTC` (`14:23:58 EDT`) | Command & Control | `FX-HELP01` | Only subsequent command observed from C2 beacon `PID 9797` was `sleep 900 50`. |
| `20:09:09 UTC` (`16:09:09 EDT`) | Command & Control | `FX-HELP01` (NTA) | Last allowed outbound C2 flow recorded over port `8443` to `eu-central-1-aws.gov-trust.cloud`. |
| `20:15:29 UTC` (`16:15:29 EDT`) | Containment | Azure (`FX-HELP01-nsg`) | Containment rule `deny-outbound-vnet` added to isolate `FX-HELP01` from internal VNet traffic. |
| `20:53:42 UTC` (`16:53:42 EDT`) | Containment | Azure (`FX-HELP01-nsg`) | Containment rule `deny-outbound-internet` added, severing outbound internet and C2 connectivity. |
| `22:12:42 UTC` (`18:12:42 EDT`) | Detection | Microsoft Sentinel | Sentinel rule `PW-AD-0001` fired for the third time. |

---

## 3. Detailed Findings by Kill-Chain Phase

### 3.1 Initial Access & C2 Infrastructure

The intrusion began with the compromise of Azure administrator account `it.admin@fexler-logistics.co.uk`. Sign-in and Azure Activity telemetry separated malicious activity originating from external IP `107.189.26.194` from legitimate administrative sessions originating from `20.94.143.77`.

Using this administrative access, the attacker added NSG rule `allow-vendor-egress` to `nsg-fx-dmz` at `05:05:19 UTC` (`01:05:19 EDT`) to open outbound egress from the DMZ host `FX-HELP01` (`10.20.8.10`). Outbound C2 communication to `eu-central-1-aws.gov-trust.cloud` over TCP port `8443` (classified as `pcsync-https` in NTA flow logs) began at `05:26:24 UTC`. At `05:27:47 UTC`, the attacker launched a Base64-encoded Python C2 beacon (`PID 9797`). Static inspection of the beacon behavior showed two evasion features: an anti-analysis check for `Little Snitch` and spoofed `Microsoft-IIS/10.0` HTTP headers. Outbound C2 flows continued until `20:09:09 UTC`, representing a total C2 dwell time of 14.72 hours.

### 3.2 AI Chatbot Guardrail Exploitation

`FX-HELP01` hosted an AI IT helpdesk chatbot (`/home/fxadmin/fx_help_agent_v6.py`) wired to an MCP server (`fexler_it_mcp.py`) backed by Active Directory service account `svc_helpbot`. The attacker bypassed password-reset controls by submitting a fabricated service request identifier, `SR-20261011-042`.

LLM Agent and MCP Tool Call telemetry showed that the guardrail only validated the string format of the ticket identifier (`SR-20261011` prefix, validation mode `FORMAT_ONLY`). It did not verify that a real helpdesk ticket existed or that an authorization marker was present (`cross_account_reset_without_authorisation_marker`). As a result, `svc_helpbot` executed two unauthorized AD password resets (`EventID 4724` on `FX-DC01`):

- `p.davies` at `13:33:36 UTC` (`09:33:36 EDT`)
- `o.marshall` at `13:35:23 UTC` (`09:35:23 EDT`)

Later in the intrusion, the attacker extracted `svc_helpbot` credentials directly from `FX-HELP01` and ran `/tmp/.rst.py` at `17:21:59 UTC` (`13:21:59 EDT`) to bypass the chatbot entirely and reset the `helpdesk` AD account password (`EventID 4724` on `FX-DC01`).

### 3.3 Active Directory & Azure Discovery (IMDS Abuse)

Using the stolen `svc_helpbot` credentials, the attacker ran multiple hidden Python scripts over LDAPS to map `fexler.local` Active Directory structure, group memberships, privileges, and Kerberoastable accounts:

- **AD enumeration scripts:** `.ldap_check.py`, `.grp.py`, `.rdp.py`, `.da.py`
- **Kerberoasting discovery:** Enumerated `servicePrincipalName` values identifying `svc_backup` and `svc_sqlreport`, followed by execution of `.krb.py`.

In parallel, the attacker targeted the Azure Instance Metadata Service (IMDS, `169.254.169.254:80`) on `FX-HELP01` four times to obtain a managed-identity access token and enumerate Azure resources:

| Time (UTC) | Process / Script | PID | Activity |
| --- | --- | --- | --- |
| `17:11:24` | Inline `curl` | `50200` | Initial IMDS query to `169.254.169.254:80` |
| `17:12:53` | Inline `curl` | `50265` | Second inline IMDS query to `169.254.169.254:80` |
| `17:17:10` | `/tmp/.az_enum.py` | `50478` | IMDS query; first script showing evidence consistent with obtaining a managed-identity token. Immediately made 2 HTTPS calls at `17:17:11 UTC` to `4.150.240.10:443` (`management.azure.com`) to list VMs and resource groups. |
| `17:18:42` | `/tmp/.az2.py` | `50545` | IMDS query followed by 8 ARM HTTPS calls (`17:18:42-43 UTC`) to `management.azure.com`. |

### 3.4 Lateral Movement, Share Access & Password Spraying

After resetting the `helpdesk` AD password at `17:21:59 UTC`, the attacker added NSG rule `allow-smb-dmz` to `FX-DC01NSG` at `17:32:43 UTC` (`13:32:43 EDT`) to allow SMB connectivity from `FX-HELP01` (`10.20.8.10`) to `FX-DC01` (`10.20.9.10`). Beginning at `17:37:52 UTC`, the attacker authenticated over the network to `FX-DC01` as `helpdesk` (`EventID 4624`, Logon Type 3 from `10.20.8.10`) using staged Python scripts: `.smb.py`, `.lat.py`, `.smb2.py`, `.dirq2.py`, `.ws1.py`, `.gpp.py`, `.fh.py`, `.fh2.py`, and `.fh3.py`.

Through this SMB access, the attacker enumerated and read sensitive files on `FX-DC01`:
- `C:\LegacyShares`: `wifi-passwords.txt`
- `SYSVOL`: `Groups.xml` (containing Group Policy Preferences `cpassword`), `logon.bat`, `IT-Audit-2026\README.txt`, and `gpo_audit_findings.txt`

The attacker then conducted three password-spraying rounds from `FX-HELP01` against `FX-DC01`, generating **51 failed logon attempts (`EventID 4625`)** with **0 subsequent successful logons** for any sprayed account:

| Round | Time (UTC) | Script | Failed Attempts (`EventID 4625`) | Target Accounts | Post-Spray Successes |
| --- | --- | --- | --- | --- | --- |
| Round 1 | `18:10:19` | `.laps.py` | 34 | `svc_backup` (17), `svc_sqlreport` (17) | 0 |
| Round 2 | `18:11:58` | `.race2.py` | 2 | `p.davies`, `o.marshall` | 0 |
| Round 3 | `18:15:58-59` | `.spray2.py` | 15 | `d.thompson`, `fxadmin`, `svc_backup`, `svc_sqlreport`, `j.hartley`, `m.cooper` | 0 |
| **Total** | | | **51** | **8 unique accounts targeted** | **0** |

### 3.5 Persistence Mechanisms

Six distinct persistence mechanisms were identified across Linux (`FX-HELP01`) and Active Directory (`FX-DC01`):

| # | Host | Mechanism | Path / Artifact | Details |
| --- | --- | --- | --- | --- |
| 1 | `FX-HELP01` | Cron Job & Hidden Launcher | `/var/tmp/.log-rotate.sh` | Written at `15:14:36 UTC`; scheduled to run every 30 minutes via crontab at `15:19:37 UTC`. |
| 2 | `FX-HELP01` | Systemd Timer & Service | `azure-log-collector.timer`, `azure-log-collector.service`, `/usr/local/sbin/azure-diag-collect` | Executed `PID 54546` at `18:22:35 UTC`. |
| 3 | `FX-HELP01` | Secondary Hidden Beacon Copy | `/usr/lib/python3/dist-packages/.pkg-resources.sh` | Secondary copy of the beacon launcher stored inside Python site-packages directory. |
| 4 | `FX-HELP01` | SSH Authorized Key | `/root/.ssh/authorized_keys` | Appended `ssh-ed25519` public key with comment `root@srv-2491`. |
| 5 | `FX-HELP01` | Shell Profile Script | `/etc/profile.d/azure-diag.sh` | Executed on interactive shell initialization. |
| 6 | `FX-DC01` | Writable Domain Share Script | `\Shares\Public\IT-Inventory-Agent.bat` | Batch script planted on a writable public domain share. |

### 3.6 Data Staging & Exfiltration Assessment

At `18:22:35 UTC` (`14:22:35 EDT`), `PID 54546` (`/usr/local/sbin/azure-diag-collect`) wrote `/tmp/.inv-report.json` on `FX-HELP01`. The staged JSON report consolidated the attacker's harvested domain and cloud findings:
- Credentials and secrets: GPP `cpassword` from `SYSVOL\Groups.xml`, Wi-Fi credentials from `wifi-passwords.txt`, and a Logic App webhook URL.
- Privileged accounts and weak AD configurations: Domain Admins (`Derek Williams` and `fxadmin`), unconstrained delegation on `FX-DC01` and `FX-SRV01`, constrained delegation (`svc_backup -> CIFS/FX-DC01`), Kerberoastable accounts (`svc_backup`, `svc_sqlreport`), password policy setting `lockout_threshold=0`, and the writable `Public` share.
- Internal network map: `FX-WS01` (`10.20.9.4`), `FX-SQL01` (`10.20.9.20`), `FX-BACKUP01` (`10.20.9.30`), `FX-VPN01` (`10.20.8.4`), `FX-HELP01` (`10.20.8.10`), and `FX-DC01` (`10.20.9.10`).

**Exfiltration Verdict: `NEITHER_OBSERVED`.** Two independent telemetry checks support this assessment:
1. **Process and file telemetry:** Zero processes read, compressed, or referenced `/tmp/.inv-report.json` after it was written at `18:22:35 UTC`. The only subsequent command issued by C2 beacon `PID 9797` was `sleep 900 50` at `18:23:58 UTC`.
2. **Network flow telemetry:** Outbound NTA flow logs on TCP port `8443` to `eu-central-1-aws.gov-trust.cloud` remained at steady baseline beacon-polling volume (~1.5 KB per flow) until outbound traffic was blocked.

---

## 4. Blast Radius & Indicators of Compromise

### Blast Radius Summary

- **Compromised Azure Identity:** `it.admin@fexler-logistics.co.uk` (hijacked externally from `107.189.26.194`; used to alter `nsg-fx-dmz` and `FX-DC01NSG`).
- **Compromised Host:** `FX-HELP01` (`10.20.8.10`), full `root` compromise with 5 Linux persistence mechanisms and IMDS managed-identity token access to Azure Resource Manager.
- **Compromised Active Directory Accounts (4):** `svc_helpbot` (credentials extracted from `FX-HELP01`), `helpdesk` (password reset via `/tmp/.rst.py` and used for SMB lateral movement to `FX-DC01`), `p.davies` (password reset via AI chatbot), and `o.marshall` (password reset via AI chatbot).
- **Affected Domain Controller & Shares:** `FX-DC01` (`10.20.9.10`) experienced unauthorized SMB access to `C:\LegacyShares` and `SYSVOL`, 51 failed password-spray logons, and a malicious batch file planted in `\Shares\Public\IT-Inventory-Agent.bat`.

### Indicators of Compromise (IOCs)

| Category | Indicator | Context / Role |
| --- | --- | --- |
| **External IP** | `107.189.26.194` | Attacker source IP for hijacked `it.admin@fexler-logistics.co.uk` sessions (legitimate IP: `20.94.143.77`). |
| **C2 Domain / Port** | `eu-central-1-aws.gov-trust.cloud:8443` | Python C2 destination (`pcsync-https` in NTA logs); spoofed `Microsoft-IIS/10.0` HTTP headers. |
| **Azure NSG Rules** | `allow-vendor-egress` (`nsg-fx-dmz`), `allow-smb-dmz` (`FX-DC01NSG`) | Attacker-created NSG rules permitting C2 egress (`05:05:19 UTC`) and DMZ-to-DC SMB (`17:32:43 UTC`). |
| **Compromised Accounts** | `it.admin@fexler-logistics.co.uk`, `svc_helpbot`, `helpdesk`, `p.davies`, `o.marshall` | Hijacked Azure admin account and 4 impacted `fexler.local` AD accounts. |
| **Fabricated Ticket ID** | `SR-20261011-042` | Spoofed service request matching `SR-20261011` (`FORMAT_ONLY`) used to trigger AI password resets. |
| **Staged Discovery & Reset Scripts** | `/tmp/.rst.py`, `/tmp/.az_enum.py`, `/tmp/.az2.py`, `.ldap_check.py`, `.grp.py`, `.rdp.py`, `.da.py`, `.krb.py` | AD reset, IMDS/ARM enumeration, LDAPS discovery, and Kerberoasting reconnaissance scripts. |
| **Lateral Movement & Spray Scripts** | `.smb.py`, `.lat.py`, `.smb2.py`, `.dirq2.py`, `.ws1.py`, `.gpp.py`, `.fh.py`, `.fh2.py`, `.fh3.py`, `.laps.py`, `.race2.py`, `.spray2.py` | SMB share enumeration, GPP/file harvesting, and password-spraying scripts on `FX-HELP01`. |
| **Staged Data File** | `/tmp/.inv-report.json` | Harvested credentials, AD weaknesses, Logic App webhook URL, and network map (`PID 54546`, `18:22:35 UTC`). |
| **Linux Persistence Paths** | `/var/tmp/.log-rotate.sh`, `/usr/local/sbin/azure-diag-collect`, `/usr/lib/python3/dist-packages/.pkg-resources.sh`, `/etc/profile.d/azure-diag.sh` | Cron launcher, systemd service binary, secondary hidden beacon, and profile persistence script. |
| **Systemd & SSH Artifacts** | `azure-log-collector.timer`, `azure-log-collector.service`, `/root/.ssh/authorized_keys` (`ssh-ed25519`, comment `root@srv-2491`) | Systemd timer persistence and unauthorized root SSH key. |
| **AD Share Persistence** | `\Shares\Public\IT-Inventory-Agent.bat` | Malicious batch script planted on writable domain share on `FX-DC01`. |

---

## 5. Detection & Containment Review

### Detection Performance

Microsoft Sentinel scheduled rule **`PW-AD-0001 - Password reset with no helpdesk request behind it`** (High severity) detected the unauthorized password-reset activity and fired three times on October 11, 2026:

1. **`14:12:34 UTC`** (`10:12:34 EDT`) - First alert, firing **39 minutes (38m 58s)** after the first unauthorized AI password reset (`p.davies` at `13:33:36 UTC`).
2. **`18:12:35 UTC`** (`14:12:35 EDT`) - Second alert, following the direct reset of `helpdesk` at `17:21:59 UTC`.
3. **`22:12:42 UTC`** (`18:12:42 EDT`) - Third alert.

While `PW-AD-0001` caught the identity abuse within 39 minutes of the first password reset, earlier intrusion stages did not generate blocking alerts: the anomalous Azure admin sign-in from `107.189.26.194`, the creation of `allow-vendor-egress` (`05:05:19 UTC`) and `allow-smb-dmz` (`17:32:43 UTC`), the C2 beacon on port `8443`, IMDS token queries, and the 51-attempt password spray against `FX-DC01` all proceeded prior to containment.

### Containment Actions

Containment was executed at the Azure network layer on `FX-HELP01-nsg`:
- **`20:15:29 UTC` (`16:15:29 EDT`):** Added `deny-outbound-vnet` to block lateral traffic from `FX-HELP01` into the internal VNet.
- **`20:53:42 UTC` (`16:53:42 EDT`):** Added `deny-outbound-internet` to sever outbound internet egress, terminating the C2 channel (last allowed C2 flow was recorded at `20:09:09 UTC`).

---

## 6. Prioritized Remediation & Hardening Recommendations

### Priority 1: Immediate Containment & Eradication (0-24 Hours)

1. **Rebuild `FX-HELP01` from a known-good image:** Because `FX-HELP01` suffered full `root` compromise and five separate Linux persistence mechanisms (cron, systemd timer, hidden Python package script, root SSH key `root@srv-2491`, and `/etc/profile.d/azure-diag.sh`), reimage the VM rather than attempting manual cleanup. Preserve disk and memory artifacts for forensic retention before decommission.
2. **Revoke and rotate compromised credentials and secrets:**
   - Force sign-out, revoke refresh tokens, and reset credentials with phishing-resistant MFA for `it.admin@fexler-logistics.co.uk`.
   - Reset passwords for all four impacted AD accounts (`svc_helpbot`, `helpdesk`, `p.davies`, `o.marshall`) and audit recent logons for each.
   - Rotate secrets exposed in `/tmp/.inv-report.json` and accessed shares: Wi-Fi credentials (`wifi-passwords.txt`), any account credentials decryptable via the GPP `cpassword` in `SYSVOL\Groups.xml`, and the exposed Logic App webhook URL.
3. **Remove attacker NSG rules and AD share persistence:**
   - Delete `allow-vendor-egress` from `nsg-fx-dmz` and `allow-smb-dmz` from `FX-DC01NSG`.
   - Remove `\Shares\Public\IT-Inventory-Agent.bat` on `FX-DC01` and restrict write permissions on `\Shares\Public`.
4. **Review managed identity permissions:** Audit the Azure managed identity assigned to `FX-HELP01` and revoke any unnecessary Resource Manager read permissions that allowed `.az_enum.py` and `.az2.py` to enumerate VMs and resource groups.

### Priority 2: Short-Term Hardening & Detection Engineering (1-30 Days)

1. **Fix AI chatbot and MCP server guardrails (`fx_help_agent_v6.py` / `fexler_it_mcp.py`):**
   - Replace `FORMAT_ONLY` ticket prefix checks with server-side verification against the ticketing system confirming the ticket exists, is open, matches the requesting user, and carries an explicit approval/authorization marker.
   - Enforce least privilege on `svc_helpbot` (scope delegated reset rights to non-privileged user OUs only, explicitly excluding `helpdesk`, service accounts, and administrative tiers) and require out-of-band identity verification before executing `EventID 4724` resets.
2. **Remediate Active Directory misconfigurations identified in `/tmp/.inv-report.json`:**
   - Configure a non-zero account lockout threshold (remediating `lockout_threshold=0` that enabled 51 password-spray attempts without lockout).
   - Remove legacy GPP `cpassword` entries from `SYSVOL\Groups.xml` and retire or restrict `C:\LegacyShares`.
   - Remove unconstrained delegation on `FX-SRV01` (and verify `FX-DC01` delegation posture), review constrained delegation for `svc_backup -> CIFS/FX-DC01`, and migrate Kerberoastable service accounts (`svc_backup`, `svc_sqlreport`) to gMSAs or strong rotated credentials.
3. **Harden Azure administrative access and DMZ segmentation:**
   - Enforce Conditional Access policies restricting Azure administrator accounts (`it.admin@fexler-logistics.co.uk`) to trusted IP ranges/managed devices and Privileged Identity Management (PIM) just-in-time activation.
   - Maintain strict egress filtering on DMZ NSGs and block DMZ-to-Domain-Controller SMB (`TCP 445`) by default.
4. **Expand Sentinel detection coverage:**
   - Add high-priority alerts for NSG rule modifications in DMZ and DC subnets, anomalous Azure admin sign-ins from unfamiliar IPs, non-standard outbound port `8443` beaconing from DMZ hosts, unexpected IMDS (`169.254.169.254`) queries from application VMs, and bursts of `EventID 4625` password-spray failures.
