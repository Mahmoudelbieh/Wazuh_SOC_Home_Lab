# Enterprise SOC Home Lab: Multi-Node Wazuh SIEM/XDR, Threat Intelligence & Detection Engineering

![Wazuh](https://img.shields.io/badge/Wazuh-v4.14.9-0077B6?style=for-the-badge&logo=wazuh&logoColor=white)
![RHEL 10](https://img.shields.io/badge/RHEL-10-EE0000?style=for-the-badge&logo=redhat&logoColor=white)
![Sysmon](https://img.shields.io/badge/Sysmon64-Event%20ID%201-0078D6?style=for-the-badge&logo=windows&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Mapped-D97706?style=for-the-badge)
![Status](https://img.shields.io/badge/Lab%20Status-Validated-16A34A?style=for-the-badge)

---

## 1. Executive Summary & Project Scope

This repository documents the end-to-end architecture, security integrations, host hardening, and custom detection engineering of a production-style **Security Operations Center (SOC) Home Lab** built on **VMware Workstation**.

Rather than stopping at basic log aggregation, the lab implements a layered **Defense-in-Depth** monitoring pipeline powered by **Wazuh v4.14.9** running on **Red Hat Enterprise Linux 10 (RHEL 10)**, centrally monitoring three active cross-platform endpoints across Windows 10, Windows 11, and Kali Linux. The project progresses systematically through five security integrations:

1. **File Integrity Monitoring (FIM) + VirusTotal Threat Intelligence + Automated Active Response**
2. **Linux Kernel Auditing (`auditd`) + Wazuh CDB Lookup Lists**
3. **Local Signature-Based Malware Scanning (FIM + YARA Engine)**
4. **Live Process Monitoring (Covert Netcat Listener Detection)**
5. **Deep Windows Telemetry (Sysmon64 Integration & Wazuh 4.x Decoder Schema Troubleshooting)**

Alongside endpoint integrations, the environment validates host-based network hardening (**UFW**) and active network reconnaissance (**Nmap 7.99**), culminating in centralized **Threat Hunting** (23,455+ analyzed events, 15 Level 12+ alerts) and **MITRE ATT&CK** correlation across **9 tactics and 14 techniques**.

---

## 2. Lab Architecture & Network Topology

![SOC Home Lab Architecture Diagram](screenshots/00-soc-lab-architecture.png)
*Figure 1: Multi-node SOC Home Lab architecture illustrating centralized Wazuh v4.14.9 SIEM/XDR ingestion, VirusTotal cloud enrichment, cross-platform endpoints, and adversary simulation paths.*

### Infrastructure Asset Inventory

| Role | Agent ID | Hostname / Name | IP Address | Operating System | Key Security Components |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Central SIEM Server** | Manager | `localhost.localdomain` | `192.168.1.10` | Red Hat Enterprise Linux 10 | Wazuh Manager, Indexer, Dashboard (`v4.14.9`), `firewalld` |
| **Corporate Workstation** | `001` | `PC_1` | `192.168.1.2` | Microsoft Windows 10 Pro (`10.0.19045.6456`) | Wazuh Agent (`v4.14.9`), Sysmon64 (`Event ID 1`) |
| **User Endpoint** | `002` | `MahmoudElbieh` | `192.168.1.19` | Microsoft Windows 11 Home (`10.0.26300.9711`) | Wazuh Agent (`v4.14.9`), Windows Event Logs, FIM, SCA |
| **Adversary & Hardened Node** | `003` | `kali-linux` | `192.168.1.7` | Kali GNU/Linux `2026.2` | Wazuh Agent (`v4.14.9`), UFW Firewall, Nmap `7.99` |

### Phase 1: Core SIEM Deployment & Endpoint Onboarding

The RHEL 10 server was registered via **Red Hat Developer Subscription** (`subscription-manager register`) to unlock official `dnf` repositories, deployed with the full Wazuh v4.14.9 stack, and configured to ingest encrypted telemetry from all three active endpoints under cluster node `node01`.

![Wazuh Overview Dashboard](screenshots/01-wazuh-overview-dashboard.png)
*Figure 2: Wazuh v4.14.9 Overview Dashboard displaying 3 active agents (0 disconnected) and 24-hour alert severity distribution (2 Critical, 129 High, 7,116 Medium, and 188,069 Low severity events).*

![Wazuh Active Endpoints Inventory](screenshots/02-wazuh-active-endpoints.png)
*Figure 3: Wazuh Endpoints summary confirming active agent heartbeats from `PC_1` (`192.168.1.2`), `MahmoudElbieh` (`192.168.1.19`), and `kali-linux` (`192.168.1.7`), all running `v4.14.9`.*

---

## 3. Chronological Security Integrations & Detection Engineering

All custom XML detection rules are stored in [`rules/local_rules.xml`](rules/local_rules.xml) and deployed to `/var/ossec/etc/rules/local_rules.xml` on the RHEL 10 Wazuh Manager.

---

### Integration 1: FIM (`/root`) + VirusTotal Threat Intelligence + Automated Active Response

* **The Blind Spot:** Standard File Integrity Monitoring (FIM) detects file additions or modifications in sensitive directories such as `/root`, but cannot determine whether a dropped file is malicious or neutralize it before execution.
* **Why Integrated:** Pairing Wazuh `syscheck` with the **VirusTotal API** enriches file events with real-time cloud hash reputation lookups. Linking positive VirusTotal detections to **Wazuh Active Response** enables automated containment—immediately deleting confirmed malware and generating high-severity audit logs.
* **Rules Engineered:**
  * `100200` & `100201` (Level 7): Monitor file modifications (`if_sid: 550`) and additions (`if_sid: 554`) inside `/root`, mapped to **PCI-DSS 11.5** and **NIST 800-53 SI.7**.
  * `100092` & `100093` (Level 12): Parse Active Response execution logs (`if_sid: 657`) to confirm automated threat removal (`Successfully removed threat`) or flag remediation failures (`Error removing threat`).

```xml
<group name="syscheck,pci_dss_11.5,nist_800_53_SI.7,">
  <rule id="100200" level="7">
    <if_sid>550</if_sid>
    <field name="file">/root</field>
    <description>File modified in /root directory.</description>
  </rule>
  <rule id="100201" level="7">
    <if_sid>554</if_sid>
    <field name="file">/root</field>
    <description>File added to /root directory.</description>
  </rule>
</group>

<group name="virustotal,">
  <rule id="100092" level="12">
    <if_sid>657</if_sid>
    <match>Successfully removed threat</match>
    <description>$(parameters.program) removed threat located at $(parameters.alert.data.virustotal.source.file)</description>
  </rule>
  <rule id="100093" level="12">
    <if_sid>657</if_sid>
    <match>Error removing threat</match>
    <description>Error removing threat located at $(parameters.alert.data.virustotal.source.file)</description>
  </rule>
</group>
```

![Local Rules Foundation and FIM/VirusTotal Rules](screenshots/03-local-rules-foundation.png)
*Figure 4: Top section of `/var/ossec/etc/rules/local_rules.xml` on RHEL 10 displaying baseline SSH failed authentication (`100001`), `/root` FIM rules (`100200`–`100201`), and VirusTotal Active Response rules (`100092`–`100093`).*

![VirusTotal Active Response Rules](screenshots/04-virustotal-active-response-rules.png)
*Figure 5: Focused view of custom `virustotal` Active Response rules (`100092` and `100093`, Level 12) logging automated malware removal outcomes.*

---

### Integration 2: Linux Kernel Auditing (`auditd`) + Wazuh CDB Lookup Lists

* **The Blind Spot:** Standard Linux syslog captures authentication and service states but omits granular binary executions (`execve` syscalls), allowing attackers or insiders to run reconnaissance and post-exploitation tools quietly.
* **Why Integrated:** Deploying `auditd` logs every executed command at the kernel level (`if_sid: 80792`). Combining `auditd` with a **Wazuh Constant Database (CDB) List** (`etc/lists/suspicious-programs`) allows fast key-value matching (`lookup="match_key_value"`, `check_value="red"`) so analysts can update blacklisted tools without rewriting XML rules.
* **Rule Engineered (`100210`, Level 12):** Alerts immediately whenever an executed binary matches an entry tagged `red` in the CDB list, logging the full executable path via `$(audit.exe)`.

```xml
<group name="audit">
  <rule id="100210" level="12">
    <if_sid>80792</if_sid>
    <list field="audit.command" lookup="match_key_value" check_value="red">etc/lists/suspicious-programs</list>
    <description>Audit: Highly Suspicious Command executed: $(audit.exe)</description>
    <group>audit_command,</group>
  </rule>
</group>
```

![Linux Auditd CDB List Custom Rule](screenshots/05-auditd-cdb-list-rule.png)
*Figure 6: Custom `audit` rule (`100210`, Level 12) correlating kernel command execution telemetry (`if_sid: 80792`) against the `etc/lists/suspicious-programs` CDB list.*

---

### Integration 3: Local Signature-Based Malware Scanning (FIM + YARA Engine)

* **The Blind Spot:** Cloud hash-lookup services like VirusTotal are subject to API rate limits and cannot detect custom-compiled, zero-day, or slightly modified payloads whose hashes have never been submitted publicly.
* **Why Integrated:** Integrating **YARA** with Wazuh FIM adds deterministic, local, content-based signature scanning directly on the host. Any file creation or modification inside `/tmp/yara/malware/` fires an Active Response script that invokes YARA, parses results via `yara_decoder`, and alerts on confirmed signature matches.
* **Rules Engineered:**
  * `100300` & `100301` (Level 7): Monitor modifications (`550`) and additions (`554`) inside `/tmp/yara/malware/` to initiate automated YARA scanning.
  * `108000` (Level 0) & `108001` (Level 12): Group `yara_decoder` output and elevate positive matches (`wazuh-yara: INFO - Scan result: `) to Level 12, surfacing `$(yara_scanned_file)` and `$(yara_rule)`.

```xml
<group name="syscheck,">
  <rule id="100300" level="7">
    <if_sid>550</if_sid>
    <field name="file">/tmp/yara/malware/</field>
    <description>File modified in /tmp/yara/malware/ directory.</description>
  </rule>
  <rule id="100301" level="7">
    <if_sid>554</if_sid>
    <field name="file">/tmp/yara/malware/</field>
    <description>File added to /tmp/yara/malware/ directory.</description>
  </rule>
</group>

<group name="yara,">
  <rule id="108000" level="0">
    <decoded_as>yara_decoder</decoded_as>
    <description>Yara grouping rule</description>
  </rule>
  <rule id="108001" level="12">
    <if_sid>108000</if_sid>
    <match>wazuh-yara: INFO - Scan result: </match>
    <description>File "$(yara_scanned_file)" is a positive match. Yara rule: $(yara_rule)</description>
  </rule>
</group>
```

![YARA Directory FIM Rules](screenshots/06-yara-fim-directory-rules.png)
*Figure 7: Syscheck FIM rules (`100300` and `100301`, Level 7) watching `/tmp/yara/malware/` to trigger automated YARA scanning on file changes.*

![YARA Malware Detection Rules](screenshots/07-yara-detection-rules.png)
*Figure 8: Custom YARA rules (`108000` and `108001`, Level 12) decoding `wazuh-yara` scan results to flag positive malware signature matches.*

---

### Integration 4: Live Process Monitoring (Netcat Listener / Bind-Shell Detection)

* **The Blind Spot:** Attackers commonly abuse legitimate dual-use utilities like **Netcat (`nc`)** to open bind shells or covert data exfiltration listeners (`nc -l`) that evade hash and signature-based scanners entirely.
* **Why Integrated:** Configured Wazuh command monitoring (`if_sid: 530`) to inspect periodic snapshots of active Linux processes (`ossec: output: 'process list'`). Silent base rule `100050` (`level="0"`) prevents alert flooding, while child rule `100051` (`level="7"`, `ignore="900"`) fires immediately if `nc -l` is detected in memory.

```xml
<group name="ossec,">
  <rule id="100050" level="0">
    <if_sid>530</if_sid>
    <match>^ossec: output: 'process list'</match>
    <description>List of running processes.</description>
    <group>process_monitor,</group>
  </rule>
  <rule id="100051" level="7" ignore="900">
    <if_sid>100050</if_sid>
    <match>nc -l</match>
    <description>netcat listening for incoming connections.</description>
    <group>process_monitor,</group>
  </rule>
</group>
```

![Netcat Process Monitoring Rules](screenshots/08-netcat-process-monitor-rules.png)
*Figure 9: Custom `ossec` command-monitoring rules (`100050` and `100051`) inspecting live Linux process lists to detect unauthorized Netcat listeners (`nc -l`).*

---

### Integration 5: Deep Windows Telemetry — Sysmon64 Integration & Troubleshooting Case Study

#### 1. Why Sysmon Was Introduced (Closing Native Windows Logging Blind Spots)
Default Windows Event Logs lack visibility into **Living-off-the-Land (LotL)** attacks such as PowerShell execution policy bypasses, encoded payloads, and chained reconnaissance commands (`powershell.exe` spawning `whoami.exe` and `hostname.exe`). Native Process Creation logging (`Event ID 4688`) is disabled by default and omits forensic metadata like parent command lines and file hashes.

To close this gap on `PC_1` (`192.168.1.2`), **Sysmon64** was installed as a persistent Windows driver and connected to the Wazuh Agent (`C:\Program Files (x86)\ossec-agent\ossec.conf`) via the `Microsoft-Windows-Sysmon/Operational` event channel, streaming rich **Event ID 1 (Process Creation)** telemetry to the SIEM.

#### 2. The Engineering Problem Encountered (Wazuh 4.x Decoder Schema Mismatch)
A custom high-severity rule (`Rule ID: 255000`, Level 12) was authored to alert on `powershell.exe`, `.ps1`, and `.ps2` execution under `sysmon_event1`. During initial testing on `PC_1`, **zero alerts triggered in Wazuh Dashboard**, even after verifying:
* `Sysmon64` was running (`STATE: 4 RUNNING`).
* `<location>Microsoft-Windows-Sysmon/Operational</location>` was configured in `ossec.conf`.

**Root Cause Analysis:** Inspecting `/var/ossec/etc/rules/local_rules.xml` exposed a field schema mismatch: the initial rule referenced `<field name="sysmon.image">`, which applies only to legacy OSSEC/Wazuh parsers. In **Wazuh v4.14.9**, the native Windows `eventchannel` decoder normalizes all Sysmon XML attributes under the `win.eventdata.*` namespace, mapping the executable path to **`win.eventdata.image`**.

#### 3. Resolution, Validation & False-Positive Regex Tuning
* **Resolution:** Replaced `sysmon.image` with `win.eventdata.image` in `/var/ossec/etc/rules/local_rules.xml` and restarted `wazuh-manager`.
* **Validation:** Executed `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "whoami; hostname"` on `PC_1`, immediately triggering Level 12 alerts under `Rule ID: 255000` in Wazuh Threat Hunting.
* **Detection Tuning Observation:** During alert triage, `Rule ID: 255000` matched both `powershell.exe` and `whoami.exe`. Analyzing the initial regex (`\powershell.exe||\.ps1||\.ps2`) revealed that double pipes (`||`) create an empty alternation branch in Wazuh's OS_Regex engine, broadening matches across Event ID 1 processes. Tightening the production rule to single-pipe syntax (`\powershell\.exe$|\.ps1$|\.ps2$`) and tagging `<mitre><id>T1059.001</id></mitre>` removes false positives while maintaining exact PowerShell coverage.

```xml
<!-- Tuned Production Rule (Wazuh 4.x Eventchannel Schema + MITRE Mapping) -->
<group name="sysmon,">
  <rule id="255000" level="12">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image">\powershell\.exe$|\.ps1$|\.ps2$</field>
    <description>Sysmon - Event 1: Suspicious PowerShell Execution: $(win.eventdata.image)</description>
    <group>sysmon_event1,powershell_execution,</group>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>
</group>
```

![Initial Sysmon Rule 255000](screenshots/09-sysmon-initial-rule-255000.png)
*Figure 10: Initial `Rule ID: 255000` in `local_rules.xml` showing the legacy `sysmon.image` field before applying the Wazuh 4.x `win.eventdata.image` schema fix.*

![PowerShell Bypass Simulation on PC_1](screenshots/10-powershell-bypass-simulation.png)
*Figure 11: Adversary simulation on `PC_1` running `powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "whoami; hostname"` to test Sysmon Event ID 1 detection.*

![Wazuh Threat Hunting Rule 255000 Alert](screenshots/11-wazuh-rule-255000-alert.png)
*Figure 12: Post-fix validation in Wazuh Threat Hunting (`Events` tab) confirming real-time Level 12 alerts under `Rule ID: 255000` for `powershell.exe` and `whoami.exe` on `PC_1`.*

---

## 4. Host Hardening & Network Reconnaissance Validation

### Kali Linux Host Firewall Hardening (`UFW`)
Configured **Uncomplicated Firewall (UFW)** on `kali-linux` (`192.168.1.7`) with a strict **default-deny incoming** and **allow outgoing** baseline, restricting inbound access exclusively to SSH (`22/tcp`) while preserving uninterrupted outbound Wazuh Agent telemetry (`1514/tcp`).

![UFW Firewall Hardening on Kali Linux](screenshots/12-kali-ufw-firewall-hardening.png)
*Figure 13: Output of `sudo ufw status verbose` on `kali-linux` confirming active firewall enforcement (`Default: deny (incoming), allow (outgoing)`) with inbound access limited to `22/tcp`.*

### Active Network Reconnaissance & Attack-Surface Verification (`Nmap`)
Executed a stealth TCP SYN and service-version scan (`sudo nmap -sS -sV -T4 -p 21,22,80,135,139,443,445,3389,1514,1515 192.168.1.10`) from `kali-linux` against the RHEL 10 Wazuh Server (`192.168.1.10`).

| Port / Protocol | State | Service / Detected Version | Security Assessment |
| :--- | :--- | :--- | :--- |
| `22/tcp` | **Open** | SSH (`OpenSSH 9.9`) | Required for encrypted server administration |
| `443/tcp` | **Open** | HTTPS (`ssl/https`) | Required for Wazuh Dashboard web interface |
| `1514/tcp` | **Open** | Wazuh Agent Ingestion | Required for encrypted endpoint log transport |
| `1515/tcp` | **Open** | Wazuh Agent Enrollment | Required for automated agent registration |
| `21, 80, 135, 139, 445, 3389/tcp` | **Filtered** | FTP, HTTP, MSRPC, NetBIOS, SMB, RDP | Blocked by RHEL 10 `firewalld` (minimized attack surface) |

![Nmap Reconnaissance Scan Against RHEL 10](screenshots/13-nmap-reconnaissance-scan.png)
*Figure 14: Nmap 7.99 SYN and version scan from `kali-linux` targeting the RHEL 10 SIEM server (`192.168.1.10`), confirming filtered non-essential ports alongside open Wazuh communication ports.*

---

## 5. Centralized Threat Hunting & MITRE ATT&CK Correlation

Aggregating telemetry across all three active endpoints and the RHEL 10 manager produced **23,455** analyzed events and **15** high-severity alerts (Level 12+), correlated across **9 MITRE ATT&CK tactics** and **14 distinct techniques**.

![Wazuh Threat Hunting Global Summary](screenshots/14-threat-hunting-global-summary.png)
*Figure 15: Global Threat Hunting overview displaying 23,455 total processed events, 15 Level 12+ alerts, 32 successful authentications, and agent activity timelines.*

![MITRE ATT&CK Analytics Dashboard](screenshots/15-mitre-attack-analytics-dashboard.png)
*Figure 16: Wazuh MITRE ATT&CK analytics dashboard illustrating alert evolution over time, top adversary tactics, and technique breakdowns across `localhost.localdomain`, `kali-linux`, and `PC_1`.*

![MITRE ATT&CK Framework Matrix](screenshots/16-mitre-attack-framework-matrix.png)
*Figure 17: MITRE ATT&CK Framework matrix listing active tactics and 14 detected techniques including `T1059.001` (PowerShell), `T1059.003` (Windows Command Shell), `T1087` (Account Discovery), `T1548.003` (Sudo and Sudo Caching), and `T1105` (Ingress Tool Transfer).*

### Summary of Detected MITRE ATT&CK Techniques

| Technique ID | Technique Name | Primary Tactic(s) | Alert Count |
| :--- | :--- | :--- | :---: |
| `T1565.001` | Stored Data Manipulation | Impact | 971 |
| `T1070.004` | File Deletion | Defense Evasion | 56 |
| `T1485` | Data Destruction | Impact | 48 |
| `T1053.005` | Scheduled Task | Execution, Persistence, Privilege Escalation | 34 |
| `T1078` | Valid Accounts | Initial Access, Persistence, Privilege Escalation | 32 |
| `T1543.003` | Windows Service | Persistence, Privilege Escalation | 21 |
| `T1548.003` | Sudo and Sudo Caching | Privilege Escalation, Defense Evasion | 21 |
| `T1087` | Account Discovery | Discovery | 4 |
| `T1059` | Command and Scripting Interpreter | Execution | 1 |
| `T1059.001` | PowerShell | Execution | 1 |
| `T1059.003` | Windows Command Shell | Execution | 1 |
| `T1484` | Domain Policy Modification | Defense Evasion, Privilege Escalation | 1 |
| `T1210` | Exploitation of Remote Services | Lateral Movement | 1 |
| `T1105` | Ingress Tool Transfer | Command and Control | 1 |

---

## 6. Repository Structure

```text
wazuh-soc-home-lab/
├── README.md
├── rules/
│   └── local_rules.xml
└── screenshots/
    ├── 00-soc-lab-architecture.png
    ├── 01-wazuh-overview-dashboard.png
    ├── 02-wazuh-active-endpoints.png
    ├── 03-local-rules-foundation.png
    ├── 04-virustotal-active-response-rules.png
    ├── 05-auditd-cdb-list-rule.png
    ├── 06-yara-fim-directory-rules.png
    ├── 07-yara-detection-rules.png
    ├── 08-netcat-process-monitor-rules.png
    ├── 09-sysmon-initial-rule-255000.png
    ├── 10-powershell-bypass-simulation.png
    ├── 11-wazuh-rule-255000-alert.png
    ├── 12-kali-ufw-firewall-hardening.png
    ├── 13-nmap-reconnaissance-scan.png
    ├── 14-threat-hunting-global-summary.png
    ├── 15-mitre-attack-analytics-dashboard.png
    └── 16-mitre-attack-framework-matrix.png
```

---

## 7. Key Skills Demonstrated & Future Roadmap

* **SIEM/XDR Engineering:** Deployed, licensed, and administered Wazuh v4.14.9 on RHEL 10 across multi-OS endpoints.
* **Threat Intelligence & Automated Containment:** Integrated VirusTotal API lookups with Wazuh Active Response and deployed local YARA malware scanning.
* **Detection Engineering & Troubleshooting:** Authored custom XML rules for FIM, `auditd` + CDB lists, Netcat process monitoring, and Sysmon Event ID 1; resolved Wazuh 4.x `eventchannel` field normalization and regex tuning challenges.
* **Future Enhancements:** Deploying Suricata NIDS for deep packet inspection, automating SOAR incident tickets with Shuffle/TheHive, and deploying modular SwiftOnSecurity/Olaf Hartong Sysmon configurations.

---

**Author:** Mahmoud Elbieh | IT Infrastructure & Cybersecurity Engineer (CCNA, HCIA-Security)
