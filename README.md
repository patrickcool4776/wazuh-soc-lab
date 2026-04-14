# wazuh-soc-lab
SOC Home Lab — Wazuh SIEM deployment with attack simulations, custom detection rules, and MITRE ATT&amp;CK mapping across Kali Linux and Windows 11 endpoints

# 🛡️ Wazuh SIEM Home Lab — SOC Analyst Project

**Duration:** 4 Weekends
**Goal:** Build a fully functional SOC home lab to simulate real-world threat detection and incident response

---

## 📋 Table of Contents
- [Lab Architecture](#lab-architecture)
- [Technologies Used](#technologies-used)
- [Attack Simulations](#attack-simulations)
- [Custom Detection Rules](#custom-detection-rules)
- [MITRE ATT&CK Mapping](#mitre-attck-mapping)
- [Vulnerability Detection](#vulnerability-detection)
- [Compliance Mapping](#compliance-mapping)
- [Troubleshooting](#troubleshooting)

---

## 🏗️ Lab Architecture

┌─────────────────────────────────────────┐
│           HOST MACHINE                   │
│          Windows 11 PC                   │
│       VirtualBox Hypervisor              │
└──────────┬──────────────────────────────┘
│ Host-Only Network 192.168.56.0/24
┌──────┼──────────────┐
│      │              │
▼      ▼              ▼
┌───────┐ ┌──────┐  ┌──────────────┐
│Wazuh  │ │Kali  │  │Windows 11    │
│Server │ │Linux │  │Enterprise    │
│.56.106│ │.56.107│ │.56.109       │
│SIEM   │ │ATTACK│  │VICTIM        │





## 🖥️ VM Specifications

| VM | OS | IP | Role | RAM |
|---|---|---|---|---|
| Wazuh Server | Amazon Linux 2023 | 192.168.56.106 | SIEM Manager | 4GB |
| Kali Linux | Kali 2024.3 | 192.168.56.107 | Attacker | 2GB |
| Windows 11 | Windows 11 Enterprise | 192.168.56.109 | Victim | 4GB |

---

## 🔧 Technologies Used

- **Wazuh v4.14.4** — Open source SIEM/XDR
- **VirtualBox** — Hypervisor
- **Kali Linux 2024.3** — Attack platform
- **Windows 11 Enterprise** — Monitored endpoint
- **Sysmon v15.20** — Windows telemetry
- **Hydra** — Brute force tool
- **MITRE ATT&CK** — Threat classification

---

## ⚔️ Attack Simulations

### 1 — SSH Brute Force
**MITRE:** T1110 | **Alerts:** 1,871 | **Rules:** 5503, 5551, 5557, 5710, 5758, 5760
```bash
hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.106 -V -t 4
```

### 2 — RDP Brute Force
**MITRE:** T1110 | **Rule:** 60122 — Logon Failure
```bash
hydra -l Administrator -P /usr/share/wordlists/rockyou.txt rdp://192.168.56.109 -V -t 4
```

### 3 — Backdoor User Creation
**MITRE:** T1136 | **Rules:** 60109, 60110, 60170, Custom 100003
```powershell
net user hacker helloimhere /add
```

### 4 — Firewall Disabled
**MITRE:** T1562.004 | **Tactic:** Defense Evasion
```powershell
netsh advfirewall set allprofiles state off
```

### 5 — EICAR Malware Test
**MITRE:** T1204 | **FIM Events:** 2,680+
Downloaded from eicar.org — Windows Defender detected instantly

### 6 — Suspicious File Drop
**MITRE:** T1204 | **Rules:** 550, 554
```powershell
echo "test" > C:\Users\testingmalaada.exe
```

---

## 📝 Custom Detection Rules

```xml
<group name="custom_rules,">

  <rule id="100001" level="12" frequency="5" timeframe="120">
    <if_matched_sid>60122</if_matched_sid>
    <description>Multiple RDP failures - Possible Brute Force Attack</description>
    <mitre><id>T1110</id></mitre>
  </rule>

  <rule id="100002" level="12" frequency="5" timeframe="120">
    <if_matched_sid>5710</if_matched_sid>
    <description>Multiple SSH failures - Possible Brute Force Attack</description>
    <mitre><id>T1110</id></mitre>
  </rule>

  <rule id="100003" level="12">
    <if_sid>60109</if_sid>
    <description>Suspicious - user account created on Windows</description>
    <mitre><id>T1136</id></mitre>
  </rule>

  <rule id="100004" level="14">
    <if_sid>60024</if_sid>
    <description>CRITICAL - Windows Firewall has been disabled</description>
    <mitre><id>T1562</id></mitre>
  </rule>

  <rule id="100005" level="12" frequency="8" timeframe="120">
    <if_matched_sid>2502</if_matched_sid>
    <description>Multiple authentication failures - Possible Attack</description>
    <mitre><id>T1110</id></mitre>
  </rule>

</group>
```

---

## 🎯 MITRE ATT&CK Mapping

| Technique | Name | What Triggered It |
|---|---|---|
| T1110.001 | Brute Force | SSH + RDP Hydra attacks |
| T1136 | Create Account | net user /add command |
| T1562.004 | Disable Firewall | netsh advfirewall off |
| T1204 | User Execution | EICAR download |
| T1484 | Domain Policy Modification | Group policy changes |
| T1078 | Valid Accounts | Login attempts |

---

## 🔍 Vulnerability Detection

### Kali Linux Agent
| Severity | Count |
|---|---|
| Critical | 4 |
| High | 42 |
| Medium | 58 |
| Low | 5 |

Critical CVEs: CVE-2024-12797, CVE-2026-26007, CVE-2022-4510, CVE-2023-26112

### Windows 11 Agent
| Severity | Count |
|---|---|
| Critical | 2 |
| High | 219 |
| Medium | 81 |
| Low | 5 |

---

## 📊 Compliance Mapping

Every alert automatically maps to:
- **PCI DSS** — File integrity, access control
- **GDPR** — IV_35.7.d, IV_32.2
- **HIPAA** — 164.312.b, 164.312.c.1
- **NIST-800-53** — AU.6, AC.7, SI.7
- **TSC** — CC6.1, CC6.8, CC7.2, CC7.3

---

## 🔧 Troubleshooting

### SSH Alerts Not Appearing
Wazuh OVA uses journald not auth.log — fixed ossec.conf:
```xml
<localfile>
  <log_format>journald</log_format>
  <location>journald</location>
</localfile>
```

### No Internet on VMs
Added NAT adapter as second network interface alongside Host-Only adapter

### FIPS Mode Blocking SSH
Changed attack approach — Kali attacks Windows 11 instead of Wazuh server

### Custom Firewall Rule Gap
Parent SID 60024 does not fire on this Wazuh version for firewall events — documented as detection gap

---

## 🔮 Next Steps
- Deploy honeypot to capture real internet attack traffic
- Integrate Shuffle SOAR for automated alert responses
- Add MISP threat intelligence feed
- Install VirusTotal API integration
└───────┘ └──────┘  └──────────────┘





