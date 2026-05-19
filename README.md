# 🛡️ Plateforme de Simulation MITRE ATT&CK

> Projet 3 — Module Ethical hacking · ENSA Fès · 2025-2026  
> **Auteure :** Abir Majdi  
> **Encadrante :** Pr. M. Cherkaoui Semmouni

---

## 🎯 Objectifs

- Construire un lab Active Directory entièrement virtualisé et isolé
- Simuler **21 techniques atomiques** couvrant 7 tactiques MITRE ATT&CK
- Centraliser tous les logs dans **Splunk** via Sysmon + Winlogbeat
- Mesurer le taux de détection et combler les angles morts avec des **règles Sigma**

---

## 🏗️ Architecture du Lab

```
Réseau interne isolé — AttackLab (192.168.10.0/24)
                         Switch virtuel
        ┌──────────┬──────────┬──────────┬──────────┐
        ▼          ▼          ▼          ▼          ▼
  ┌──────────┐ ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐
  │  DC01    │ │CLIENT01│ │CLIENT02│ │  Kali  │ │ SIEM01 │
  │WinSrv2019│ │ Win10  │ │ Win10  │ │ Linux  │ │ Ubuntu │
  │.10.128   │ │.10.131 │ │.10.132 │ │.10.129 │ │.10.130 │
  │AD+Sysmon │ │Sysmon  │ │Sysmon  │ │Attaque │ │Splunk  │
  └──────────┘ └────────┘ └────────┘ └────────┘ └────────┘
        │           │          │                    ▲
        └───────────┴──────────┴── logs :9997 ──────┘
                     Splunk Universal Forwarder
```

**Domaine Active Directory :** `attcklab.local`

---

## 💻 Machines Virtuelles

| Machine | Rôle | IP | OS |
|---|---|---|---|
| DC01 | Contrôleur de domaine AD | 192.168.10.128 | Windows Server 2019 |
| CLIENT01 | Poste client (victime) | 192.168.10.131 | Windows 10 |
| CLIENT02 | Poste client (victime) | 192.168.10.132 | Windows 10 |
| Kali Linux | Machine d'attaque | 192.168.10.129 | Kali Linux |
| SIEM01 | Serveur SIEM | 192.168.10.130 | Ubuntu Server |

---

## 🔍 Stack de Surveillance

```
DC01 / CLIENT01 / CLIENT02
        │
   Sysmon (config SwiftOnSecurity)
   Event IDs : 1 (ProcessCreate) · 3 (NetworkConnect)
               13 (RegistryEvent) · 22 (DNSQuery)
        │
   Splunk Universal Forwarder (:9997)
        │
        ▼
   SIEM01 — Splunk Free
   index=attacklab
   40 000+ événements centralisés
```

---

## ⚔️ Techniques MITRE ATT&CK Simulées

### Résumé par tactique

| Tactique | Techniques simulées | Détectées |
|---|---|---|
| Initial Access | T1566.002 · T1189 · T1190 | 3/3 ✅ |
| Execution | T1059.001 · T1059.005 · T1053.005 | 3/3 ✅ |
| Persistence | T1547.001 · T1543.003 · T1053.005 | 3/3 ✅ |
| Privilege Escalation | T1548.002 · T1134.001 · T1574.001 | 2/3 ⚠️ |
| Lateral Movement | T1021.002 · T1047 · T1021.001 | 3/3 ✅ |
| Exfiltration | T1048.001 · T1041 · T1560.001 | 1/3 ⚠️ |
| Command & Control | T1071.001 · T1071.004 · T1573.002 | 3/3 ✅ |

### Détail des techniques

<details>
<summary><b>Tactique 1 — Initial Access</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1566.002 | Spear-phishing Link | msfvenom + phishing.hta | ✅ |
| T1189 | Drive-by Compromise | Fausse page web + update.exe | ✅ |
| T1190 | Exploitation de service | EternalBlue / MS17-010 | ✅ |

</details>

<details>
<summary><b>Tactique 2 — Execution</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1059.001 | PowerShell | Invoke-AtomicTest | ✅ |
| T1059.005 | VBScript / WSH | invoice.vbs | ✅ |
| T1053.005 | Tâche planifiée | schtasks EventViewerBypass | ✅ |

</details>

<details>
<summary><b>Tactique 3 — Persistence</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1547.001 | Registry Run Keys | Atomic Red Team | ✅ EID 13 |
| T1543.003 | Création de service | Atomic Red Team | ✅ EID 1 |
| T1053.005 | Tâche planifiée | Atomic Red Team | ✅ EID 4698 |

</details>

<details>
<summary><b>Tactique 4 — Privilege Escalation</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1548.002 | Bypass UAC | Event Viewer bypass | ✅ EID 4688 |
| T1134.001 | Access Token Manipulation | Named Pipe | ❌ Angle mort |
| T1574.001 | DLL Hijacking | amsi.dll replacement | ✅ 11 événements |

</details>

<details>
<summary><b>Tactique 5 — Lateral Movement</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1021.002 | PsExec | Atomic Red Team | ✅ EID 4624 |
| T1047 | WMI Remote Execution | wmic → notepad.exe sur DC01 | ✅ EID 4688 |
| T1021.001 | RDP | mstsc.exe | ✅ EID 4624 |

</details>

<details>
<summary><b>Tactique 6 — Exfiltration</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1048.001 | DNS Tunneling | Resolve-DnsName | ❌ Angle mort |
| T1041 | Exfiltration HTTP | Invoke-WebRequest | ❌ Angle mort |
| T1560.001 | Archive + Exfiltration | WinRAR + cmd.exe | ✅ Sysmon EID 1 |

</details>

<details>
<summary><b>Tactique 7 — Command & Control</b></summary>

| ID | Technique | Outil | Détectée |
|---|---|---|---|
| T1071.001 | C2 HTTP Beacon | beacon_http.exe :8080 | ✅ Sysmon EID 3 |
| T1071.004 | DNS Beaconing | dnscat2 toutes les 4s | ✅ Sysmon EID 22 |
| T1573.002 | Canal HTTPS chiffré | beacon_https.exe :443 | ✅ Sysmon EID 3 |

</details>

---

## 📊 Taux de Détection — 85.7%

```
Techniques simulées   : 21
Techniques détectées  : 18  ████████████████████░░  85.7%
Angles morts          :  3  ░░░░░░░░░░░░░░░░░░░░██  14.3%
Règles Sigma créées   :  3
```

**Matrice ATT&CK Navigator :** 🟩 Détecté · 🟥 Angle mort

---

## 🔧 Règles Sigma Créées (Angles Morts)

### `sigma_token_manipulation.yml` — T1134.001
```yaml
title: Token Manipulation via Named Pipe
detection:
  selection:
    EventID: 4688
    NewProcessName|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
    TokenElevationType: '%%1937'
level: high
tags:
  - attack.privilege_escalation
  - attack.t1134.001
```

### `sigma_dns_tunneling.yml` — T1048.001
```yaml
title: DNS Tunneling Detection
detection:
  selection:
    EventID: 22
    QueryName|contains:
      - '.tunnel.'
      - 'dnscat'
      - 'iodine'
level: high
tags:
  - attack.exfiltration
  - attack.t1048.001
```

### `sigma_exfiltration_http.yml` — T1041
```yaml
title: Exfiltration via HTTP vers IP externe
detection:
  selection:
    EventID: 3
    Initiated: 'true'
    DestinationPort:
      - 80
      - 8080
      - 9090
  filter:
    DestinationIp|startswith:
      - '192.168.'
      - '10.'
  condition: selection and not filter
level: medium
tags:
  - attack.exfiltration
  - attack.t1041
```

---

## 🎬 Démo

> Initial Access "T1566.002 — Spear-Phishing Link" : https://drive.google.com/file/d/1k0p8Y84hEBiE4clsS_V2Wrjc2fc6aVMD/view?usp=sharing    
> Execution "T1053.005 — Scheduled Task / Job" : https://drive.google.com/file/d/1_Y7QkKIbbpONXzaDwuTFIpUwky5XiPna/view?usp=sharing       
> Persistence "T1547.001 : Clés de registre Run1" : https://drive.google.com/file/d/1jWYodwpJ635gWVyS6SHZ6fLmcFE1te-S/view?usp=drive_link      
> Persistence "T1547.001 : Clés de registre Run2" : https://drive.google.com/file/d/1_ep7w_R490R-FyUWvYK_g397jhf_yWu7/view?usp=sharing      


---

## 📁 Structure du dépôt

```
mitre-attack-detection-lab/
│
├── README.md
├── rapport_mitre_FINAL.pdf
│
├── sigma-rules/
│   ├── sigma_token_manipulation.yml
│   ├── sigma_dns_tunneling.yml
│   └── sigma_exfiltration_http.yml
│
└── attack-navigator/
```

---

## 👥 Auteure

Abir Majdi   
GitHub : [@penelopeeckhar](https://github.com/penelopeeckhar) ·       Portfolio : [penelopeeckhar.github.io/portfolio](https://penelopeeckhar.github.io/portfolio)
