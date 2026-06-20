"""
modules/mitre.py - MITRE ATT&CK Framework mapping

LESSON: MITRE ATT&CK is a globally recognized knowledge base
of real adversary tactics and techniques observed in the wild.
Every major APT (Advanced Persistent Threat) group's behavior
is documented here.

It's organized into TACTICS (the goal) and TECHNIQUES (how):

TACTICS = the WHY (what stage of attack)
  Initial Access, Execution, Persistence, Privilege Escalation,
  Defense Evasion, Credential Access, Discovery, Lateral Movement,
  Collection, Command and Control, Exfiltration, Impact

TECHNIQUES = the HOW (specific method used)
  T1078 - Valid Accounts (using stolen credentials)
  T1053 - Scheduled Task (persistence via cron/task scheduler)
  T1021 - Remote Services (lateral movement via SSH/RDP)

WHY THIS MATTERS FOR YOUR CAREER:
Every SOC analyst, threat hunter, and red teamer speaks
MITRE ATT&CK fluently. Mapping your findings to ATT&CK IDs
makes your reports look professional and lets blue teams
build specific detections against each technique.
"""

TECHNIQUES = {
    # ── Initial Access ──────────────────────────────────────────────────────────
    "T1566": {
        "id":          "T1566",
        "name":        "Phishing",
        "tactic":      "Initial Access",
        "description": "Sending malicious emails to gain initial foothold",
        "detection":   "Email filtering, user awareness training",
        "color":       "#e74c3c"
    },
    "T1190": {
        "id":          "T1190",
        "name":        "Exploit Public-Facing Application",
        "tactic":      "Initial Access",
        "description": "Exploiting vulnerabilities in internet-facing systems",
        "detection":   "Web application firewall, patch management",
        "color":       "#e74c3c"
    },

    # ── Execution ───────────────────────────────────────────────────────────────
    "T1059": {
        "id":          "T1059",
        "name":        "Command and Scripting Interpreter",
        "tactic":      "Execution",
        "description": "Using shells like bash, PowerShell to execute commands",
        "detection":   "Script block logging, process monitoring",
        "color":       "#e67e22"
    },
    "T1106": {
        "id":          "T1106",
        "name":        "Native API",
        "tactic":      "Execution",
        "description": "Using OS APIs to execute malicious code",
        "detection":   "API call monitoring, EDR solutions",
        "color":       "#e67e22"
    },

    # ── Persistence ─────────────────────────────────────────────────────────────
    "T1053": {
        "id":          "T1053",
        "name":        "Scheduled Task/Job",
        "tactic":      "Persistence",
        "description": "Creating cron jobs or scheduled tasks to survive reboots",
        "detection":   "Monitor crontab changes, scheduled task creation events",
        "color":       "#f39c12"
    },
    "T1547": {
        "id":          "T1547",
        "name":        "Boot/Logon Autostart",
        "tactic":      "Persistence",
        "description": "Adding malware to startup locations (registry, rc.local)",
        "detection":   "Monitor autostart registry keys and startup folders",
        "color":       "#f39c12"
    },
    "T1078": {
        "id":          "T1078",
        "name":        "Valid Accounts",
        "tactic":      "Persistence",
        "description": "Using legitimate stolen credentials for persistent access",
        "detection":   "Anomalous login times, impossible travel detection",
        "color":       "#f39c12"
    },

    # ── Privilege Escalation ────────────────────────────────────────────────────
    "T1548": {
        "id":          "T1548",
        "name":        "Abuse Elevation Control",
        "tactic":      "Privilege Escalation",
        "description": "Bypassing UAC or sudo to gain elevated privileges",
        "detection":   "Monitor privilege escalation events, UAC bypass attempts",
        "color":       "#8e44ad"
    },
    "T1068": {
        "id":          "T1068",
        "name":        "Exploitation for Privilege Escalation",
        "tactic":      "Privilege Escalation",
        "description": "Exploiting kernel or service vulnerabilities for root/SYSTEM",
        "detection":   "Kernel exploit signatures, EDR behavioral detection",
        "color":       "#8e44ad"
    },

    # ── Defense Evasion ─────────────────────────────────────────────────────────
    "T1070": {
        "id":          "T1070",
        "name":        "Indicator Removal",
        "tactic":      "Defense Evasion",
        "description": "Clearing logs, deleting files to hide attacker activity",
        "detection":   "Log integrity monitoring, SIEM alerting on log clearing",
        "color":       "#27ae60"
    },
    "T1027": {
        "id":          "T1027",
        "name":        "Obfuscated Files or Information",
        "tactic":      "Defense Evasion",
        "description": "Encoding or encrypting malicious payloads to evade AV",
        "detection":   "Entropy analysis, behavioral detection",
        "color":       "#27ae60"
    },

    # ── Credential Access ───────────────────────────────────────────────────────
    "T1110": {
        "id":          "T1110",
        "name":        "Brute Force",
        "tactic":      "Credential Access",
        "description": "Systematically guessing passwords on services",
        "detection":   "Account lockout policies, login attempt monitoring",
        "color":       "#2980b9"
    },
    "T1003": {
        "id":          "T1003",
        "name":        "OS Credential Dumping",
        "tactic":      "Credential Access",
        "description": "Dumping password hashes from memory (Mimikatz)",
        "detection":   "LSASS access monitoring, credential guard",
        "color":       "#2980b9"
    },

    # ── Discovery ───────────────────────────────────────────────────────────────
    "T1046": {
        "id":          "T1046",
        "name":        "Network Service Discovery",
        "tactic":      "Discovery",
        "description": "Scanning internal network for open ports and services",
        "detection":   "Internal network scan detection, IDS rules",
        "color":       "#16a085"
    },
    "T1082": {
        "id":          "T1082",
        "name":        "System Information Discovery",
        "tactic":      "Discovery",
        "description": "Gathering OS version, hostname, user info post-compromise",
        "detection":   "Unusual system enumeration commands",
        "color":       "#16a085"
    },

    # ── Lateral Movement ────────────────────────────────────────────────────────
    "T1021": {
        "id":          "T1021",
        "name":        "Remote Services",
        "tactic":      "Lateral Movement",
        "description": "Moving between systems via SSH, RDP, SMB",
        "detection":   "Unusual lateral SSH/RDP connections, network segmentation",
        "color":       "#d35400"
    },
    "T1075": {
        "id":          "T1075",
        "name":        "Pass the Hash",
        "tactic":      "Lateral Movement",
        "description": "Using stolen NTLM hashes to authenticate without password",
        "detection":   "Monitor for NTLM authentication anomalies",
        "color":       "#d35400"
    },

    # ── Command and Control ─────────────────────────────────────────────────────
    "T1071": {
        "id":          "T1071",
        "name":        "Application Layer Protocol",
        "tactic":      "Command and Control",
        "description": "Using HTTP/HTTPS/DNS for C2 communication to blend in",
        "detection":   "Anomalous outbound connections, DNS monitoring",
        "color":       "#c0392b"
    },
    "T1095": {
        "id":          "T1095",
        "name":        "Non-Application Layer Protocol",
        "tactic":      "Command and Control",
        "description": "Using raw TCP/UDP/ICMP for C2 (harder to detect)",
        "detection":   "Protocol anomaly detection, network baseline monitoring",
        "color":       "#c0392b"
    },

    # ── Exfiltration ────────────────────────────────────────────────────────────
    "T1041": {
        "id":          "T1041",
        "name":        "Exfiltration Over C2 Channel",
        "tactic":      "Exfiltration",
        "description": "Stealing data through the same channel used for C2",
        "detection":   "Data loss prevention, unusual outbound data volume",
        "color":       "#922b21"
    },
}

KILL_CHAIN = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Command and Control",
    "Exfiltration",
]

def get_technique(technique_id):
    return TECHNIQUES.get(technique_id)

def get_by_tactic(tactic):
    return [t for t in TECHNIQUES.values() if t["tactic"] == tactic]

def get_all_tactics():
    return list(dict.fromkeys(t["tactic"] for t in TECHNIQUES.values()))
