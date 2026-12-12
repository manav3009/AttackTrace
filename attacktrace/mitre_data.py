"""Verified MITRE ATT&CK Enterprise tactics and techniques reference catalog."""

MITRE_TECHNIQUES = {
    "T1110": {
        "id": "T1110",
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
        "description": "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or password hashes are obtained.",
    },
    "T1110.001": {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/001/",
        "description": "Adversaries with no prior knowledge of legitimate credentials may guess passwords to attempt to access accounts.",
    },
    "T1078": {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access / Persistence / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "description": "Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion.",
    },
    "T1136": {
        "id": "T1136",
        "name": "Create Account",
        "tactic": "Persistence",
        "url": "https://attack.mitre.org/techniques/T1136/",
        "description": "Adversaries may create an account to maintain access to victim systems.",
    },
    "T1098": {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1098/",
        "description": "Adversaries may manipulate accounts to maintain and/or elevate access to victim systems, including adding accounts to privileged groups.",
    },
    "T1548": {
        "id": "T1548",
        "name": "Abuse Elevation Control Mechanism",
        "tactic": "Privilege Escalation / Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1548/",
        "description": "Adversaries may circumvent mechanisms designed to control elevated privileges to gain higher-level permissions (e.g., sudo, UAC bypass).",
    },
    "T1059.001": {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/001/",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution, often using encoded or obfuscated command lines.",
    },
    "T1059": {
        "id": "T1059",
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/",
        "description": "Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries.",
    },
    "T1543": {
        "id": "T1543",
        "name": "Create or Modify System Process",
        "tactic": "Persistence / Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1543/",
        "description": "Adversaries may create or modify system-level processes such as Windows Services or systemd services to repeatedly execute malicious payloads.",
    },
    "T1021": {
        "id": "T1021",
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T1021/",
        "description": "Adversaries may use Valid Accounts to log into a service that accepts remote connections, such as SSH or RDP.",
    },
    "T1071": {
        "id": "T1071",
        "name": "Application Layer Protocol",
        "tactic": "Command and Control",
        "url": "https://attack.mitre.org/techniques/T1071/",
        "description": "Adversaries may communicate using OSI application layer protocols or unexpected outbound channels to avoid detection.",
    },
}


def get_mitre_technique(technique_id: str | None) -> dict | None:
    if not technique_id:
        return None
    return MITRE_TECHNIQUES.get(technique_id)
