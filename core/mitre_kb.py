from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple, Union

MIN_MATCH_SCORE = 0.5
EVENT_ID_BONUS = 0.15
EXTRA_PATTERN_BONUS = 0.08

TACTICS: Tuple[str, ...] = (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
)
TACTIC_ORDER: Dict[str, int] = {name: index for index, name in enumerate(TACTICS)}
SEVERITY_TO_RISK = {"Low": 3, "Medium": 5, "High": 7, "Critical": 9}

PatternSpec = Union[str, Tuple[str, float]]


@dataclass(frozen=True)
class Technique:
    technique_id: str
    name: str
    tactic: str
    description: str
    severity: str
    patterns: Tuple[Tuple["re.Pattern[str]", float], ...]
    event_ids: Tuple[str, ...] = ()

    @property
    def estimated_risk_score(self) -> int:
        """Project-derived 1-10 indicator. Not CVSS."""
        return SEVERITY_TO_RISK[self.severity]


@dataclass(frozen=True)
class TechniqueMatch:
    technique: Technique
    score: float


def _technique(technique_id: str, name: str, tactic: str, severity: str, description: str,
               patterns: Sequence[PatternSpec], event_ids: Sequence[str] = ()) -> Technique:
    compiled = []
    for spec in patterns:
        regex, weight = (spec, 0.7) if isinstance(spec, str) else spec
        compiled.append((re.compile(regex, re.IGNORECASE), weight))
    return Technique(technique_id, name, tactic, description, severity, tuple(compiled), tuple(event_ids))


_INTERNAL_IP = r"(?!10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)"

_TECHNIQUE_LIST: List[Technique] = [
    # ---- Reconnaissance / Resource Development
    _technique("T1595", "Active Scanning", "Reconnaissance", "Low",
               "Adversary probes external infrastructure for exposed services or vulnerabilities.",
               [(r"ET SCAN", 0.75), (r"masscan|zmap|nikto|acunetix|dirbuster|gobuster|wpscan", 0.75)]),
    _technique("T1598", "Phishing for Information", "Reconnaissance", "Medium",
               "Social engineering aimed at collecting identity or account information.",
               [(r"phishing for information|pretext(ing)?|vishing|social engineering (call|attempt)|helpdesk impersonat|carrier impersonat", 0.75)]),
    _technique("T1583.001", "Acquire Infrastructure: Domains", "Resource Development", "Low",
               "Adversary registers domains (often look-alikes) to support later operations.",
               [(r"newly registered domain|typosquat|look-?alike domain", 0.7)]),
    # ---- Initial Access
    _technique("T1190", "Exploit Public-Facing Application", "Initial Access", "High",
               "Exploitation of an internet-facing application or service.",
               [(r"sql ?injection|union select|' or 1=1|xp_cmdshell", 0.8),
                (r"jndi:(ldap|rmi|dns)|log4j|log4shell|struts|shellshock|proxyshell|proxylogon", 0.85),
                (r"\.\./\.\./|path traversal|command injection|remote code execution", 0.7),
                (r"ET WEB_SERVER|ET EXPLOIT|ET WEB_SPECIFIC_APPS|CVE-\d{4}-\d+", 0.7)]),
    _technique("T1566.001", "Phishing: Spearphishing Attachment", "Initial Access", "High",
               "Malicious attachment delivered by email; often an Office document spawning a shell.",
               [(r"spearphish|malicious attachment|phishing attachment|macro-enabled", 0.8),
                (r"^(?=.*(?:ParentProcessName=|parent=)\S*(winword|excel|powerpnt|outlook)\.exe)(?=.*(cmd\.exe|powershell|wscript|mshta|rundll32))", 0.85)]),
    _technique("T1566.002", "Phishing: Spearphishing Link", "Initial Access", "High",
               "Phishing message that directs the victim to a malicious link.",
               [(r"phishing (link|url|site|page)|credential harvest|smishing|malicious link|ET PHISHING", 0.8)]),
    _technique("T1078", "Valid Accounts", "Initial Access", "High",
               "Use of legitimate credentials obtained by the adversary.",
               [(r"valid account|impossible travel|unusual (login|logon|sign-?in)|login from (tor|anonymi[sz]er)", 0.6),
                (r"Accepted \w+ for root from", 0.55)]),
    _technique("T1078.004", "Valid Accounts: Cloud Accounts", "Initial Access", "High",
               "Use of compromised cloud or SaaS identities.",
               [(r"(azure|okta|o365|office ?365|aws|gcp|entra).{0,60}(impossible travel|unfamiliar|anomalous|suspicious) (sign-?in|login|logon)", 0.8),
                (r"ConsoleLogin.{0,80}(unfamiliar|anomal|suspicious)", 0.75)]),
    _technique("T1133", "External Remote Services", "Initial Access", "Medium",
               "Abuse of VPN, RDP gateways or similar remote-access services.",
               [(r"vpn.{0,40}(anomal|unusual|foreign|tor)|external rdp|rdp from (internet|external)", 0.65)]),
    _technique("T1189", "Drive-by Compromise", "Initial Access", "High",
               "Compromise through a visited web page (e.g. watering hole).",
               [(r"drive.by|watering hole|exploit kit|malicious (ad|iframe)|browser exploit|ET CURRENT_EVENTS.{0,40}(EK|exploit kit)", 0.8)]),
    _technique("T1195.002", "Supply Chain Compromise: Software Supply Chain", "Initial Access", "Critical",
               "Compromise of software or updates before they reach the victim.",
               [(r"supply.chain|trojani[sz]ed (update|installer|package)|malicious (package|dependency)|compromised (update|vendor)", 0.8)]),
    # ---- Execution
    _technique("T1059.001", "Command and Scripting Interpreter: PowerShell", "Execution", "High",
               "PowerShell used to run commands or scripts, often encoded or hidden.",
               [(r"powershell(\.exe)?\s+.{0,40}(-e|-enc|-encodedcommand)\b", 0.85),
                (r"downloadstring|invoke-expression|\biex\b\s*\(|-nop\b.{0,30}-w(indow)?\s*hidden|-ep\s+bypass|-executionpolicy\s+bypass|frombase64string", 0.75),
                (r"invoke-mimikatz|invoke-kerberoast|invoke-shellcode|invoke-obfuscation", 0.9)],
               ["4104", "4103"]),
    _technique("T1059.003", "Command and Scripting Interpreter: Windows Command Shell", "Execution", "Medium",
               "cmd.exe used to chain reconnaissance or download commands.",
               [(r"cmd(\.exe)?\s+/c\s+.{0,120}(whoami|net\s|certutil|bitsadmin|curl|wget|powershell|copy\s+\\\\|echo\s+.+>)", 0.6)]),
    _technique("T1059.004", "Command and Scripting Interpreter: Unix Shell", "Execution", "High",
               "Unix shell used for reverse shells or command execution.",
               [(r"bash -i|/dev/tcp/|\bnc(at)? .{0,20}-e\b|mkfifo|python[23]? -c .{0,80}socket|perl -e .{0,60}socket|reverse shell|\bsh -i\b", 0.85)]),
    _technique("T1047", "Windows Management Instrumentation", "Execution", "High",
               "WMI used to execute code locally or remotely.",
               [(r"wmic\s+.{0,60}(process call create|/node)|wmiprvse\.exe.{0,80}(cmd|powershell)|invoke-wmimethod|win32_process.{0,40}create", 0.8)]),
    _technique("T1609", "Container Administration Command", "Execution", "Medium",
               "Commands run inside containers via the container runtime or orchestrator.",
               [(r"docker exec|kubectl exec|crictl exec", 0.55), (r"kubectl exec .{0,60}(/bin/(ba)?sh|--privileged)", 0.75)]),
    _technique("T1204.001", "User Execution: Malicious Link", "Execution", "Medium",
               "User interaction with a malicious link.",
               [(r"user clicked|clicked (on )?(a )?(malicious|phishing)|malicious link (opened|clicked)", 0.7)]),
    _technique("T1204.002", "User Execution: Malicious File", "Execution", "Medium",
               "User opens a malicious file (LNK, ISO, document).",
               [(r"malicious (file|document) (opened|executed)|malware execution detected|ET MALWARE.{0,40}download|\.lnk\b.{0,60}(cmd|powershell)", 0.7)]),
    # ---- Persistence
    _technique("T1547.001", "Boot or Logon Autostart: Registry Run Keys", "Persistence", "Medium",
               "Registry Run keys or Startup folder used to run a payload at logon.",
               [(r"CurrentVersion\\Run(Once)?\b", 0.75), (r"reg(\.exe)?\s+add\s.{0,120}\\Run\b", 0.8),
                (r"Startup\\.{0,60}\.(exe|lnk|bat|vbs|js)", 0.7)], ["13"]),
    _technique("T1543.003", "Create or Modify System Process: Windows Service", "Persistence", "High",
               "A new Windows service is installed to run attacker code.",
               [(r"sc(\.exe)?\s+create\s.{0,80}binpath", 0.8),
                (r"service (was )?installed.{0,200}(%COMSPEC%|cmd\.exe\s+/c|powershell|\\temp\\|\\programdata\\|\\users\\public\\)", 0.8),
                (r"New-Service.{0,60}-BinaryPathName", 0.75)], ["7045", "4697"]),
    _technique("T1053.005", "Scheduled Task/Job: Scheduled Task", "Persistence", "Medium",
               "A scheduled task is created to run attacker code.",
               [(r"schtasks.{0,30}/create.{0,200}(powershell|cmd\s|\\temp\\|appdata|programdata|\.vbs|\.js|http)", 0.8),
                (r"schtasks.{0,30}/create", 0.45)], ["4698"]),
    _technique("T1053.003", "Scheduled Task/Job: Cron", "Persistence", "Medium",
               "Cron entries used for persistence on Linux/Unix.",
               [(r"crontab\s+-|/etc/cron\.(d|daily|hourly)/", 0.55),
                (r"\*/?\d* \* \* \* \*.{0,40}(curl|wget|bash|nc )|cron.{0,60}(curl|wget)\s", 0.8)]),
    _technique("T1136.001", "Create Account: Local Account", "Persistence", "Medium",
               "A local account is created for persistent access.",
               [(r"net1?\s+user\s+\S+\s+\S*\s*/add", 0.85), (r"\buseradd\b|\badduser\b", 0.6),
                (r"A user account was created", 0.3)], ["4720"]),
    _technique("T1098", "Account Manipulation", "Persistence", "High",
               "Account permissions or group membership are modified.",
               [(r"added to (the )?(domain admins|administrators|enterprise admins)|GroupName=(Domain Admins|Administrators|Enterprise Admins)", 0.8),
                (r"usermod\s+-a?G\s*(sudo|wheel)|add member to role", 0.75)], ["4728", "4732", "4756"]),
    _technique("T1505.003", "Server Software Component: Web Shell", "Persistence", "Critical",
               "A web shell is planted on a web server.",
               [(r"web ?shell|c99\.php|china chopper|cmd\.(jsp|aspx|php)|eval\(\$_(post|request)", 0.8),
                (r"^(?=.*w3wp\.exe)(?=.*(cmd\.exe|powershell|whoami))|(apache2|httpd|nginx|php-fpm).{0,60}spawn.{0,40}(sh|bash)", 0.85)]),
    _technique("T1219", "Remote Access Software", "Command and Control", "Medium",
               "Legitimate remote-access tools abused for control.",
               [(r"anydesk|teamviewer|screenconnect|rustdesk|remote access (tool|software) (installed|detected)", 0.55)]),
    # ---- Privilege Escalation
    _technique("T1068", "Exploitation for Privilege Escalation", "Privilege Escalation", "High",
               "A software vulnerability is exploited to gain higher privileges.",
               [(r"privilege escalation|dirty ?pipe|pwnkit|printnightmare|juicypotato|sweetpotato|godpotato|\bpotato\b", 0.75)]),
    _technique("T1548.002", "Abuse Elevation Control Mechanism: Bypass UAC", "Privilege Escalation", "High",
               "UAC bypass technique to run elevated without a prompt.",
               [(r"fodhelper|uac bypass|ms-settings\\shell\\open|computerdefaults|sdclt", 0.8)]),
    _technique("T1611", "Escape to Host", "Privilege Escalation", "Critical",
               "Container breakout to the underlying host.",
               [(r"container escape|nsenter\s+(-t|--target)|docker\.sock|--privileged|cgroup release_agent", 0.7)]),
    # ---- Defense Evasion
    _technique("T1562.001", "Impair Defenses: Disable or Modify Tools", "Defense Evasion", "High",
               "Security tooling (AV/EDR/logging) is disabled or tampered with.",
               [(r"Set-MpPreference\s+-Disable|DisableRealtimeMonitoring|sc(\.exe)?\s+(stop|config)\s+(windefend|sense|wdnisdrv|mssense)", 0.85),
                (r"(taskkill|net stop).{0,60}(defender|antivirus|edr|sysmon|csfalcon|cbdefense)|security tool(s)? (disabled|tampered)|tamper protection.{0,20}(disabled|off)", 0.8),
                (r"systemctl (stop|disable) (auditd|falcon-sensor|wazuh)|auditpol.{0,30}/(clear|disable)", 0.8)]),
    _technique("T1070.001", "Indicator Removal: Clear Windows Event Logs", "Defense Evasion", "High",
               "Windows event logs are cleared to hide activity.",
               [(r"wevtutil(\.exe)?\s+(cl|clear-log)|Clear-EventLog|audit log was cleared|event log was cleared", 0.9)], ["1102", "104"]),
    _technique("T1070.003", "Indicator Removal: Clear Command History", "Defense Evasion", "Medium",
               "Shell history is cleared or disabled.",
               [(r"history -c|unset HISTFILE|HISTSIZE=0|rm\s+.{0,20}\.bash_history|Clear-History|ln -sf /dev/null .{0,30}history", 0.75)]),
    _technique("T1027", "Obfuscated Files or Information", "Defense Evasion", "Medium",
               "Payloads are encoded or obfuscated.",
               [(r"obfuscat|base64 -d\s*\|\s*(ba)?sh|certutil.{0,40}-decode", 0.65)]),
    _technique("T1055", "Process Injection", "Defense Evasion", "High",
               "Code is injected into another process.",
               [(r"process injection|CreateRemoteThread|VirtualAllocEx|WriteProcessMemory|process hollowing|reflective (dll|load)", 0.8)], ["8"]),
    _technique("T1218.005", "System Binary Proxy Execution: Mshta", "Defense Evasion", "High",
               "mshta.exe used to run remote or script content.",
               [(r"mshta(\.exe)?\s+.{0,80}(http|javascript:|vbscript:|\.hta)", 0.85)]),
    _technique("T1218.011", "System Binary Proxy Execution: Rundll32", "Defense Evasion", "Medium",
               "rundll32.exe used to proxy execution of malicious code.",
               [(r"rundll32(\.exe)?\s+.{0,80}(javascript:|\\temp\\|\\appdata\\|\\programdata\\)", 0.7)]),
    # ---- Credential Access
    _technique("T1003.001", "OS Credential Dumping: LSASS Memory", "Credential Access", "Critical",
               "Credentials are extracted from LSASS process memory.",
               [(r"mimikatz|sekurlsa|nanodump|dumpert|lsadump::", 0.95),
                (r"procdump.{0,60}lsass|comsvcs\.dll.{0,40}minidump|MiniDump.{0,40}lsass", 0.9),
                (r"TargetImage=\S*lsass\.exe.{0,80}GrantedAccess=0x(1010|1410|1438|1fffff)", 0.85),
                (r"\blsass\b.{0,30}(dump|memory read)", 0.7)], ["10"]),
    _technique("T1003.002", "OS Credential Dumping: Security Account Manager", "Credential Access", "High",
               "Local account hashes are extracted from the SAM hive.",
               [(r"reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|secretsdump|lsadump::sam", 0.85)]),
    _technique("T1003.003", "OS Credential Dumping: NTDS", "Credential Access", "Critical",
               "The Active Directory database (ntds.dit) is copied or extracted.",
               [(r"ntds\.dit|ntdsutil.{0,60}(ifm|snapshot|create full)|Install From Media", 0.9)]),
    _technique("T1003.006", "OS Credential Dumping: DCSync", "Credential Access", "Critical",
               "Directory replication is abused to pull credentials from a DC.",
               [(r"dcsync|lsadump::dcsync|DS-Replication-Get-Changes|1131f6a[ad]", 0.9)], ["4662"]),
    _technique("T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", "Credential Access", "High",
               "Linux credential files are read.",
               [(r"cat\s+/etc/shadow|/etc/shadow\b.{0,20}(read|copy|accessed)", 0.75)]),
    _technique("T1110", "Brute Force", "Credential Access", "Medium",
               "Repeated authentication attempts to guess credentials.",
               [(r"brute.?force|multiple failed (login|logon|authentication)|hydra|medusa|ncrack", 0.75),
                (r"Failed password for (invalid user )?\S+ from", 0.55),
                (r"An account failed to log on", 0.4)], ["4625"]),
    _technique("T1110.003", "Brute Force: Password Spraying", "Credential Access", "High",
               "One or few passwords are tried against many accounts.",
               [(r"password spray|spraying|multiple accounts.{0,40}failed", 0.85)]),
    _technique("T1110.004", "Brute Force: Credential Stuffing", "Credential Access", "High",
               "Leaked credentials are replayed against a service.",
               [(r"credential stuffing|stuffing|automated login|botnet login", 0.85)]),
    _technique("T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting", "Credential Access", "High",
               "Service tickets are requested to crack service-account passwords offline.",
               [(r"kerberoast|GetUserSPNs", 0.95),
                (r"Kerberos service ticket.{0,300}TicketEncryptionType=0x17", 0.6)], ["4769"]),
    _technique("T1555", "Credentials from Password Stores", "Credential Access", "High",
               "Credentials are read from browsers, vaults or wallets.",
               [(r"vaultcmd|lazagne|logins\.json|key[34]\.db|Login Data\b|CryptUnprotectData|wallet\.dat|keychain dump", 0.75)]),
    _technique("T1539", "Steal Web Session Cookie", "Credential Access", "High",
               "Session cookies are stolen to bypass authentication.",
               [(r"session cookie|cookies\.sqlite|cookie theft|stolen (session|token)", 0.7)]),
    _technique("T1528", "Steal Application Access Token", "Credential Access", "High",
               "OAuth or access tokens are obtained or abused.",
               [(r"illicit consent|suspicious app consent|oauth.{0,40}(consent|grant).{0,40}(malicious|suspicious|unrecognized)|refresh token.{0,20}(abuse|replay)", 0.8)]),
    _technique("T1111", "Multi-Factor Authentication Interception", "Credential Access", "High",
               "MFA is bypassed via fatigue, interception or SIM swapping.",
               [(r"mfa (fatigue|bombing|interception)|otp.{0,30}(intercept|redirect)|multiple mfa (prompts|requests)", 0.8),
                (r"sim.?swap|number port(ed)?.?out|port-out", 0.7)]),
    # ---- Discovery
    _technique("T1087.002", "Account Discovery: Domain Account", "Discovery", "Medium",
               "Domain accounts are enumerated.",
               [(r"net1?\s+user\s+.{0,40}/domain|dsquery\s+user|get-aduser|adfind|bloodhound|sharphound|ldapsearch", 0.75)]),
    _technique("T1069.001", "Permission Groups Discovery: Local Groups", "Discovery", "Low",
               "Local groups and privileges are enumerated.",
               [(r"net1?\s+localgroup\s+administrators|get-localgroupmember|whoami\s+/groups", 0.65)]),
    _technique("T1069.002", "Permission Groups Discovery: Domain Groups", "Discovery", "Medium",
               "Domain groups such as Domain Admins are enumerated.",
               [(r"net1?\s+group\s+.{0,30}(domain admins|enterprise admins|domain controllers)|get-adgroupmember|dsquery group", 0.8)]),
    _technique("T1018", "Remote System Discovery", "Discovery", "Medium",
               "Other hosts on the network are enumerated.",
               [(r"net1?\s+view|nltest\s+/dclist|\barp\s+-a\b|get-adcomputer|nbtscan|dsquery computer|for /L %\w in .{0,40}ping", 0.7)]),
    _technique("T1082", "System Information Discovery", "Discovery", "Low",
               "Host and OS details are gathered.",
               [(r"\bsysteminfo\b|hostnamectl|uname -a|wmic (os|computersystem)|Get-ComputerInfo", 0.5)]),
    _technique("T1033", "System Owner/User Discovery", "Discovery", "Low",
               "The current user and privileges are identified.",
               [(r"\bwhoami(\.exe)?\b", 0.5)]),
    _technique("T1046", "Network Service Discovery", "Discovery", "Medium",
               "Internal hosts are scanned for open services.",
               [(r"internal (port|host) scan|portscan internal|\bnmap\b", 0.65),
                (r"netscan|advanced_ip_scanner|softperfect|port scan detected|SYN scan", 0.7)]),
    _technique("T1613", "Container and Resource Discovery", "Discovery", "Medium",
               "Containers, pods and secrets are enumerated.",
               [(r"docker (ps|images|inspect|info)\b|kubectl get (pods|nodes)|crictl (ps|pods)", 0.55),
                (r"kubectl get secrets|/api/v1/(pods|secrets)|kubelet.{0,20}10250", 0.75)]),
    # ---- Lateral Movement
    _technique("T1021.002", "Remote Services: SMB/Windows Admin Shares", "Lateral Movement", "High",
               "Admin shares or PsExec-style tooling used to move between hosts.",
               [(r"psexec|PSEXESVC|paexec|smbexec|wmiexec|impacket", 0.85),
                (r"\\(ADMIN|C)\$|SMB admin share", 0.75)], ["5140"]),
    _technique("T1021.001", "Remote Services: Remote Desktop Protocol", "Lateral Movement", "Medium",
               "RDP used to log on to other systems.",
               [(r"rdp (session|logon|connection)|mstsc(\.exe)?\s+/v|xfreerdp", 0.7), (r"LogonType=10\b", 0.55)]),
    _technique("T1021.006", "Remote Services: Windows Remote Management", "Lateral Movement", "Medium",
               "WinRM/PowerShell remoting used for remote execution.",
               [(r"winrm|enter-pssession|new-pssession|invoke-command\s+.{0,60}-computername|wsmprovhost|evil-winrm", 0.7)]),
    _technique("T1021.004", "Remote Services: SSH", "Lateral Movement", "Medium",
               "SSH hops between internal Linux hosts.",
               [(r"ssh\s+-o\s+StrictHostKeyChecking=no\s+\S+@(10\.|192\.168\.|172\.)|sshpass", 0.6)]),
    _technique("T1550.002", "Use Alternate Authentication Material: Pass the Hash", "Lateral Movement", "Critical",
               "NTLM hashes are used to authenticate without the password.",
               [(r"pass.the.hash|sekurlsa::pth|pth-winexe|ntlm relay|overpass", 0.85)]),
    _technique("T1570", "Lateral Tool Transfer", "Lateral Movement", "Medium",
               "Tools are copied between internal systems.",
               [(r"copy\s+\S+\s+\\\\[\w.-]+\\(c|admin)\$|xcopy\s.{0,40}\\\\|scp\s+\S+\s+\S+@(10\.|192\.168\.)", 0.7)]),
    # ---- Collection
    _technique("T1005", "Data from Local System", "Collection", "Medium",
               "Files of interest are searched for and read on the host.",
               [(r"findstr\s+/[si]+\s+.{0,40}(password|pass|secret)|dir\s+/s\s+.{0,60}\*\.(docx?|xlsx?|pdf|kdbx|pst)", 0.75),
                (r"find / -name .{0,20}(id_rsa|\.pem|\.kdbx)|Get-ChildItem.{0,40}-Recurse.{0,40}\.(docx|xlsx|pdf)", 0.7)]),
    _technique("T1560.001", "Archive Collected Data: Archive via Utility", "Collection", "Medium",
               "Data is compressed (often password-protected) before exfiltration.",
               [(r"(7z|rar|zip|tar)\S*\s.{0,120}(staging|\\programdata\\|\\users\\public|/tmp/|\\temp\\|\s-p\S+|\s-hp\S+)", 0.8),
                (r"Compress-Archive|makecab", 0.45)]),
    _technique("T1074.001", "Data Staged: Local Data Staging", "Collection", "Medium",
               "Data is gathered in a staging directory prior to exfiltration.",
               [(r"staging|stage[d]? (data|files)|mkdir\s+.{0,20}staging", 0.65),
                (r"\\Users\\Public\\.{0,40}\.(zip|7z|rar)|/tmp/\.[a-z]+/", 0.65)]),
    _technique("T1114", "Email Collection", "Collection", "High",
               "Mailbox content is exported or bulk-accessed.",
               [(r"New-MailboxExportRequest|mailbox export|\.pst\b|Search-Mailbox|MailItemsAccessed.{0,40}(bulk|anomal)|bulk mailbox access", 0.7)]),
    _technique("T1114.003", "Email Collection: Email Forwarding Rule", "Collection", "High",
               "A hidden inbox or forwarding rule sends mail to the adversary.",
               [(r"inbox rule|New-InboxRule|ForwardingSmtpAddress|mail forwarding rule|auto-?forward(ing)? rule|hidden rule", 0.85)]),
    # ---- Command and Control
    _technique("T1071.001", "Application Layer Protocol: Web Protocols", "Command and Control", "High",
               "C2 traffic hidden in HTTP/HTTPS.",
               [(r"cobalt ?strike|beacon(ing)?|ET MALWARE|ET TROJAN|ET CNC|c2 (traffic|server|callback)|command.and.control|meterpreter|sliver|havoc", 0.8),
                (r"suspicious user.agent|periodic (http|https) (callback|connection)", 0.7)]),
    _technique("T1071.004", "Application Layer Protocol: DNS", "Command and Control", "High",
               "C2 or data transfer tunnelled inside DNS.",
               [(r"dns tunnel|dnscat|iodine|ET DNS.{0,40}(tunnel|excessive)|excessive dns|dns exfil|high.entropy (domain|dns)|\bDGA\b", 0.85)]),
    _technique("T1105", "Ingress Tool Transfer", "Command and Control", "Medium",
               "Tools or payloads are downloaded onto the victim.",
               [(r"certutil(\.exe)?\s+.{0,40}-urlcache|bitsadmin(\.exe)?\s+.{0,40}/transfer|Invoke-WebRequest.{0,80}-OutFile|DownloadFile\(", 0.8),
                (r"(curl|wget)\s+.{0,80}https?://\S+.{0,40}(-o|-O|\|\s*(ba)?sh)|wget\s+https?://", 0.75)]),
    _technique("T1572", "Protocol Tunneling", "Command and Control", "High",
               "Traffic is tunnelled through another protocol.",
               [(r"chisel|ngrok|ssh\s+-[RLD]\s+\d+|plink.{0,30}-R|\bfrp[cs]\b|ligolo|socat.{0,20}tcp-listen|proxychains", 0.8)]),
    # ---- Exfiltration
    _technique("T1041", "Exfiltration Over C2 Channel", "Exfiltration", "High",
               "Data leaves through the existing C2 channel.",
               [(r"exfiltration over c2|data (sent|uploaded) to c2|large (outbound|upload) to (c2|malicious)", 0.8),
                (r"\bexfil(tration)?\b", 0.55)]),
    _technique("T1048", "Exfiltration Over Alternative Protocol", "Exfiltration", "High",
               "Data leaves via FTP, DNS, SMTP, SCP or similar.",
               [(r"exfil.{0,40}(ftp|dns|icmp|smtp)|data exfiltration|threat=[^,]*exfil|unusual outbound (transfer|volume)|large outbound transfer", 0.75),
                (r"scp\s+\S+\.(zip|7z|tar\.gz|tgz|gz)\s+\S+@" + _INTERNAL_IP, 0.8),
                (r"curl\s+.{0,60}(-T|--upload-file|-F\s+file=)", 0.75)]),
    _technique("T1567.002", "Exfiltration to Cloud Storage", "Exfiltration", "High",
               "Data is uploaded to attacker-controlled cloud storage.",
               [(r"rclone|mega\.nz|megasync|transfer\.sh|anonfiles|file\.io|pastebin", 0.85),
                (r"cloud storage", 0.6)]),
    # ---- Impact
    _technique("T1486", "Data Encrypted for Impact", "Impact", "Critical",
               "Files are encrypted, typically for ransom.",
               [(r"ransom(ware)?|HOW_TO_(DECRYPT|RECOVER)|DECRYPT_INSTRUCTIONS|your files (have been|are) encrypted|mass (file )?(rename|encrypt)", 0.85),
                (r"\.(locked|lockbit|blackcat|akira|encrypted)\b", 0.7)]),
    _technique("T1490", "Inhibit System Recovery", "Impact", "Critical",
               "Backups and shadow copies are destroyed to prevent recovery.",
               [(r"vssadmin(\.exe)?\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit.{0,60}recoveryenabled\s+no|wbadmin\s+delete\s+(catalog|backup)|shadow copies? (deleted|removed)", 0.9)]),
    _technique("T1489", "Service Stop", "Impact", "High",
               "Critical services (databases, backup) are stopped.",
               [(r"(net stop|sc(\.exe)? stop|Stop-Service).{0,40}(sql|mssql|veeam|backup|exchange|oracle|vss|mysql)", 0.8)]),
    _technique("T1485", "Data Destruction", "Impact", "Critical",
               "Data is irreversibly destroyed.",
               [(r"sdelete|cipher\s+/w|\bwiper\b|dd if=/dev/(zero|urandom) of=/dev/|data destruction", 0.8)]),
    _technique("T1496", "Resource Hijacking", "Impact", "Medium",
               "Compute resources are hijacked, e.g. for cryptomining.",
               [(r"xmrig|monero|stratum\+tcp|cryptomin(er|ing)|coinhive|minerd|kdevtmpfsi|kinsing|mining pool", 0.85)]),
    _technique("T1657", "Financial Theft", "Impact", "Critical",
               "Funds are diverted through fraud or wallet draining.",
               [(r"wire transfer|payment redirect|invoice fraud|fraudulent (payment|transfer|invoice)|wallet drain|unauthorized (transfer|withdrawal)|bank details changed", 0.8)]),
]

KNOWLEDGE_BASE: Dict[str, Technique] = {tech.technique_id: tech for tech in _TECHNIQUE_LIST}


def get_technique(technique_id: str) -> Optional[Technique]:
    return KNOWLEDGE_BASE.get(technique_id)


def techniques_for_tactic(tactic: str) -> List[Technique]:
    return [tech for tech in _TECHNIQUE_LIST if tech.tactic == tactic]


def score_technique(technique: Technique, text: str, event_id: Optional[str]) -> float:
    matched_weights = [weight for regex, weight in technique.patterns if regex.search(text)]
    if not matched_weights:
        return 0.0
    score = max(matched_weights) + EXTRA_PATTERN_BONUS * (len(matched_weights) - 1)
    if event_id and event_id in technique.event_ids:
        score += EVENT_ID_BONUS
    return min(score, 1.0)


def classify_text(text: str, event_id: Optional[str] = None) -> Optional[TechniqueMatch]:
    """Return the strongest technique above MIN_MATCH_SCORE, or None (UNMATCHED)."""
    if not text:
        return None
    best: Optional[TechniqueMatch] = None
    for technique in _TECHNIQUE_LIST:
        score = score_technique(technique, text, event_id)
        if score < MIN_MATCH_SCORE:
            continue
        if best is None or _is_better(technique, score, best):
            best = TechniqueMatch(technique, score)
    return best


def _is_better(candidate: Technique, score: float, incumbent: TechniqueMatch) -> bool:
    if abs(score - incumbent.score) > 1e-9:
        return score > incumbent.score
    specificity = ("." in candidate.technique_id, candidate.technique_id)
    return specificity > ("." in incumbent.technique.technique_id, incumbent.technique.technique_id)
