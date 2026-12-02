package main

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// ====================================================================
//  CATALOG (tool-specific knowledge base)
// ====================================================================

var catalog = []CatalogEntry{
	{
		ID: "LAT-SMB", Name: "SMB lateral (PsExec/smbexec)", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.002", Severity: "high",
		Summary:   "Remote service create over SMB.",
		Detail:    "Remote service create over SMB. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SMB lateral (PsExec/smbexec)", "# MITRE T1021.002"},
		Markers:   []string{"psexec|smbexec|services\\.exe.*cmd"},
		Detection: []string{"Hunt markers of SMB lateral (PsExec/smbexec)", "Map to T1021.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-WMI", Name: "WMI lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1047", Severity: "high",
		Summary:   "wmic / Invoke-WmiMethod remote exec.",
		Detail:    "wmic / Invoke-WmiMethod remote exec. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WMI lateral", "# MITRE T1047"},
		Markers:   []string{"Invoke-WmiMethod|wmic\\s+/node:", "Win32_Process.*Create"},
		Detection: []string{"Hunt markers of WMI lateral", "Map to T1047", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1047"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-WINRM", Name: "WinRM / PSRemoting", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.006", Severity: "high",
		Summary:   "Enter-PSSession / Invoke-Command.",
		Detail:    "Enter-PSSession / Invoke-Command. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WinRM / PSRemoting", "# MITRE T1021.006"},
		Markers:   []string{"Enter-PSSession|Invoke-Command\\s+-ComputerName", "winrm\\s+"},
		Detection: []string{"Hunt markers of WinRM / PSRemoting", "Map to T1021.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.006"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-RDP", Name: "RDP lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.001", Severity: "medium",
		Summary:   "Interactive RDP to next host.",
		Detail:    "Interactive RDP to next host. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# RDP lateral", "# MITRE T1021.001"},
		Markers:   []string{"mstsc|xfreerdp|rdesktop|\\bRDP\\b"},
		Detection: []string{"Hunt markers of RDP lateral", "Map to T1021.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.001"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SSH", Name: "SSH lateral", Category: "Lateral", Platform: "linux",
		Tactic: "TA0008", Technique: "T1021.004", Severity: "medium",
		Summary:   "SSH hop with key/password.",
		Detail:    "SSH hop with key/password. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SSH lateral", "# MITRE T1021.004"},
		Markers:   []string{"ssh\\s+\\w+@|scp\\s+"},
		Detection: []string{"Hunt markers of SSH lateral", "Map to T1021.004", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.004"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-DCOM", Name: "DCOM lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.003", Severity: "high",
		Summary:   "MMC/ShellWindows/ShellBrowserWindow DCOM.",
		Detail:    "MMC/ShellWindows/ShellBrowserWindow DCOM. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DCOM lateral", "# MITRE T1021.003"},
		Markers:   []string{"DCOM|MMC20\\.Application|ShellWindows"},
		Detection: []string{"Hunt markers of DCOM lateral", "Map to T1021.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.003"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-PTH", Name: "Pass-the-Hash", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1550.002", Severity: "critical",
		Summary:   "NTLM hash reuse for lateral.",
		Detail:    "NTLM hash reuse for lateral. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Pass-the-Hash", "# MITRE T1550.002"},
		Markers:   []string{"pass.?the.?hash|\\bPtH\\b|sekurlsa::pth|aes256.?hash"},
		Detection: []string{"Hunt markers of Pass-the-Hash", "Map to T1550.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1550.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-PTT", Name: "Pass-the-Ticket", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1550.003", Severity: "critical",
		Summary:   "Kerberos TGT/TGS reuse.",
		Detail:    "Kerberos TGT/TGS reuse. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Pass-the-Ticket", "# MITRE T1550.003"},
		Markers:   []string{"pass.?the.?ticket|\\bPtT\\b|kirbi|Rubeus.*(ptt|asktgt)"},
		Detection: []string{"Hunt markers of Pass-the-Ticket", "Map to T1550.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1550.003"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-OVERPS", Name: "Over-Pass-the-Hash", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1550.002", Severity: "high",
		Summary:   "Hash -> TGT via Kerberos.",
		Detail:    "Hash -> TGT via Kerberos. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Over-Pass-the-Hash", "# MITRE T1550.002"},
		Markers:   []string{"over.?pass.?the.?hash|Rubeus.*asktgt.*/rc4"},
		Detection: []string{"Hunt markers of Over-Pass-the-Hash", "Map to T1550.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1550.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SC", Name: "sc remote service", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1543.003", Severity: "high",
		Summary:   "sc \\\\host create/start.",
		Detail:    "sc \\\\host create/start. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# sc remote service", "# MITRE T1543.003"},
		Markers:   []string{"sc\\s+\\\\\\\\\\\\\\\\", "CreateService"},
		Detection: []string{"Hunt markers of sc remote service", "Map to T1543.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1543.003"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SCHTASKS", Name: "Remote scheduled task", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1053.005", Severity: "high",
		Summary:   "schtasks /S remote.",
		Detail:    "schtasks /S remote. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Remote scheduled task", "# MITRE T1053.005"},
		Markers:   []string{"schtasks\\s+/S\\s+", "Register-ScheduledTask.*-CimSession"},
		Detection: []string{"Hunt markers of Remote scheduled task", "Map to T1053.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1053.005"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-AT", Name: "Remote at job", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1053.002", Severity: "low",
		Summary:   "Legacy at \\\\host.",
		Detail:    "Legacy at \\\\host. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Remote at job", "# MITRE T1053.002"},
		Markers:   []string{"\\bat\\s+\\\\\\\\\\\\\\\\"},
		Detection: []string{"Hunt markers of Remote at job", "Map to T1053.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1053.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-WINRS", Name: "winrs remote shell", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.006", Severity: "medium",
		Summary:   "winrs -r:host.",
		Detail:    "winrs -r:host. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# winrs remote shell", "# MITRE T1021.006"},
		Markers:   []string{"winrs\\s+-r:"},
		Detection: []string{"Hunt markers of winrs remote shell", "Map to T1021.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.006"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SMBEXEC", Name: "smbexec / atexec", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.002", Severity: "high",
		Summary:   "Impacket smbexec/atexec style.",
		Detail:    "Impacket smbexec/atexec style. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# smbexec / atexec", "# MITRE T1021.002"},
		Markers:   []string{"smbexec|atexec|impacket"},
		Detection: []string{"Hunt markers of smbexec / atexec", "Map to T1021.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-WMIEXEC", Name: "wmiexec", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1047", Severity: "high",
		Summary:   "Impacket wmiexec.",
		Detail:    "Impacket wmiexec. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# wmiexec", "# MITRE T1047"},
		Markers:   []string{"wmiexec"},
		Detection: []string{"Hunt markers of wmiexec", "Map to T1047", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1047"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-PSREMOTE", Name: "PowerShell remoting fan-out", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.006", Severity: "medium",
		Summary:   "Invoke-Command -ComputerName (list).",
		Detail:    "Invoke-Command -ComputerName (list). For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# PowerShell remoting fan-out", "# MITRE T1021.006"},
		Markers:   []string{"Invoke-Command\\s+-ComputerName\\s+\\("},
		Detection: []string{"Hunt markers of PowerShell remoting fan-out", "Map to T1021.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.006"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-ADMINSHARE", Name: "Admin share copy+exec", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.002", Severity: "high",
		Summary:   "Copy to ADMIN$/C$ then remote exec.",
		Detail:    "Copy to ADMIN$/C$ then remote exec. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Admin share copy+exec", "# MITRE T1021.002"},
		Markers:   []string{"\\\\\\\\\\\\\\\\[^\\\\\\\\]+\\\\\\\\(ADMIN\\$|C\\$)", "copy\\s+.*\\\\\\\\\\\\\\\\"},
		Detection: []string{"Hunt markers of Admin share copy+exec", "Map to T1021.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-GPO", Name: "GPO immediate task lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1484.001", Severity: "critical",
		Summary:   "Push immediate scheduled task via GPO.",
		Detail:    "Push immediate scheduled task via GPO. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# GPO immediate task lateral", "# MITRE T1484.001"},
		Markers:   []string{"Immediate.?Task|GPO.*schtask"},
		Detection: []string{"Hunt markers of GPO immediate task lateral", "Map to T1484.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1484.001"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-MSSQL", Name: "MSSQL linked server / xp_cmdshell", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1505.001", Severity: "high",
		Summary:   "Linked server hop or xp_cmdshell.",
		Detail:    "Linked server hop or xp_cmdshell. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# MSSQL linked server / xp_cmdshell", "# MITRE T1505.001"},
		Markers:   []string{"xp_cmdshell|OPENQUERY|linked.?server"},
		Detection: []string{"Hunt markers of MSSQL linked server / xp_cmdshell", "Map to T1505.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1505.001"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-DCOM-SHELL", Name: "DCOM ShellBrowserWindow", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.003", Severity: "high",
		Summary:   "ShellBrowserWindow.Document.Application.Service.",
		Detail:    "ShellBrowserWindow.Document.Application.Service. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DCOM ShellBrowserWindow", "# MITRE T1021.003"},
		Markers:   []string{"ShellBrowserWindow|ShellWindows"},
		Detection: []string{"Hunt markers of DCOM ShellBrowserWindow", "Map to T1021.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.003"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-RDP-HIJACK", Name: "RDP session hijack", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1563.002", Severity: "high",
		Summary:   "tscon session hijack as SYSTEM.",
		Detail:    "tscon session hijack as SYSTEM. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# RDP session hijack", "# MITRE T1563.002"},
		Markers:   []string{"tscon\\s+\\d+", "session.?hijack"},
		Detection: []string{"Hunt markers of RDP session hijack", "Map to T1563.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1563.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SSH-AGENT", Name: "SSH agent forwarding abuse", Category: "Lateral", Platform: "linux",
		Tactic: "TA0008", Technique: "T1550", Severity: "medium",
		Summary:   "Abuse forwarded agent to hop.",
		Detail:    "Abuse forwarded agent to hop. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SSH agent forwarding abuse", "# MITRE T1550"},
		Markers:   []string{"SSH_AUTH_SOCK|ForwardAgent"},
		Detection: []string{"Hunt markers of SSH agent forwarding abuse", "Map to T1550", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1550"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-KERBEROS", Name: "Kerberos delegation lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1550.003", Severity: "high",
		Summary:   "S4U2Proxy / constrained delegation hop.",
		Detail:    "S4U2Proxy / constrained delegation hop. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Kerberos delegation lateral", "# MITRE T1550.003"},
		Markers:   []string{"S4U2Proxy|S4U2Self|constrained.?delegation"},
		Detection: []string{"Hunt markers of Kerberos delegation lateral", "Map to T1550.003", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1550.003"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-CERT", Name: "ADCS certificate lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1649", Severity: "high",
		Summary:   "ESC1/ESC8 cert -> auth as other user.",
		Detail:    "ESC1/ESC8 cert -> auth as other user. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# ADCS certificate lateral", "# MITRE T1649"},
		Markers:   []string{"ESC[18]\\b|certipy|ADCS"},
		Detection: []string{"Hunt markers of ADCS certificate lateral", "Map to T1649", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1649"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-RELAY", Name: "NTLM relay lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1557.001", Severity: "critical",
		Summary:   "ntlmrelayx to SMB/LDAP/HTTP.",
		Detail:    "ntlmrelayx to SMB/LDAP/HTTP. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# NTLM relay lateral", "# MITRE T1557.001"},
		Markers:   []string{"ntlmrelayx|coerce|PrinterBug|PetitPotam"},
		Detection: []string{"Hunt markers of NTLM relay lateral", "Map to T1557.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1557.001"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-COERCE", Name: "Auth coerce (PetitPotam etc)", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1187", Severity: "high",
		Summary:   "Force auth to attacker listener.",
		Detail:    "Force auth to attacker listener. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Auth coerce (PetitPotam etc)", "# MITRE T1187"},
		Markers:   []string{"PetitPotam|PrinterBug|DFSCoerce|SpoolSample"},
		Detection: []string{"Hunt markers of Auth coerce (PetitPotam etc)", "Map to T1187", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1187"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-GOLDEN", Name: "Golden ticket lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1558.001", Severity: "critical",
		Summary:   "Forged TGT for domain-wide access.",
		Detail:    "Forged TGT for domain-wide access. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Golden ticket lateral", "# MITRE T1558.001"},
		Markers:   []string{"golden.?ticket|kerberos::golden"},
		Detection: []string{"Hunt markers of Golden ticket lateral", "Map to T1558.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1558.001"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SILVER", Name: "Silver ticket lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1558.002", Severity: "critical",
		Summary:   "Forged service ticket.",
		Detail:    "Forged service ticket. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Silver ticket lateral", "# MITRE T1558.002"},
		Markers:   []string{"silver.?ticket|kerberos::silver"},
		Detection: []string{"Hunt markers of Silver ticket lateral", "Map to T1558.002", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1558.002"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-DCCS", Name: "DCC / cached cred reuse", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1003.005", Severity: "medium",
		Summary:   "Cached domain creds for offline crack/reuse.",
		Detail:    "Cached domain creds for offline crack/reuse. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# DCC / cached cred reuse", "# MITRE T1003.005"},
		Markers:   []string{"DCC2|msv:|cached.?credential"},
		Detection: []string{"Hunt markers of DCC / cached cred reuse", "Map to T1003.005", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1003.005"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-BROWSER", Name: "Browser session cookie steal", Category: "Lateral", Platform: "cross",
		Tactic: "TA0008", Technique: "T1539", Severity: "medium",
		Summary:   "Steal cookies for SaaS lateral.",
		Detail:    "Steal cookies for SaaS lateral. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Browser session cookie steal", "# MITRE T1539"},
		Markers:   []string{"cookie.?steal|session.?token"},
		Detection: []string{"Hunt markers of Browser session cookie steal", "Map to T1539", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1539"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-CLOUD", Name: "Cloud IAM lateral", Category: "Lateral", Platform: "cross",
		Tactic: "TA0008", Technique: "T1021", Severity: "high",
		Summary:   "AWS/Azure/GCP role assumption hop.",
		Detail:    "AWS/Azure/GCP role assumption hop. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Cloud IAM lateral", "# MITRE T1021"},
		Markers:   []string{"sts:AssumeRole|az\\s+account|gcloud\\s+auth"},
		Detection: []string{"Hunt markers of Cloud IAM lateral", "Map to T1021", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-K8S", Name: "Kubernetes lateral", Category: "Lateral", Platform: "linux",
		Tactic: "TA0008", Technique: "T1021", Severity: "high",
		Summary:   "SA token -> other namespace/node.",
		Detail:    "SA token -> other namespace/node. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Kubernetes lateral", "# MITRE T1021"},
		Markers:   []string{"kubectl\\s+auth|serviceaccount"},
		Detection: []string{"Hunt markers of Kubernetes lateral", "Map to T1021", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SSH-KEYSPRAY", Name: "SSH key reuse spray", Category: "Lateral", Platform: "linux",
		Tactic: "TA0008", Technique: "T1078", Severity: "medium",
		Summary:   "Stolen key tried across fleet.",
		Detail:    "Stolen key tried across fleet. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SSH key reuse spray", "# MITRE T1078"},
		Markers:   []string{"ssh.*-i\\s+.*id_rsa"},
		Detection: []string{"Hunt markers of SSH key reuse spray", "Map to T1078", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1078"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-PASSWORD", Name: "Password reuse lateral", Category: "Lateral", Platform: "cross",
		Tactic: "TA0008", Technique: "T1078", Severity: "high",
		Summary:   "Same local admin password across hosts.",
		Detail:    "Same local admin password across hosts. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Password reuse lateral", "# MITRE T1078"},
		Markers:   []string{"password.?reuse|local.?admin.?password"},
		Detection: []string{"Hunt markers of Password reuse lateral", "Map to T1078", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1078"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-LAPS", Name: "LAPS read then lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1078", Severity: "medium",
		Summary:   "Read LAPS then RDP/SMB as local admin.",
		Detail:    "Read LAPS then RDP/SMB as local admin. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# LAPS read then lateral", "# MITRE T1078"},
		Markers:   []string{"ms-Mcs-AdmPwd|Get-LapsADPassword"},
		Detection: []string{"Hunt markers of LAPS read then lateral", "Map to T1078", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1078"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-MAP", Name: "Reachability map", Category: "Lateral", Platform: "cross",
		Tactic: "TA0007", Technique: "T1018", Severity: "info",
		Summary:   "Host-to-host reachability for planning.",
		Detail:    "Host-to-host reachability for planning. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Reachability map", "# MITRE T1018"},
		Markers:   []string{"reachability|lateral.?map"},
		Detection: []string{"Hunt markers of Reachability map", "Map to T1018", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1018"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-REQ", Name: "Requirement checklist", Category: "Lateral", Platform: "cross",
		Tactic: "TA0008", Technique: "T1021", Severity: "info",
		Summary:   "Creds/ports/rights needed per technique.",
		Detail:    "Creds/ports/rights needed per technique. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Requirement checklist", "# MITRE T1021"},
		Markers:   []string{"requirement|prereq|checklist"},
		Detection: []string{"Hunt markers of Requirement checklist", "Map to T1021", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-DETECT", Name: "Lateral detection notes", Category: "Lateral", Platform: "cross",
		Tactic: "TA0008", Technique: "T1021", Severity: "info",
		Summary:   "Defensive telemetry for each technique.",
		Detail:    "Defensive telemetry for each technique. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Lateral detection notes", "# MITRE T1021"},
		Markers:   []string{"lateral.?detect|telemetry"},
		Detection: []string{"Hunt markers of Lateral detection notes", "Map to T1021", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-TIER", Name: "Tier admin model break", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1078", Severity: "high",
		Summary:   "Tier0/1/2 boundary crossed.",
		Detail:    "Tier0/1/2 boundary crossed. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# Tier admin model break", "# MITRE T1078"},
		Markers:   []string{"tier\\s*[012]|Enterprise Access Model"},
		Detection: []string{"Hunt markers of Tier admin model break", "Map to T1078", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1078"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-JEAbreak", Name: "JEA breakout lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021.006", Severity: "medium",
		Summary:   "Escape constrained JEA endpoint.",
		Detail:    "Escape constrained JEA endpoint. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# JEA breakout lateral", "# MITRE T1021.006"},
		Markers:   []string{"JEA|Just.?Enough.?Admin"},
		Detection: []string{"Hunt markers of JEA breakout lateral", "Map to T1021.006", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021.006"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-SMB-SIGN", Name: "SMB signing disabled enables relay", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1557.001", Severity: "high",
		Summary:   "SMB signing not required.",
		Detail:    "SMB signing not required. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# SMB signing disabled enables relay", "# MITRE T1557.001"},
		Markers:   []string{"EnableSecuritySignature\\s*=\\s*0|RequireSecuritySignature\\s*=\\s*0"},
		Detection: []string{"Hunt markers of SMB signing disabled enables relay", "Map to T1557.001", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1557.001"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-LDAP-SIGN", Name: "LDAP signing disabled", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1557", Severity: "high",
		Summary:   "LDAP signing not required.",
		Detail:    "LDAP signing not required. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# LDAP signing disabled", "# MITRE T1557"},
		Markers:   []string{"LDAPServerIntegrity\\s*=\\s*1|ldap.?signing"},
		Detection: []string{"Hunt markers of LDAP signing disabled", "Map to T1557", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1557"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-EPA", Name: "EPA / channel binding", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1557", Severity: "medium",
		Summary:   "Missing EPA enables relay to HTTP.",
		Detail:    "Missing EPA enables relay to HTTP. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# EPA / channel binding", "# MITRE T1557"},
		Markers:   []string{"ExtendedProtection|channel.?binding"},
		Detection: []string{"Hunt markers of EPA / channel binding", "Map to T1557", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1557"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-WEBDAV", Name: "WebDAV lateral auth", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021", Severity: "medium",
		Summary:   "WebClient service auth coerce path.",
		Detail:    "WebClient service auth coerce path. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# WebDAV lateral auth", "# MITRE T1021"},
		Markers:   []string{"WebClient|WebDAV.*auth"},
		Detection: []string{"Hunt markers of WebDAV lateral auth", "Map to T1021", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021"},
		Tags:      []string{"lateral", "movement"},
	},
	{
		ID: "LAT-RPC", Name: "RPC-based lateral", Category: "Lateral", Platform: "windows",
		Tactic: "TA0008", Technique: "T1021", Severity: "medium",
		Summary:   "Remote RPC activation paths.",
		Detail:    "Remote RPC activation paths. For authorized lab analysis and detection engineering only.",
		Commands:  []string{"# RPC-based lateral", "# MITRE T1021"},
		Markers:   []string{"RpcBinding|ncacn_np|ncacn_ip_tcp"},
		Detection: []string{"Hunt markers of RPC-based lateral", "Map to T1021", "Baseline legit use"},
		Refs:      []string{"ATT&CK T1021"},
		Tags:      []string{"lateral", "movement"},
	},
}

// catalogByID returns the entry with the given id, or ok=false.
func catalogByID(id string) (CatalogEntry, bool) {
	for _, e := range catalog {
		if strings.EqualFold(e.ID, id) {
			return e, true
		}
	}
	return CatalogEntry{}, false
}

// categories returns the sorted distinct category set in the catalog.
func categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Category != "" && !seen[e.Category] {
			seen[e.Category] = true
			out = append(out, e.Category)
		}
	}
	sort.Strings(out)
	return out
}

// platforms returns the sorted distinct platform set in the catalog.
func platforms() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Platform != "" && !seen[e.Platform] {
			seen[e.Platform] = true
			out = append(out, e.Platform)
		}
	}
	sort.Strings(out)
	return out
}

// tactics returns the sorted distinct MITRE tactic set.
func tactics() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range catalog {
		if e.Tactic != "" && !seen[e.Tactic] {
			seen[e.Tactic] = true
			out = append(out, e.Tactic)
		}
	}
	sort.Strings(out)
	return out
}

// searchCatalog matches a free-text query against most text fields.
func searchCatalog(q string) []CatalogEntry {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return nil
	}
	terms := strings.Fields(q)
	var out []CatalogEntry
	for _, e := range catalog {
		hay := strings.ToLower(strings.Join([]string{e.ID, e.Name, e.Category, e.Platform, e.Tactic, e.Technique, e.Summary, e.Detail, strings.Join(e.Commands, " "), strings.Join(e.Tags, " ")}, " "))
		all := true
		for _, t := range terms {
			if !strings.Contains(hay, t) {
				all = false
				break
			}
		}
		if all {
			out = append(out, e)
		}
	}
	return out
}

// filterByCategory returns catalog entries in a category (case-insensitive).
func filterByCategory(cat string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Category, cat) {
			out = append(out, e)
		}
	}
	return out
}

// filterByPlatform returns catalog entries for a platform.
func filterByPlatform(p string) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range catalog {
		if strings.EqualFold(e.Platform, p) || strings.EqualFold(e.Platform, "any") || strings.EqualFold(e.Platform, "cross") {
			out = append(out, e)
		}
	}
	return out
}

// ====================================================================
//  CATALOG BROWSER (shared interactive + CLI views)
// ====================================================================

// printCatalogTable prints a compact table of entries.
func printCatalogTable(entries []CatalogEntry) {
	if len(entries) == 0 {
		warnMsg("No catalog entries match.")
		return
	}
	rows := [][]string{}
	for _, e := range entries {
		rows = append(rows, []string{e.ID, trunc(e.Name, 34), e.Platform, strings.ToUpper(e.Severity), e.Technique})
	}
	table([]string{"ID", "NAME", "PLATFORM", "SEV", "MITRE"}, rows)
	fmt.Println()
	info(fmt.Sprintf("%d entr%s.", len(entries), plural(len(entries))))
}

// showEntry prints a full catalog entry card.
func showEntry(e CatalogEntry) {
	fmt.Println()
	fmt.Println("  " + col("╭─ "+e.ID+" — "+e.Name, CY+B))
	fmt.Println("  " + col("│ Category : ", DR) + col(e.Category, W))
	fmt.Println("  " + col("│ Platform : ", DR) + col(e.Platform, W))
	fmt.Println("  " + col("│ Severity : ", DR) + col(strings.ToUpper(e.Severity), sevColor(e.Severity)))
	fmt.Println("  " + col("│ Tactic   : ", DR) + col(e.Tactic, W))
	fmt.Println("  " + col("│ Technique: ", DR) + col(e.Technique, W))
	fmt.Println("  " + col("╰─", DR))
	fmt.Println("  " + col("Summary: ", CY+B) + col(e.Summary, W))
	if e.Detail != "" {
		fmt.Println()
		for _, ln := range wrap(e.Detail, 78) {
			fmt.Println("    " + col(ln, GY))
		}
	}
	if len(e.Commands) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Example / reference commands:", CY+B))
		for _, c := range e.Commands {
			fmt.Println("    " + col("$ ", DR) + col(c, W))
		}
	}
	if len(e.Markers) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Scan markers (regex):", CY+B))
		for _, m := range e.Markers {
			fmt.Println("    " + col(m, YLW))
		}
	}
	if len(e.Detection) > 0 {
		fmt.Println()
		fmt.Println("  " + col("Detection guidance:", CY+B))
		for _, d := range e.Detection {
			fmt.Println("    " + col("• "+d, W))
		}
	}
	if len(e.Refs) > 0 {
		fmt.Println()
		fmt.Println("  " + col("References: ", DIM) + col(strings.Join(e.Refs, "  "), GY))
	}
}

// ====================================================================
//  GENERIC PLANNER (catalog -> prioritized action plan)
// ====================================================================

// genericPlan ranks catalog entries into a prioritized, MITRE-tagged plan.
func genericPlan() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  PRIORITIZED PLAN (catalog-ranked)", CY+B))
	line(64)
	entries := append([]CatalogEntry{}, catalog...)
	sort.SliceStable(entries, func(i, j int) bool {
		return sevRank[strings.ToLower(entries[i].Severity)] > sevRank[strings.ToLower(entries[j].Severity)]
	})
	rows := [][]string{}
	for i, e := range entries {
		if i >= 25 {
			break
		}
		rows = append(rows, []string{strconv.Itoa(i + 1), e.ID, trunc(e.Name, 30), strings.ToUpper(e.Severity), e.Technique})
	}
	table([]string{"#", "ID", "STEP", "SEV", "MITRE"}, rows)
}

// genericDemo runs a synthetic self-contained scan over an embedded sample.
func genericDemo() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  DEMO — synthetic self-contained run", CY+B))
	line(64)
	sample := demoSample()
	fs := scanReader("demo-sample.txt", strings.NewReader(sample))
	rep := buildReport("demo", "demo-sample.txt", fs)
	printFindings(rep)
}

type latEdge struct{ From, To, Technique, Requires, Severity string }

func demoLateralMap() []latEdge {
	return []latEdge{
		{"WS01", "FS01", "T1021.002 SMB/PsExec", "local admin hash", "high"},
		{"FS01", "SQL01", "T1047 WMI", "svc-sql token", "high"},
		{"SQL01", "DC01", "T1003.006 DCSync", "replicating rights", "critical"},
		{"WS01", "APP01", "T1021.006 WinRM", "WinRM enabled + cred", "medium"},
		{"APP01", "DC01", "T1550.003 PtT", "TGT from unconstrained", "critical"},
	}
}

// ====================================================================
//  DEMO SAMPLE + PLAN REPORT (hooks; tools may override planReportFn)
// ====================================================================

func demoSample() string {
	return "# synthetic OLateral sample (authorized lab)\npsexec \\\\FS01 cmd\nwmic /node:SQL01 process call create calc\nEnter-PSSession -ComputerName APP01\nsekurlsa::pth /user:admin /ntlm:aad3...\nRubeus ptt /ticket:ticket.kirbi\nsc \\\\HOST create evil binPath= cmd\nschtasks /S HOST /create /tn t /tr cmd\nntlmrelayx -t smb://DC01\nPetitPotam\nxp_cmdshell\nProxyJump\nRequireSecuritySignature = 0\n"
}

// catalogAsFindings turns the catalog into findings for a reference dump.
func catalogAsFindings() []Finding {
	var fs []Finding
	for _, e := range catalog {
		fs = append(fs, Finding{
			RuleID:    e.ID,
			Title:     e.Name,
			Severity:  e.Severity,
			Score:     sevWeight[strings.ToLower(e.Severity)],
			Tactic:    e.Tactic,
			Technique: e.Technique,
			Detail:    e.Summary,
			Detection: strings.Join(e.Detection, "; "),
			Refs:      e.Refs,
			Fprint:    fingerprint(e.ID),
		})
	}
	return fs
}

// entriesToFindings converts catalog entries into findings for export.
func entriesToFindings(entries []CatalogEntry) []Finding {
	var fs []Finding
	for _, e := range entries {
		fs = append(fs, Finding{
			RuleID: e.ID, Title: e.Name, Severity: e.Severity,
			Score: sevWeight[strings.ToLower(e.Severity)], Tactic: e.Tactic,
			Technique: e.Technique, Detail: e.Summary,
			Detection: strings.Join(e.Detection, "; "), Refs: e.Refs,
			Fprint: fingerprint(e.ID),
		})
	}
	return fs
}

// printCatalogStatsText prints catalog stats as plain text (CLI).
func printCatalogStatsText() {
	bySev := map[string]int{}
	byCat := map[string]int{}
	markers := 0
	for _, e := range catalog {
		bySev[strings.ToLower(e.Severity)]++
		byCat[e.Category]++
		markers += len(e.Markers)
	}
	fmt.Printf("%s catalog: %d entries, %d markers, %d categories\n", APPNAME, len(catalog), markers, len(byCat))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if bySev[s] > 0 {
			fmt.Printf("  %-9s %d\n", s, bySev[s])
		}
	}
	var cs []string
	for c := range byCat {
		cs = append(cs, c)
	}
	sort.Strings(cs)
	for _, c := range cs {
		fmt.Printf("  [cat] %-28s %d\n", c, byCat[c])
	}
}
