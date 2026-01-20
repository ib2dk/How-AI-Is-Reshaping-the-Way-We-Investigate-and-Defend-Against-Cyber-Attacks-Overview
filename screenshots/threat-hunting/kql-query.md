# Kusto Query to Hunt for Human-Operated Ransomware Attacks

```
// Step 1: Identify Credential Theft Tools like Mimikatz
let credential_theft_tools = AlertEvidence
| where AttackTechniques has_any ("Credentials in Registry (T1552.002)", "Exploitation for Credential Access (T1212)", "Windows Credential Manager (T1555.004)")
| project TimeGenerated, AlertId, Title, AccountName, AccountUpn, DeviceName, NetworkMessageId;

// Step 2: Detect Suspicious PowerShell Commands
let suspicious_powershell = AlertEvidence
| where AttackTechniques has_any ("PowerShell (T1059.001)", "PowerShell Profile (T1546.013)")
| project TimeGenerated, AlertId, Title, Categories, AccountName, AccountUpn, DeviceName;


// Step 3: Identify Ransomware Behavior
let ransomware_behavior = AlertEvidence
| where Categories has "Ransomware"
| project TimeGenerated, AlertId, Title, AccountName, AccountUpn, DeviceName, NetworkMessageId;

// Step 4: Tampering with System Recovery Settings
let tampering_recovery_settings = SecurityEvent
| where EventID == 5376 or EventID == 5377
| project TimeGenerated, Computer, AccountName, EventID, Activity;

// Step 5: File Backups Being Deleted
let file_backups_deleted = SecurityEvent
| where EventID == 4649 or EventID == 5148
| project TimeGenerated, Computer, AccountName, EventID, Activity;

// Combine all results
credential_theft_tools
| union suspicious_powershell
| union ransomware_behavior
| union tampering_recovery_settings
| union file_backups_deleted
| order by TimeGenerated desc

```
