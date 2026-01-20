# How AI Is Reshaping the Way We Investigate and Defend Against Cyber Attacks

This write-up documents hands-on work using Microsoft Security Copilot to support security operations tasks including incident response, threat investigation, threat hunting, and data security analysis.

The goal of this work was to understand how AI can be used to reduce investigation time, improve focus, and support consistent security workflows without replacing analyst judgment.

## Incident Investigation
I used AI to assist with the investigation of a simulated human-operated ransomware incident. The environment generated multiple alerts related to endpoint activity, PowerShell execution, credential access, and malicious file behavior.

**Security Copilot was used to:**
- Summarize multi-alert incidents
- Highlight key attacker actions
- Identify affected devices and accounts
- Support early understanding of attack flow

**This reduced the time spent manually correlating alerts and allowed faster prioritization during the investigation.**

## Script and File Analysis
**Suspicious PowerShell activity and files were reviewed with AI assistance which include.**
- Breaking down obfuscated PowerShell commands
- Explaining decoded content
- Identifying behaviors aligned with known attack techniques
  
**Final decisions were made based on context such as user activity, device role, and surrounding events.**

## Threat Hunting
**AI was used to help translate investigation goals into KQL queries for proactive threat hunting focused on:** 
- Credential theft indicators
- Suspicious PowerShell execution
- Ransomware-related behaviors

**This made query creation faster and allowed more time to focus on refining detection logic rather than starting from scratch.**

## Documentation and Knowledge Sharing
**AI supported investigation documentation by:**
- Summarizing findings
- Structuring investigation steps
- Improving consistency across notes

**This approach supports better handover and repeatability in SOC-style workflows.**

## Key Takeaways
**AI helps to reduce investigation overhead, not analytical responsibility, leading to faster context improves investigation quality making Threat hunting becomes more accessible with AI-assisted query building and Human judgment remains critical**

## Tools Used
- Microsoft Security Copilot
- Microsoft Defender XDR
- Advanced Hunting (KQL)
- Microsoft Purview

# Notes
*This repository focuses on practical usage and learning outcomes rather than full tool configuration. Screenshots are provided for reference.*
