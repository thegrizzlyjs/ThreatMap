# Security Policy

## Reporting a Vulnerability

We take the security of **ThreatMap** seriously. If you discover a security vulnerability, please **do not open a public issue, pull request, or discussion**.

Instead, please report it privately using GitHub's built-in **Private Vulnerability Reporting** feature:
1. Navigate to the **Security** tab of this repository.
2. Click **Advisories** → **Report a vulnerability**.

To help us triage and resolve the issue efficiently, please include as much of the following information as possible:
- **Affected component:** The specific area impacted (e.g., OSINT collector, data pipeline, static web interface, or CI/CD workflow).
- **Steps to reproduce:** Clear, detailed instructions or a minimal proof of concept (PoC) to replicate the issue.
- **Estimated impact:** A brief assessment of the potential risk or exploitation scenario.
- **Suggested remediation:** Any proposed patch or mitigation, if you have one.

---

## Response Timeline

As ThreatMap is an open-source project maintained on a volunteer basis, the following timelines are target objectives rather than contractual SLAs:
- **Acknowledgment of receipt:** Within 7 days.
- **Initial triage and assessment:** Within 14 days.
- **Fix or mitigation:** Prioritized based on severity and coordinated directly with the reporter prior to public disclosure.

We kindly ask that you follow coordinated vulnerability disclosure practices and allow us reasonable time to address the issue before sharing details publicly.

---

## Scope

### In Scope
- Source code within this repository (collectors, enrichment and correlation pipeline, export engine, and web templates/assets).
- GitHub Actions workflows, CI/CD configurations, and associated repository permissions.
- Any accidental exposure of secrets, API keys, or personal data within the repository history or published static exports.

### Out of Scope
- **Third-party data sources** (e.g., Ransomware.live, CERT-FR, CISA, ENISA/EUVD, MISP feeds): Vulnerabilities in upstream services must be reported directly to their respective maintainers.
- **Accuracy or disputes regarding published claims:** Requests to contest, rectify, or remove a listed incident or extortion claim must be submitted through our dedicated Right of Reply and Takedown procedure rather than as a security vulnerability.

---

## Sensitive and Personal Data Policy

ThreatMap is strictly designed to process public metadata regarding legal entities only. **No stolen data, leaked files, or personally identifiable information (PII) should ever be stored in this repository or published in its outputs.**

If you identify any leaked credentials, stolen data, or personal information anywhere in the repository or its generated artifacts, please report it immediately via the private reporting channel above. Such incidents are treated with the same priority as a critical security vulnerability.

