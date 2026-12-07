# Threat Detections

A hands-on cloud security engineering lab focused on securing enterprise environments across AWS and Azure. This repository documents projects I’m actively building, including threat detections, security automation, identity, and AI-assisted security operations.

## Project areas

- **Cloud threat detection:** Identify and investigate suspicious activity using AWS and Azure telemetry.
- **Detection engineering and threat hunting:** Write, tune, and validate detections; map relevant techniques to MITRE ATT&CK.
- **AI-assisted security operations:** Explore AI for alert enrichment, investigation support, and workflow automation, with human review for consequential actions.
- **Identity and access security:** Explore security controls and detections for cloud identities, permissions, and authentication.
- **Security automation:** Build repeatable workflows that reduce manual investigation and response effort.
- **Authorized security testing:** Use lab environments to understand attack behavior and validate defensive controls.

## Repository status

This is a work in progress. Projects, cloud services, detection logic, and tooling will be added as I build and test them. Each project will include its own setup and usage instructions where applicable.

## Detection documentation

Where applicable, detections will document:

- **Objective:** What behavior the detection is intended to identify.
- **Data sources:** The logs or telemetry it requires.
- **Logic:** The query, rule, or workflow.
- **ATT&CK mapping:** Relevant tactics and techniques.
- **Testing:** How to reproduce the behavior safely and validate the result.
- **Limitations:** Known gaps, assumptions, and tuning considerations.

## Lab

An AWS account I own (us-east-2) with CloudTrail sent to Splunk Cloud, and an Azure subscription I own whose activity log streams to Splunk Cloud through Event Hub. Attacks are simulated with Stratus Red Team. All testing is done in my own accounts, and the logs and screenshots here come from that lab, not from any employer.
