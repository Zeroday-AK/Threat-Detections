# Threat Detections

Detections I've written for cloud and identity logs. Each one is tested in my own lab before it goes in here, and comes with a Sigma rule, the Splunk search I ran, and a write up showing how I triggered it and what came back.

## Detections

| Platform | Detection | ATT&CK | Files |
|---|---|---|---|
| AWS | CloudTrail logging stopped or deleted | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) | [Write-up](AWS/cloudtrail-logging-stopped.md) · [Sigma](AWS/cloudtrail-logging-stopped.yml) · [Splunk](AWS/cloudtrail-logging-stopped.spl) |

Azure, Okta and GitHub detections are in progress.

## What each write-up covers

Why the behavior matters, the detection logic, how I tested it, the results with screenshots, and where the detection falls short or needs tuning.

## Lab

An AWS account I own (us-east-2) with CloudTrail sent to Splunk Cloud. All testing is done in my own accounts, and the logs and screenshots here come from that lab, not from any employer.
