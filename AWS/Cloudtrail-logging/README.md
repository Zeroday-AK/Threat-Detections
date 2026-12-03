# AWS CloudTrail Logging Stopped or Deleted

| | |
|---|---|
| **MITRE ATT&CK** | [T1562.008 – Impair Defenses: Disable or Modify Cloud Logs](https://attack.mitre.org/techniques/T1562/008/) |
| **Tactic** | Defense Evasion |
| **Data source** | AWS CloudTrail (management events) |
| **Severity** | High |
| **Status** | Experimental |

## What it detects

Any call to `StopLogging` or `DeleteTrail` against a CloudTrail trail, including failed attempts.

## Why attackers do this

CloudTrail is the audit log for an AWS account. An attacker who gains access often turns it off first so that what they do next (creating backdoor users, reading secrets, moving data) is not recorded. The `StopLogging` call itself is still logged before logging stops, which is what makes this detection reliable.

## Detection logic

Matches CloudTrail events where `eventSource` is `cloudtrail.amazonaws.com` and `eventName` is `StopLogging` or `DeleteTrail`. Failed attempts (`errorCode` = `AccessDenied`) are kept on purpose: someone trying to turn off logging and failing is still a strong signal.

`UpdateTrail` and `PutEventSelectors` are left out because they are part of normal administration. They belong in a separate medium severity rule.

## Why severity is high

Disabling or deleting a trail is rare in normal operations and has a big impact: it blinds the security team. Low false positive rate + high impact = high.

## False positives

- An administrator decommissioning a trail on purpose (should have a change ticket)
- Infrastructure-as-code (Terraform, CloudFormation) tearing down a test environment

Tuning: if a known pipeline role tears down trails, exclude that role's ARN. Do not exclude human users.

## Triage steps

1. **Who?** Check `userIdentity.arn`. Is it a person, a role, or an access key? Is it expected to manage CloudTrail?
2. **From where?** Check `sourceIPAddress` and `userAgent`. Is the IP known? Console, CLI, or an unusual tool?
3. **Was it planned?** Look for a matching change ticket or maintenance window.
4. **What else did this identity do?** Search all of its activity 1 hour before and after:
   ```spl
   index=aws sourcetype=aws:cloudtrail userIdentity.arn="<ARN from alert>"
   | table _time, eventName, eventSource, sourceIPAddress, errorCode
   | sort _time
   ```
5. **Is logging still off?** Check trail status in the console or with `aws cloudtrail get-trail-status --name <trail>`.

## Response

- Turn logging back on (`StartLogging`) or recreate the trail.
- If the activity was not expected: disable the identity's access keys or sessions and start incident response.

## Prevention (pairs with this detection)

- Use an AWS Organizations trail. Member accounts cannot stop or delete it.
- Add a Service Control Policy that denies `cloudtrail:StopLogging` and `cloudtrail:DeleteTrail` except for a break-glass role.

## Comparison with built-in detection

GuardDuty has a similar finding (`Stealth:IAMUser/CloudTrailLoggingDisabled`). This rule runs in the SIEM, so it works alongside other log sources, can be tuned per environment, and also catches failed attempts.

## Files

- `rule.yml`: Sigma rule
- `splunk.spl`: Splunk search
- `test.md`: how the rule was tested and the results
