# AWS CloudTrail Logging Stopped or Deleted

CloudTrail is the audit log for an AWS account. Once attackers have enough access, one of the first things they do is turn it off so nothing they do afterward gets recorded. This detection alerts when a trail is stopped (`StopLogging`) or deleted (`DeleteTrail`).

| | |
|---|---|
| ATT&CK | [T1562.008](https://attack.mitre.org/techniques/T1562/008/) Impair Defenses: Disable or Modify Cloud Logs |
| Data source | AWS CloudTrail management events |
| Severity | High |
| Sigma rule | [`cloudtrail-logging-stopped.yml`](cloudtrail-logging-stopped.yml) |
| Splunk search | [`cloudtrail-logging-stopped.spl`](cloudtrail-logging-stopped.spl) |

## Logic

The search matches any CloudTrail API call to `StopLogging` or `DeleteTrail`:

```spl
index=aws sourcetype=aws:cloudtrail eventSource="cloudtrail.amazonaws.com"
    eventName IN ("StopLogging", "DeleteTrail")
| table _time, eventName, userIdentity.arn, sourceIPAddress, userAgent, requestParameters.name, errorCode
| sort - _time
```

I kept `errorCode` in the output on purpose. A failed attempt that returns `AccessDenied` still tells you someone tried to turn off logging, and that's worth looking into.

## Testing

I tested this in my lab account in us-east-2, which sends CloudTrail to Splunk Cloud (`index=aws`, `sourcetype=aws:cloudtrail`). On 2026-12-02 I created two trails and then did the following in the AWS console:

1. Stopped logging on `ec2-site-trail`
2. Stopped logging on `Test-trail`
3. Deleted `Test-trail`

Then I ran the search over the last 24 hours.

## Results

All three events came back, and nothing else matched in that window.

![Splunk search results](images/cloudtrail-logging-stopped-results.png)

*The account ID and source IP are replaced with placeholder values.*

| Time (UTC) | Event | Trail | Detected |
|---|---|---|---|
| 03:09:59 | `StopLogging` | `ec2-site-trail` | Yes |
| 03:47:14 | `StopLogging` | `Test-trail` | Yes |
| 03:47:21 | `DeleteTrail` | `Test-trail` | Yes |

## What I noticed

I did all three actions as the root user, and the logs show it. In a real environment, root touching CloudTrail at all should be treated as critical on its own.

The stop and the delete on `Test-trail` were 7 seconds apart. An attacker covering their tracks would leave the same pattern. A correlation rule that raises severity when both events hit the same trail within a few minutes would separate this from routine admin work.

## Limitations and tuning

- There are other ways to blind CloudTrail without stopping it, and this rule doesn't catch them. Examples: `UpdateTrail` sending logs to a bucket the attacker controls, `PutEventSelectors` dropping management events, or deleting or changing the policy on the S3 bucket the trail writes to. Each of these needs its own rule.
- If the trail being stopped is the one that feeds Splunk, this alert may be the last thing you see from that account. It should be paired with an alert that fires when CloudTrail data from an account stops arriving.
- Expected false positives are planned trail decommissioning and infrastructure-as-code teardown of test environments. The first tuning step would be allowlisting the ARNs of known automation roles.
