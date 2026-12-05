# Testing: AWS CloudTrail Logging Stopped or Deleted

## Environment

| **AWS** | Lab account, region `us-east-2` |
| **SIEM** | Splunk Cloud, CloudTrail ingested with `sourcetype=aws:cloudtrail` into `index=aws` |
| **Search** | [`cloudtrail-logging-stopped.spl`](cloudtrail-logging-stopped.spl), time range: last 24 hours |
| **Date** | 2026-12-02 (UTC) |

## Steps

Two trails were created in the lab account and the following actions were run from the AWS console:

1. Stopped logging on `ec2-site-trail` (`StopLogging`)
2. Stopped logging on `Test-trail` (`StopLogging`)
3. Deleted `Test-trail` (`DeleteTrail`)

## Results

The search returned all 3 events. No other events matched in the time range.

![Splunk search results](images/splunk-results.png)

| Time (UTC) | Event | Trail | Result |
|---|---|---|---|
| 03:09:59 | `StopLogging` | `ec2-site-trail` | Detected |
| 03:47:14 | `StopLogging` | `Test-trail` | Detected |
| 03:47:21 | `DeleteTrail` | `Test-trail` | Detected |

## Observations

- **The caller was the root user.** In a real environment, root performing these actions should be treated as critical on its own.
- **`StopLogging` followed by `DeleteTrail` within seconds** on the same trail is the kind of sequence an attacker would produce. A correlation rule could raise severity when both happen for the same trail in a short window.


