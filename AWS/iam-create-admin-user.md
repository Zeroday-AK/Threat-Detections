# AWS IAM User Granted AdministratorAccess

After getting into an AWS account, an attacker wants a way back in that doesn't depend on the credentials they stole. A common move is to create a new IAM user, give it full admin rights, and create an access key for it. If the original credentials get revoked, the attacker still has a working admin key. This detection alerts when the `AdministratorAccess` policy is attached to an IAM user.

| | |
|---|---|
| ATT&CK | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) Create Account: Cloud Account, [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Account Manipulation: Additional Cloud Roles |
| Data source | AWS CloudTrail management events |
| Severity | High |
| Sigma rule | [`iam-create-admin-user.yml`](iam-create-admin-user.yml) |
| Splunk search | [`iam-create-admin-user.spl`](iam-create-admin-user.spl) |

## Logic

Creating IAM users is normal admin work, so alerting on `CreateUser` alone would be noisy. Handing a user full admin rights is much rarer, so that's what the rule keys on:

```spl
index=aws sourcetype=aws:cloudtrail eventSource="iam.amazonaws.com" eventName="AttachUserPolicy"
    requestParameters.policyArn="arn:aws:iam::aws:policy/AdministratorAccess"
| table _time, eventName, userIdentity.arn, requestParameters.userName, requestParameters.policyArn, sourceIPAddress, userAgent, errorCode
| sort - _time
```

IAM is a global service, so its events are logged in `us-east-1` no matter which region you work in. Filtering this search on `awsRegion` would quietly break it.

## Testing

I used the same lab account and Splunk Cloud setup as my other detections (`index=aws`, `sourcetype=aws:cloudtrail`). 
To see the whole sequence and not only the event the rule alerts on, I searched for all three IAM calls over the last 24 hours:

```spl
index=aws sourcetype=aws:cloudtrail eventSource="iam.amazonaws.com"
    eventName IN ("CreateUser", "AttachUserPolicy", "CreateAccessKey")
| table _time, eventName, userIdentity.arn, requestParameters.userName, requestParameters.policyArn, sourceIPAddress, errorCode
| sort _time
```

## Results

All three calls from the attack showed up. The first row is from setting up the lab: root creating the access key that Stratus ran with.

![Splunk search results](images/iam-create-admin-user-results.png)

*The account ID and source IP are replaced with placeholder values.*

| Time (UTC) | Event | Caller | Target user | Detected |
|---|---|---|---|---|
| 03:22:36 | `CreateAccessKey` | root | `AK` | No (lab setup) |
| 03:42:51 | `CreateUser` | `AK` | `malicious-iam-user` | No |
| 03:42:52 | `CreateAccessKey` | `AK` | `malicious-iam-user` | No |
| 03:42:52 | `AttachUserPolicy` | `AK` | `malicious-iam-user` | Yes |

The rule matches only the `AttachUserPolicy` event, which is the one that turns an ordinary new user into a backdoor.

## What I noticed

All three calls came from the same user and IP within one second. Nobody clicks through the IAM console that fast, so this was a script or tool. On its own, timing proves nothing. But a correlation rule that looks for `CreateUser`, an admin policy attachment and `CreateAccessKey` on the same new user within a few minutes would catch the full pattern, and should be rated critical.

The new user got an access key straight away. That's the real persistence: a long lived key that works from anywhere, with no MFA. An admin creating a user for a person would more often set up a console login.

The setup row is worth a comment too. Using root to create access keys is something to avoid outside a lab, and in production it should raise its own alert.

## Limitations and tuning

- There are other ways to give a user admin rights that this rule doesn't cover: adding the user to a group that already has admin (`AddUserToGroup`), an inline policy that allows everything (`PutUserPolicy`), a customer-managed policy with full rights, or attaching admin to a role (`AttachRolePolicy`) the attacker can assume. Each needs its own coverage.
- The rule matches only the AWS managed `AdministratorAccess` ARN. Other powerful managed policies, such as `IAMFullAccess`, could be added to the list.
- Expected false positives are admins setting up a break-glass account and provisioning automation. Most organizations now give people access through SSO, so IAM users with admin rights should be rare. Allowlisting known provisioning roles is a better tuning step than lowering the severity.
