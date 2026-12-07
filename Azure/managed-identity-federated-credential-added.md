# Azure Managed Identity Backdoored with a Federated Credential

A user-assigned managed identity can be set up to trust tokens from an outside identity provider. This is how GitHub Actions or a Kubernetes workload signs in to Azure without a stored secret. An attacker with write access to the identity can add a federated credential that trusts an identity provider they control. From then on they can create their own tokens, trade them for Azure tokens as the managed identity, and use every permission it has. They need no password, no secret, and no further access to the tenant. Removing their original footprint doesn't stop it, because the trust lives on the identity. This detection alerts when a federated credential is added to or changed on a managed identity.

| | |
|---|---|
| ATT&CK | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Account Manipulation: Additional Cloud Credentials |
| Data source | Azure Activity Log (Administrative category), streamed to Splunk through Event Hub |
| Severity | High |
| Splunk search | [`managed-identity-federated-credential-added.spl`](managed-identity-federated-credential-added.spl) |

## Logic

Adding a federated credential to a managed identity is rare. It usually happens once, when a pipeline or cluster is first connected, so the rule alerts on every write:

```spl
index=azure sourcetype="mscs:azure:eventhub" operationName="MICROSOFT.MANAGEDIDENTITY/USERASSIGNEDIDENTITIES/FEDERATEDIDENTITYCREDENTIALS/WRITE" resultType!="Start"
| rex field=resourceId "(?i)/resourceGroups/(?<resource_group>[^/]+)/providers/Microsoft\.ManagedIdentity/userAssignedIdentities/(?<managed_identity>[^/]+)/federatedIdentityCredentials/(?<credential_name>[^/]+)"
| eval caller=coalesce('identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn', 'identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name', 'identity.claims.appid')
| table time, operationName, resultType, caller, callerIpAddress, resource_group, managed_identity, credential_name, correlationId
| sort - time
```

Azure logs each operation twice: a `Start` record when the request comes in and a `Success` or `Failure` record when it finishes. The search drops `Start` so each change shows up once, but keeps failures. Someone trying to add a credential and being denied is still worth looking at.
The caller is pulled from the token claims. A person signing in with a work account has a `upn` claim. A personal Microsoft account, like the one in my lab, only has `name`. A service principal has neither, so it falls back to the app ID.

## Testing

I ran Stratus Red Team's `azure.persistence.backdoor-managed-identity-fic` in my lab subscription. The subscription's activity log streams to an Event Hub that Splunk reads from. Stratus creates a victim managed identity and hosts a fake OIDC provider in a storage account. It then adds a federated credential that trusts that provider, signs its own token, and exchanges it for a Microsoft Graph token as the managed identity.

Timeline from the activity log (UTC, 2026-12-07):

| Time | Operation | Notes |
|---|---|---|
| 19:00:25 | `resourceGroups/write` | Stratus warm-up |
| 19:00:49 | `userAssignedIdentities/write` | Victim identity `stratus-victim-mi-17109c37` created |
| 19:01:09 | `storageAccounts/write` | Storage account that hosts the fake OIDC provider |
| 19:01:09 to 19:02:04 | `storageAccounts/listKeys/action` (x5) | Reading storage keys to upload the OIDC documents |
| 19:02:11 | `roleAssignments/write` | Storage Blob Data Contributor on that storage account |
| 19:02:49 | `federatedIdentityCredentials/write` | The backdoor: `stratus-red-team-oidc-fic-17109c37` |

## Results

Searching `index=azure` for the operation name returned two events: the `Start` and `Success` records for the single credential write. The `Success` record below has the victim identity and the credential name in `resourceId`, and `resultSignature` is `Succeeded.Created`.

![Splunk search results](images/managed-identity-federated-credential-added-results.png)

*The subscription ID, tenant ID, source IP and Splunk host are replaced with placeholder values.*

## What I noticed

The activity log record for the credential write doesn't include the issuer or subject. Azure logs request bodies for some operations, such as role assignments, but not this one. So the alert can tell you a credential was added, but not what it trusts. The first triage step is to look it up:

```bash
az identity federated-credential list -g <resource group> --identity-name <managed identity>
```

In my test this returned `https://stratusficmi17109c37.blob.core.windows.net/oidc` as the issuer, with subject `stratus-red-team-oidc`. Real federated credentials point at issuers like `https://token.actions.githubusercontent.com` or an AKS cluster's OIDC URL. An issuer hosted on a storage account or any other domain nobody recognizes is a strong sign of a backdoor.

The token exchange that proves the backdoor works never appears in the activity log. It is a sign-in by the managed identity, recorded in Entra ID's managed identity sign-in logs. Exporting those needs an Entra ID P1 license, which my lab doesn't have, so the write event is the only signal I could test.

The credential was added two minutes after the identity was created, by the same user who created it. In a real environment the more dangerous case is a credential added to an identity that has existed for months and already holds broad roles. Comparing the identity's creation date with the credential's is a quick way to separate new setup work from tampering.

## Limitations and tuning

- Federated credentials can also be added to Entra ID app registrations. Those changes go to the Entra audit log ("Update application" events), not the Azure Activity Log, so this rule doesn't see them.
- The rule only shows that a credential was written, not whether its issuer is trusted. Pairing it with a lookup of approved issuers would cut triage time, but that needs the issuer from somewhere other than this log.
- Expected false positives are teams wiring up GitHub Actions, Azure DevOps or AKS workload identity, usually through Terraform or Bicep. Allowlisting the deployment service principal is reasonable. Allowlisting human users is not.
