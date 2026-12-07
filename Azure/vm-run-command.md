# Azure VM Run Command Executed

Run Command lets anyone with the right Azure role send a script to a virtual machine through the Azure control plane. The VM agent runs it as system on Windows or root on Linux. The attacker doesn't need a password for the VM, RDP or SSH access, or a network path to it. An Azure role that includes `virtualMachines/runCommand/action`, such as Virtual Machine Contributor, is enough. That makes it a direct route from a compromised Azure account to code running on every VM the account can reach, and threat actors have used it in real intrusions. This detection alerts when a run command is sent to a VM.

| | |
|---|---|
| ATT&CK | [T1651](https://attack.mitre.org/techniques/T1651/) Cloud Administration Command |
| Data source | Azure Activity Log (Administrative category), streamed to Splunk through Event Hub |
| Severity | Medium |
| Splunk search | [`vm-run-command.spl`](vm-run-command.spl) |

## Logic

There are two ways to use Run Command. The original one is a single API action, `runCommand/action`. The newer "managed" run commands are resources created on the VM, so they log as `runCommands/write`. An attacker can use either, so the rule covers both:

```spl
index=azure sourcetype="mscs:azure:eventhub" operationName IN ("MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMAND/ACTION", "MICROSOFT.COMPUTE/VIRTUALMACHINES/RUNCOMMANDS/WRITE") resultType!="Start"
| rex field=resourceId "(?i)/resourceGroups/(?<resource_group>[^/]+)/providers/Microsoft\.Compute/virtualMachines/(?<vm>[^/]+)"
| eval caller=coalesce('identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn', 'identity.claims.http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name', 'identity.claims.appid')
| table time, operationName, resultType, caller, callerIpAddress, resource_group, vm, correlationId
| sort - time
```

As with my other Azure detections, the `Start` record is dropped so each run command shows up once.

## Testing

I ran Stratus Red Team's `azure.execution.vm-run-command` in my lab subscription. Stratus creates a Windows VM, `srt-vm-vmrc`, and sends a PowerShell run command to it. To see the whole sequence on the VM, I searched on its resource ID instead of the operation name:

```spl
index=azure sourcetype="mscs:azure:eventhub" earliest=-2h
    resourceId="*/PROVIDERS/MICROSOFT.COMPUTE/VIRTUALMACHINES/SRT-VM-VMRC"
| table time, operationName, resultType, correlationId
| sort time
```

## Results

![Splunk search results](images/vm-run-command-results.png)

| Time (UTC) | Operation | Result | Detected |
|---|---|---|---|
| 20:24:14 to 20:24:37 | `virtualMachines/write` | Start, Accept, Success | No (VM created) |
| 20:24:14 to 20:24:16 | `policies/audit/action`, `auditIfNotExists/action` | Success, Start | No (Azure Policy checking the new VM) |
| 20:24:39 | `virtualMachines/runCommand/action` | Start, Accept | Yes |

The run command was sent two seconds after the VM finished deploying. It has its own `correlationId`, separate from the VM creation, so the two can be told apart even though they're on the same resource.

## What I noticed

The final record for the run command is `Accept`, not `Success`. Its `durationMs` is 195, which is how long Azure took to accept the request. The command itself ran later, and Stratus reported it finished at 20:26:45, about two minutes after the log entry. So the activity log shows that someone sent a command, but not whether it worked. That's also why the rule matches `Accept` and not only `Success`.

The log doesn't contain the script. Neither record has the PowerShell that was run, its output, or its exit code. On a Windows VM, the script and the extension's log stay on the VM itself, under `C:\Packages\Plugins\Microsoft.CPlat.Core.RunCommandWindows\`. To see what was run, you need a forwarder or EDR on the VM. My lab VM only exists for the test, so I didn't set one up. In a real investigation that's where to look next.

The Azure Policy rows were a useful reminder that not everything on a resource comes from the caller. They have the same `correlationId` as the VM creation, because Azure ran them as part of that request.

## Limitations and tuning

- Run Command is also a normal admin tool, used for troubleshooting and by automation such as patching runbooks. That's why the severity is medium. Raise it when the caller has never used Run Command before, comes from an unfamiliar IP, or targets several VMs within a few minutes.
- The rule sees the request, not the script, so it can't tell a harmless `ipconfig` from a credential dumper. The command content has to come from logs on the VM.
- Similar execution paths, such as the Custom Script Extension (`virtualMachines/extensions/write`) and serial console access, log under different operations and need their own rules.
