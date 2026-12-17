# PB-03 Office child process and encoded PowerShell

> FAKE lab playbook for an imaginary SOC. Adapt to your own runbooks.

## Scope
Use when an Office application starts a shell or PowerShell, or when PowerShell runs with an encoded command. ATT&CK: T1204.002, T1059.001, T1105.

## Triage
Decode the encoded command in a safe sandbox or with a decoder, never on the host. Review the process tree, network connections and files written by the PowerShell process. Check the parent document and how it arrived.

## Contain
- Isolate the host with EDR, keeping the EDR channel open.
- Block the contacted domains and addresses at the proxy and firewall.
- Collect the EDR investigation package before any clean-up.
- Search the estate for the same command line, hash and domains.

## Escalate
Escalate to Tier 2 if the decoded command downloads a payload, if credentials may have been exposed, or if the host belongs to finance or administrators.

## Close
For approved admin scripts, confirm with the script owner and the change record, record as benign with evidence, and tune the rule if it repeats.
