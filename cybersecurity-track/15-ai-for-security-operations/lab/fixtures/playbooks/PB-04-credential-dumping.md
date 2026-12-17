# PB-04 Credential dumping from LSASS

> FAKE lab playbook for an imaginary SOC. Adapt to your own runbooks.

## Scope
Use when a process reads LSASS memory or creates a dump of it, for example through comsvcs.dll MiniDump. ATT&CK: T1003.001.

## Triage
Identify the account that ran the dump, the parent process and whether the dump file was moved off the host. Treat every credential cached on the host as exposed.

## Contain
- Isolate the host with EDR immediately.
- Disable the account that ran the dump and revoke its sessions.
- Reset the passwords of privileged accounts that signed in to the host.
- Collect the dump file path, hashes and the EDR package for evidence.

## Escalate
Always escalate to Tier 2 and the incident commander. Credential dumping on a server is a likely precursor to lateral movement.

## Close
Close only after every exposed credential is rotated and no reuse is seen for seven days.
