# PB-01 Phishing and credential-harvest links

> FAKE lab playbook for an imaginary SOC. Adapt to your own runbooks.

## Scope
Use for reported or detected emails that carry a credential-harvest link or a lure attachment. ATT&CK: T1566, T1566.001, T1566.002.

## Triage
Check sender authentication results (SPF, DKIM, DMARC) and look for lookalike domains. Search the mail gateway for every mailbox that received the same sender, subject or link. Check proxy logs for clicks on the link and sign-in logs for the clicking users.

## Contain
- Purge the message from all mailboxes that received it.
- Block the sender domain and the link domain at the mail gateway and proxy.
- Reset the password and revoke sessions for every user who entered credentials.
- Collect the message headers and the link for the case file.

## Escalate
Escalate to Tier 2 if any user entered credentials, if a finance or payroll process is targeted, or if more than ten mailboxes received the message.

## Close
Confirm no clicks and no sign-ins from new devices. Record the indicators with an expiry date and close with evidence.
