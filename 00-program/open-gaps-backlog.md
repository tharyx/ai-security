# Open gaps backlog

> **What this is:** what is still open after the audits of December 2026. Two build rounds (31 December 2026) closed every exam-objective gap the [cybersecurity-track syllabus map](../cybersecurity-track/SYLLABUS-MAP.md) found: all rows for A+ 220-1201/1202, Network+ N10-009, Security+ SY0-801, CySA+ CS0-004, ISC2 CC (Sep 2026), SC-200 (Jan 2027) and Splunk User / Power User now link a lesson, and most link a lab. The AI exams are tracked in [certification-maps/](../certification-maps/README.md). See the git log for what was built.
> **How to use it:** pick an item, check it on the primary source or build it the way the rest of the repo is built (lesson + offline lab + tests), then delete its line here.

"COVERED" in the syllabus map means a lesson teaches the objective. It does not mean you are ready for the exam. Read each official objectives PDF line by line before you book, and do the SC-200 hands-on in a real (trial) tenant.

## Watch list: facts that were hedged because no primary source confirmed them

Re-check these when the vendor updates its pages. Each is already hedged in the lesson.

| # | Fact | Where | Why it is hedged |
|---|---|---|---|
| 1 | Splunk exam codes SPLK-1001 / SPLK-1002 | `cybersecurity-track/06-siem-sentinel-splunk/07-…` | Not printed on the Splunk blueprints, the candidate handbook or Pearson VUE's Splunk page (checked 30 Dec 2026) |
| 2 | Whether Defender unified RBAC for Sentinel is GA or preview | `cybersecurity-track/06-siem-sentinel-splunk/03-microsoft-sentinel.md` §2.11.10 | Microsoft Learn pages disagree |
| 3 | Whether Defender XDR incident cases are GA | `cybersecurity-track/07-edr-xdr-mdr/07-…` | One page says preview, another says recommended |
| 4 | Whether GitHub App / bot approvals count towards required PR reviews | `cybersecurity-track/15-ai-for-security-operations/08-…` | GitHub docs do not say; test it in your own repo |
| 5 | PMLA reporting thresholds and deadlines | `cybersecurity-track/17-security-program-and-policy/01-…` §2.10 | Taken from the FIU-IND FAQ; confirm against the current Act, Rules and KYC directions |
| 6 | Voice-quality targets (about 150 ms one way, 30 ms jitter, 1% loss) | `cybersecurity-track/02-networking/11-…` | Common design guidance; the ITU-T G.114 index page does not show the figure |

## Keep current

| # | Item | Where | When |
|---|---|---|---|
| 7 | ATT&CK release used by the fixtures (now v20.2, 23 Dec 2026) | `cybersecurity-track/15-ai-for-security-operations/lab/fixtures/`, `appsec-course` ch04 personas | Each new ATT&CK release (April and October) |
| 8 | ATLAS release used by the extract (now 2026.12) | `cheat-sheets/labs/atlas-map/atlas-extract.json` | Each ATLAS release |
| 9 | Re-run the day 8–16 notebooks (last run 30 Dec 2026, scikit-learn 1.9, transformers 5.27) | `01-ai-security-fundamentals/00b-machine-learning-from-zero/README.md#notebook-run-log` | Every six months, or when Colab changes its Python |
| 10 | Exam versions: Security+ SY0-801, CySA+ CS0-004, ISC2 CC Sep 2026 outline, SC-200 Jan 2027 study guide | `cybersecurity-track/SYLLABUS-MAP.md`, `cybersecurity-track/03-security-foundations/06-cert-map.md` | When a vendor announces a new version |

## Known link note

| # | Item | Where |
|---|---|---|
| 11 | Placeholder image link in the authoring guide (intentional example) | `00-program/AUTHORING-GUIDE.md` |
