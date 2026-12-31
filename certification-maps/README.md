# Certification Maps: AI security exams and standards, mapped to this repo

Each map takes an official objective list (an exam outline or a verification standard), and for every line gives the lesson to read, the lab to run, and an honest status: **Covered**, **Partial** or **GAP**. Use them to plan study for an exam, or to check this repo's coverage against what the industry tests.

| Map | Exam or standard | Version checked (30 Dec 2026) | Rows |
|---|---|---|---|
| [SecAI+ map](SECAI-PLUS-MAP.md) | CompTIA SecAI+ CY0-001 V1 (launched 17 Feb 2026) | Objectives document version 4.0 | 70 |
| [ISC2 AI map](ISC2-AI-MAP.md) | ISC2 AI security certification (pilot) and the Building AI Strategy certificate | Pilot exam outline effective 26 Oct 2026 | 41 |
| [ISC2 AI practice questions](ISC2-AI-PRACTICE.md) | 42 scenario questions written for this repo (seven per ISC2 domain, every objective asked at least once), each with a rationale and a lesson link | Pilot exam outline effective 26 Oct 2026 | 42 questions |
| [GIAC and SANS AI map](GIAC-SANS-AI-MAP.md) | GAIPS (SEC545), GAIPT (SEC536), GOAA (SEC535), GASAE (SEC598) | Certification and course pages | 35 |
| [AISVS map](AISVS-MAP.md) | OWASP AI Security Verification Standard, and how to use it next to ASVS | AISVS 1.01 | 44 |
| [ISO/IEC 42001 LI/LA map](ISO42001-LI-LA-MAP.md) | ISO/IEC 42001 Lead Implementer and Lead Auditor style credentials (PECB outlines as the example) | Course pages read 31 Dec 2026 | 13 |

For the non-AI exams (A+, Network+, Security+, CySA+, ISC2 CC, SC-200, Splunk User and Power User) see the [cybersecurity-track syllabus map](../cybersecurity-track/SYLLABUS-MAP.md).

**Which exam first?** For this learner (cloud security and SOC, Microsoft SC-500 as the cloud exam), a sensible order is: **SecAI+** (short exam, broad, practitioner level) → **GAIPS** if your employer funds SANS training → the **ISC2** AI certification once it leaves pilot and you meet its four-year experience rule. See the [certification roadmap](../cybersecurity-track/00-career-plan-and-certifications/01-certification-roadmap.md#75-ai-security-certifications) for costs and timing.

**How the rows stay honest.** `test_certification_maps.py` checks that every link and anchor in these maps resolves, that every objective row has at least one repo link or an explicit **GAP** marker, and that each map lists exactly the official objective IDs (no missing or invented ones). For the practice questions it checks that there are 42, seven per domain, that every ISC2 objective is asked at least once, and that each question has four options, exactly one answer, a rationale and a lesson link that resolves. Run it with:

```
python -m pytest certification-maps -p no:cacheprovider
```

**Keep them current.** Exam owners revise objectives. When you download a newer objectives document, compare its version with the one in the table above, update the rows that changed, and update the pinned ID lists in the test.

---

Start with: [SecAI+ map](SECAI-PLUS-MAP.md)
