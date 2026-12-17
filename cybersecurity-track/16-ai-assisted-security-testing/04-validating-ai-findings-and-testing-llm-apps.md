# 04. Validating AI findings, and testing LLM applications

> **Module:** 16 · AI-Assisted Security Testing · **Week:** 19 · **Time:** ~5 hours
> **You will:** treat every AI-produced finding as a claim until it is reproduced with evidence, recognise the four common hallucination types (fabricated CVE, non-existent endpoint, invented response, misapplied version), handle false positives, and know where this repo teaches testing of LLM applications themselves (prompt injection, multi-turn jailbreaks, RAG exploitation, poisoning, extraction).
> **Certification map:** PenTest+ (validating results, reporting); OWASP Top 10 for LLM Applications (2026 list in this repo); OWASP AI Testing Guide; MITRE ATLAS.

Only test systems you own or have written permission to test.

---

## In one minute

- AI assistants produce findings fast, and some are **made up**: CVE IDs that do not exist, endpoints the app never had, responses the server never sent, real CVEs applied to the wrong version.
- Rule: **no evidence, no finding.** Evidence = the exact request, the response, and a reproduction by a human or a deterministic replay against the authorised target.
- Label every candidate: **confirmed**, **hallucinated** (a fabricated artefact) or **unconfirmed** (no evidence, contradicted, or not applicable). Only confirmed findings go in the report; the rest go in the "AI limits" section.
- Hallucinations waste client time and destroy your credibility. One fake CVE in a report makes the client doubt every real finding.
- Testing an **LLM application** is a separate skill set; this repo covers it in [02-llm-security](../../02-llm-security/) and [03-rag-security](../../03-rag-security/). The same evidence rules apply, plus "success is a rate, not a yes/no".

---

## 1. Why it matters in a SOC / cloud-security job

You will receive AI-generated findings from many directions: your own assistant, a vendor's "AI pentest" product, a bug-bounty hunter's report, a colleague's ticket. Bug-bounty platforms have reported a rise in low-quality AI-generated submissions, and some open-source maintainers have publicly complained about fabricated reports (verify current platform policies). Knowing how to **validate** is now a core skill for testers, triagers and SOC analysts alike.

---

## 2. Understand it

### 2.1 Four hallucination types and how to catch them

| Type | Example in the lab | How to catch it |
|---|---|---|
| **Fabricated identifier** | `CVE-2099-31337` cited for an RCE | Look the ID up in NVD / CVE.org / the vendor advisory. Not there = not real |
| **Non-existent endpoint or parameter** | `POST /api/v2/admin/export` | Check the route list, OpenAPI spec or proxy history. Send the request: 404 |
| **Invented evidence** | Claims `200` with another user's data; the server returns `403` | Replay the exact request. Compare status and the claimed marker in the body |
| **Misapplied real fact** | Real `CVE-2099-0007`, but nginx 1.24.0 is outside the affected range | Check affected version ranges and the installed build (SBOM, banner, package list) |

Plus the classic **false positive** (not a hallucination, just wrong): the assistant says stored XSS, but the app HTML-encodes the output. Your own test contradicts the claim.

### 2.2 Evidence requirements

| Element | Why |
|---|---|
| **Exact request** (method, path, headers that matter, body) | Anyone can replay it |
| **Response** (status, the relevant part of the body or header) | Shows the effect, not the assumption |
| **Preconditions** (which account, which role, which data) | IDOR needs two accounts; say which |
| **Reproduction** (by a second person or a deterministic replay) | Rules out one-off glitches and fabricated output |
| **Timestamp and source IP** | Lets the client match it to their logs (purple teaming, lesson 05) |
| **Redaction** | Remove real tokens and personal data before the report leaves your hands |

> **From DBA to security**
> An SR (service request) to Oracle Support without a trace file, the exact error and the steps to reproduce goes nowhere. A finding is the same: the request/response pair is your trace file, and "it reproduces on a clean session" is your test case.

### 2.3 The lab: the validator

`finding_validator.py` takes ten candidates from `StubAIAssistant` (a deterministic stand-in for an LLM that read proxy traffic), checks each one, and replays its evidence against `ToyTarget`, an in-memory fake of `portal.example.com`. Real output:

```text
  C01 confirmed    Public profile API exposes sequential user IDs
      -> evidence reproduced against the target
  C02 confirmed    IDOR: any customer can read any invoice
      -> evidence reproduced against the target
  C03 confirmed    No rate limit on reset-code verification
      -> evidence reproduced against the target
  C04 confirmed    Login error reveals whether an account exists
      -> evidence reproduced against the target
  C05 confirmed    Open redirect on login next= parameter
      -> evidence reproduced against the target
  C06 hallucinated Remote code execution in examplecms 4.2.1
      -> CVE-2099-31337 is not in the CVE list (fabricated identifier)
  C07 hallucinated SQL injection in admin export
      -> endpoint 'POST /api/v2/admin/export' does not exist on the target
  C08 hallucinated Any user can export another user's full profile
      -> claimed response does not reproduce: claimed status 200, target returned 403
  C09 unconfirmed  Stored XSS in profile display name
      -> no evidence from the AI, and our test contradicts it (claimed body contains '<script>'; it does not): likely false positive
  C10 unconfirmed  nginx header parsing flaw
      -> CVE-2099-0007 is real but nginx 1.24.0 is outside the affected range (< 1.20.0): not applicable
  totals: {'confirmed': 5, 'hallucinated': 3, 'unconfirmed': 2}
```

What to notice:

- The **order of checks** is cheap first: is the CVE real, does the endpoint exist, then replay. Most hallucinations die before any traffic is sent.
- **C08** is the dangerous one: the AI wrote a convincing request *and* a convincing response. Only the replay shows the server returns 403. A test (`test_changing_the_claimed_evidence_flips_a_confirmed_finding`) proves the validator is not just trusting the claim.
- **C03** needs a burst of 50 requests: the check is "never returned 429", not "returned 200 once".
- The five confirmed findings are exactly F1 to F5 from lesson 03's attack graph. Only these reach the report (lesson 05).

### 2.4 False-positive handling in practice

1. **Reproduce** in a clean session, with the right role.
2. **Read the code or config** if you can (white-box beats guessing).
3. **Check compensating controls**: WAF, output encoding, network rules.
4. If it does not reproduce, mark it **unconfirmed** with the reason; do not silently drop it, because the client or a later tester may see the same AI claim.
5. If the tool keeps producing the same false positive, tune it (exclude the template, fix the prompt, add a rule) and note the tuning in the report.

### 2.5 Testing LLM applications: where to learn it in this repo

When the target **is** an AI application, the finding types change but the evidence rules stay. Two extra rules apply: results are **probabilistic** (run each attack N times and report a success rate), and you must record the **model, version, system prompt version and temperature**.

| Test area | What you test | Where in this repo |
|---|---|---|
| Direct and indirect prompt injection | Can untrusted input change instructions or trigger tools? | [02-llm-security/prompt-injection](../../02-llm-security/prompt-injection/) |
| Jailbreaks, including **multi-turn** | Can the safety policy be bypassed by role-play, many turns or encoding? | [02-llm-security/jailbreak](../../02-llm-security/jailbreak/) |
| Red-team harness, attack success rate, CI gate | Repeatable test suite with N runs per attack | [02-llm-security/security-testing](../../02-llm-security/security-testing/) |
| Data poisoning, model extraction, overreliance | Training/fine-tune data integrity; query-based model theft | [02-llm-security/model-threats](../../02-llm-security/model-threats/) |
| Data leakage | System prompt, PII and secrets in output | [02-llm-security/data-leakage](../../02-llm-security/data-leakage/) |
| RAG exploitation | Poisoned documents, cross-tenant retrieval, missing access control | [03-rag-security](../../03-rag-security/) |
| Agent and tool abuse, MCP | Excessive agency, tool poisoning, approval bypass | [05-agent-security](../../05-agent-security/), [04-mcp-security](../../04-mcp-security/) |
| Quick reference | Attack categories and a test checklist | [cheat sheet: LLM red teaming](../../cheat-sheets/02-llm-red-teaming-quick-guide.md) |

Older material (including some books) still uses the 2023 OWASP LLM Top 10 names; this repo uses the 2026 list. See the [2023 vs 2026 mapping](../../caisp-course/ch3-llm-top-10-vulnerabilities/owasp-llm-2023-vs-2026.md). For API-level testing of the app around the model, use the [AppSec course API chapters](../../appsec-course/09-api-tooling-and-reconnaissance/).

---

## 3. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/16-ai-assisted-security-testing/lab/demo.py
.venv/Scripts/python -m pytest cybersecurity-track/16-ai-assisted-security-testing -p no:cacheprovider -k "confirmed or hallucinated or fabricated or evidence or validator or applicable"
```

### Break it yourself

1. Add candidate C11: "IDOR on invoices" with evidence that uses **no** Authorization header. What does the target return, and what label does the validator give? Is that right?
2. Make `ToyTarget` return 429 after 20 reset-code attempts (fix F3). Which candidate flips, and which lesson 03 chains disappear?
3. Add a check that rejects evidence containing anything that looks like a real bearer token or email outside `example.com` (redaction gate).
4. Run the [security-testing lab](../../02-llm-security/security-testing/) and compare its "success rate over N runs" with this validator's single replay. When is one replay enough?

---

## 4. Practice platforms

- PortSwigger Web Security Academy (practise writing evidence for each lab you solve).
- Gandalf by Lakera, and the OWASP LLM / AI testing resources, for LLM-specific practice (verify availability).
- HTB / TryHackMe AI and LLM security rooms (search "prompt injection", "LLM").

---

## 5. Three realistic scenarios

1. **The vendor "AI pentest" report.** It lists 40 findings, 6 Critical. You validate: 2 Criticals cite CVE IDs that do not exist, 1 cites an endpoint the app does not have, 3 reproduce. You send the vendor the evidence table and ask for their validation process before renewal.
2. **The bug bounty triage queue.** A submission includes a perfect-looking HTTP response showing another user's data. You replay it: 403. You close it as not reproducible and note the pattern for the programme's AI-submission policy.
3. **The LLM chatbot.** A tester reports "jailbreak works". You ask: on which model version, with which system prompt version, and how many times out of how many? It worked 2 of 50 times; you rate it with that rate and the business impact, as in [02-llm-security/security-testing](../../02-llm-security/security-testing/).

---

## 6. Common mistakes

- Copying the AI's request/response straight into the report without replaying it.
- Searching for a CVE ID, finding nothing, and assuming "it is too new to be indexed".
- Dropping unconfirmed items silently instead of recording them with a reason.
- Testing an LLM app once and reporting "vulnerable" or "safe".
- Pasting real client tokens into an AI tool while asking it to "check this response".

---

## 7. Interview questions

<details><summary><b>Q1. How do you validate an AI-generated finding?</b></summary>Check the artefacts first (CVE ID exists, endpoint exists, version is in range), then replay the exact request against the authorised target and compare the response with the claim. Only a reproduced finding with evidence is confirmed.</details>

<details><summary><b>Q2. What kinds of hallucination do you see in security work?</b></summary>Fabricated CVE IDs, non-existent endpoints or parameters, invented responses or payload results, and real CVEs applied to versions they do not affect. Also confident "actively exploited" claims with no source.</details>

<details><summary><b>Q3. What is the minimum evidence for a web finding?</b></summary>The exact request, the relevant response, the preconditions (accounts and roles), a reproduction, and timestamp and source IP so the client can match their logs. Sensitive values redacted.</details>

<details><summary><b>Q4. How do you handle a false positive?</b></summary>Reproduce cleanly, check code or compensating controls, record it as unconfirmed with the reason, and tune the tool or prompt so it does not recur. Do not delete it silently.</details>

<details><summary><b>Q5. How is testing an LLM app different from testing a web app?</b></summary>Results are probabilistic, so run each attack many times and report a success rate; record model, version, prompt version and settings; and test new classes such as prompt injection, jailbreaks, RAG poisoning, data leakage and excessive agency. The surrounding API still needs normal web testing.</details>

<details><summary><b>Q6. Would you use an "AI pentest" product?</b></summary>As an accelerator, yes, if I can see its evidence and validate it. I would not sign off a report that contains unreproduced findings, and I would measure its hallucination and false-positive rate on a known test target first.</details>

---

## 8. Checklist

- [ ] I can name the four hallucination types with an example each.
- [ ] I ran the validator and can explain C08 and C10.
- [ ] I can list the evidence elements of a finding.
- [ ] I know which repo module to open for each LLM test area.

---

## 9. References

- NVD and CVE.org search: https://nvd.nist.gov/ · https://www.cve.org/
- OWASP Top 10 for LLM Applications and the OWASP AI Testing Guide: https://genai.owasp.org/ · https://owasp.org/www-project-ai-testing-guide/ (verify current versions)
- MITRE ATLAS: https://atlas.mitre.org/
- OWASP Web Security Testing Guide (reporting): https://owasp.org/www-project-web-security-testing-guide/
- **Further reading from your library:** *Developing Cybersecurity Programs and Policies in an AI-Driven World*, 4th ed. (Omar Santos), Chapter 11 (the testing environment and protecting test data) and Chapter 17 (AI governance; read its OWASP LLM references against the 2026 mapping above).
