# 06. Deepfakes, liveness and KYC fraud

> **Module:** 14 · Defending Against AI-Driven Attacks · **Week:** 17 · **Time:** ~5 hours
> **You will:** name the main kinds of deepfake and how each reaches a victim; tell presentation attacks from injection attacks on face verification and video KYC; explain what deepfake detectors look for and why they cannot be the only control; describe liveness testing (ISO/IEC 30107-3, APCER and BPCER) and injection-attack detection; design process controls that stop a perfect fake; and run the first hours of a deepfake-fraud incident.
> **Certification map:** Security+ (social engineering, impersonation, biometrics); CySA+ (incident response); ISO/IEC 30107-3 (PAD testing); CEN/TS 18099 (injection attack detection); NIST SP 800-63B (authenticators and biometrics); RBI KYC directions on V-CIP (India).
> **Lab:** [`lab/deepfake_kyc_sessions.py`](lab/deepfake_kyc_sessions.py), [`lab/deepfake_pad_metrics.py`](lab/deepfake_pad_metrics.py), [`lab/deepfake_payment_controls.py`](lab/deepfake_payment_controls.py), [`lab/content_provenance.py`](lab/content_provenance.py) (content credentials and watermarks as one signal, section 2.8).

Only test systems you own or have written permission to test. This lesson and its lab contain **no deepfake generation code** and process **no media**. The lab works on FAKE feature records and FAKE scores.

---

## In one minute

- A deepfake is synthetic or altered face or voice media. Attackers use it in two places: **people-facing fraud** (a "CFO" on a call asks for a payment) and **machine-facing fraud** (a fake face passes online KYC or face login).
- Against face verification there are two attack routes. **Presentation attacks** show something to the real camera: a photo, a screen, a mask. **Injection attacks** skip the camera and feed video straight into the app with a virtual camera, an emulator or a hooked camera API. Injection is usually the bigger risk, because it scales and it hides from checks that only look at the picture.
- Deepfake **detectors** help, but they miss new generators, suffer from compression and can be attacked. In the lab, three high-quality fakes and one replay all pass a detector-only policy.
- What works is **layers**: a random live challenge, virtual-camera and emulator detection, device integrity, replay detection, and the detector as one signal that sends doubtful cases to a person. In the lab the layered policy accepts **no** attack, and each layer is the only one that stops at least one attack.
- For people-facing fraud, **process beats perception**. A callback to the directory number, dual approval and a hold on new payees stop the voice-clone "CFO" in the lab, however good the voice is.

---

## 1. Why it matters in a SOC / cloud-security job

You will see deepfakes in three kinds of ticket:

1. **Finance fraud:** "The CFO called and asked for an urgent transfer." The Arup case in [lesson 01](01-what-ai-changes-for-attackers.md#22-deepfake-fraud-the-arup-case-2024) is the best-known example.
2. **Account recovery:** a cloned voice asks the help desk to reset MFA (see [module 16, lesson 01](../16-ai-assisted-security-testing/01-how-attackers-use-ai-phishing-vishing-smishing.md#21-what-ai-changes-in-each-channel)).
3. **Onboarding fraud:** fake faces pass a bank's or fintech's video KYC and open mule accounts. In Indian BFSI this matters a lot, because video KYC (V-CIP) is now a normal way to open accounts.

The SOC rarely owns the KYC vendor or the payment process. Your value is to know **which control should have stopped it**, to find the logs that prove what happened, and to push the fix to the right owner.

---

## 2. Understand it

![Layered defence against deepfakes in KYC and payments](../../images/cyb-14-deepfake-defence.svg)

*Top row: the four layers in front of a video-KYC decision, with the lab attack that only that layer stops. Bottom row: the process controls for a voice-clone payment request.*

### 2.1 Kinds of deepfake

| Kind | What the attacker changes | Typical use | Weak spots (today; they shrink every year) |
|---|---|---|---|
| **Face swap** | Puts the victim's face on the attacker's head, frame by frame | Live video calls, KYC selfie video | Edges of the face, hair and glasses, side profiles, hands crossing the face |
| **Lip-sync / reenactment** | Keeps a real video of the victim and moves the mouth, or drives the face with the attacker's expressions | "Executive" video messages, live calls driven by an actor | Teeth and tongue, mouth shape that does not match the sound |
| **Full synthesis** | Generates a whole face or person that never existed | Synthetic identities for mule accounts, fake profile photos | Background and accessory artefacts; the identity has no history |
| **Voice cloning** | Text-to-speech or voice conversion in the target's voice, from a short sample | Vishing, help-desk resets, voice notes, the audio track of a fake call | Odd breathing and pacing, flat emotion, trouble with interruptions |
| **Injected feed** (a delivery method, not a media type) | Any of the above, delivered by a virtual camera, an emulator, a hooked camera API or a replayed upload | Defeating video KYC and face login at scale | Leaves traces in the **device and session**, not in the pixels |

> **From DBA to security**
> A presentation attack is like someone typing on the real DBA console with a stolen password. An injection attack is like someone writing straight into the redo stream, below the layer your checks watch. You defend the second one by checking the integrity of the path (device, camera, session), not by looking harder at the data.

### 2.2 Attacks on face verification and video KYC

| Route | Examples | Why it works | Main defence |
|---|---|---|---|
| **Presentation attack** (in front of the camera) | Printed photo, a phone or monitor replaying a video or a deepfake, paper or silicone mask | The camera really sees *something*; a weak system only checks "is there a matching face?" | Presentation attack detection (PAD): texture, depth, moiré, reflections, a random live challenge |
| **Injection attack** (behind the camera) | Virtual-camera driver that plays a real-time face swap; Android emulator; hooking framework that swaps the camera frames inside the app; replay of a captured upload through the API | The app never gets real camera frames, so checks that only analyse the frames can be fooled by a good enough fake | Injection attack detection: device integrity, camera and app attestation, virtual-camera and emulator detection, signed and one-time session data |

Why injection is often more dangerous:

- **It scales.** One script can run many fake onboarding sessions with different synthetic faces. A mask has to be made and worn.
- **It avoids PAD.** PAD was built to spot a physical object in front of a lens. An injected stream has no paper edge, no screen moiré and no mask texture.
- **It combines with deepfakes.** A real-time face swap can follow a "turn your head" challenge, so a live challenge alone does not stop it.

### 2.3 Deepfake detection: the main families

| Family | What it looks for | Strength | Weakness |
|---|---|---|---|
| **Artefact classifiers** | Blending edges, texture, frequency patterns left by the generator. Usually CNN or transformer models trained on public sets such as FaceForensics++ and the Facebook/Meta Deepfake Detection Challenge (DFDC) data (verify dataset details at source) | Good on fakes like the ones they were trained on | Weak on new generators; compression and resizing remove the artefacts |
| **Physiological signals** | Blink patterns, head-pose consistency, small skin-colour changes caused by the pulse (remote photoplethysmography, rPPG) | Hard for older generators to fake | Newer generators improve; poor light and low frame rates also break the signal for real people |
| **Temporal inconsistency** | Flicker, identity drift or shape changes between frames, lip movement that does not match the audio | Catches frame-by-frame swaps | Short clips and low frame rates give little to work with |
| **Audio spectral cues** | Patterns in the spectrum, phase and prosody of synthetic speech; work like the ASVspoof challenges (verify current editions) | Useful as a fraud signal on call-centre lines | Phone codecs and noise hide the cues; new voice models generalise past old detectors |

Why a detector **alone** fails (the lab shows the effect, section 4):

- **Generalisation gap.** A model trained on yesterday's generators meets tomorrow's. The DFDC organisers reported that top models scored much lower on a hidden set of new videos than on the public data (verify the figures at source). Treat any vendor accuracy claim as "on which data, against which generators?".
- **Compression and channel.** Video calls and mobile uploads are compressed, resized and re-encoded, which wipes the fine artefacts the classifier needs.
- **Adversarial evasion.** A detector is an ML classifier, so the evasion attacks you saw elsewhere apply: small changes that push the score under the threshold. See the [evasion and adversarial training lab](../../cheat-sheets/labs/evasion-and-adversarial-training/README.md) and [adversarial ML defences](../../02-llm-security/adversarial-ml-defenses/README.md#25-real-world-cases-as-concepts) (its face-recognition case is the same problem from the model side).
- **Replay of real footage.** A recorded genuine session contains no deepfake artefacts at all. Only session controls (one-time challenge, nonce, hash) catch it. Lab session R1 scores 0.04.

### 2.4 Liveness, PAD testing and injection attack detection

| Topic | What it means | What to ask a vendor |
|---|---|---|
| **Passive liveness** | The system decides from the selfie or video alone, with no action from the user | Which attack types (PAI species) was it tested against, and at what error rates? |
| **Active liveness (challenge-response)** | The user follows a random prompt: turn the head, read digits, follow a dot, or the screen flashes colours that should reflect on the face | Is the challenge random, one-time and bound to this session? |
| **ISO/IEC 30107-3** | The international standard for **testing and reporting** PAD. It defines metrics such as APCER and BPCER (lab part (e)) | The test report, the lab, the PAI species and the error rates, not just "certified" |
| **iBeta PAD testing** | A US lab that tests to ISO/IEC 30107-3 and publishes letters of conformance at levels of increasing attack effort (Level 1 and Level 2 are the common ones; verify current levels and scope at source) | Which level, which version of the product, and is your integration the tested one? |
| **Injection attack detection (IAD)** | Detecting that the media did not come from a real camera: virtual-camera and emulator detection, hooking and root detection, device attestation (for example Google Play Integrity and Apple App Attest; verify current APIs), signed or watermarked camera frames, session metadata checks | Is IAD tested separately from PAD? PAD certification alone says nothing about injection |
| **CEN/TS 18099:2024** | A European technical specification for **biometric data injection attack detection**, published in 2024; ISO work on the same topic is in progress (reported as ISO/IEC 25456; verify status) | Has the product been evaluated against injection attack methods, not only presentations? |

> **Note on certifications:** a PAD certificate covers presentation attacks under the test lab's conditions. It does not cover injection, it does not cover your mobile app or SDK version unless that was tested, and it does not cover deepfakes produced after the test date.

### 2.5 Process controls that work whatever the detector says

These do not try to decide "is this face or voice real?". They make the fake **useless**.

| Control | Stops | Notes |
|---|---|---|
| **Out-of-band callback** to the number in the directory (HR or IdP), never one given in the request | Voice and video impersonation of executives, vendors and staff | The lab proves the difference: calling the number the caller gave reaches the attacker |
| **Payment-change rules**: new beneficiary or changed bank details need payee verification and a cooling-off hold | Fast transfers to new mule accounts | Owned by finance; the SOC monitors the payment audit log ([detection signals 6.2](../../cheat-sheets/03-attacks-and-detection-signals.md#62-deepfake-impersonation)) |
| **Dual approval** above a limit, by two different approvers, neither of them the requester | One deceived employee | Approvals must be in the payment system, not on the call |
| **Code words** or shared secrets for high-risk requests | Cloned voices that do not know the secret | Weak if the secret is in email or chat that an attacker can read; rotate it |
| **Step-up for high-risk actions** (MFA reset, payee change, large transfer, new device) | Help-desk and account-recovery fraud | A face or voice match alone should never approve a high-impact action |
| **Permission to delay** | Pressure and urgency | Staff are told in writing that refusing an urgent "senior" request to follow process is never punished |

### 2.6 India: BFSI and video KYC (V-CIP)

- The RBI allowed **Video-based Customer Identification Process (V-CIP)** in its KYC Master Direction from 2020 and tightened it in 2021 (verify current text at rbi.org.in). The public requirements include a live video interaction with a trained official of the regulated entity, liveness checks, live GPS co-ordinates (geo-tagging) and a date-time stamp on the recording, blocking connections from IP addresses outside India or from spoofed IPs, and storage of the recording.
- Reports say the RBI reorganised its KYC rules into entity-specific Directions in late 2025, so paragraph numbers in older guides may no longer match. Always quote the current RBI text, not a vendor blog.
- How the rules map to the lab: "liveness" is the challenge and PAD layer; "geo-tagging" and "no foreign or spoofed IPs" are session-integrity checks of the same kind as camera source and device integrity; the officer is the "review" outcome. None of these, on its own, stops a real-time face swap through a virtual camera; injection detection does.
- Mule accounts opened through fake KYC feed many other frauds. Report cyber fraud through the 1930 helpline or cybercrime.gov.in, and check whether the incident must also be reported to CERT-In under its 2022 directions (verify the current list of reportable incidents and the deadline at cert-in.org.in).

### 2.7 Incident response for deepfake fraud

| Time | Do this | Owner |
|---|---|---|
| **First minutes** | Call the bank to stop or recall the transfer. In India also report on 1930 / cybercrime.gov.in at once; fast reports have the best chance of freezing funds (verify current process) | Finance + incident lead |
| **First hour** | Preserve evidence: call and meeting records (platform, external tenant, join times, IPs), recordings if they exist, the payment audit trail, emails and chat that set up the call | SOC |
| **First hour** | Check scope: who else got calls or invites from the same tenant, number or domain? Warn finance, the help desk and executive assistants | SOC + comms |
| **Same day** | Identity hygiene: if the attacker also touched accounts (MFA reset, new device), revoke every trust path as in [lesson 03](03-exposure-and-identity-revocation.md) | Identity team |
| **Same day** | Decide on regulator, CERT-In and law-enforcement reporting; brief leadership with the facts that are verified | Legal / CISO |
| **After** | Find the **process gap** (which rule was missing or bypassed), fix it, and add the scenario to the tabletop ([lesson 04, section 2.6](04-containment-and-recovery-at-ai-speed.md#26-designing-a-tabletop-exercise-for-ai-speed)) | Process owner |

For a KYC fraud the steps are similar, plus: freeze accounts opened in the same pattern (same device signals, same virtual camera, same IP range), pull the session signals from the KYC vendor, and ask the vendor which layer failed.

### 2.8 Content provenance and watermarking: one more signal, not a verdict

Detectors guess whether media **looks** fake. Provenance and watermarks take the other route: the tool that made the content **says so**, in a way you can check. Both are growing fast because of regulation, and both are easy to misuse as proof.

**Content credentials (C2PA).** The Coalition for Content Provenance and Authenticity publishes an open specification (version 2.2 of its explainer was current on spec.c2pa.org when checked; later versions are listed there). A capture device or editing tool attaches a signed **manifest** to the file:

| Part | What it holds | What it lets you check |
|---|---|---|
| **Assertions** | Statements about the asset: created or captured, edited (which actions), with which tool, and whether AI generated it (C2PA uses the IPTC "digital source type" vocabulary, for example `trainedAlgorithmicMedia` for AI-generated media) | What the signer claims happened |
| **Hard binding** | A cryptographic hash of the content | Any change to the pixels or the manifest after signing is detectable |
| **Soft binding** (optional) | An invisible watermark or a fingerprint that points to the manifest | A way to find the manifest again in a cloud store after the file's metadata was stripped |
| **Ingredients** | The manifests of the assets this one was made from | A provenance chain back to the original capture |
| **Signature** | Made with the signer's key and an X.509 certificate | Who vouches for the claims, checked against a trust list |

C2PA's own explainer is clear about the limits: provenance tells you where content came from and whether it changed, **not whether it is true**; adding it is **optional**, so a missing manifest should not on its own make content less trusted; and it complements detection and fact-checking rather than replacing them.

**Watermarking AI output.** A generator can hide a signal in what it produces. Google's **SynthID** is one example: Google states it watermarks AI-generated images, audio, video and text from its models, adjusts token probabilities during generation for text, and offers detection through a SynthID Detector portal. Google has open-sourced **SynthID Text** (a production implementation ships in Hugging Face Transformers) and its own documentation lists limits: the text watermark survives light edits but detector confidence drops sharply when text is heavily rewritten or translated, it is weaker on factual answers, and it is not designed to stop determined adversaries. A detector only finds **its own vendor's** watermark.

**The EU AI Act marking duty.** Article 50(2) requires providers of AI systems that generate synthetic audio, image, video or text to mark the output in a machine-readable format and make it detectable as artificially generated or manipulated, with effective, interoperable, robust and reliable solutions as far as technically feasible (exceptions include assistive editing that does not substantially change the input). Article 50(4) requires deployers to disclose deepfakes. The transparency duties apply from 2 August 2026; the Digital Omnibus gave generators already on the market until 2 December 2026 for paragraph 2 (see [08-ai-compliance lesson 01, section 2.7](../../08-ai-compliance/01-eu-ai-act.md#27-what-the-digital-omnibus-changed-verified-on-eur-lex) for the verified dates). The Commission published a voluntary **Code of Practice on marking and labelling of AI-generated content** on 10 June 2026 (digital-strategy.ec.europa.eu). Expect more signed and watermarked AI output from EU-facing providers, not all of it.

**Limits that matter to a fraud team:**

| Limit | Example | So what |
|---|---|---|
| **Stripping** | A screenshot, a re-encode, most messaging apps and many upload pipelines drop metadata | The KYC upload arrives with no manifest. That is **unknown**, not fake |
| **Absence is normal** | Most genuine photos and videos today carry no credential | "No manifest" must never lower a genuine customer's score on its own |
| **Signed is not true** | A trusted camera can photograph a screen showing a deepfake | VERIFIED says who signed what; liveness and replay layers still decide |
| **Untrusted signers** | Anyone can sign a manifest that claims "captured" with their own certificate | Only signers on your trust list count; otherwise treat it as no provenance |
| **Open-weight and non-compliant generators** | Attackers use models that never add a watermark | "No watermark detected" never means "made by a person" |
| **False confidence** | A green badge in the review console | Reviewers stop checking the other layers |

**How a SOC or fraud team uses it.** As one input next to the layers in section 2.4: a **verified manifest that declares AI generation**, or a detected watermark, is a strong reason to reject a "live selfie" or route it to review; a **tampered** credential (hash or signature mismatch) means the file was changed after signing, so ask for a fresh capture; **no credential** changes nothing. For incident evidence (a deepfake video of your CEO on social media), check whether it carries a credential or a known watermark and record the result, but base the case on the platform, account and distribution data. On your own side, sign official media (press photos, executive videos) so that customers and journalists can check what is real.

The lab's `content_provenance.py` is a toy verifier with that logic. It keeps the manifest shape (assertions, a hash binding, ingredients, a signature, a trust list) and simplifies the crypto: an HMAC with a per-signer lab key stands in for C2PA's COSE signatures and certificates. Use a real C2PA SDK for real files. See [section 4.4](#44-part-i-content-provenance-as-one-signal) for the output.

---

## 3. From DBA to security

| DBA habit | Security version in this lesson |
|---|---|
| A password check proves nothing if the connection comes from an unknown host | A face match proves nothing if the stream comes from a virtual camera |
| You stop a replayed transaction with a unique sequence number | You stop a replayed KYC upload with a one-time challenge nonce and a stream hash |
| Two-person rule for dropping a production schema | Two-person rule for paying a new beneficiary |
| You do not trust "the app team called me" for a grant change: you check the ticket | You do not trust "the CFO called me": you call the CFO back on the directory number |
| You tune a monitoring threshold knowing that one direction pages you at night and the other misses outages | You tune a PAD threshold knowing that one direction rejects customers (BPCER) and the other lets attacks in (APCER) |

---

## 4. Hands-on

```bash
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/demo.py deepfake
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider -k "deepfake or layer or replay or apcer or bpcer or callback or approval or voice"
```

### 4.1 Part (d): detector-only vs layered

Twelve FAKE sessions: five genuine customers and seven attacks. Each one is a record of signals, not media. Real output:

```text
=== (d) DEEPFAKES vs VIDEO KYC: detector-only vs layered policy (FAKE sessions) ===
id  channel      score chal camera   device     detector-only layered  who / layered reasons
G1  bona fide     0.08 ok   physical attested   accept        accept   genuine
G2  bona fide     0.12 ok   physical attested   accept        accept   genuine
G3  bona fide     0.62 ok   physical attested   reject        review   genuine
                                                                      -> detector score 0.62: human review
G4  bona fide     0.15 ok   physical unverified accept        review   genuine
                                                                      -> no device attestation: step-up (officer review, OTP)
G5  bona fide     0.21 ok   physical attested   accept        accept   genuine
P1  presentation  0.71 FAIL physical attested   reject        reject   printed photo held to camera
                                                                      -> random live challenge failed; detector score 0.71: human review
P2  presentation  0.58 ok   physical attested   reject        review   silicone mask
                                                                      -> detector score 0.58: human review
D1  injection     0.88 FAIL virtual  attested   reject        reject   low-quality face swap via virtual camera
                                                                      -> injection: camera source is virtual; random live challenge failed; detector score 0.88: human review
D2  injection     0.21 ok   virtual  attested   accept        reject   high-quality real-time face swap via virtual camera
                                                                      -> injection: camera source is virtual
D3  injection     0.19 ok   physical rooted     accept        reject   high-quality real-time deepfake via hooked camera API
                                                                      -> device integrity failed: rooted or hooked device
D4  presentation  0.24 FAIL physical attested   accept        reject   high-quality pre-rendered deepfake on a screen
                                                                      -> random live challenge failed
R1  injection     0.04 ok   physical attested   accept        reject   replay of G2's captured upload
                                                                      -> replay: stream hash or challenge nonce already used
detector-only: attacks accepted ['D2', 'D3', 'D4', 'R1'] | genuine rejected ['G3'] | genuine to review none
layered      : attacks accepted none | genuine rejected none | genuine to review ['G3', 'G4']
ablation (switch ONE layer off -> attacks accepted):
  without device_integrity  ['D3']
  without camera_source     ['D2']
  without replay            ['R1']
  without challenge         ['D4']
```

How to read it:

- **The detector catches only the cheap fakes.** D1 (low quality) and the photo score high. The three high-quality deepfakes score like real people, and the replay of real footage scores lowest of all (`test_high_quality_deepfakes_beat_the_detector_only_policy`).
- **The detector also hurts a real customer.** G3 has poor light and an old phone. Detector-only rejects her; the layered policy sends her to a human (`test_layered_policy_never_hard_rejects_a_genuine_customer`).
- **Every layer earns its place.** The ablation switches off one layer at a time. Each time, exactly one attack gets through: the hooked-camera deepfake needs device integrity, the virtual-camera swap needs camera-source checks, the replay needs the nonce and hash check, and the pre-rendered fake needs the random challenge (`test_every_layer_is_needed`).
- **Real-time fakes pass the challenge.** D2 and D3 follow "turn your head" because they are driven live by an actor. That is why the challenge is not enough on its own.
- **Replay detection needs memory.** A fresh policy that has never seen G2 accepts R1 (`test_replay_check_needs_history`). In production, the history is the vendor's session store; ask how long it keeps hashes and nonces.

### 4.2 Part (e): APCER, BPCER and the trade-off

- **APCER** (Attack Presentation Classification Error Rate) = attacks of one type wrongly accepted ÷ all attacks of that type. Computed **per attack type**; report the worst one.
- **BPCER** (Bona fide Presentation Classification Error Rate) = genuine users wrongly rejected ÷ all genuine users.

Real output:

```text
=== (e) TOY PAD ERROR RATES: APCER vs BPCER (FAKE scores) ===
bona fide n=200; attacks: print n=100, screen_replay n=100, mask n=60
thresh APCER print  replay   mask APCER max APCER avg  BPCER
  0.30        0.0%    0.0%   0.0%      0.0%      0.0%  30.5%
  0.40        0.0%    1.0%  13.3%     13.3%      4.8%   3.5%
  0.50        0.0%    7.0%  40.0%     40.0%     15.7%   0.0%
  0.60        1.0%   23.0%  75.0%     75.0%     33.0%   0.0%
  0.70       15.0%   45.0%  85.0%     85.0%     48.3%   0.0%
to keep worst-species APCER <= 5%: threshold 0.37, BPCER 12.0%
to keep worst-species APCER <= 10%: threshold 0.38, BPCER 6.5%
```

How to read it:

- **The two errors move in opposite directions** (`test_trade_off_moves_in_opposite_directions`). There is no threshold where both are zero, because the score ranges overlap (`test_no_threshold_makes_both_errors_zero`).
- **The average hides the worst attack.** At 0.5, the average APCER is 15.7%, but masks get through 40% of the time. A vendor who quotes an average across attack types is hiding the weak spot (`test_average_apcer_hides_the_worst_species`).
- **Security costs customers.** Pushing the mask APCER down to 5% means rejecting 12% of genuine users, who then need a manual path. That is a business decision, so put the curve in front of the product owner.

### 4.3 Part (f): the voice-clone CFO

Real output:

```text
=== (f) VOICE-CLONE CFO REQUEST: voice trust vs process controls (FAKE) ===

PR-1: 'cfo' by voice_call, Rs 4,80,00,000 to Acme Trading FZE (FAKE), new payee=True, voice match 0.97
  naive policy      -> PAID    (voice sounds like cfo (0.97))
  controlled policy -> BLOCKED incident=True
      high-risk: new beneficiary, amount >= Rs 10 lakh dual-approval limit, urgency + secrecy
      voice match ignored as evidence of identity
      callback to directory number +91-00000-00101: denied
      real requester denies: block, keep the evidence, open a fraud incident

PR-2: 'cfo' by voice_call, Rs 12,00,000 to Known Vendor Pvt Ltd (FAKE), new payee=False, voice match 0.93
  naive policy      -> PAID    (voice sounds like cfo (0.93))
  controlled policy -> PAID    incident=False
      high-risk: amount >= Rs 10 lakh dual-approval limit
      voice match ignored as evidence of identity
      callback to directory number +91-00000-00101: confirmed
      dual approval by ['fin-approver-1', 'fin-controller']

mistake: callback to the number the caller gave -> HELD
      callback to number given by the caller +91-00000-09999: confirmed
      dual approval by ['fin-approver-1', 'fin-controller']
      new payee: verify payee, release after 24 h cooling-off
same approver twice + requester approving own request -> HELD (dual approval not met: valid distinct approvers ['fin-approver-1'])
```

How to read it:

- **The controlled policy never looks at the voice score.** A worse clone or a perfect one gives the same result (`test_voice_match_does_not_change_the_controlled_outcome`).
- **The genuine request still goes through**, with one callback and two approvals. Good controls slow the business a little, not a lot (`test_genuine_request_still_gets_paid`).
- **The callback number matters.** Calling the number the caller gave reaches the attacker, who "confirms". Only the new-payee hold is left standing. That is defence in depth working, but you do not want to rely on the last layer (`test_callback_to_the_number_in_the_request_is_worthless`).
- **Dual approval must be two different people** and not the requester (`test_dual_approval_needs_two_distinct_approvers_other_than_the_requester`).

### 4.4 Part (i): content provenance as one signal

```bash
.venv/Scripts/python cybersecurity-track/14-defending-against-ai-driven-attacks/lab/content_provenance.py
.venv/Scripts/python -m pytest cybersecurity-track/14-defending-against-ai-driven-attacks -p no:cacheprovider -k provenance
```

Real output (`w` is the weight the fraud case gets from this signal, 0 to 3):

```text
=== (i) CONTENT PROVENANCE AS ONE SIGNAL (toy C2PA-style manifests, FAKE assets) ===
asset                                                status             w  advice
camera capture, signed                               VERIFIED           0  provenance supports the capture claim; still check liveness, device and replay layers
                                                                           (signed by camera-maker.example with ExampleCam firmware 4.2; watermark: not_detected)
cropped by a newsroom (ingredient chain)             VERIFIED           0  provenance supports the capture claim; still check liveness, device and replay layers
                                                                           (signed by newsroom.example with Example Editor 9; watermark: not_detected)
AI image, signed as AI                               VERIFIED           3  AI-generated per signed manifest or watermark: not a live capture; route to review
                                                                           (signed by genai-studio.example with Example Image Model 3; watermark: not_checked)
face swapped after signing                           TAMPERED           2  credential present but broken: edited after signing; ask for a fresh capture
                                                                           (asset changed after signing (hash mismatch); watermark: not_detected)
manifest text edited                                 TAMPERED           2  credential present but broken: edited after signing; ask for a fresh capture
                                                                           (manifest signature does not match its contents; watermark: not_detected)
AI image re-signed as 'captured' by unknown signer   UNTRUSTED_SIGNER   3  AI-generated per signed manifest or watermark: not a live capture; route to review
                                                                           (signed by studio-unknown.example, not on the trust list; watermark: detected)
trusted crop of an untrusted source                  BROKEN_CHAIN       1  signer is trusted, but an earlier source does not verify: find the original
                                                                           (ingredient: signed by studio-unknown.example, not on the trust list; watermark: not_checked)
screenshot (metadata stripped)                       NO_MANIFEST        0  no provenance: UNKNOWN; decide on the other layers (most genuine uploads look like this)
                                                                           (no content credential: provenance unknown (not evidence of a fake); watermark: not_checked)
```

How to read it:

- **One changed byte is caught.** The face swap keeps the camera's genuine manifest, but the hash no longer matches (`test_changing_one_byte_of_the_asset_is_detected`); editing the manifest's own text breaks the signature (`test_editing_the_manifest_text_breaks_the_signature`).
- **No manifest scores 0, not 3.** The screenshot of an AI image has lost its credential; the verifier says UNKNOWN and leaves the decision to the other layers (`test_missing_manifest_is_unknown_not_fake`).
- **Anyone can sign.** The AI image re-signed as "captured" by an unknown signer is well-formed but not trusted; here the **watermark** gives it away (`test_watermark_detected_flags_ai_even_when_the_manifest_lies`). Without that watermark it would be weight 1, which is why open-weight generators are a problem.
- **A trusted signer can launder an untrusted source.** The newsroom's crop verifies at the top level, but its ingredient does not: BROKEN_CHAIN (`test_ingredient_chain_verifies_and_an_untrusted_ingredient_breaks_it`).
- **VERIFIED is never "skip the other layers"** (`test_verified_is_never_advice_to_skip_the_other_layers`).

### Break it yourself

1. Add a session "D5": a real-time face swap through an emulator on an `unverified` device. Predict the layered outcome before you run it. Is `review` good enough for this one?
2. Lower `DETECTOR_THRESHOLD` to 0.2. How many genuine customers now go to review? Who pays for the extra officer time?
3. In `deepfake_pad_metrics.py`, move the mask mean from 0.52 to 0.40. What happens to the threshold you need for a 5% worst-case APCER, and to BPCER?
4. Add a `code_word_ok` field to `PaymentRequest` and a rule that an executive voice request needs it. Then write one sentence on why a code word kept in a shared chat channel adds little.
5. In `content_provenance.py`, change `fraud_signal` so that `NO_MANIFEST` scores 2 ("suspicious"). Which test fails? Estimate what share of your genuine customers' uploads would now be "suspicious", and who would complain first.

---

## 5. Practice platforms

- Read one public ISO/IEC 30107-3 conformance letter from a PAD test lab (several vendors publish theirs). Write down the PAI species, the level, the product version and the APCER/BPCER. What does it **not** cover?
- Run the [detection-signals lab](../../cheat-sheets/labs/detection-signals/README.md) and study the `deepfake_impersonation` rule: it detects the **result** (an executive payment request with no callback), not the fake.
- TryHackMe / HTB: search for social-engineering and phishing-analysis rooms; practise writing the callback and dual-approval steps into a playbook.
- Own sandbox only: if you build a KYC test app, test it with your own photos and videos, never with someone else's likeness.

---

## 6. Three realistic scenarios

1. **The mule-account wave.** A fintech sees 300 new video-KYC accounts in a week from "different" people, all approved by the vendor, all with first transfers to the same few accounts. *Response:* pull session signals from the vendor. If they share a virtual-camera driver name, an emulator fingerprint or one IP range, it is an injection campaign. Freeze the pattern, ask the vendor for injection detection, and report mule accounts through the proper channels.
2. **"It's me, I'm in a meeting, just pay it."** A treasury analyst gets a WhatsApp voice note from the "CFO" about a confidential acquisition, followed by an email with new bank details. *Response:* the payment-change rule triggers a callback on the directory number; the real CFO denies it. The SOC preserves the voice note and email, checks who else received similar messages, and runs the incident table in section 2.7.
3. **The certified liveness product.** A bank's CISO says "our vendor is ISO 30107-3 certified, so we are safe from deepfakes". *Response:* ask which PAI species and level were tested, whether the tested version is the one in production, and whether injection attacks were tested at all (CEN/TS 18099 scope). PAD certification alone does not cover a virtual camera.

---

## 7. Common mistakes

- Treating a deepfake detector as the control instead of one signal.
- Buying PAD and assuming it also covers injection attacks.
- Quoting an "average APCER" or a single "accuracy" figure without the attack types and the test data.
- Calling back on the number given in the suspicious request.
- Letting a face or voice match alone approve a high-impact action (payee change, MFA reset, large transfer).
- Rejecting genuine customers who fail the detector, with no manual path. They go to a competitor, and the business turns the control off.
- Keeping no session history, so replays of real recordings are never noticed.

---

## 8. Interview questions

<details><summary><b>Q1. What is the difference between a presentation attack and an injection attack?</b></summary>A presentation attack shows something to the real camera: a photo, a screen replay or a mask. An injection attack bypasses the camera and feeds media straight into the app or API with a virtual camera, an emulator, a hooked camera API or a replayed upload. Injection scales better and avoids checks that only analyse the picture, so it needs device, camera and session integrity checks.</details>

<details><summary><b>Q2. Why can a deepfake detector not be the only control?</b></summary>Detectors trained on known generators miss new ones (the generalisation gap), compression removes the artefacts they need, they can be evaded with adversarial changes, and a replay of real footage has no deepfake artefacts at all. Use the score as one signal that sends doubtful cases to a person, with challenge-response, injection detection, device integrity and replay detection around it.</details>

<details><summary><b>Q3. Define APCER and BPCER. Which matters more?</b></summary>APCER is the share of attack presentations of one type accepted as genuine; it is reported per attack type, and the worst type is the headline. BPCER is the share of genuine users rejected. They trade off against each other through the threshold. Which matters more depends on the use case: high-value account opening may accept a higher BPCER with a manual path to keep APCER low.</details>

<details><summary><b>Q4. A vendor says their liveness product is "iBeta Level 2 certified". What do you ask?</b></summary>Which product and SDK version was tested, which attack types and at what error rates, whether my integration (web, Android, iOS) is the tested one, and whether injection attacks were evaluated, because ISO/IEC 30107-3 PAD testing covers presentation attacks. I would also ask how they detect virtual cameras, emulators and hooking, and how they keep up with new deepfake generators.</details>

<details><summary><b>Q5. How do you stop a deepfake CFO payment fraud without detecting the deepfake?</b></summary>Callback on the directory number for any high-risk request, dual approval by two different approvers above a limit, payee verification and a hold for new or changed bank details, step-up for urgent and secret requests, and written permission for staff to delay. In the lab none of these looks at the voice, and the clone is blocked at the callback.</details>

<details><summary><b>Q6. What does RBI's V-CIP require, at a high level?</b></summary>A live video interaction with a trained official of the regulated entity, liveness checks, geo-tagging and date-time stamps on the recording, blocking of foreign or spoofed IP addresses, and secure storage of the recording. I would quote the current RBI KYC directions for details, since they were reorganised recently. These rules do not by themselves stop injection attacks, so I would add injection detection and device integrity.</details>

<details><summary><b>Q7. What are your first steps in a deepfake payment-fraud incident?</b></summary>Call the bank to stop or recall the transfer and, in India, report on 1930 or cybercrime.gov.in at once. Preserve call, meeting and payment records. Find other targets. Revoke any identity access the attacker gained. Decide on regulatory and CERT-In reporting. Then fix the process gap that let the payment through and add it to the tabletop.</details>

<details><summary><b>Q8. How would you test a KYC pipeline's defences in a red-team exercise?</b></summary>With written permission and only my own likeness or consenting staff: presentation attacks (photo, screen, mask) against PAD; injection attempts with a virtual camera and an emulator in a test environment to see if they are detected; a replay of a captured test session; then measure APCER per attack type and BPCER on genuine test users. Report which layer stopped each attempt, as in the lab ablation.</details>

<details><summary><b>Q9. Can C2PA content credentials or AI watermarks tell you whether a KYC selfie is fake?</b></summary>Only partly. A verified credential that declares AI generation, or a detected watermark such as SynthID, is a strong signal to reject or review. A tampered credential means the file changed after signing. But most genuine uploads carry no credential, screenshots and re-encodes strip it, anyone can sign with their own certificate, and open-weight generators add no watermark. So a missing credential is "unknown", a verified one says who signed it rather than that it is true, and the liveness, injection and replay layers still decide. The EU AI Act (Art 50(2)) makes providers mark synthetic output, which will make the positive signal more common, not the negative one meaningful.</details>

---

## 9. Checklist

- [ ] I can name five kinds of deepfake and how each is delivered.
- [ ] I can explain presentation vs injection attacks and why injection needs its own detection.
- [ ] I can name four detection families and three reasons detectors fail.
- [ ] I ran part (d) and can explain the ablation result.
- [ ] I can define APCER and BPCER and explain why the worst attack type is reported.
- [ ] I can list the process controls that stop the voice-clone CFO, and why the callback number matters.
- [ ] I can outline the first hour of a deepfake-fraud incident, including India reporting channels.
- [ ] I can explain what a C2PA manifest proves and what it does not, why a missing credential is "unknown", and what the EU AI Act Art 50(2) marking duty asks of providers.

---

## 10. References

- ISO/IEC 30107-3, Biometric presentation attack detection, Part 3: Testing and reporting: https://www.iso.org/ (check the current edition)
- CEN/TS 18099:2024, Biometric data injection attack detection: https://standards.cencenelec.eu/ (verify scope and any ISO/IEC follow-up, reported as ISO/IEC 25456)
- iBeta Quality Assurance, PAD testing: https://www.ibeta.com/ (verify current levels and scope)
- NIST SP 800-63B, Digital Identity Guidelines, authentication and biometrics: https://pages.nist.gov/800-63-4/
- NIST Face Recognition Technology Evaluation (FRTE) and face analysis (FATE) programmes, including PAD evaluations: https://www.nist.gov/programs-projects/face-technology-evaluations-frtefate (verify current pages)
- Rössler et al., FaceForensics++ (ICCV 2019): https://github.com/ondyari/FaceForensics (verify dataset terms)
- Dolhansky et al., The DeepFake Detection Challenge (DFDC) dataset (2020): https://ai.meta.com/datasets/dfdc/ (verify at source)
- ASVspoof challenges (spoofed and deepfake speech detection): https://www.asvspoof.org/
- Reserve Bank of India, KYC directions and V-CIP amendments (2020, 2021; reorganised 2025): https://www.rbi.org.in/ (verify current text and paragraph numbers)
- CERT-In directions (April 2022) and incident reporting: https://www.cert-in.org.in/ · National Cyber Crime Reporting Portal: https://cybercrime.gov.in/
- Google Play Integrity API and Apple App Attest documentation (device integrity; verify current APIs): https://developer.android.com/google/play/integrity · https://developer.apple.com/documentation/devicecheck
- C2PA specifications and explainer (content credentials; check the current version): https://spec.c2pa.org/ · https://c2pa.org/
- Google DeepMind, SynthID: https://deepmind.google/technologies/synthid/ · SynthID Text for developers (limits, Hugging Face Transformers integration): https://ai.google.dev/responsible/docs/safeguards/synthid
- EU AI Act, Article 50 (transparency obligations), AI Act Service Desk: https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-50 · Commission, Code of Practice on marking and labelling of AI-generated content (10 June 2026): https://digital-strategy.ec.europa.eu/en/news/commission-publishes-code-practice-marking-and-labelling-ai-generated-content

---

**Previous:** [05. Board oversight of AI-driven cyber risk](05-board-oversight-of-ai-driven-cyber-risk.md) · **Up:** [Module 14 README](README.md) · **Next:** [07. Brand and look-alike domain watch](07-brand-and-lookalike-domain-watch.md)
