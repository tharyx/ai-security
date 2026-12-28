"""Real-world Sentinel / Defender pitfalls, simulated offline (lesson 06).

Every function here is the Python twin of a KQL pattern in 06-real-world-pitfalls.md.
The rows imitate a SUBSET of the columns of SecurityIncident, SecurityAlert, EmailEvents,
EmailPostDeliveryEvents, EmailUrlInfo, UrlClickEvents, SigninLogs and AuditLogs.
All data is FAKE: example.com / example.net, documentation IPs (RFC 5737), documentation
ASNs 64496-64511 (RFC 5398) and 00000000-... GUIDs. Standard library only.

Run:  python cybersecurity-track/06-siem-sentinel-splunk/lab/sentinel_pitfalls.py
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

T0 = datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc)


def at(minutes: float) -> datetime:
    return T0 + timedelta(minutes=minutes)


def guid(n: int) -> str:
    return f"00000000-0000-0000-0000-{n:012d}"


def arg_max(rows, key_fields, time_field="TimeGenerated"):
    """KQL `summarize arg_max(TimeGenerated, *) by <keys>`: keep the newest row per key."""
    newest = {}
    for r in rows:
        k = tuple(r[f] for f in key_fields)
        if k not in newest or r[time_field] > newest[k][time_field]:
            newest[k] = r
    return sorted(newest.values(), key=lambda r: tuple(str(r[f]) for f in key_fields))


def count_phrase(n: int, what: str, as_of: datetime, tables) -> str:
    """The only safe way to say a count: N <things> at <time>, from <tables>."""
    return f"{n} {what} at {as_of:%Y-%m-%d %H:%M} UTC, from {', '.join(tables)}"


# ======================================================================= 1. incidents and alerts
# SecurityIncident: ONE ROW PER UPDATE. Incident 101's newest row has an empty AlertIds list.
# Incident 102 was merged into 103: the source is closed with the "Redirected" tag.
INCIDENT_ROWS = [
    {"IncidentNumber": 101, "TimeGenerated": at(0), "Status": "New", "Owner": "", "Labels": [], "AlertIds": ["a1", "a2"]},
    {"IncidentNumber": 101, "TimeGenerated": at(30), "Status": "Active", "Owner": "analyst1@example.com", "Labels": [], "AlertIds": ["a1", "a2", "a3"]},
    {"IncidentNumber": 101, "TimeGenerated": at(60), "Status": "Closed", "Owner": "analyst1@example.com", "Labels": [], "AlertIds": []},
    {"IncidentNumber": 102, "TimeGenerated": at(10), "Status": "New", "Owner": "", "Labels": [], "AlertIds": ["a4"]},
    {"IncidentNumber": 102, "TimeGenerated": at(40), "Status": "Closed", "Owner": "", "Labels": ["Redirected"], "AlertIds": ["a4"]},
    {"IncidentNumber": 103, "TimeGenerated": at(20), "Status": "New", "Owner": "", "Labels": [], "AlertIds": ["a5"]},
    {"IncidentNumber": 103, "TimeGenerated": at(40), "Status": "Active", "Owner": "analyst2@example.com", "Labels": [], "AlertIds": ["a5", "a4"]},
    {"IncidentNumber": 104, "TimeGenerated": at(70), "Status": "New", "Owner": "", "Labels": [], "AlertIds": ["a6"]},
    {"IncidentNumber": 104, "TimeGenerated": at(75), "Status": "New", "Owner": "", "Labels": [], "AlertIds": ["a6"]},
]

# SecurityAlert: also one row per update. a7 comes from a rule with incident creation OFF.
ALERT_ROWS = [
    {"SystemAlertId": "a1", "TimeGenerated": at(0), "Status": "New"},
    {"SystemAlertId": "a1", "TimeGenerated": at(60), "Status": "Resolved"},
    {"SystemAlertId": "a2", "TimeGenerated": at(0), "Status": "New"},
    {"SystemAlertId": "a3", "TimeGenerated": at(25), "Status": "New"},
    {"SystemAlertId": "a4", "TimeGenerated": at(10), "Status": "New"},
    {"SystemAlertId": "a5", "TimeGenerated": at(20), "Status": "New"},
    {"SystemAlertId": "a5", "TimeGenerated": at(45), "Status": "InProgress"},
    {"SystemAlertId": "a6", "TimeGenerated": at(70), "Status": "New"},
    {"SystemAlertId": "a7", "TimeGenerated": at(80), "Status": "New"},
]


def naive_incident_count(rows) -> int:
    """`SecurityIncident | count`: counts updates, not incidents."""
    return len(rows)


def latest_incidents(rows, drop_redirected=True):
    """arg_max(TimeGenerated, *) by IncidentNumber, then drop merged sources (Redirected)."""
    latest = arg_max(rows, ["IncidentNumber"])
    if drop_redirected:
        latest = [r for r in latest if "Redirected" not in r["Labels"]]
    return latest


def status_counts(latest):
    out = {}
    for r in latest:
        out[r["Status"]] = out.get(r["Status"], 0) + 1
    return dict(sorted(out.items()))


def alert_ids_from_latest_rows(rows):
    """The trap: AlertIds of the newest row only (101's newest row is empty)."""
    ids = set()
    for r in arg_max(rows, ["IncidentNumber"]):
        ids.update(r["AlertIds"])
    return ids


def alert_ids_all_versions(rows):
    """Correct: union AlertIds over ALL versions of each incident, then distinct."""
    per_incident = {}
    for r in rows:
        per_incident.setdefault(r["IncidentNumber"], set()).update(r["AlertIds"])
    return per_incident


def alerts_per_live_incident(rows):
    """Alerts per incident after merges: a redirected source gives its alerts to the target."""
    live = {r["IncidentNumber"] for r in latest_incidents(rows)}
    all_versions = alert_ids_all_versions(rows)
    owner_of = {}
    for r in sorted(rows, key=lambda r: r["TimeGenerated"]):  # the newest live holder wins
        for a in r["AlertIds"]:
            if r["IncidentNumber"] in live:
                owner_of[a] = r["IncidentNumber"]
    out = {n: sorted(a for a in all_versions[n] if owner_of.get(a) == n) for n in sorted(live)}
    return out


def distinct_alerts(alert_rows):
    return arg_max(alert_rows, ["SystemAlertId"])


# ======================================================================= 2. related incidents
OWN_DOMAINS = {"example.com"}
MAIL_RELAY_IPS = {"198.51.100.25"}

INCIDENT_ENTITIES = {
    201: {("account", "ana@example.com"), ("ip", "203.0.113.10"), ("domain", "example.com"), ("ip", "198.51.100.25")},
    202: {("ip", "203.0.113.10"), ("account", "ben@example.com"), ("ip", "198.51.100.25")},
    203: {("account", "ben@example.com"), ("domain", "lure.example.net")},
    204: {("domain", "lure.example.net"), ("account", "cara@example.com")},
    205: {("account", "dan@example.com"), ("ip", "198.51.100.25"), ("domain", "example.com")},
    206: {("account", "cara@example.com"), ("ip", "203.0.113.99")},
    207: {("domain", "example.com"), ("account", "erin@example.com")},
}


def is_noise(entity, own_domains=OWN_DOMAINS, relay_ips=MAIL_RELAY_IPS) -> bool:
    kind, value = entity
    return (kind == "domain" and value in own_domains) or (kind == "ip" and value in relay_ips)


def related_incidents(entities, start, max_hops=3, exclude_noise=True):
    """Pivot on shared entities, repeat with the NEW incidents, stop when nothing new or at max_hops.

    Returns (found, stopped_by_limit). found = [(hop, incident, via_entity), ...].
    """
    seen = {start}
    frontier = {start}
    found = []
    for hop in range(1, max_hops + 1):
        pivots = set()
        for inc in frontier:
            pivots |= {e for e in entities[inc] if not (exclude_noise and is_noise(e))}
        new = {}
        for inc, ents in sorted(entities.items()):
            if inc in seen:
                continue
            shared = sorted(ents & pivots)
            if shared:
                new[inc] = shared[0]
        if not new:
            return found, False
        for inc, via in sorted(new.items()):
            found.append((hop, inc, via))
        seen |= set(new)
        frontier = set(new)
    # did the limit cut us off? check one more hop without recording it
    pivots = set()
    for inc in frontier:
        pivots |= {e for e in entities[inc] if not (exclude_noise and is_noise(e))}
    more = any(inc not in seen and ents & pivots for inc, ents in entities.items())
    return found, more


# ======================================================================= 3. email: dedupe and location
EMAIL_EVENTS = [  # several rows per message + recipient (the same delivery reported more than once)
    {"NetworkMessageId": guid(1), "RecipientEmailAddress": "ana@example.com", "TimeGenerated": at(120), "DeliveryLocation": "Inbox/folder", "OriginalThreatTypes": ""},
    {"NetworkMessageId": guid(1), "RecipientEmailAddress": "ana@example.com", "TimeGenerated": at(121), "DeliveryLocation": "Inbox/folder", "OriginalThreatTypes": ""},
    {"NetworkMessageId": guid(1), "RecipientEmailAddress": "ben@example.com", "TimeGenerated": at(120), "DeliveryLocation": "Inbox/folder", "OriginalThreatTypes": ""},
    {"NetworkMessageId": guid(1), "RecipientEmailAddress": "ben@example.com", "TimeGenerated": at(122), "DeliveryLocation": "Inbox/folder", "OriginalThreatTypes": ""},
    {"NetworkMessageId": guid(2), "RecipientEmailAddress": "cara@example.com", "TimeGenerated": at(125), "DeliveryLocation": "Inbox/folder", "OriginalThreatTypes": ""},
    {"NetworkMessageId": guid(3), "RecipientEmailAddress": "dan@example.com", "TimeGenerated": at(140), "DeliveryLocation": "Inbox/folder", "OriginalThreatTypes": ""},
]

POST_DELIVERY_EVENTS = [  # EmailPostDeliveryEvents: ZAP moved ana's copy, NOT ben's
    {"NetworkMessageId": guid(1), "RecipientEmailAddress": "ana@example.com", "TimeGenerated": at(150),
     "ActionType": "Phish ZAP", "DeliveryLocation": "Quarantine", "ThreatTypes": "Phish"},
]


def naive_message_count(email_rows) -> int:
    return len(email_rows)


def current_location(email_rows, post_rows):
    """Dedupe EmailEvents per message + recipient, then overlay the newest post-delivery row."""
    latest = arg_max(email_rows, ["NetworkMessageId", "RecipientEmailAddress"])
    moves = {(r["NetworkMessageId"], r["RecipientEmailAddress"]): r
             for r in arg_max(post_rows, ["NetworkMessageId", "RecipientEmailAddress"])}
    out = []
    for r in latest:
        k = (r["NetworkMessageId"], r["RecipientEmailAddress"])
        move = moves.get(k)
        out.append({
            "NetworkMessageId": r["NetworkMessageId"],
            "Recipient": r["RecipientEmailAddress"],
            "VerdictAtDelivery": r["OriginalThreatTypes"] or "none",
            "CurrentLocation": move["DeliveryLocation"] if move else r["DeliveryLocation"],
            "MovedBy": move["ActionType"] if move else "",
        })
    return out


# ======================================================================= 4. URL clicks and QR codes
EMAIL_URL_INFO = [
    {"NetworkMessageId": guid(1), "Url": "https://docs.example.net/share", "UrlLocation": "Body"},
    {"NetworkMessageId": guid(2), "Url": "https://login.example.net/mfa", "UrlLocation": "QRCode"},
    {"NetworkMessageId": guid(3), "Url": "https://login.example.net/sign", "UrlLocation": "QRCode"},
]

URL_CLICKS = [  # only ana clicked message 1. Nobody has a click row for the QR codes (phone scans).
    {"NetworkMessageId": guid(1), "AccountUpn": "ana@example.com", "TimeGenerated": at(130), "Url": "https://docs.example.net/share"},
]

SIGNINS = [
    # baseline history (one row per user is enough for the lab)
    {"UserPrincipalName": "cara@example.com", "TimeGenerated": at(-1440), "ResultType": "0", "IPAddress": "203.0.113.30", "ASN": 64496, "Country": "GB", "OS": "Windows", "IsManaged": True},
    {"UserPrincipalName": "dan@example.com", "TimeGenerated": at(-1440), "ResultType": "0", "IPAddress": "203.0.113.31", "ASN": 64496, "Country": "GB", "OS": "Windows", "IsManaged": True},
    {"UserPrincipalName": "hana@example.com", "TimeGenerated": at(-1440), "ResultType": "0", "IPAddress": "203.0.113.32", "ASN": 64496, "Country": "GB", "OS": "Windows", "IsManaged": True},
    {"UserPrincipalName": "ivan@example.com", "TimeGenerated": at(-1440), "ResultType": "0", "IPAddress": "203.0.113.33", "ASN": 64497, "Country": "GB", "OS": "Windows", "IsManaged": True},
    # QR mail to cara at +125 min, then a MOBILE sign-in from a new ASN 16 minutes later
    {"UserPrincipalName": "cara@example.com", "TimeGenerated": at(141), "ResultType": "0", "IPAddress": "192.0.2.77", "ASN": 64501, "Country": "GB", "OS": "iOS", "IsManaged": False},
    # QR mail to dan at +140 min, he signs in on his managed desktop: not a mobile sign-in
    {"UserPrincipalName": "dan@example.com", "TimeGenerated": at(150), "ResultType": "0", "IPAddress": "203.0.113.31", "ASN": 64496, "Country": "GB", "OS": "Windows", "IsManaged": True},
    # dan on his phone, but 5 hours later: outside the 2 h window
    {"UserPrincipalName": "dan@example.com", "TimeGenerated": at(440), "ResultType": "0", "IPAddress": "203.0.113.31", "ASN": 64496, "Country": "GB", "OS": "Android", "IsManaged": True},
]

MOBILE_OS = {"iOS", "Android"}


def naive_click_join(email_rows, clicks):
    """Join clicks on NetworkMessageId only: every recipient of the message 'clicked'."""
    latest = arg_max(email_rows, ["NetworkMessageId", "RecipientEmailAddress"])
    ids = {c["NetworkMessageId"] for c in clicks}
    return sorted(r["RecipientEmailAddress"] for r in latest if r["NetworkMessageId"] in ids)


def correct_click_join(email_rows, clicks):
    """Join on NetworkMessageId AND recipient == AccountUpn."""
    latest = arg_max(email_rows, ["NetworkMessageId", "RecipientEmailAddress"])
    pairs = {(c["NetworkMessageId"], c["AccountUpn"].lower()) for c in clicks}
    return sorted(r["RecipientEmailAddress"] for r in latest
                  if (r["NetworkMessageId"], r["RecipientEmailAddress"].lower()) in pairs)


def qr_to_mobile_signin(email_rows, url_info, signins, window=timedelta(hours=2)):
    """QR-code URL in a delivered mail -> successful MOBILE sign-in by that recipient within 2 h."""
    qr_ids = {u["NetworkMessageId"] for u in url_info if u["UrlLocation"] == "QRCode"}
    hits = []
    for m in arg_max(email_rows, ["NetworkMessageId", "RecipientEmailAddress"]):
        if m["NetworkMessageId"] not in qr_ids:
            continue
        for s in signins:
            if (s["UserPrincipalName"] == m["RecipientEmailAddress"] and s["ResultType"] == "0"
                    and s["OS"] in MOBILE_OS
                    and m["TimeGenerated"] <= s["TimeGenerated"] <= m["TimeGenerated"] + window):
                hits.append({"User": s["UserPrincipalName"], "MailTime": m["TimeGenerated"],
                             "SigninTime": s["TimeGenerated"], "OS": s["OS"], "ASN": s["ASN"],
                             "Managed": s["IsManaged"]})
    return hits


# ======================================================================= 5. CA block = password was right
CA_SIGNINS = [
    {"UserPrincipalName": "eve@example.com", "TimeGenerated": at(200), "ResultType": "50126", "IPAddress": "203.0.113.66"},
    {"UserPrincipalName": "eve@example.com", "TimeGenerated": at(201), "ResultType": "50126", "IPAddress": "203.0.113.66"},
    {"UserPrincipalName": "eve@example.com", "TimeGenerated": at(202), "ResultType": "53003", "IPAddress": "203.0.113.66"},
    {"UserPrincipalName": "frank@example.com", "TimeGenerated": at(205), "ResultType": "50126", "IPAddress": "203.0.113.66"},
    {"UserPrincipalName": "gail@example.com", "TimeGenerated": at(210), "ResultType": "53000", "IPAddress": "203.0.113.40"},
]

CA_BLOCK_CODES = {"53000": "device not compliant", "53003": "blocked by Conditional Access"}


def password_was_right(signins):
    """A CA block happens AFTER first-factor success: the password was correct."""
    out = {}
    for s in sorted(signins, key=lambda s: s["TimeGenerated"]):
        if s["ResultType"] in CA_BLOCK_CODES and s["UserPrincipalName"] not in out:
            out[s["UserPrincipalName"]] = {"Time": s["TimeGenerated"], "Code": s["ResultType"],
                                           "Meaning": CA_BLOCK_CODES[s["ResultType"]], "IPAddress": s["IPAddress"]}
    return out


# ======================================================================= 6. help-desk reset chain
AUDIT_ROWS = [
    # each admin reset writes TWO rows: the admin's action and the reset service's own row
    {"TimeGenerated": at(180), "OperationName": "Reset password (by admin)", "Target": "hana@example.com", "Actor": "helpdesk1@example.com"},
    {"TimeGenerated": at(180.1), "OperationName": "Reset user password", "Target": "hana@example.com", "Actor": "app:password-reset-service"},
    {"TimeGenerated": at(200), "OperationName": "Admin deleted security info", "Target": "hana@example.com", "Actor": "helpdesk1@example.com"},
    {"TimeGenerated": at(185), "OperationName": "Reset password (by admin)", "Target": "ivan@example.com", "Actor": "helpdesk2@example.com"},
    {"TimeGenerated": at(185.1), "OperationName": "Reset user password", "Target": "ivan@example.com", "Actor": "app:password-reset-service"},
]

RESET_OPS = {"Reset password (by admin)", "Reset user password"}
RESET_SIGNINS = [
    {"UserPrincipalName": "hana@example.com", "TimeGenerated": at(220), "ResultType": "0", "ASN": 64502, "IsManaged": False},
    {"UserPrincipalName": "ivan@example.com", "TimeGenerated": at(200), "ResultType": "0", "ASN": 64497, "IsManaged": True},
]


def dedupe_resets(audit_rows, gap=timedelta(minutes=2)):
    """One reset per target within `gap`; keep the human actor, not the service row."""
    resets = []
    for r in sorted((r for r in audit_rows if r["OperationName"] in RESET_OPS), key=lambda r: (r["Target"], r["TimeGenerated"])):
        if resets and resets[-1]["Target"] == r["Target"] and r["TimeGenerated"] - resets[-1]["TimeGenerated"] <= gap:
            if resets[-1]["Actor"].startswith("app:"):
                resets[-1]["Actor"] = r["Actor"]
            continue
        resets.append(dict(r))
    return resets


def reset_then_new_asn(audit_rows, signins, baseline_signins, window=timedelta(hours=2)):
    """Admin reset or 'Admin deleted security info' -> unmanaged sign-in from a NEW ASN within 2 h."""
    known = {}
    for s in baseline_signins:
        known.setdefault(s["UserPrincipalName"], set()).add(s["ASN"])
    triggers = dedupe_resets(audit_rows) + [dict(r) for r in audit_rows if r["OperationName"] == "Admin deleted security info"]
    hits = []
    for s in signins:
        if s["ResultType"] != "0" or s["IsManaged"] or s["ASN"] in known.get(s["UserPrincipalName"], set()):
            continue
        ops = sorted({t["OperationName"] for t in triggers if t["Target"] == s["UserPrincipalName"]
                      and t["TimeGenerated"] <= s["TimeGenerated"] <= t["TimeGenerated"] + window})
        if ops:
            hits.append({"User": s["UserPrincipalName"], "SigninTime": s["TimeGenerated"], "ASN": s["ASN"], "After": ops})
    return hits


# ======================================================================= 7. SASE egress before "impossible travel"
CORPORATE_EGRESS_ASNS = {64510}  # your SASE / VPN provider's egress ASN(s): keep this list in a watchlist
TRAVEL_SIGNINS = [
    {"UserPrincipalName": "jo@example.com", "TimeGenerated": at(60), "IPAddress": "203.0.113.20", "ASN": 64496, "Country": "GB"},
    {"UserPrincipalName": "jo@example.com", "TimeGenerated": at(80), "IPAddress": "198.51.100.200", "ASN": 64510, "Country": "US"},
    {"UserPrincipalName": "kim@example.com", "TimeGenerated": at(60), "IPAddress": "203.0.113.21", "ASN": 64496, "Country": "GB"},
    {"UserPrincipalName": "kim@example.com", "TimeGenerated": at(90), "IPAddress": "192.0.2.150", "ASN": 64505, "Country": "BR"},
]


def impossible_travel(signins, window=timedelta(minutes=60), egress_asns=frozenset()):
    """prev()-style: same user, different country within `window`. Pairs touching corporate egress are labelled."""
    out = []
    rows = sorted(signins, key=lambda s: (s["UserPrincipalName"], s["TimeGenerated"]))
    for prev, cur in zip(rows, rows[1:]):
        if prev["UserPrincipalName"] != cur["UserPrincipalName"] or prev["Country"] == cur["Country"]:
            continue
        if cur["TimeGenerated"] - prev["TimeGenerated"] > window:
            continue
        corporate = prev["ASN"] in egress_asns or cur["ASN"] in egress_asns
        out.append({"User": cur["UserPrincipalName"], "From": prev["Country"], "To": cur["Country"],
                    "Minutes": int((cur["TimeGenerated"] - prev["TimeGenerated"]).total_seconds() // 60),
                    "Verdict": "corporate egress, not travel" if corporate else "investigate"})
    return out


# ======================================================================= demo
def demo() -> None:
    as_of = at(90)
    print("== 1. SecurityIncident / SecurityAlert: one row per update ==")
    print(f"naive  : SecurityIncident | count            -> {naive_incident_count(INCIDENT_ROWS)} 'incidents'")
    latest = latest_incidents(INCIDENT_ROWS)
    print(f"correct: arg_max by IncidentNumber, no merged -> {len(latest)} incidents {status_counts(latest)}")
    print(f"naive  : AlertIds of newest rows only         -> {len(alert_ids_from_latest_rows(INCIDENT_ROWS))} alerts")
    per_inc = alerts_per_live_incident(INCIDENT_ROWS)
    linked = sorted({a for ids in per_inc.values() for a in ids})
    print(f"correct: union AlertIds over all versions     -> {len(linked)} alerts {per_inc}")
    alerts = distinct_alerts(ALERT_ROWS)
    print(f"naive  : SecurityAlert | count                -> {len(ALERT_ROWS)} 'alerts'")
    print("say it : " + count_phrase(len(alerts), "alerts", as_of, ["SecurityAlert (arg_max by SystemAlertId)"]))
    print("         " + count_phrase(len(linked), "alerts in incidents", as_of, ["SecurityIncident (all versions)"]))
    print("         (the difference is a7: its rule has incident creation off)\n")

    print("== 2. Related incidents from 201 (max 3 hops) ==")
    found, more = related_incidents(INCIDENT_ENTITIES, 201, exclude_noise=False)
    print(f"no exclusions  : {[inc for _, inc, _ in found]} (own domain and mail relay link everything)")
    found, more = related_incidents(INCIDENT_ENTITIES, 201)
    for hop, inc, via in found:
        print(f"hop {hop}: incident {inc} via {via[0]}={via[1]}")
    print(f"stopped by the 3-hop limit with more to find: {more}\n")

    print("== 3. EmailEvents dedupe + current location ==")
    print(f"naive rows: {naive_message_count(EMAIL_EVENTS)}  message+recipient pairs: {len(current_location(EMAIL_EVENTS, POST_DELIVERY_EVENTS))}")
    for r in current_location(EMAIL_EVENTS, POST_DELIVERY_EVENTS):
        if r["NetworkMessageId"] == guid(1):
            print(f"  {r['Recipient']:18} verdict at delivery={r['VerdictAtDelivery']:5} now={r['CurrentLocation']:12} {r['MovedBy']}".rstrip())
    print()

    print("== 4. Clicks and QR codes ==")
    print(f"join on NetworkMessageId only    : clicked = {naive_click_join(EMAIL_EVENTS, URL_CLICKS)}")
    print(f"join on message AND recipient    : clicked = {correct_click_join(EMAIL_EVENTS, URL_CLICKS)}")
    for h in qr_to_mobile_signin(EMAIL_EVENTS, EMAIL_URL_INFO, SIGNINS):
        mins = int((h["SigninTime"] - h["MailTime"]).total_seconds() // 60)
        print(f"QR mail -> mobile sign-in: {h['User']} {h['OS']} AS{h['ASN']} managed={h['Managed']} {mins} min after delivery (no click row)")
    print()

    print("== 5. Conditional Access block = the password was right ==")
    for user, f in password_was_right(CA_SIGNINS).items():
        print(f"  {user:18} {f['Code']} ({f['Meaning']}) from {f['IPAddress']}: treat the password as known")
    print()

    print("== 6. Help-desk reset chain ==")
    raw = [r for r in AUDIT_ROWS if r["OperationName"] in RESET_OPS]
    print(f"naive reset rows: {len(raw)}  deduped resets: {len(dedupe_resets(AUDIT_ROWS))}")
    baseline = [s for s in SIGNINS if s["TimeGenerated"] < T0]
    for h in reset_then_new_asn(AUDIT_ROWS, RESET_SIGNINS, baseline):
        print(f"  {h['User']} unmanaged sign-in from new AS{h['ASN']} after {h['After']}")
    print()

    print("== 7. Impossible travel: check the ASN first ==")
    for r in impossible_travel(TRAVEL_SIGNINS, egress_asns=CORPORATE_EGRESS_ASNS):
        print(f"  {r['User']:16} {r['From']} -> {r['To']} in {r['Minutes']} min: {r['Verdict']}")


if __name__ == "__main__":
    demo()
