"""Removable media (USB storage) detection for OT and IT hosts (lesson 02, section 2.9).

Normalises three Windows sources into one event shape and applies five rules. SYNTHETIC
events only; field names are simplified. Check the real field names on your own hosts.

Sources (see the lesson for how to turn each one on):
  driverframeworks   Microsoft-Windows-DriverFrameworks-UserMode/Operational: 2003 is
                     commonly used as "device connected" and 2100/2102 as "disconnected"
                     (as in NIST SP 1800-41). The log is disabled by default.
  security_6416      Security log 6416 "A new external device was recognized by the System"
                     (needs the Audit PNP Activity subcategory: Success).
  mde                Defender for Endpoint DeviceEvents, ActionType PnpDeviceConnected /
                     RemovableStoragePolicyTriggered.

Rules:
  USB_ON_OT_HOST      a storage device on an OT host (HMI, engineering workstation) that is
                      not an approved, kiosk-scanned stick
  NOT_SCANNED         an approved serial, but no clean kiosk scan in the last 24 h
  FIRST_SEEN_SERIAL   a serial never seen anywhere before (any host)
  USB_THEN_CHANGE     a USB connect followed within 30 min by an OT project/program transfer
                      from the same host (the lesson 18/06 scenario A pattern)
  SILENT_SOURCE       an OT host with no removable-media telemetry at all: the log is probably
                      off, so "no USB seen" means nothing
  NON_SYSTEM_6416     6416 whose subject is not SYSTEM (Microsoft's own monitoring tip)

Vulnerable baseline: ``count_only`` returns connect counts per host, which is what a quick
dashboard shows; it cannot tell an approved scanned stick from an unknown one.

Run:  python cybersecurity-track/06-siem-sentinel-splunk/lab/removable_media.py
"""

import sys
from collections import Counter
from datetime import datetime, timedelta

OT_HOSTS = {"HMI-SUP-01", "EWS-01", "EWS-02"}
STORAGE_CLASSES = {"USBSTOR", "DiskDrive", "WPD"}
SCAN_MAX_AGE = timedelta(hours=24)
CHANGE_WINDOW = timedelta(minutes=30)


def ts(s):
    return datetime.fromisoformat(s)


def normalise(raw):
    """Map a raw event from one of three sources to {ts, host, action, serial, cls, user, source}."""
    src = raw["source"]
    if src == "driverframeworks":
        action = {2003: "connect", 2100: "disconnect", 2102: "disconnect"}.get(raw["EventID"])
        return {"ts": raw["TimeCreated"], "host": raw["Computer"], "action": action,
                "serial": raw.get("serialNumber", ""), "cls": "USBSTOR" if "USBSTOR" in raw.get("InstanceId", "") else "other",
                "user": raw.get("UserId", ""), "source": src}
    if src == "security_6416":
        return {"ts": raw["TimeCreated"], "host": raw["Computer"], "action": "connect",
                "serial": raw.get("DeviceId", "").rsplit("\\", 1)[-1], "cls": raw.get("ClassName", ""),
                "user": raw.get("SubjectUserName", ""), "source": src}
    if src == "mde":
        action = {"PnpDeviceConnected": "connect", "RemovableStoragePolicyTriggered": "policy"}.get(raw["ActionType"])
        return {"ts": raw["Timestamp"], "host": raw["DeviceName"], "action": action,
                "serial": raw.get("SerialNumber", ""), "cls": raw.get("ClassName", "USBSTOR"),
                "user": raw.get("InitiatingProcessAccountName", ""), "source": src}
    raise ValueError(f"unknown source {src}")


def collapse(events, window=timedelta(seconds=60)):
    """One physical insert often appears in two or three sources a second apart: keep one."""
    out, last = [], {}
    for e in sorted(events, key=lambda x: x["ts"]):
        if e["action"] == "connect":
            k = (e["host"], e["serial"])
            if k in last and ts(e["ts"]) - last[k] <= window:
                continue
            last[k] = ts(e["ts"])
        out.append(e)
    return out


def count_only(events):
    """Vulnerable baseline: a connect count per host."""
    return dict(Counter(e["host"] for e in events if e["action"] == "connect"))


def detect(events, approved, kiosk_scans, history_serials, ot_changes, ot_hosts=OT_HOSTS):
    """events: normalised; approved: set of serials; kiosk_scans: {serial: [iso ts of clean scans]};
    history_serials: serials seen before today; ot_changes: [{ts, host, what}] from the OT
    asset-management change log."""
    findings = []
    seen = set(history_serials)
    for e in collapse(events):
        if e["action"] != "connect" or e["cls"] not in STORAGE_CLASSES:
            continue
        t, host, serial = ts(e["ts"]), e["host"], e["serial"]
        if serial and serial not in seen:
            findings.append(("FIRST_SEEN_SERIAL", host, e["ts"], f"serial {serial} never seen before"))
            seen.add(serial)
        if host in ot_hosts:
            if serial not in approved:
                findings.append(("USB_ON_OT_HOST", host, e["ts"], f"unapproved device {serial or '(no serial)'} on an OT host"))
            else:
                scans = [ts(s) for s in kiosk_scans.get(serial, []) if ts(s) <= t]
                if not scans or t - max(scans) > SCAN_MAX_AGE:
                    findings.append(("NOT_SCANNED", host, e["ts"], f"approved {serial} but no clean kiosk scan in the last 24 h"))
            for c in ot_changes:
                ct = ts(c["ts"])
                if c["host"] == host and t <= ct <= t + CHANGE_WINDOW:
                    findings.append(("USB_THEN_CHANGE", host, c["ts"], f"{c['what']} {int((ct - t).total_seconds() // 60)} min after USB {serial}"))
        if e["source"] == "security_6416" and e["user"] and not e["user"].endswith("$") and e["user"].upper() != "SYSTEM":
            findings.append(("NON_SYSTEM_6416", host, e["ts"], f"6416 subject is {e['user']}, not SYSTEM"))
    reporting = {e["host"] for e in events}
    for h in sorted(ot_hosts - reporting):
        findings.append(("SILENT_SOURCE", h, "", "no removable-media telemetry: check the log is enabled and forwarded"))
    return findings


def sample():
    raw = [
        {"source": "driverframeworks", "EventID": 2003, "TimeCreated": "2026-12-14T02:31:00", "Computer": "EWS-01",
         "InstanceId": "SWD\\WPDBUSENUM\\_??_USBSTOR#DISK&VEN_FAKE&PROD_STICK", "serialNumber": "SN-UNKNOWN-77", "UserId": "op.night"},
        {"source": "security_6416", "TimeCreated": "2026-12-14T02:31:01", "Computer": "EWS-01", "ClassName": "DiskDrive",
         "DeviceId": "USBSTOR\\Disk&Ven_FAKE&Prod_STICK\\SN-UNKNOWN-77", "SubjectUserName": "EWS-01$"},
        {"source": "driverframeworks", "EventID": 2102, "TimeCreated": "2026-12-14T02:44:00", "Computer": "EWS-01",
         "InstanceId": "USBSTOR\\DISK", "serialNumber": "SN-UNKNOWN-77", "UserId": "op.night"},
        {"source": "mde", "ActionType": "PnpDeviceConnected", "Timestamp": "2026-12-14T10:05:00", "DeviceName": "EWS-02",
         "SerialNumber": "SN-KIOSK-001", "ClassName": "USBSTOR", "InitiatingProcessAccountName": "eng.day"},
        {"source": "mde", "ActionType": "PnpDeviceConnected", "Timestamp": "2026-12-14T11:00:00", "DeviceName": "EWS-02",
         "SerialNumber": "SN-KIOSK-002", "ClassName": "USBSTOR", "InitiatingProcessAccountName": "eng.day"},
        {"source": "security_6416", "TimeCreated": "2026-12-14T12:00:00", "Computer": "FIN-LT-07", "ClassName": "DiskDrive",
         "DeviceId": "USBSTOR\\Disk&Ven_FAKE&Prod_DRIVE\\SN-PERSONAL-9", "SubjectUserName": "alice"},
    ]
    events = [normalise(r) for r in raw]
    approved = {"SN-KIOSK-001", "SN-KIOSK-002"}
    kiosk_scans = {"SN-KIOSK-001": ["2026-12-14T09:50:00"], "SN-KIOSK-002": ["2026-12-11T09:00:00"]}
    history = {"SN-KIOSK-001", "SN-KIOSK-002", "SN-PERSONAL-9"}
    changes = [{"ts": "2026-12-14T02:40:00", "host": "EWS-01", "what": "HMI project transfer to HMI-SUP-01"}]
    return events, approved, kiosk_scans, history, changes


def main(argv=None):
    events, approved, scans, history, changes = sample()
    print("count_only (dashboard):", count_only(events))
    print("after collapsing duplicate sources:", count_only(collapse(events)))
    print("\nChecked rules:")
    for kind, host, when, detail in detect(events, approved, scans, history, changes):
        print(f"  {kind:<18} {host:<10} {when or '-':<19} {detail}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
