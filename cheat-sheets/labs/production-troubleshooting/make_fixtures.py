"""Regenerate the three session-list fixtures (they have ~100-300 CSV rows each).

Run from the repo root:
    .venv/Scripts/python cheat-sheets/labs/production-troubleshooting/make_fixtures.py
Deterministic: the same bytes every time (LF line endings). All names and addresses are FAKE
(documentation IP ranges 10.x, 192.0.2.x, 198.51.100.x, 203.0.113.x).
"""

from __future__ import annotations

from pathlib import Path

OUT = Path(__file__).resolve().parent / "fixtures" / "scenarios"


def write(name: str, lines: list[str]) -> None:
    (OUT / name).write_bytes(("\n".join(lines) + "\n").encode("utf-8"))


def pg_pool_too_big() -> None:
    lines = [
        "# FAKE. orders-api scaled from 4 to 12 pods at 19:58; each pod opens a pool of 8.",
        "$ psql -h fake-pg-01 -U dba_ro -c 'SHOW max_connections'",
        " max_connections",
        "-----------------",
        " 100",
        "$ kubectl logs deploy/orders-api -n shop --tail=1",
        'FATAL:  sorry, too many clients already',
        "$ psql -h fake-pg-01 -U dba_ro --csv -c \"select pid, usename, application_name, client_addr, state, state_age_s "
        "from pg_stat_activity where backend_type = 'client backend'\"",
        "pid,usename,application_name,client_addr,state,state_age_s",
    ]
    pid = 41000
    for pod in range(12):
        for conn in range(8):
            pid += 1
            state = "active" if conn == 0 and pod % 3 == 0 else "idle"
            lines.append(f"{pid},orders_app,orders-api,10.20.1.{10 + pod},{state},{(pod * 7 + conn * 13) % 300}")
    lines.append(f"{pid + 1},dba_ro,psql,10.20.9.5,active,0")
    write("25-db-pg-pool-too-big.txt", lines)


def pg_one_source() -> None:
    lines = [
        "# FAKE. Red herring for 'pool too big': the app is fine, one unknown client holds most connections.",
        "$ psql -h fake-pg-02 -U dba_ro -c 'SHOW max_connections'",
        " max_connections",
        "-----------------",
        " 100",
        "$ psql -h fake-pg-02 -U dba_ro --csv -c \"select pid, usename, application_name, client_addr, state, state_age_s "
        "from pg_stat_activity where backend_type = 'client backend'\"",
        "pid,usename,application_name,client_addr,state,state_age_s",
    ]
    pid = 52000
    for i in range(12):
        pid += 1
        lines.append(f"{pid},orders_app,orders-api,10.20.1.{10 + i % 4},idle,{i * 11}")
    for i in range(84):
        pid += 1
        lines.append(f"{pid},report_ro,,203.0.113.45,{'active' if i % 2 else 'idle'},{i % 5}")
    write("26-db-pg-one-source-flood.txt", lines)


def oracle_ora20() -> None:
    lines = [
        "# FAKE Oracle 19c database FAKEDB. New logons fail since 02:41.",
        "$ tail -n 2 /u01/app/oracle/diag/rdbms/fakedb/FAKEDB/trace/alert_FAKEDB.log",
        "2026-12-27T02:41:07.112+05:30",
        "ORA-00020: maximum number of processes (300) exceeded",
        "$ sqlplus -s / as sysdba <<< 'show parameter processes'",
        "NAME                                 TYPE        VALUE",
        "------------------------------------ ----------- -----",
        "processes                            integer     300",
        "$ sqlplus -s / as sysdba @fake_sessions_csv.sql   # select sid, username, status, machine, program, last_call_et from v$session where type = 'USER'",
        "SID,USERNAME,STATUS,MACHINE,PROGRAM,LAST_CALL_ET",
    ]
    sid = 100
    for pod in range(9):
        for conn in range(30):
            sid += 1
            status = "ACTIVE" if conn < 2 else "INACTIVE"
            idle = 3 + conn if status == "ACTIVE" else 3600 + (pod * 97 + conn * 61) % 20000
            lines.append(f"{sid},BILLING_APP,{status},billing-pod-{pod:02d},JDBC Thin Client,{idle}")
    for i in range(8):
        sid += 1
        lines.append(f"{sid},REPORTING,ACTIVE,fake-bi-01,FakeBI.exe,{i * 40}")
    write("27-oracle-ora-00020.txt", lines)


if __name__ == "__main__":
    pg_pool_too_big()
    pg_one_source()
    oracle_ora20()
    print("wrote 3 session fixtures to", OUT)
