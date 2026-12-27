"""Chapter 10 demo: run the solutions and print what they do.

    python python-for-security-course/ch10-cli-tools-logging-and-config/demo.py
"""

import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"ch10_demo_{name}", HERE / "solutions" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> None:
    cli = load("ex01_secscan_cli")
    start = os.getcwd()
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)                       # so the demo shows short, relative paths
        try:
            Path("app.json").write_text(json.dumps(
                {"debug": True, "cors_origins": ["*"], "tls": {"enabled": True}}), encoding="utf-8")
            for argv in (["check-config", "app.json"], ["check-config", "app.json", "--fail-on", "medium"],
                         ["check-config", "missing.json"]):
                print(f"== secscan {' '.join(argv)} ==")
                code = cli.main(argv, err=sys.stdout)
                print(f"exit code: {code}\n")
        finally:
            os.chdir(start)

    logs = load("ex02_redacting_log_filter")
    print("== ex02: JSON logs with redaction ==")
    log = logs.make_logger("secscan.demo", sys.stdout)
    log.info("login ok user=%s password=%s", "asha", "FAKE-pass")
    log.warning("calling intel API", extra={"event": "api_call", "api_token": "FAKE-tok",
                                            "header": "Authorization: Bearer FAKE.jwt.value"})

    cfg = load("ex03_config_loader")
    env = {"SECSCAN_TIMEOUT": "30", "SECSCAN_API_TOKEN": "FAKE-token-from-env"}
    print("\n== ex03: config precedence (defaults < file < env) ==")
    print("config :", cfg.safe_view(cfg.load_config(env=env)))
    print("sources:", cfg.sources(env=env))
    try:
        cfg.load_config(env={"SECSCAN_API_URL": "http://intel.example.com"})
    except cfg.ConfigError as exc:
        print("error  :", exc)

    scan = load("ex04_config_folder_scanner")
    print("\n== ex04: config-scan data/configs --fail-on high ==")
    code = scan.main([str(HERE / "data" / "configs")])
    print(f"exit code: {code}")


if __name__ == "__main__":
    main()
