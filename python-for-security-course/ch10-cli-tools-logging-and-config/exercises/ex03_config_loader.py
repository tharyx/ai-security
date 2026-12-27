"""Chapter 10, exercise 03: load settings with clear precedence and validation.

Precedence, lowest to highest (the "12-factor" order most tools use):

    1. DEFAULTS in this file
    2. a JSON config file (optional)
    3. environment variables named SECSCAN_<KEY>   (e.g. SECSCAN_TIMEOUT=30)

Security rules:
- The API token may come ONLY from the environment (or a secret store that sets it).
  A token in the config file is an error: files get committed, copied and backed up.
- Unknown keys are errors (a typo like "verify_tsl": false must not be ignored silently).
- Values are converted and checked: timeout 1..300, verify_tls a real boolean,
  api_url must be https://.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch10-cli-tools-logging-and-config -k ex03
"""

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

DEFAULTS = {
    "log_level": "INFO",
    "timeout": 10,
    "verify_tls": True,
    "api_url": "https://intel.example.com",
}
ENV_PREFIX = "SECSCAN_"
SECRET_KEYS = {"api_token"}
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR")
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


class ConfigError(ValueError):
    pass


def parse_bool(value) -> bool:
    """TODO: bools pass through; text in _TRUE/_FALSE (any case, stripped) converts;
    anything else -> ConfigError. Note bool("false") is True in Python: do not use bool()."""
    raise NotImplementedError


def load_config(file_path: str | Path | None = None, env: dict | None = None) -> dict:
    """TODO: return the merged, validated config dict (DEFAULTS keys + "api_token").

    1. env = os.environ copy if None.  cfg = DEFAULTS copy, cfg["api_token"] = None.
    2. If file_path: read JSON. Missing file / bad JSON / not a dict -> ConfigError.
       Any SECRET_KEYS in the file -> ConfigError (mention SECSCAN_API_TOKEN).
       Unknown keys -> ConfigError.  Else cfg.update(data).
    3. For every key in DEFAULTS and SECRET_KEYS, SECSCAN_<KEY upper> in env overrides.
    4. Validate and convert:
       log_level upper-cased, in LOG_LEVELS;  timeout an int 1..300 (reject booleans);
       verify_tls via parse_bool;  api_url scheme https with a hostname (urlsplit).
       Every failure is a ConfigError.
    """
    raise NotImplementedError


def sources(file_path: str | Path | None = None, env: dict | None = None) -> dict:
    """TODO (stretch): {key: "env" | "file" | "default" | "unset"} for DEFAULTS + api_token.
    "unset" is for api_token when it is in neither env nor file."""
    raise NotImplementedError


def safe_view(cfg: dict) -> dict:
    """TODO: a copy with each SECRET_KEYS value replaced by "***set***" when it is set."""
    raise NotImplementedError


if __name__ == "__main__":
    demo_env = {"SECSCAN_TIMEOUT": "30", "SECSCAN_API_TOKEN": "FAKE-token-from-env"}
    print(safe_view(load_config(env=demo_env)))
    print(sources(env=demo_env))
