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
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise ConfigError(f"not a boolean: {value!r}")


def _validate(cfg: dict) -> dict:
    out = dict(cfg)
    level = str(out["log_level"]).strip().upper()
    if level not in LOG_LEVELS:
        raise ConfigError(f"log_level must be one of {LOG_LEVELS}")
    out["log_level"] = level
    if isinstance(out["timeout"], bool):          # int(True) == 1: do not accept it
        raise ConfigError("timeout must be a whole number, got a boolean")
    try:
        timeout = int(out["timeout"])
    except (TypeError, ValueError):
        raise ConfigError(f"timeout must be a whole number, got {out['timeout']!r}") from None
    if not 1 <= timeout <= 300:
        raise ConfigError("timeout must be between 1 and 300 seconds")
    out["timeout"] = timeout
    out["verify_tls"] = parse_bool(out["verify_tls"])
    parts = urlsplit(str(out["api_url"]))
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigError("api_url must be an https:// URL")
    return out


def load_config(file_path: str | Path | None = None, env: dict | None = None) -> dict:
    """Return the merged, validated config. `env` defaults to os.environ (tests pass a dict)."""
    env = dict(os.environ) if env is None else env
    cfg = dict(DEFAULTS)
    cfg["api_token"] = None

    if file_path is not None:
        path = Path(file_path)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise ConfigError(f"config file not found: {path}") from None
        except json.JSONDecodeError as exc:
            raise ConfigError(f"config file is not valid JSON: {exc}") from None
        if not isinstance(data, dict):
            raise ConfigError("config file must hold a JSON object")
        leaked = SECRET_KEYS & set(data)
        if leaked:
            raise ConfigError(f"secrets must not be stored in the config file: {sorted(leaked)}; "
                              f"set {ENV_PREFIX}API_TOKEN instead")
        unknown = set(data) - set(DEFAULTS)
        if unknown:
            raise ConfigError(f"unknown config keys: {sorted(unknown)}")
        cfg.update(data)

    for key in list(DEFAULTS) + sorted(SECRET_KEYS):
        env_name = ENV_PREFIX + key.upper()
        if env_name in env:
            cfg[key] = env[env_name]

    return _validate(cfg)


def sources(file_path: str | Path | None = None, env: dict | None = None) -> dict:
    """Which layer each key came from: 'default', 'file' or 'env'. Handy for --show-config."""
    env = dict(os.environ) if env is None else env
    file_keys = set()
    if file_path is not None and Path(file_path).is_file():
        try:
            file_keys = set(json.loads(Path(file_path).read_text(encoding="utf-8")))
        except (json.JSONDecodeError, TypeError):
            file_keys = set()
    out = {}
    for key in list(DEFAULTS) + sorted(SECRET_KEYS):
        if ENV_PREFIX + key.upper() in env:
            out[key] = "env"
        elif key in file_keys:
            out[key] = "file"
        else:
            out[key] = "default" if key in DEFAULTS else "unset"
    return out


def safe_view(cfg: dict) -> dict:
    """A copy that is safe to print or log: secrets masked, but you can see if one is set."""
    view = dict(cfg)
    for key in SECRET_KEYS:
        if view.get(key):
            view[key] = "***set***"
    return view


if __name__ == "__main__":
    demo_env = {"SECSCAN_TIMEOUT": "30", "SECSCAN_API_TOKEN": "FAKE-token-from-env"}
    print(safe_view(load_config(env=demo_env)))
    print(sources(env=demo_env))
