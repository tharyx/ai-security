"""Chapter 13, exercise 2 (SOLUTION): run programs safely with subprocess.

Rules:
  * argv is a LIST, never one string, and never shell=True with user input;
  * only allowlisted programs;
  * user-supplied arguments are checked (no shell metacharacters, no leading "-");
  * always a timeout; always look at the return code;
  * the child gets a minimal environment, not all your secrets.

Check:  python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex02
"""

# No "from __future__ import annotations" here: the course tests load files without
# registering them in sys.modules, and @dataclass then cannot resolve string annotations.

import os
import subprocess
import sys
from dataclasses import dataclass

SHELL_META = frozenset(";&|$`<>(){}[]*?!~^\"'\\%\n\r\t")
ALLOWED_PROGRAMS = frozenset({sys.executable})
SAFE_ENV_KEYS = ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME", "LANG", "LC_ALL", "PYTHONIOENCODING")
MAX_ARG_LEN = 256


class UnsafeArgument(ValueError):
    """A program or argument was refused before anything ran."""


@dataclass(frozen=True)
class RunResult:
    argv: tuple
    returncode: int | None      # None when the process was killed for timing out
    stdout: str
    stderr: str
    timed_out: bool

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out


def check_arg(arg: str) -> str:
    """Return arg if it is a safe user-supplied argument, else raise UnsafeArgument."""
    if not isinstance(arg, str):
        raise UnsafeArgument(f"argument must be str, got {type(arg).__name__}")
    if not arg or len(arg) > MAX_ARG_LEN:
        raise UnsafeArgument("argument is empty or too long")
    if "\x00" in arg:
        raise UnsafeArgument("NUL byte in argument")
    bad = sorted(set(arg) & SHELL_META)
    if bad:
        raise UnsafeArgument(f"shell metacharacters {bad} in {arg!r}")
    if arg.startswith("-"):
        raise UnsafeArgument(f"{arg!r} looks like an option (argument injection)")
    return arg


def minimal_env(environ=None, keep=SAFE_ENV_KEYS) -> dict[str, str]:
    """Copy only the allowlisted variables (case-insensitive, for Windows). Secrets stay behind."""
    source = os.environ if environ is None else environ
    wanted = {k.upper() for k in keep}
    return {k: v for k, v in source.items() if k.upper() in wanted}


def run_safe(program: list[str], user_args: list[str] = (), timeout: float = 5.0, env=None) -> RunResult:
    """Run program + checked user_args with shell=False, a timeout and captured text output."""
    if not isinstance(program, list) or not program or not all(isinstance(p, str) for p in program):
        raise TypeError("program must be a non-empty list of strings, e.g. [sys.executable, '-c', code]")
    if program[0] not in ALLOWED_PROGRAMS:
        raise UnsafeArgument(f"program {program[0]!r} is not allowlisted")
    argv = program + [check_arg(a) for a in user_args]
    try:
        cp = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                            env=minimal_env() if env is None else env, shell=False, check=False)
    except subprocess.TimeoutExpired as exc:
        def _text(b):
            return b.decode("utf-8", "replace") if isinstance(b, bytes) else (b or "")
        return RunResult(tuple(argv), None, _text(exc.stdout), _text(exc.stderr), True)
    return RunResult(tuple(argv), cp.returncode, cp.stdout, cp.stderr, False)


def unsafe_greet(name: str) -> str:
    """VULNERABLE ON PURPOSE (demo only): user input pasted into a shell command string."""
    cp = subprocess.run(f"echo Hello {name}", shell=True, capture_output=True, text=True, timeout=10)
    return cp.stdout


GREET_CODE = "import sys; print('Hello', sys.argv[1])"


def safe_greet(name: str) -> str:
    """The same job with a list argv: the name arrives as ONE argument, nothing is interpreted."""
    cp = subprocess.run([sys.executable, "-c", GREET_CODE, name], capture_output=True, text=True,
                        timeout=10, env=minimal_env())
    return cp.stdout


if __name__ == "__main__":
    evil = "bob && echo INJECTED"
    print("unsafe:", unsafe_greet(evil).splitlines())
    print("safe:  ", safe_greet(evil).splitlines())
    print(run_safe([sys.executable, "-c", "import sys; print(sys.argv[1:])"], ["report.txt"]))
    print(run_safe([sys.executable, "-c", "import time; time.sleep(3)"], timeout=0.5))
    try:
        run_safe([sys.executable, "-c", "print(1)"], ["report.txt; echo INJECTED"])
    except UnsafeArgument as err:
        print("UnsafeArgument:", err)
