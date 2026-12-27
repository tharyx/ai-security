"""Chapter 13, exercise 2: run programs safely with subprocess.

Rules:
  * argv is a LIST, never one string, and never shell=True with user input;
  * only allowlisted programs;
  * user-supplied arguments are checked (no shell metacharacters, no leading "-");
  * always a timeout; always look at the return code;
  * the child gets a minimal environment, not all your secrets.

Check:  $env:PYSEC_ANSWERS = "exercises"; python -m pytest python-for-security-course/ch13-os-automation-and-subprocess -k ex02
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
    # TODO: refuse (UnsafeArgument): non-str, empty, longer than MAX_ARG_LEN, NUL byte,
    #       any character in SHELL_META (hint: set(arg) & SHELL_META), and a leading '-'
    #       return arg when it is fine
    raise NotImplementedError("TODO ch13 ex02: check_arg")


def minimal_env(environ=None, keep=SAFE_ENV_KEYS) -> dict[str, str]:
    """Copy only the allowlisted variables (case-insensitive, for Windows). Secrets stay behind."""
    # TODO: source = os.environ if environ is None else environ
    #       keep only keys whose upper() is in {k.upper() for k in keep}
    raise NotImplementedError("TODO ch13 ex02: minimal_env")


def run_safe(program: list[str], user_args: list[str] = (), timeout: float = 5.0, env=None) -> RunResult:
    """Run program + checked user_args with shell=False, a timeout and captured text output."""
    # TODO: program must be a non-empty list of str, else TypeError; program[0] must be in ALLOWED_PROGRAMS
    #       argv = program + [check_arg(a) for a in user_args]
    #       subprocess.run(argv, capture_output=True, text=True, timeout=timeout, shell=False, check=False,
    #                      env=minimal_env() if env is None else env)
    #       on subprocess.TimeoutExpired: RunResult(..., returncode=None, timed_out=True)
    #       (exc.stdout may be bytes even with text=True: decode it)
    raise NotImplementedError("TODO ch13 ex02: run_safe")


def unsafe_greet(name: str) -> str:
    """VULNERABLE ON PURPOSE (demo only): user input pasted into a shell command string."""
    cp = subprocess.run(f"echo Hello {name}", shell=True, capture_output=True, text=True, timeout=10)
    return cp.stdout


GREET_CODE = "import sys; print('Hello', sys.argv[1])"


def safe_greet(name: str) -> str:
    """The same job with a list argv: the name arrives as ONE argument, nothing is interpreted."""
    # TODO: subprocess.run([sys.executable, '-c', GREET_CODE, name], capture_output=True, text=True,
    #                      timeout=10, env=minimal_env()).stdout
    raise NotImplementedError("TODO ch13 ex02: safe_greet")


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
