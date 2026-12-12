"""Safe subprocess execution for opt-in command verification.

Guarantees: ``shell=False``; stdin closed; strict timeout with the POSIX process
group killed (Windows currently terminates only the direct child); bounded output
captured by reader threads (excess is
discarded, never buffered); scrubbed environment; executables resolved to
absolute paths outside the working copy so a repository cannot shadow them.
This is *not* an operating-system sandbox: the child runs with the user's
privileges and may use the network.
"""

import contextlib
import os
import shutil
import signal
import subprocess  # nosec B404 - required for opt-in command verification.
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from repotruth.exceptions import CommandRefusedError, ScanError
from repotruth.scanner import RepoIndex

_ENV_ALLOW = (
    "PATH",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "COMSPEC",
    "PATHEXT",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
)
MAX_WORKSPACE_BYTES = 200 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class RunResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    duration_seconds: float
    spawn_error: str | None = None


def copy_workspace(index: RepoIndex, dest: Path, max_bytes: int = MAX_WORKSPACE_BYTES) -> int:
    """Copy indexed regular files into ``dest`` so the real repository is never touched."""
    total = 0
    for rel, entry in sorted(index.files.items()):
        total += entry.size
        if total > max_bytes:
            raise ScanError(
                f"repository is larger than {max_bytes} bytes; cannot create a workspace"
            )
        target = dest.joinpath(*rel.split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(entry.abs_path, target, follow_symlinks=False)
    return total


def _safe_path(workdir: Path) -> str:
    real_work = os.path.realpath(workdir)
    keep: list[str] = []
    for part in os.environ.get("PATH", "").split(os.pathsep):
        if not part or not Path(part).is_absolute():
            continue  # relative and empty entries mean "current directory"
        real = os.path.realpath(part)
        if real == real_work or real.startswith(real_work + os.sep):
            continue
        keep.append(part)
    return os.pathsep.join(keep)


def resolve_executable(name: str, workdir: Path) -> str:
    """Absolute path for ``name``; ``python`` maps to the interpreter running RepoTruth."""
    if name == "python":
        return sys.executable
    found = shutil.which(name, path=_safe_path(workdir))
    if found is None:
        raise CommandRefusedError(f"executable '{name}' was not found on PATH")
    return found


def build_env(workdir: Path, home: Path) -> dict[str, str]:
    """Minimal environment: no inherited secrets, HOME redirected to a temp directory."""
    env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
    env["PATH"] = _safe_path(workdir)
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONNOUSERSITE="1",
        PIP_NO_INPUT="1",
        CI="1",
    )
    return env


def _drain(stream: IO[bytes], limit: int, sink: list[bytes], flag: list[bool]) -> None:
    kept = 0
    while chunk := stream.read(8192):
        room = limit - kept
        if room > 0:
            sink.append(chunk[:room])
            kept += min(len(chunk), room)
        if len(chunk) > room:
            flag[0] = True  # keep reading so the child never blocks on a full pipe


def _kill(proc: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
        if os.name == "posix":
            killpg = getattr(os, "killpg", None)
            sigkill = getattr(signal, "SIGKILL", None)
            if killpg is not None and sigkill is not None:
                killpg(proc.pid, sigkill)
            else:
                proc.kill()
        else:
            proc.kill()


def run_command(
    argv: list[str], workdir: Path, home: Path, *, timeout: float, max_output_bytes: int
) -> RunResult:
    """Run ``argv`` (already resolved/validated) and capture bounded output."""
    started = time.monotonic()
    new_session = os.name == "posix"
    flags = 0 if new_session else getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        proc = subprocess.Popen(  # nosec B603 - shell=False; arguments are passed without shell interpretation.
            argv,
            cwd=workdir,
            env=build_env(workdir, home),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            start_new_session=new_session,
            creationflags=flags,
        )
    except OSError as exc:
        return RunResult(
            None, "", "", False, False, 0.0, spawn_error=f"{type(exc).__name__}: {exc}"
        )

    out: list[bytes] = []
    err: list[bytes] = []
    cut = [False]
    if proc.stdout is None or proc.stderr is None:
        proc.kill()
        proc.wait()
        raise RuntimeError("Subprocess pipes were not created.")
    threads = [
        threading.Thread(
            target=_drain, args=(proc.stdout, max_output_bytes, out, cut), daemon=True
        ),
        threading.Thread(
            target=_drain, args=(proc.stderr, max_output_bytes, err, cut), daemon=True
        ),
    ]
    for t in threads:
        t.start()
    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill(proc)
        proc.wait()
    except BaseException:
        _kill(proc)
        raise
    for t in threads:
        t.join(timeout=2)
    return RunResult(
        exit_code=proc.returncode,
        stdout=b"".join(out).decode("utf-8", errors="replace"),
        stderr=b"".join(err).decode("utf-8", errors="replace"),
        timed_out=timed_out,
        truncated=cut[0],
        duration_seconds=round(time.monotonic() - started, 3),
    )
