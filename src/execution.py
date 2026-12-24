"""Own process I/O, cleanup and result classification; shell planning is injected."""
import contextlib
import os
from pathlib import Path
import secrets
import subprocess


class SafeExecError(ValueError):
    """Controlled prepare/launch rejection message guaranteed free of user command content."""


def run_local_exec(
    plan, is_windows,
    command: str,
    cwd: str | None = None,
    timeout: float | None = None,
    shell: str | None = None,
    shell_spec: dict | None = None,
) -> dict:
    workdir = cwd or str(Path.cwd())
    if not Path(workdir).is_dir():
        workdir = str(Path.cwd())

    child_env = os.environ.copy()
    child_env.setdefault("PYTHONIOENCODING", "utf-8")
    child_env.setdefault("PYTHONUTF8", "1")

    # Track directory changes across one-shot commands cleanly without breaking exit codes!
    tag = secrets.token_hex(6)
    pwd_marker = f"__RMCP_PWD_{tag}__"
    tmp_files: list[Path] = []

    stage = "prepare"
    actual_shell = shell or ("cmd" if is_windows else "sh")
    try:
        popen_cmd, use_shell, stdin_bytes, strip_marker_nl = plan(
            command=command,
            shell=shell,
            shell_spec=shell_spec,
            tag=tag,
            pwd_marker=pwd_marker,
            tmp_files=tmp_files,
        )
        stage = "launch"
        popen_kwargs: dict = {
            "shell": use_shell,
            "cwd": workdir,
            "env": child_env,
            "stdin": subprocess.PIPE if stdin_bytes is not None else subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
        }
        if is_windows:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        proc = subprocess.Popen(popen_cmd, **popen_kwargs)
        stage = "wait"
        try:
            raw_out, raw_err = proc.communicate(input=stdin_bytes, timeout=timeout)
            code = proc.returncode
            timed_out = False
        except subprocess.TimeoutExpired:
            proc.kill()
            raw_out, raw_err = proc.communicate()
            code = 124
            timed_out = True
        missing = any(not tf.exists() for tf in tmp_files)
    except SafeExecError as e:
        return {"stdout": "", "stderr": str(e) + "\n", "exit_code": -1,
                "cwd": workdir, "stage": stage, "actual_shell": actual_shell,
                "process_state": "unknown" if stage == "wait" else "not_started"}
    except Exception as e:
        return {"stdout": "", "stderr": type(e).__name__ + "\n", "exit_code": -1,
                "cwd": workdir, "stage": stage, "actual_shell": actual_shell,
                "process_state": "unknown" if stage == "wait" else "not_started"}
    finally:
        for tf in tmp_files:
            with contextlib.suppress(Exception):
                tf.unlink()

    stdout_text = raw_out.decode("utf-8", errors="replace")
    stderr_text = raw_err.decode("utf-8", errors="replace")

    new_cwd = workdir
    clean_lines = []
    for line in stdout_text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith(pwd_marker + ":"):
            candidate = stripped[len(pwd_marker) + 1 :].strip()
            if candidate:
                new_cwd = candidate
        else:
            clean_lines.append(line)

    cleaned_out = "".join(clean_lines)
    # Remove the extra trailing newline injected before pwd_marker when present (LF or CRLF)
    if strip_marker_nl and not stdout_text.startswith(pwd_marker + ":"):
        idx = stdout_text.rfind(f"\r\n{pwd_marker}:")
        sep_len = 2
        if idx == -1:
            idx = stdout_text.rfind(f"\n{pwd_marker}:")
            sep_len = 1
        if idx != -1:
            line_end = stdout_text.find("\n", idx + sep_len)
            tail = "" if line_end == -1 else stdout_text[line_end + 1 :]
            cleaned_out = stdout_text[:idx] + tail

    return {
        "stdout": cleaned_out,
        "stderr": stderr_text,
        "exit_code": code,
        "cwd": new_cwd,
        "stage": "timeout" if timed_out else "script_missing" if missing and code else "command",
        "actual_shell": actual_shell,
        "process_state": "direct_child_stopped" if timed_out else "exited",
        "timed_out": timed_out,
    }
