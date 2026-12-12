"""Own the download lock, resumable state, and verified publication."""
import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import time


def _fmt_download_progress(done: int, total: int | None, elapsed: float, session_bytes: int) -> str:
    bps = session_bytes / max(elapsed, 1e-6)
    if bps >= 1024 * 1024:
        speed_s = f"{bps / (1024 * 1024):.1f} MB/s"
    elif bps >= 1024:
        speed_s = f"{bps / 1024:.1f} KB/s"
    else:
        speed_s = f"{bps:.0f} B/s"

    if total is not None and total >= 0:
        if total >= 1024 * 1024:
            size_s = f"{done / (1024 * 1024):.1f}/{total / (1024 * 1024):.1f} MB"
        elif total >= 1024:
            size_s = f"{done / 1024:.1f}/{total / 1024:.1f} KB"
        else:
            size_s = f"{done}/{total} B"
        pct = (done * 100.0 / total) if total > 0 else 100.0
        return f"[rmcp] download {size_s} ({pct:.1f}%, {speed_s})\n"

    if done >= 1024 * 1024:
        size_s = f"{done / (1024 * 1024):.1f} MB"
    elif done >= 1024:
        size_s = f"{done / 1024:.1f} KB"
    else:
        size_s = f"{done} B"
    return f"[rmcp] download {size_s} ({speed_s})\n"


def download(
    send_action, persistent_stdio_context, chunk_size,
    target: str,
    remote_path: str,
    local_path: str,
    cwd: str | None = None,
    timeout: float = 120.0,
    resume: bool = True,
) -> int:
    dst = Path(local_path).expanduser()
    dst.parent.mkdir(parents=True, exist_ok=True)
    # Never unlink the lock: waiters must always lock the same inode.
    try:
        with Path(f"{dst}.rmcp.lock").open("a+b") as lock:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return _download_locked(send_action, persistent_stdio_context, chunk_size, target, remote_path, dst, cwd, timeout, resume)
    except OSError as exc:
        sys.stderr.write(f"[rmcp] download destination busy or inaccessible: {exc}\n")
        return 1


def _download_locked(send_action, persistent_stdio_context, chunk_size, target, remote_path, dst, cwd, timeout, resume):
    part = Path(f"{dst}.rmcp.part")
    meta_path = Path(f"{dst}.rmcp.part.meta")

    offset = 0
    resumed_from = 0
    saved_meta: dict | None = None

    if not resume:
        for p in (part, meta_path):
            with contextlib.suppress(Exception):
                p.unlink()
    elif part.is_file() and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            meta = None
        if (
            isinstance(meta, dict)
            and meta.get("target") == target
            and meta.get("remote_path") == remote_path
            and meta.get("cwd") == cwd
        ):
            part_size = part.stat().st_size
            saved_total = meta.get("total_size")
            if part_size > 0 and (saved_total is None or (type(saved_total) is int and part_size <= saved_total)):
                offset = part_size
                resumed_from = part_size
                saved_meta = meta

    h = hashlib.sha256()
    remote_sha = ""
    via_str = target
    started_at = time.monotonic()
    last_progress_ts = started_at
    meta_written = False
    f_handle = None

    def _close_handle() -> None:
        nonlocal f_handle
        if f_handle is not None:
            with contextlib.suppress(Exception):
                f_handle.close()
            f_handle = None

    def _cleanup_partial() -> None:
        _close_handle()
        for p in (part, meta_path):
            with contextlib.suppress(Exception):
                p.unlink()

    try:
        with persistent_stdio_context():
            while True:
                resp = send_action(
                    target,
                    "download_chunk",
                    {"path": remote_path, "cwd": cwd, "offset": offset, "length": chunk_size},
                    timeout=timeout,
                )
                if not resp.get("ok"):
                    if offset == 0:
                        _cleanup_partial()
                    hint = " (partial file kept for resume)" if offset > 0 and part.is_file() and meta_path.is_file() else ""
                    sys.stderr.write(f"[rmcp] download failed at offset {offset}: {resp.get('error')}{hint}\n")
                    return 1
                via_str = " -> ".join(resp.get("via") or [target])
                res = resp.get("result") or {}
                cur_total = res.get("total_size")
                cur_mtime = res.get("mtime")

                if saved_meta is not None:
                    saved_total = saved_meta.get("total_size")
                    saved_mtime = saved_meta.get("mtime")
                    changed = (
                        (cur_total is not None and saved_total is not None and int(cur_total) != int(saved_total))
                        or (cur_mtime is not None and saved_mtime is not None and cur_mtime != saved_mtime)
                        or (cur_total is not None and offset > int(cur_total))
                    )
                    saved_meta = None
                    if changed:
                        sys.stderr.write(
                            "[rmcp] remote file changed (size/mtime mismatch), restarting download from offset 0\n"
                        )
                        _cleanup_partial()
                        offset = 0
                        resumed_from = 0
                        started_at = time.monotonic()
                        last_progress_ts = started_at
                        h = hashlib.sha256()
                        continue
                    f_handle = part.open("r+b")
                    f_handle.seek(offset)
                    f_handle.truncate(offset)
                elif f_handle is None:
                    f_handle = part.open("wb")

                if not meta_written:
                    meta_doc = {
                        "target": target,
                        "remote_path": remote_path,
                        "cwd": cwd,
                        "total_size": cur_total,
                        "mtime": cur_mtime,
                    }
                    if meta_path.exists():
                        meta_path.unlink()
                    try:
                        meta_path.write_text(json.dumps(meta_doc, ensure_ascii=False), encoding="utf-8")
                    except OSError:
                        sys.stderr.write("[rmcp] resume metadata unavailable; cannot resume this transfer\n")
                    meta_written = True

                chunk = base64.b64decode(res.get("data_b64", ""))
                if chunk:
                    f_handle.write(chunk)
                    f_handle.flush()
                    if resumed_from == 0:
                        h.update(chunk)
                    offset += len(chunk)

                done_flag = bool(res.get("eof")) or not chunk
                now = time.monotonic()
                if done_flag or (now - last_progress_ts) >= 2.0:
                    sys.stderr.write(
                        _fmt_download_progress(
                            offset,
                            int(cur_total) if cur_total is not None else None,
                            now - started_at,
                            offset - resumed_from,
                        )
                    )
                    sys.stderr.flush()
                    last_progress_ts = now

                if done_flag:
                    remote_sha = res.get("sha256", "")
                    break

        _close_handle()
        if resumed_from > 0:
            h = hashlib.sha256()
            with part.open("rb") as rf:
                for blk in iter(lambda: rf.read(chunk_size), b""):
                    h.update(blk)
        got_sha = h.hexdigest()
        if not remote_sha or (cur_total is not None and offset != int(cur_total)):
            _cleanup_partial()
            sys.stderr.write("[rmcp] incomplete or missing remote sha256; destination unchanged\n")
            return 1
        if got_sha != remote_sha.lower():
            _cleanup_partial()
            sys.stderr.write(f"[rmcp] sha256 mismatch: local={got_sha} != remote={remote_sha}\n")
            return 1
        os.replace(part, dst)
        with contextlib.suppress(Exception):
            meta_path.unlink()
        print(
            f"[rmcp] downloaded {target}:{remote_path} -> {dst} "
            f"({offset} bytes, sha256={got_sha[:12]}..., via {via_str})"
        )
        return 0
    except Exception as e:
        if offset == 0:
            _cleanup_partial()
        hint = " (partial file kept for resume)" if offset > 0 and part.is_file() and meta_path.is_file() else ""
        sys.stderr.write(f"[rmcp] download error: {e}{hint}\n")
        return 1
    finally:
        _close_handle()
