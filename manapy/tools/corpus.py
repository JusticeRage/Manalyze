"""Linux workers for offline local corpus checks."""
import hashlib
import json
import os
import re
import resource
import signal
import subprocess


def inputs(root):
    """Use a digest catalog with sibling archives, or a tree of ordinary files."""
    if root.is_dir():
        for path in sorted(root.rglob("*")):
            if path.is_file() and not path.is_symlink():
                yield path, None
        return
    for row in json.loads(root.read_text(encoding="utf-8")):
        digest = row["sha256"]
        if not re.fullmatch("[0-9a-f]{64}", digest):
            raise ValueError("Invalid catalog digest")
        yield root.parent / "archives" / (digest + ".7z"), digest


def examine(path, digest, analyze):
    if digest is None:
        with path.open("rb") as stream:
            if stream.read(2) != b"MZ":
                return {"status": "non-MZ"}
            stream.seek(0)
            data = stream.read()
    else:
        # The catalog format uses one password-protected sample per archive.
        data = subprocess.check_output(["7z", "x", "-so", "-pinfected", "--", str(path)],
                                       stderr=subprocess.DEVNULL)
        if hashlib.sha256(data).hexdigest() != digest:
            return {"status": "digest mismatch"}
    return analyze(data)


def worker(task, output, timeout, memory_mib, analyze):
    # A worker handles one image, including decompression. No sample paths,
    # parsed strings or exception messages go to the aggregate report.
    with open(os.devnull, "wb") as null:
        os.dup2(null.fileno(), 1)
        os.dup2(null.fileno(), 2)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_AS, (memory_mib << 20, memory_mib << 20))
    signal.alarm(timeout)
    try:
        row = examine(*task, analyze)
    except Exception as exc:
        row = {"status": "worker " + type(exc).__name__}
    os.write(output, json.dumps(row).encode())


def run(tasks, jobs, timeout, memory_mib, analyze):
    # Fork after importing the parsers. Bound the number of simultaneous images.
    active = {}
    tasks = iter(tasks)
    while True:
        while len(active) < jobs:
            task = next(tasks, None)
            if task is None:
                break
            # A worker may produce more metadata than a pipe can hold before wait().
            fd = os.memfd_create("corpus-result")
            pid = os.fork()
            if pid == 0:
                try:
                    worker(task, fd, timeout, memory_mib, analyze)
                finally:
                    os._exit(0)
            active[pid] = task, fd
        if not active:
            break
        pid, status = os.wait()
        task, fd = active.pop(pid)
        with os.fdopen(fd, "rb") as stream:
            stream.seek(0)
            payload = stream.read()
        if os.WIFSIGNALED(status):
            sig = os.WTERMSIG(status)
            yield task, {"status": "timeout" if sig == signal.SIGALRM else f"signal {sig}"}
        elif payload:
            yield task, json.loads(payload)
        else:
            yield task, {"status": "worker failure"}
