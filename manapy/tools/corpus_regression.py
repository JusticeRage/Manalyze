"""Collect local snapshots with two installed Manalyze builds and compare them."""
import argparse
from collections import Counter, defaultdict
from functools import partial
import hashlib
import json
from pathlib import Path
import resource
import statistics
import time

from corpus import inputs, run


# Only in-process, offline plugins. Never expand "all" or load a user config.
OFFLINE = {"structure", "imports", "mitigation", "compilers", "packer", "overlay",
           "strings", "resources", "peid", "findcrypt", "cryptoaddress", "authenticode"}


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def measure(data, plugins):
    if data[:2] != b"MZ":
        return {"status": "non-MZ"}
    import manalyze

    start = time.process_time_ns()
    pe = manalyze.PE.from_bytes(data)
    if not pe.is_valid:
        return {"status": "invalid"}
    directories = [[entry["status"], entry["records"]] for entry in pe.directory_info]
    findings = {result.plugin: [result.verdict.name, fingerprint([result.summary, result.information])]
                for result in pe.analyze(plugins)}
    return {"status": "parsed", "directories": directories, "findings": findings,
            "cpu_us": (time.process_time_ns() - start) // 1000,
            "rss_kib": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}


def snapshot(args):
    import manalyze

    plugins = sorted(set(args.plugins.split(",")))
    if not set(plugins) <= OFFLINE.intersection(manalyze.available_plugins()):
        raise ValueError("Select installed offline plugins only")
    controls = set()
    if args.goodware:
        labels = json.loads(args.goodware.read_text())
        controls = {x["sha256"] for x in (labels.values() if isinstance(labels, dict) else labels)}
    tasks = list(inputs(args.root.resolve()))
    rows = {}
    seen = set()
    for (path, digest), row in run(tasks, args.jobs, args.timeout, args.memory_mib,
                                    partial(measure, plugins=plugins)):
        if digest is None:
            with path.open("rb") as stream:
                hasher = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    hasher.update(block)
                digest = hasher.hexdigest()
        if digest in seen:
            continue
        seen.add(digest)
        row["goodware"] = digest in controls
        rows[fingerprint(digest)] = row
    if not rows or controls - seen:
        raise ValueError("Empty corpus or unmatched goodware labels")
    return {"format": 1, "label": args.label, "plugins": plugins, "rows": rows}


def verdicts(rows, plugins):
    return {plugin: Counter(row["findings"][plugin][0] if plugin in row["findings"] else "silent"
                            for row in rows) for plugin in plugins}


def totals(rows, plugins):
    parsed = [row for row in rows if row["status"] == "parsed"]
    controls = [row for row in parsed if row["goodware"]]
    return {"status": Counter(row["status"] for row in rows),
            "with_findings": sum(bool(row["findings"]) for row in parsed),
            "verdicts": verdicts(parsed, plugins),
            "goodware_verdicts": verdicts(controls, plugins),
            "goodware_parsed": len(controls),
            "goodware_with_findings": sum(bool(row["findings"]) for row in controls),
            "goodware_alerts": sum(alert(row) for row in controls)}


def alert(row):
    return any(level in ("SUSPICIOUS", "MALICIOUS") for level, _ in row["findings"].values())


def compare(before, after):
    left, right = before["rows"], after["rows"]
    if (before["format"] != 1 or after["format"] != 1 or before["plugins"] != after["plugins"]
            or left.keys() != right.keys() or any(left[k]["goodware"] != right[k]["goodware"] for k in left)):
        raise ValueError("Snapshot formats, inputs, labels or plugin selections differ")
    status = Counter()
    directories = defaultdict(Counter)
    changes = defaultdict(Counter)
    alerts = Counter()
    pairs = []
    for key, old in left.items():
        new = right[key]
        if old["status"] != new["status"]:
            status[f'{old["status"]} -> {new["status"]}'] += 1
        if old["status"] != "parsed" or new["status"] != "parsed":
            continue
        pairs.append((old, new))
        if len(old["directories"]) != len(new["directories"]):
            raise ValueError("Directory counts differ")
        for index, ((a, n), (b, m)) in enumerate(zip(old["directories"], new["directories"])):
            if a != b:
                directories[index][f"{a} -> {b}"] += 1
            if n != m:
                directories[index]["gained" if m > n else "lost"] += abs(m - n)
        if old["goodware"] and alert(old) != alert(new):
            alerts["new" if alert(new) else "cleared"] += 1
        for name in before["plugins"]:
            a = old["findings"].get(name, ["silent", None])
            b = new["findings"].get(name, ["silent", None])
            if a[0] != b[0]:
                changes[name][f"{a[0]} -> {b[0]}"] += 1
            elif a[1] != b[1]:
                changes[name]["output changed"] += 1
    performance = {"paired": len(pairs)}
    if pairs:
        for metric, reduce in [("cpu_us", statistics.median), ("rss_kib", statistics.median),
                               ("rss_kib", max)]:
            x, y = [reduce(pair[i][metric] for pair in pairs) for i in range(2)]
            performance[f"{reduce.__name__}_{metric}"] = [x, y]
    return {"labels": [before["label"], after["label"]], "plugins": before["plugins"],
            "before": totals(left.values(), before["plugins"]),
            "after": totals(right.values(), after["plugins"]),
            "status_changes": status, "directory_changes": directories, "plugin_changes": changes,
            "goodware_alert_changes": alerts, "performance": performance}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    collect = modes.add_parser("snapshot")
    collect.add_argument("root", type=Path)
    collect.add_argument("--label", required=True)
    collect.add_argument("--goodware", type=Path)
    collect.add_argument("--plugins", default="structure")
    collect.add_argument("--jobs", type=int, default=2)
    collect.add_argument("--timeout", type=int, default=240)
    collect.add_argument("--memory-mib", type=int, default=1400)
    diff = modes.add_parser("diff")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        if args.mode == "snapshot":
            if min(args.jobs, args.timeout, args.memory_mib) <= 0:
                parser.error("Worker count, timeout and memory limit must be positive")
            result = snapshot(args)
        else:
            result = compare(json.loads(args.before.read_text()), json.loads(args.after.read_text()))
    except ValueError as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
