import argparse
import csv
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
import time


SEARCHES = {
    "eth": "eth --prefix 8888888888888888",
    "tron": "tron --suffix 888888888888",
    "tron-prefix": "tron --prefix TA8888888888",
    "sol": "sol --suffix 888888888888",
    "ton": "ton --suffix 888888888888",
    "onion": "onion --prefix aaaaaaaaaaaaaa",
    "gpg": "gpg --prefix 8888888888888888",
}
for name in ("eth", "tron", "sol", "ton"):
    SEARCHES[name + "-bip39"] = SEARCHES[name] + " --mode mnemonic --words 12"
SEARCHES["ton-native"] = SEARCHES["ton"] + " --mode mnemonic --words 24"

SHORT = {
    "eth": "eth --prefix 88",
    "tron": "tron --suffix 88",
    "onion": "onion --prefix aa",
    "gpg": "gpg --prefix 8888",
    "sol": "sol --suffix 88",
    "ton": "ton --suffix 88",
}


def measure(executable, backend, command, args, cwd):
    cli = command.split()
    cli += ["--device", str(args.device), "--duration", f"{args.seconds}s", "--ui", "plain", "--voltage", "off"]
    if backend == "opencl":
        cli += ["--opencl", "--force"]
    with tempfile.TemporaryDirectory(dir=cwd) as output:
        target = Path(output).name
        cli += ["--output", target + "/keys"] if cli[0] == "onion" else ["--hide-secret", "--output", target + "/result.secret"]
        start = time.perf_counter()
        result = subprocess.run([executable, *cli], cwd=cwd, capture_output=True, stdin=subprocess.DEVNULL,
                                encoding="utf-8", errors="replace", timeout=args.seconds + 240)
        elapsed = time.perf_counter() - start
    text = result.stdout + "\n" + result.stderr
    device = re.search(r"^device +: (.+) \((CUDA|OpenCL),", result.stdout, re.M)
    status = re.search(r"^(\d+) match\(es\) in ", text, re.M)
    if (result.returncode or not device or device[2].lower() != backend or "self-test    : passed" not in result.stdout
            or "warning: discarded" in text or "private key :" in text or "mnemonic    :" in text
            or not status or int(status[1]) != int(args.latency)):
        raise RuntimeError(f"{executable} {backend} {command} failed checks (exit {result.returncode})")
    if args.latency:
        return device[1], elapsed * 1000
    rate = re.search(r"^ *SPEED +avg +([\d.]+) *([kMGTPE]?)H/s", text, re.M)
    if not rate or float(rate[1]) <= 0:
        raise RuntimeError(f"Missing speed for {backend} {command}")
    return device[1], float(rate[1]) * 1000 ** " kMGTPE".index(rate[2] or " ")


def compare(backend, name, command, args, writer):
    data = [[], []]
    devices = set()
    with tempfile.TemporaryDirectory() as baseline, tempfile.TemporaryDirectory() as candidate:
        folders = (baseline, candidate)
        for i in range(-1 if args.latency else 0, args.runs):
            for index in ((1, 0) if i % 2 else (0, 1)):
                device, value = measure(args.builds[index], backend, command, args, folders[index])
                devices.add(device)
                if len(devices) != 1:
                    raise RuntimeError("Baseline and candidate used different devices")
                if i >= 0:
                    data[index].append(value)
    before, after = map(statistics.median, data)
    speedup = before / after if args.latency else after / before
    samples = [" ".join(f"{s:.3f}" for s in series) for series in data]
    writer.writerow([devices.pop(), backend, name, "ms" if args.latency else "H/s",
                     f"{before:.3f}", f"{after:.3f}", f"{speedup:.4f}", *samples])
    sys.stdout.flush()


def main():
    parser = argparse.ArgumentParser(description="Compare two Release executables, alternating their run order.")
    parser.add_argument("builds", metavar="EXE", type=Path, nargs=2, help="Baseline first, then candidate")
    parser.add_argument("--backend", choices=("cuda", "opencl", "both"), default="both")
    parser.add_argument("--device", type=int, default=0)
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--latency", action="store_true", help="Time a short search including startup and export after one warmup")
    parser.add_argument("--case", action="append", choices=SEARCHES, help="Repeat to select more than one case")
    args = parser.parse_args()
    cases = SHORT if args.latency else SEARCHES
    if args.runs < 1 or args.seconds < 1 or args.device < 0:
        parser.error("Use positive runs and seconds and a nonnegative device index")
    if args.case and not set(args.case).issubset(cases):
        parser.error("No latency case for this selection")
    args.builds = [path.resolve(strict=True) for path in args.builds]
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(["device", "backend", "case", "unit", "baseline", "candidate", "speedup", "baseline_runs", "candidate_runs"])
    for backend in (("cuda", "opencl") if args.backend == "both" else (args.backend,)):
        for name in args.case or cases:
            compare(backend, name, cases[name], args, writer)


if __name__ == "__main__":
    main()
