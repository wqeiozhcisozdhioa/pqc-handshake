#!/usr/bin/env python3
"""Run a fixed-window, block-balanced TLS 1.3 SIMD experiment.

The client and server run in pre-created Linux network namespaces (``tlsc`` and
``tlss``).  Every cell starts a fresh ``s_server`` and executes a fixed number
of ``s_time -new`` windows.  Failed windows are retained and are never replaced.
The actual liboqs mapping and SHA-256 digest are checked in both processes.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


MODES = ("refc", "kem-neon", "neon")
MODE_DIRECTORIES = {"refc": "liboqs-ref", "kem-neon": "liboqs-kem-neon", "neon": "liboqs-neon"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def command_output(command: list[str], env: dict[str, str] | None = None) -> str:
    return subprocess.check_output(command, env=env, text=True, stderr=subprocess.STDOUT)


def mapped_library(pid: int, stem: str) -> Path:
    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        try:
            lines = Path(f"/proc/{pid}/maps").read_text().splitlines()
        except FileNotFoundError:
            lines = []
        paths = []
        for line in lines:
            candidate = line.rsplit(maxsplit=1)[-1]
            if candidate.startswith("/") and stem in Path(candidate).name:
                paths.append(Path(candidate).resolve())
        if paths:
            unique = sorted(set(paths), key=str)
            if len(unique) != 1:
                raise RuntimeError(f"PID {pid} maps multiple {stem} files: {unique}")
            return unique[0]
        time.sleep(0.02)
    raise RuntimeError(f"PID {pid} did not map {stem} within four seconds")


def mode_environment(root: Path, mode: str, group: str, work: Path) -> dict[str, str]:
    base_config = (root / "test-env" / "openssl.cnf").read_text()
    config = re.sub(r"^Groups\s*=.*$", f"Groups = {group}", base_config, flags=re.MULTILINE)
    if config == base_config:
        raise RuntimeError("openssl.cnf has no Groups= line to replace")
    config_path = work / f"openssl-{mode}-{group}.cnf"
    config_path.write_text(config)
    env = dict(os.environ)
    env.update(
        {
            "OPENSSL_CONF": str(config_path),
            "OPENSSL_MODULES": str(root / "install" / "lib" / "ossl-modules"),
            "LD_LIBRARY_PATH": ":".join(
                [str(root / "install" / "lib"), str(root / MODE_DIRECTORIES[mode] / "lib")]
            ),
        }
    )
    return env


def expected_library(root: Path, mode: str) -> tuple[Path, str]:
    path = (root / MODE_DIRECTORIES[mode] / "lib" / "liboqs.so.9").resolve()
    if not path.is_file():
        raise RuntimeError(f"missing liboqs build for {mode}: {path}")
    return path, sha256(path)


def validate_mapping(pid: int, root: Path, mode: str) -> tuple[str, str]:
    actual = mapped_library(pid, "liboqs.so")
    expected, expected_hash = expected_library(root, mode)
    actual_hash = sha256(actual)
    if actual != expected or actual_hash != expected_hash:
        raise RuntimeError(
            f"{mode} mapping mismatch: actual={actual} {actual_hash}, "
            f"expected={expected} {expected_hash}"
        )
    return str(actual), actual_hash


def generate_credentials(openssl: Path, signature: str, work: Path, env: dict[str, str]) -> dict[str, str]:
    credentials = {name: str(work / name) for name in ("ca.key", "ca.crt", "srv.key", "srv.csr", "srv.crt")}
    if signature.lower() == "ecdsa":
        key_args = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
    else:
        key_args = ["-algorithm", signature]
    commands = [
        [str(openssl), "genpkey", *key_args, "-out", credentials["ca.key"]],
        [str(openssl), "req", "-new", "-x509", "-key", credentials["ca.key"],
         "-out", credentials["ca.crt"], "-days", "365", "-subj", "/CN=TLS-APR-CA"],
        [str(openssl), "genpkey", *key_args, "-out", credentials["srv.key"]],
        [str(openssl), "req", "-new", "-key", credentials["srv.key"],
         "-out", credentials["srv.csr"], "-subj", "/CN=server"],
        [str(openssl), "x509", "-req", "-in", credentials["srv.csr"],
         "-CA", credentials["ca.crt"], "-CAkey", credentials["ca.key"],
         "-CAcreateserial", "-out", credentials["srv.crt"], "-days", "365"],
    ]
    for command in commands:
        subprocess.run(command, env=env, check=True, capture_output=True, text=True)
    return credentials


def parse_stime(output: str) -> tuple[int, float]:
    matches = re.findall(r"(\d+)\s+connections\s+in\s+(\d+(?:\.\d+)?)\s+real", output)
    if not matches:
        raise ValueError("s_time output has no '<connections> in <seconds> real' line")
    connections, seconds = matches[-1]
    return int(connections), float(seconds)


def run_window(
    openssl: Path,
    env: dict[str, str],
    credentials: dict[str, str],
    host: str,
    port: int,
    duration: int,
    root: Path,
    mode: str,
    client_cpu: int,
) -> dict[str, object]:
    command = [
        "ip", "netns", "exec", "tlsc", "taskset", "-c", str(client_cpu),
        str(openssl), "s_time",
        "-connect", f"{host}:{port}", "-new", "-time", str(duration),
        "-CAfile", credentials["ca.crt"],
    ]
    started_ns = time.time_ns()
    started_monotonic_ns = time.monotonic_ns()
    process = subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        client_path, client_hash = validate_mapping(process.pid, root, mode)
        stdout, stderr = process.communicate(timeout=duration + 30)
        output = stdout + "\n" + stderr
        connections, real_seconds = parse_stime(output)
        # OpenSSL s_time returns 1 after a completed timed run on the pinned
        # 3.2.1 build.  A parsed positive connection count is therefore the
        # completion criterion; the raw return code remains in the record.
        status = "ok" if connections > 0 else "failed"
        reason = "" if status == "ok" else f"returncode={process.returncode}, connections={connections}"
        reported_latency_ms = real_seconds * 1000.0 / connections if connections else ""
    except Exception as exc:  # the row is retained and the campaign stops after writing it
        process.kill()
        stdout, stderr = process.communicate()
        client_path = ""
        client_hash = ""
        connections = 0
        real_seconds = 0.0
        reported_latency_ms = ""
        status = "failed"
        reason = f"{type(exc).__name__}: {exc}"
        output = stdout + "\n" + stderr
    finished_ns = time.time_ns()
    elapsed_ns = time.monotonic_ns() - started_monotonic_ns
    latency_ms = elapsed_ns / 1_000_000.0 / connections if connections else ""
    return {
        "started_epoch_ns": started_ns,
        "finished_epoch_ns": finished_ns,
        "wall_elapsed_ms": elapsed_ns / 1_000_000.0,
        "status": status,
        "reason": reason,
        "returncode": process.returncode,
        "connections": connections,
        "reported_real_s": real_seconds,
        "reported_latency_ms": reported_latency_ms,
        "latency_ms": latency_ms,
        "client_liboqs_path": client_path,
        "client_liboqs_sha256": client_hash,
        "output_tail": output[-1000:].replace("\n", "\\n"),
    }


def latin_orders(rng: random.Random) -> list[list[str]]:
    labels = list(MODES)
    rng.shuffle(labels)
    direction = rng.choice((1, -1))
    return [[labels[(start + direction * position) % 3] for position in range(3)] for start in range(3)]


def main() -> int:
    parser = argparse.ArgumentParser()
    root_env = os.environ.get("TLS_BENCH_ROOT")
    parser.add_argument("--root", type=Path,
                        default=Path(root_env) if root_env else None,
                        required=root_env is None,
                        help="built TLS stack root, or set TLS_BENCH_ROOT")
    parser.add_argument("--group", required=True)
    parser.add_argument("--signature", default="mldsa65")
    parser.add_argument("--blocks", type=int, default=6)
    parser.add_argument("--windows", type=int, default=10)
    parser.add_argument("--duration", type=int, default=2)
    parser.add_argument("--warmup-duration", type=int, default=1)
    parser.add_argument("--block-pause", type=float, default=10.0)
    parser.add_argument("--port", type=int, default=14700)
    parser.add_argument("--server-address", default="198.18.0.2")
    parser.add_argument("--server-cpu", type=int, default=0)
    parser.add_argument("--client-cpu", type=int, default=1)
    parser.add_argument("--seed", type=int, default=20260922)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    if os.geteuid() != 0:
        raise SystemExit("run as root: network namespace execution requires privileges")
    root = args.root.resolve()
    openssl = root / "install" / "bin" / "openssl"
    if not openssl.is_file():
        raise SystemExit(f"missing OpenSSL binary: {openssl}")
    for namespace in ("tlsc", "tlss"):
        subprocess.run(["ip", "netns", "exec", namespace, "true"], check=True)

    args.output.mkdir(parents=True, exist_ok=False)
    work = Path(tempfile.mkdtemp(prefix="tls-latin-"))
    rows_path = args.output / "windows.csv"
    fieldnames = [
        "block", "round", "position", "mode", "window", "warmup",
        "started_epoch_ns", "finished_epoch_ns", "wall_elapsed_ms", "status", "reason", "returncode", "connections",
        "reported_real_s", "reported_latency_ms", "latency_ms",
        "server_liboqs_path", "server_liboqs_sha256",
        "client_liboqs_path", "client_liboqs_sha256", "output_tail",
    ]
    rng = random.Random(args.seed)
    build_manifest = {}
    for mode in MODES:
        path, digest = expected_library(root, mode)
        build_manifest[mode] = {"path": str(path), "sha256": digest}

    credential_env = mode_environment(root, "neon", args.group, work)
    credentials = generate_credentials(openssl, args.signature, work, credential_env)
    credential_hashes = {Path(path).name: sha256(Path(path)) for path in credentials.values()}
    environment = {
        "command": sys.argv,
        "root": str(root),
        "group": args.group,
        "signature": args.signature,
        "blocks": args.blocks,
        "windows_per_cell": args.windows,
        "duration_s": args.duration,
        "warmup_duration_s": args.warmup_duration,
        "seed": args.seed,
        "server_cpu": args.server_cpu,
        "client_cpu": args.client_cpu,
        "modes": build_manifest,
        "credential_sha256": credential_hashes,
        "openssl_version": command_output([str(openssl), "version", "-a"], credential_env),
        "uname": command_output(["uname", "-a"]),
        "lscpu": command_output(["lscpu"]),
        "namespaces": command_output(["ip", "netns", "list"]),
        "started_epoch_ns": time.time_ns(),
    }
    (args.output / "environment.json").write_text(json.dumps(environment, indent=2))
    schedule = []

    try:
        with rows_path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=fieldnames)
            writer.writeheader()
            for block in range(args.blocks):
                orders = latin_orders(rng)
                schedule.append({"block": block, "orders": orders})
                for round_index, order in enumerate(orders):
                    for position, mode in enumerate(order):
                        print(
                            f"block={block + 1}/{args.blocks} round={round_index + 1}/3 "
                            f"position={position + 1}/3 mode={mode}",
                            flush=True,
                        )
                        env = mode_environment(root, mode, args.group, work)
                        server_command = [
                            "ip", "netns", "exec", "tlss", "taskset", "-c", str(args.server_cpu),
                            str(openssl), "s_server",
                            "-cert", credentials["srv.crt"], "-key", credentials["srv.key"],
                            "-CAfile", credentials["ca.crt"], "-port", str(args.port),
                            "-tls1_3", "-www",
                        ]
                        server = subprocess.Popen(
                            server_command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                        )
                        try:
                            server_path, server_hash = validate_mapping(server.pid, root, mode)
                            time.sleep(0.2)
                            warmup = run_window(
                                openssl, env, credentials, args.server_address, args.port,
                                args.warmup_duration, root, mode, args.client_cpu,
                            )
                            writer.writerow(
                                {
                                    "block": block, "round": round_index, "position": position,
                                    "mode": mode, "window": -1, "warmup": 1,
                                    "server_liboqs_path": server_path,
                                    "server_liboqs_sha256": server_hash, **warmup,
                                }
                            )
                            stream.flush()
                            if warmup["status"] != "ok":
                                raise RuntimeError(f"warm-up failed: {warmup['reason']}")
                            cell_latencies = []
                            for window in range(args.windows):
                                result = run_window(
                                    openssl, env, credentials, args.server_address, args.port,
                                    args.duration, root, mode, args.client_cpu,
                                )
                                writer.writerow(
                                    {
                                        "block": block, "round": round_index, "position": position,
                                        "mode": mode, "window": window, "warmup": 0,
                                        "server_liboqs_path": server_path,
                                        "server_liboqs_sha256": server_hash, **result,
                                    }
                                )
                                stream.flush()
                                if result["status"] != "ok":
                                    raise RuntimeError(f"timed window failed: {result['reason']}")
                                cell_latencies.append(float(result["latency_ms"]))
                            print(
                                f"  completed {len(cell_latencies)}/{args.windows} timed windows; "
                                f"median={statistics.median(cell_latencies):.6f} ms",
                                flush=True,
                            )
                        finally:
                            server.terminate()
                            try:
                                server.wait(timeout=3)
                            except subprocess.TimeoutExpired:
                                server.kill()
                                server.wait()
                            time.sleep(0.5)
                if block + 1 < args.blocks:
                    time.sleep(args.block_pause)
    finally:
        environment["completed_epoch_ns"] = time.time_ns()
        environment["schedule"] = schedule
        (args.output / "environment.json").write_text(json.dumps(environment, indent=2))
        shutil.rmtree(work, ignore_errors=True)

    print(f"completed {args.blocks} blocks; raw rows: {rows_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
