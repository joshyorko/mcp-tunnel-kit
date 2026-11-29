#!/usr/bin/env python3
"""Prepare independent offline MemoryD candidate and rollback stores."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

from vm_deploy_host import (
    _memoryd_restore_sqlite,
    _memoryd_restore_verified_report,
    _validate_memoryd_capture,
    file_sha256,
)


def prepare(capture, output, prior, candidate, pins):
    """Consume a verified v0.1.0 capture and retain both restored copies."""
    facts = _validate_memoryd_capture(capture)
    if any(facts[key] != pins[key] for key in (
        "backup_sha256", "backup_manifest_sha256", "adapter_sha256",
    )):
        raise ValueError("Capture differs from the approved migration pins")
    output.mkdir(mode=0o700)
    staged = output / "capture"
    shutil.copytree(capture, staged)
    if _validate_memoryd_capture(staged) != facts:
        raise ValueError("Capture changed during staging")

    def stage_binary(source, name):
        binary = output / (name + ".bin")
        shutil.copyfile(source, binary)
        if file_sha256(binary) != pins[name + "_sha256"]:
            raise ValueError("MemoryD binary differs from the approved migration pin")
        binary.chmod(0o500)
        return binary

    old = stage_binary(prior, "prior")
    new = stage_binary(candidate, "candidate")
    backup = staged / "backup.db"
    scratch = output / "scratch.db"

    def call(binary, database, *args):
        proc = subprocess.run(
            [str(binary), "--local", "--db", str(database), *map(str, args)],
            env={"HOME": str(output), "PATH": "/usr/bin:/bin", "CODEX_MEMORYD_LOG": "error"},
            capture_output=True, timeout=120,
        )
        if proc.returncode:
            raise ValueError("MemoryD offline command failed")
        result = json.loads(proc.stdout)
        if not isinstance(result, dict):
            raise ValueError("Unexpected MemoryD offline response")
        return result

    if not _memoryd_restore_verified_report(call(old, scratch, "backup", "verify", "--path", backup), facts):
        raise ValueError("MemoryD backup verification failed")
    for phase in ("candidate", "rollback"):
        directory = output / phase
        directory.mkdir(mode=0o700)
        target = directory / "memory.db"
        args = ("--from", backup, "--target", target)
        preview = call(old, scratch, "backup", "restore-preview", *args)
        if (preview.get("safe_to_apply") is not True or preview.get("target_exists") is not False
                or not _memoryd_restore_verified_report(preview.get("verify"), facts)):
            raise ValueError("Unsafe MemoryD restore preview")
        restored = call(old, scratch, "backup", "restore-apply", *args)
        if restored.get("restored") is not True or restored.get("prior_backup") is not None:
            raise ValueError("MemoryD fresh restore was not verified")
        _memoryd_restore_sqlite(target, facts)
        if file_sha256(target) != facts["backup_sha256"]:
            raise ValueError("Fresh restore differs from the reviewed backup")
        # Startup migrates the candidate. Rehearse on copies so the controller
        # can verify both prepared volumes against the original backup bytes.
        audit = directory / "audit.db"
        shutil.copyfile(target, audit)
        status = call(new if phase == "candidate" else old, audit, "status")
        if status.get("storage_schema_version") != (16 if phase == "candidate" else 13):
            raise ValueError("MemoryD store opened at an unexpected schema")
        _memoryd_restore_sqlite(audit, facts)
        for suffix in ("", "-wal", "-shm", "-journal"):
            (directory / ("audit.db" + suffix)).unlink(missing_ok=True)
    return {"status": "prepared-offline", "pins": pins}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("capture", "output", "prior", "candidate", "pins"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--pin-file-sha256", required=True)
    args = parser.parse_args()
    try:
        raw = args.pins.read_bytes()
        if hashlib.sha256(raw).hexdigest() != args.pin_file_sha256:
            raise ValueError("Migration pin file does not match the reviewed digest")
        pins = json.loads(raw)
        required = {
            "prior_sha256": 64, "candidate_sha256": 64, "candidate_source_sha": 40,
            "backup_sha256": 64, "backup_manifest_sha256": 64, "adapter_sha256": 64,
        }
        if not isinstance(pins, dict) or pins.keys() != required.keys() or any(
            not isinstance(pins[k], str) or not re.fullmatch(f"[a-f0-9]{{{size}}}", pins[k])
            for k, size in required.items()
        ):
            raise ValueError("Missing or malformed migration pins")
        print(json.dumps(prepare(args.capture.absolute(), args.output.absolute(),
                                 args.prior, args.candidate, pins)))
    except (OSError, ValueError, subprocess.SubprocessError):
        parser.exit(1, "MemoryD offline preparation refused or failed. Inspect the private staging directory.\n")


if __name__ == "__main__":
    main()
