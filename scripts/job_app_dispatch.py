"""Shared job route entrypoint for owner dispatches. No registry writes."""
import json
from pathlib import Path
import re
import subprocess
import sys

EXPECTED = {
    "job-app-loopback-check": "prerequisites-ready",
    "job-app-route-deploy": "accepted",
    "job-app-route-recover": "rolled-back",
    "job-app-transport-refresh": "transport-refreshed",
}
STATUSES = set(EXPECTED.values()) | {"prerequisites-blocked", "recovery-required", "deployed-awaiting-discovery"}
REASONS = {"socket-peer-files-invalid", "app-publisher-receipt-missing", "socket-rollout-already-journaled",
           "pi-admission-not-ready", "image_not_qualified", "tailnet_policy_unverified", "release_pin_unverified",
           "executor-origins-differ", "executor-reboot", "socket-bridge-start",
           "executor-source-discovery", "executor-discovery-commit",
           "executor-profile-reconcile", "executor-catalog-mismatch"}


def main(operation, original):
    if operation not in EXPECTED or (operation == "job-app-route-recover") != bool(original):
        return 1
    if original and not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", original):
        return 1
    command = [sys.executable, str(Path(__file__).with_name("deploy_control_plane.py")), operation]
    if original:
        command += ["--job-route-recover-attempt", original]
    try:
        result = subprocess.run(command, capture_output=True, check=True, timeout=1700)
        report = json.loads(result.stdout)
        status = report["status"]
        if status not in STATUSES:
            raise ValueError
        print(status)
        if report.get("reason") in REASONS:
            print(report["reason"])
        if status in {"accepted", "transport-refreshed"}:
            if report.get("catalogs") != {"tracker": 11, "easy_apply": 36}:
                raise ValueError
            print("Tracker 11; Easy Apply 36")
        if status == "deployed-awaiting-discovery":
            counts = report["catalogs"]
            issues = report["discovery_issues"]
            if set(counts) != {"tracker", "easy_apply"}:
                raise ValueError
            print(f"Tracker {counts['tracker']}/11; Easy Apply {counts['easy_apply']}/36")
            for app, code in sorted(issues.items()):
                if app in counts and re.fullmatch(r"[A-Za-z0-9_-]{1,80}", code):
                    print(f"{app}: {code}")
        # Discovery issues are reported, not a reason to undo an isolated route.
        # A successful route deployment is not a claim that tool discovery passed.
        return int(status != EXPECTED[operation] and not (
            operation == "job-app-route-deploy" and status == "deployed-awaiting-discovery"))
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError):
        print("Route controller refused. Details withheld.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]) if len(sys.argv) == 3 else 1)
