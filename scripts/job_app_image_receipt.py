"""Normalize an app-owned delivery receipt for the protected digest consumer."""
import json
from pathlib import Path
import re
import sys

RELEASES = {
    "tracker": ("joshyorko/job-hunt-tracker", "c40431c28d53838cb5f71e9d9362e3d501f76b38"),
    "easy_apply": ("joshyorko/linkedin-easy-apply", "5a4eaa63b147277407f93caaa12ad54dbdff5136"),
}
DIGEST = r"sha256:[0-9a-f]{64}"
FIELDS = ("source_repository", "source_revision", "platform", "image", "image_config_digest",
          "workflow_run_id", "workflow_run_attempt")


def normalize(app, receipt):
    repository, revision = RELEASES[app]
    values = {name: receipt[name] for name in FIELDS}
    if values["source_repository"] == "https://github.com/" + repository:
        values["source_repository"] = repository
    if (
        (values["source_repository"], values["source_revision"], values["platform"])
        != (repository, revision, "linux/arm64")
        or not re.fullmatch(r"ghcr\.io/" + re.escape(repository) + "@" + DIGEST, values["image"])
        or not re.fullmatch(DIGEST, values["image_config_digest"])
        or any(not re.fullmatch(r"[1-9][0-9]*", str(values[name]))
               for name in ("workflow_run_id", "workflow_run_attempt"))
    ):
        raise ValueError("Unexpected immutable application delivery receipt")
    return values


if __name__ == "__main__":
    try:
        app, path = sys.argv[1:]
        print(json.dumps(normalize(app, json.loads(Path(path).read_text())), sort_keys=True))
    except (OSError, KeyError, TypeError, ValueError):
        sys.exit("Application receipt refused")
