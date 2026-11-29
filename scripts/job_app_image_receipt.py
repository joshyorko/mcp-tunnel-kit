"""Normalize a delivery receipt for the protected digest consumer."""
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
LOCAL_EASY_CONFIG = "sha256:33a0edde3de8ecdf5764d8077e398fe8f8e2bdbf01d558e44e065e4099337f68"


def normalize(app, receipt):
    repository, revision = RELEASES[app]
    local = receipt.get("publication") == "local"
    fields = FIELDS[:-2] if local else FIELDS
    values = {name: receipt[name] for name in fields}
    if values["source_repository"] == "https://github.com/" + repository:
        values["source_repository"] = repository
    if (
        (values["source_repository"], values["source_revision"], values["platform"])
        != (repository, revision, "linux/arm64")
        or not re.fullmatch(r"ghcr\.io/" + re.escape(repository) + "@" + DIGEST, values["image"])
        or not re.fullmatch(DIGEST, values["image_config_digest"])
    ):
        raise ValueError("Unexpected immutable application delivery receipt")
    if local:
        if (app != "easy_apply" or values["image_config_digest"] != LOCAL_EASY_CONFIG
                or receipt.get("anonymous_registry_readback") != "verified"
                or set(receipt) != set(fields) | {"publication", "anonymous_registry_readback"}):
            raise ValueError("Unexpected local application delivery receipt")
    elif any(not re.fullmatch(r"[1-9][0-9]*", str(values[name])) for name in FIELDS[-2:]):
        raise ValueError("Unexpected application publisher run")
    return values


if __name__ == "__main__":
    try:
        app, path = sys.argv[1:]
        print(json.dumps(normalize(app, json.loads(Path(path).read_text())), sort_keys=True))
    except (OSError, KeyError, TypeError, ValueError):
        sys.exit("Application receipt refused")
