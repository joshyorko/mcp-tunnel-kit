"""Pi job-app target lifecycle for an operator-installed forced command.

The deploy identity is not a shell or Docker user.  A root-owned ssh forced
command invokes this bounded JSON protocol.  All mutable host paths, Compose
contracts, and Tailscale policy are supplied by the root-owned profile.
"""

import json
import hashlib
import os
import re
import stat
import subprocess
import sys
import tempfile
import fcntl
from pathlib import Path
from urllib.request import Request, urlopen

MAX_REQUEST_BYTES = 8 * 1024
PROTOCOL_VERSION = 1
GENERATION_RE = re.compile(r"^[a-f0-9]{40}$")
IMAGE_REPOSITORIES = {
    "tracker": "ghcr.io/joshyorko/job-hunt-tracker",
    "easy_apply": "ghcr.io/joshyorko/linkedin-easy-apply",
}
IMAGE_RE = re.compile(r"^([a-z0-9][a-z0-9./-]*)@sha256:([a-f0-9]{64})$")
REVISION_RE = re.compile(r"^[a-f0-9]{40}$")
PROFILE = Path("/etc/mcp-tunnel-kit/job-apps/profile.json")
JOURNAL = Path("/var/lib/mcp-tunnel-kit/job-apps.json")
STATIC_REASONS = {
    "invalid_request_json", "invalid_request_fields", "invalid_generation",
    "invalid_host_profile", "host_not_provisioned", "resource_inventory_mismatch",
    "compose_contract_mismatch", "image_not_qualified", "pull_denied",
    "health_check_failed", "generation_mismatch", "rollback_unavailable",
    "journal_invalid", "tailnet_policy_unverified", "operation_failed",
}


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def _images(value):
    if not isinstance(value, dict) or set(value) != set(IMAGE_REPOSITORIES):
        raise ValueError("invalid_image_set")
    result = {}
    for name, repository in IMAGE_REPOSITORIES.items():
        image = value[name]
        match = IMAGE_RE.fullmatch(image) if isinstance(image, str) else None
        if not match or match.group(1) != repository:
            raise ValueError("image_must_use_expected_repository_and_digest")
        result[name] = image
    return result


def _image_reference(image):
    match = IMAGE_RE.fullmatch(image) if isinstance(image, str) else None
    if not match or match.group(1) not in IMAGE_REPOSITORIES.values():
        raise ValueError("image_must_use_expected_repository_and_digest")
    return image


def validate_image_inspection(reference, source_revision, image):
    """Require an exact digest pull of the reviewed Linux ARM64 source image."""
    _image_reference(reference)
    if (not isinstance(source_revision, str)
            or not REVISION_RE.fullmatch(source_revision)
            or not isinstance(image, dict)
            or image.get("Os") != "linux"
            or image.get("Architecture") != "arm64"):
        raise ValueError("image_platform_or_revision_invalid")
    config = image.get("Config")
    labels = config.get("Labels") if isinstance(config, dict) else None
    if (not isinstance(labels, dict)
            or labels.get("org.opencontainers.image.revision") != source_revision):
        raise ValueError("image_source_revision_mismatch")
    digests = image.get("RepoDigests")
    if not isinstance(digests, list) or reference not in digests:
        raise ValueError("image_digest_mismatch")
    return True


def _revisions(value):
    if (not isinstance(value, dict) or set(value) != set(IMAGE_REPOSITORIES)
            or any(not isinstance(value[name], str)
                   or not REVISION_RE.fullmatch(value[name])
                   for name in IMAGE_REPOSITORIES)):
        raise ValueError("invalid_source_revisions")
    return dict(value)


def validate_stack_inventory(expected, actual, *, require_running=True):
    """Require the running project and existing named data volumes to match.

    This is a precondition for apply/rollback, not a discovery mechanism.
    Missing or extra resources fail closed; this helper never creates/removes
    a volume and never performs database operations.
    """
    fields = {"project", "services", "volumes"}
    if not isinstance(expected, dict) or set(expected) != fields:
        raise ValueError("invalid_expected_stack")
    if not isinstance(actual, dict) or set(actual) != fields:
        raise ValueError("invalid_observed_stack")
    project = expected["project"]
    if (not isinstance(project, str)
            or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", project)
            or actual["project"] != project):
        raise ValueError("stack_project_mismatch")
    expected_services = expected["services"]
    observed_services = actual["services"]
    if (not isinstance(expected_services, dict) or not expected_services
            or not isinstance(observed_services, dict)
            or set(expected_services) != set(observed_services)):
        raise ValueError("stack_service_set_mismatch")
    for name, image in expected_services.items():
        if (not isinstance(name, str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name)):
            raise ValueError("invalid_service_name")
        _image_reference(image)
        observed = observed_services[name]
        if (not isinstance(observed, dict) or set(observed) != {"image", "running"}
                or observed["image"] != image or type(observed["running"]) is not bool
                or (require_running and not observed["running"])):
            raise ValueError("stack_service_not_at_expected_running_image")
    expected_volumes = expected["volumes"]
    observed_volumes = actual["volumes"]
    if not isinstance(expected_volumes, list):
        raise ValueError("stack_volume_set_mismatch")
    if any(not isinstance(name, str)
           or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,127}", name)
           for name in expected_volumes):
        raise ValueError("invalid_expected_volume_name")
    if (len(set(expected_volumes)) != len(expected_volumes)
            or not isinstance(observed_volumes, list)
            or len(observed_volumes) != len(expected_volumes)):
        raise ValueError("stack_volume_set_mismatch")
    expected_names = set(expected_volumes)
    observed_names = set()
    for volume in observed_volumes:
        if not isinstance(volume, dict) or set(volume) != {"name", "exists", "project_label"}:
            raise ValueError("invalid_observed_volume")
        name = volume["name"]
        if (not isinstance(name, str) or type(volume["exists"]) is not bool
                or not volume["exists"]
                or volume["project_label"] != project or name in observed_names):
            raise ValueError("stack_volume_missing_or_unowned")
        observed_names.add(name)
    if observed_names != expected_names:
        raise ValueError("stack_volume_set_mismatch")
    return True


def validate_live_resources(profile, app_name, actual, *, allow_stopped=False):
    """Check only the already-owned Compose project/services/volumes.

    This is useful before restart: the containers may be exited, but their
    exact service identities and data volumes must still be present. The
    snapshot's image refs are compared separately with the journal.
    """
    validate_profile(profile)
    if app_name not in IMAGE_REPOSITORIES or not isinstance(actual, dict):
        raise ValueError("invalid_live_inventory")
    app = profile["apps"][app_name]
    if (set(actual) != {"project", "services", "volumes"}
            or actual["project"] != app["project"]):
        raise ValueError("live_project_mismatch")
    services = actual["services"]
    if not isinstance(services, dict) or set(services) != set(app["services"]):
        raise ValueError("live_service_set_mismatch")
    for name, service in services.items():
        if (not isinstance(service, dict)
                or set(service) != {"image", "image_id", "running", "present"}
                or type(service["present"]) is not bool
                or type(service["running"]) is not bool
                or service["running"] and not service["present"]):
            raise ValueError("live_service_record_invalid")
        if service["present"]:
            if (not isinstance(service["image"], str)
                    or not re.fullmatch(r"[^\\s]{1,512}", service["image"])
                    or not isinstance(service["image_id"], str)
                    or not re.fullmatch(r"sha256:[a-f0-9]{64}", service["image_id"])):
                raise ValueError("live_service_image_unverified")
        elif service["image"] is not None or service["image_id"] is not None:
            raise ValueError("absent_service_has_image")
        if service["present"] and not service["running"] and not allow_stopped:
            raise ValueError("live_service_stopped")
    volumes = actual["volumes"]
    expected_names = set(app["volumes"].values())
    if (not isinstance(volumes, list) or len(volumes) != len(expected_names)
            or any(not isinstance(volume, dict)
                   or set(volume) != {"name", "exists", "project_label"}
                   or not isinstance(volume["name"], str)
                   or type(volume["exists"]) is not bool or not volume["exists"]
                   or volume["project_label"] != app["project"]
                   for volume in volumes)
            or {volume["name"] for volume in volumes} != expected_names):
        raise ValueError("live_volume_set_mismatch")
    return True


def validate_profile(profile):
    """Validate the fixed root-owned deployment contract before any Docker call."""
    if (not isinstance(profile, dict)
            or set(profile) != {"version", "apps", "tailscale_policy"}
            or type(profile["version"]) is not int or profile["version"] != 1):
        raise ValueError("invalid_host_profile")
    from job_app_tailnet import validate_policy
    validate_policy(profile["tailscale_policy"])
    apps = profile["apps"]
    if not isinstance(apps, dict) or set(apps) != set(IMAGE_REPOSITORIES):
        raise ValueError("invalid_host_profile_resources")
    all_projects = set()
    all_services = []
    for name in IMAGE_REPOSITORIES:
        app = apps[name]
        fields = {"project", "compose_file", "compose_sha256", "environment_file",
                  "image_environment", "services", "volumes", "health"}
        if not isinstance(app, dict) or set(app) != fields:
            raise ValueError("invalid_host_profile_resources")
        project = app["project"]
        if (not isinstance(project, str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", project)
                or project in all_projects):
            raise ValueError("invalid_host_profile_project")
        all_projects.add(project)
        for key, leaf in (("compose_file", f"{name}.yaml"),
                          ("environment_file", f"{name}.env")):
            if app[key] != "/etc/mcp-tunnel-kit/job-apps/" + leaf:
                raise ValueError("invalid_host_profile_path")
        if (not isinstance(app["compose_sha256"], str)
                or not re.fullmatch(r"[a-f0-9]{64}", app["compose_sha256"])):
            raise ValueError("invalid_compose_fingerprint")
        if (not isinstance(app["image_environment"], str)
                or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", app["image_environment"])):
            raise ValueError("invalid_image_environment")
        names = app["services"]
        if not isinstance(names, list) or not names:
            raise ValueError("invalid_host_profile_resources")
        if (any(not isinstance(service, str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", service)
                for service in names)):
            raise ValueError("invalid_host_profile_resources")
        all_services.extend(names)
        volumes = app["volumes"]
        if (not isinstance(volumes, dict)
                or any(not isinstance(alias, str)
                       or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", alias)
                       or not isinstance(volume, str)
                       or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,127}", volume)
                       for alias, volume in volumes.items())
                or len(set(volumes.values())) != len(volumes)):
            raise ValueError("invalid_host_profile_volumes")
    if len(set(all_services)) != len(all_services):
        raise ValueError("service_names_must_be_unique")
    for app in apps.values():
        endpoint = app["health"]
        if (not isinstance(endpoint, dict)
                or set(endpoint) != {"host", "port", "path", "method", "status"}
                or endpoint["host"] not in {"127.0.0.1", "::1"}
                or type(endpoint["port"]) is not int
                or not 1 <= endpoint["port"] <= 65535
                or endpoint["path"] not in {"/up", "/mcp"}
                or endpoint["method"] not in {"GET", "POST"}
                or type(endpoint["status"]) is not int
                or endpoint["status"] not in {200, 401}
                or (endpoint["path"] == "/up" and endpoint["status"] != 200)
                or (endpoint["path"] == "/mcp" and endpoint["method"] != "POST")):
            raise ValueError("invalid_health_profile")
    return profile


def validate_compose_config(profile, app_name, config, image):
    """Reject a rendered app model outside its existing Compose project."""
    validate_profile(profile)
    if app_name not in IMAGE_REPOSITORIES:
        raise ValueError("invalid_app_name")
    if _image_reference(image) != image:
        raise ValueError("invalid_image_reference")
    app = profile["apps"][app_name]
    if not isinstance(config, dict) or set(config) - {"name", "services", "volumes", "networks"}:
        raise ValueError("unexpected_compose_top_level")
    if config.get("name") != app["project"]:
        raise ValueError("compose_project_mismatch")
    services = config.get("services")
    if not isinstance(services, dict) or set(services) != set(app["services"]):
        raise ValueError("compose_service_set_mismatch")
    actual_volumes = set()
    for service_name in app["services"]:
        service = services[service_name]
        if not isinstance(service, dict) or "build" in service:
            raise ValueError("compose_build_or_invalid_service")
        if service.get("image") != image:
            raise ValueError("compose_image_mismatch")
        mounts = service.get("volumes", [])
        if not isinstance(mounts, list):
            raise ValueError("compose_mounts_invalid")
        named = []
        for mount in mounts:
            if not isinstance(mount, dict):
                raise ValueError("compose_mount_invalid")
            if mount.get("type") == "volume":
                source = mount.get("source")
                if not isinstance(source, str):
                    raise ValueError("compose_volume_source_invalid")
                named.append(source)
        actual_volumes.update(named)
    if actual_volumes != set(app["volumes"]):
        raise ValueError("compose_volume_identity_mismatch")
    volumes = config.get("volumes", {})
    if not isinstance(volumes, dict) or set(volumes) != actual_volumes:
        raise ValueError("compose_volume_declaration_mismatch")
    for alias, actual_name in app["volumes"].items():
        declaration = volumes[alias]
        if not isinstance(declaration, dict):
            raise ValueError("compose_volume_declaration_invalid")
        rendered_name = declaration.get("name", app["project"] + "_" + alias)
        if declaration.get("external") is True:
            rendered_name = declaration.get("name", alias)
        if rendered_name != actual_name:
            raise ValueError("compose_volume_name_mismatch")
    networks = config.get("networks", {})
    if not isinstance(networks, dict) or len(networks) > 1:
        raise ValueError("compose_network_model_invalid")
    return True


def validate_request(payload):
    """Decode a bounded, exact operation schema from forced-command stdin."""
    if not isinstance(payload, (bytes, bytearray)) or len(payload) > MAX_REQUEST_BYTES:
        raise ValueError("invalid_request_size")
    try:
        request = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ValueError("invalid_request_json") from error
    if not isinstance(request, dict):
        raise ValueError("request_must_be_object")
    operation = request.get("operation")
    if not isinstance(operation, str) or operation not in {
        "check", "apply", "verify", "commit", "rollback"
    }:
        raise ValueError("unsupported_operation")
    required = {"operation", "generation"}
    if operation == "apply":
        required.update({"images", "revisions"})
    elif operation == "check" and ("images" in request or "revisions" in request):
        required.update({"images", "revisions"})
    if set(request) != required:
        raise ValueError("invalid_request_fields")
    if request.get("generation") is None or not isinstance(request["generation"], str):
        raise ValueError("invalid_generation")
    if not GENERATION_RE.fullmatch(request["generation"]):
        raise ValueError("invalid_generation")
    result = {"operation": operation, "generation": request["generation"]}
    if "images" in request:
        result["images"] = _images(request["images"])
        result["revisions"] = _revisions(request["revisions"])
    return result


def select_rollback_images(journal, expected_generation):
    """Select old pins for a pending or committed generation, never caller pins."""
    fields = {
        "committed_generation", "committed_images", "committed_verified",
        "previous_generation", "previous_images", "pending_generation",
        "pending_images", "committed_revisions", "previous_revisions",
        "pending_revisions",
    }
    if not isinstance(journal, dict) or set(journal) != fields:
        raise ValueError("invalid_rollback_journal")
    if (type(journal["committed_verified"]) is not bool
            or not journal["committed_verified"]):
        raise ValueError("rollback_requires_verified_generation")
    if (not isinstance(expected_generation, str)
            or not GENERATION_RE.fullmatch(expected_generation)):
        raise ValueError("rollback_generation_mismatch")
    committed_generation = journal["committed_generation"]
    committed_images = journal["committed_images"]
    if committed_generation is not None:
        if (not isinstance(committed_generation, str)
                or not GENERATION_RE.fullmatch(committed_generation)):
            raise ValueError("invalid_committed_generation")
        _images(committed_images)
        _revisions(journal["committed_revisions"])
    elif committed_images is not None:
        raise ValueError("invalid_committed_images")
    elif journal["committed_revisions"] is not None:
        raise ValueError("invalid_committed_revisions")
    pending_generation = journal["pending_generation"]
    pending_images = journal["pending_images"]
    if pending_generation is not None:
        if (not isinstance(pending_generation, str)
                or not GENERATION_RE.fullmatch(pending_generation)
                or pending_generation == committed_generation):
            raise ValueError("invalid_pending_generation")
        _images(pending_images)
        _revisions(journal["pending_revisions"])
    elif pending_images is not None or journal["pending_revisions"] is not None:
        raise ValueError("invalid_pending_images")
    if pending_generation == expected_generation and committed_images is not None:
        return _images(committed_images)
    previous_generation = journal["previous_generation"]
    if (committed_generation == expected_generation
            and isinstance(previous_generation, str)
            and GENERATION_RE.fullmatch(previous_generation)
            and previous_generation != committed_generation):
        _revisions(journal["previous_revisions"])
        return _images(journal["previous_images"])
    raise ValueError("rollback_generation_mismatch")


def _adoption_mounts(value, *, managed):
    if not isinstance(value, list) or not value:
        raise ValueError("adoption_mounts_mismatch")
    mounts = {}
    for entry in value:
        if (not isinstance(entry, dict) or set(entry) != {"source", "target", "rw"}
                or type(entry["rw"]) is not bool):
            raise ValueError("adoption_mounts_mismatch")
        for field in ("source", "target"):
            path = entry[field]
            if (not isinstance(path, str)
                    or not re.fullmatch(r"/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", path)
                    or {".", ".."}.intersection(path.split("/"))):
                raise ValueError("adoption_mounts_mismatch")
        target = entry["target"]
        if target in mounts:
            raise ValueError("adoption_mounts_mismatch")
        if managed:
            if target not in {"/data", "/workspace/storage", "/run/jht-private"} and not target.startswith(("/run/secrets/", "/data/")):
                raise ValueError("adoption_mounts_mismatch")
            if (target.startswith("/run/secrets/") or target == "/run/jht-private") and entry["rw"]:
                raise ValueError("adoption_mounts_mismatch")
            if target != "/workspace/storage" and (entry["source"] == "/workspace" or entry["source"].startswith("/workspace/")):
                raise ValueError("adoption_mounts_mismatch")
        mounts[target] = (entry["source"], entry["rw"])
    return mounts


def _adoption_healthy(backend, identity, contract):
    state = backend.state(identity)
    return (isinstance(state, dict) and state.get("healthy") is True
            and state.get("database_fingerprint") == contract["database_fingerprint"]
            and state.get("schema_fingerprint") == contract["schema_fingerprint"])


def rollback_tracker_adoption(backend, contract, receipt, persist):
    """Stop the exact replacement and prove it stopped before restoring legacy.

    Receipts must be loaded from the root-owned journal under the target lock;
    do not supply one from an SSH request.
    """
    old, new = receipt["legacy_id"], receipt["candidate_id"]
    if old != contract["legacy_id"] or old == new:
        raise ValueError("adoption_recovery_required")
    try:
        backend.set_restart(new, "no")
        if backend.running(new):
            backend.stop(new)
        if backend.running(new):
            raise ValueError("candidate_still_running")
        backend.set_restart(old, receipt["legacy_restart"])
        if not backend.running(old):
            backend.start(old)
        if not backend.running(old) or not _adoption_healthy(backend, old, contract):
            raise ValueError("legacy_not_healthy")
        persist(dict(receipt, phase="rolled_back"))
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise ValueError("adoption_recovery_required") from error


def adopt_tracker(backend, contract, generation, image, revision, persist):
    """First cutover from standalone Tracker, under a privileged host lock.

    The caller supplies an exact owner-reviewed profile and durable journal.
    Backend stage must only create/inspect a stopped, restart-disabled
    candidate with its deterministic name; it must reject conflicting
    containers and never start/remove either writer. State probes must read the
    specified container's actual database/schema through its own configuration.
    """
    fields = {"legacy_id", "legacy_image_id", "legacy_mounts", "managed_mounts",
              "database_fingerprint", "schema_fingerprint"}
    if (not isinstance(contract, dict) or set(contract) != fields
            or not isinstance(generation, str) or not GENERATION_RE.fullmatch(generation)
            or not isinstance(image, str) or not IMAGE_RE.fullmatch(image)
            or not image.startswith(IMAGE_REPOSITORIES["tracker"] + "@")
            or not isinstance(revision, str) or not REVISION_RE.fullmatch(revision)):
        raise ValueError("adoption_contract_invalid")
    legacy_id = contract["legacy_id"]
    def full_hex(value, pattern=r"[a-f0-9]{64}"):
        return isinstance(value, str) and bool(re.fullmatch(pattern, value))
    if (not full_hex(legacy_id) or not full_hex(contract["legacy_image_id"], r"sha256:[a-f0-9]{64}")
            or not all(full_hex(contract[key]) for key in ("database_fingerprint", "schema_fingerprint"))):
        raise ValueError("adoption_contract_invalid")
    legacy_mounts = _adoption_mounts(contract["legacy_mounts"], managed=False)
    target_mounts = _adoption_mounts(contract["managed_mounts"], managed=True)
    workspace = legacy_mounts.get("/workspace")
    if (legacy_mounts.get("/data", (None, False))[1] is not True
            or not workspace or not workspace[1]
            or target_mounts.get("/workspace/storage") != (workspace[0] + "/storage", True)
            or target_mounts.get("/data") != legacy_mounts["/data"]
            or any(target_mounts.get(path) != value for path, value in legacy_mounts.items()
                   if value[1] and path != "/workspace")
            or any(value[1] and path != "/workspace/storage" and legacy_mounts.get(path) != value
                   for path, value in target_mounts.items())):
        raise ValueError("adoption_mounts_mismatch")
    if not backend.bindings_exist(dict(receipt=target_mounts, legacy=legacy_mounts)):
        raise ValueError("adoption_mounts_mismatch")
    existing = backend.inventory()
    if (not isinstance(existing, dict) or existing.get("id") != legacy_id
            or existing.get("name") != "jht-pi5-02-rails"
            or existing.get("image_id") != contract["legacy_image_id"]
            or existing.get("standalone") is not True or existing.get("running") is not True
            or existing.get("network_mode") != "host"
            or not isinstance(existing.get("restart"), str)
            or not re.fullmatch(r"no|always|unless-stopped|on-failure(?::[1-9][0-9]{0,5})?",
                                existing["restart"])
            or _adoption_mounts(existing.get("mounts"), managed=False) != legacy_mounts
            or not _adoption_healthy(backend, legacy_id, contract)):
        raise ValueError("adoption_incumbent_mismatch")
    pulled = backend.preflight(image, revision)
    validate_image_inspection(image, revision, pulled)
    if not full_hex(pulled.get("Id"), r"sha256:[a-f0-9]{64}"):
        raise ValueError("adoption_candidate_mismatch")
    name = "mcp-job-tracker-" + generation
    receipt = {"phase": "stage_pending", "generation": generation,
               "legacy_id": legacy_id, "legacy_restart": existing["restart"],
               "candidate_name": name, "candidate_image": image,
               "candidate_image_id": pulled["Id"]}
    persist(dict(receipt))
    staged = backend.stage(image, contract["managed_mounts"], dict(receipt))
    if (not isinstance(staged, dict) or not full_hex(staged.get("id"))
            or staged["id"] == legacy_id or staged.get("name") != name
            or staged.get("image_id") != pulled["Id"] or staged.get("running") is not False
            or staged.get("restart") != "no" or staged.get("network_mode") != "host"
            or _adoption_mounts(staged.get("mounts"), managed=False) != target_mounts):
        raise ValueError("adoption_candidate_mismatch")
    candidate = staged["id"]
    receipt.update(phase="switch_pending", candidate_id=candidate)
    persist(dict(receipt))
    try:
        backend.set_restart(legacy_id, "no")  # Docker restart must not resurrect the old writer.
        backend.stop(legacy_id)
        if backend.running(legacy_id):
            raise ValueError("legacy_still_running")
        backend.start(candidate)
        if (backend.running(legacy_id) or not backend.running(candidate)
                or not _adoption_healthy(backend, candidate, contract)):
            raise ValueError("candidate_state_mismatch")
        receipt["phase"] = "locally_verified"
        persist(dict(receipt))
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        rollback_tracker_adoption(backend, contract, receipt, persist)
        raise ValueError("adoption_rolled_back") from error
    return receipt


class TrackerDockerBackend:
    """Narrow standalone incumbent adapter with a staged, digest-checked successor.

    The root-installed state probe must return only a fixed JSON database and
    schema fingerprint and container-specific health, using a read-only query.
    The runner cannot select the helper, env path, Docker endpoint, or launch
    command. No image entrypoint is run until the incumbent is stopped.
    """

    ENV = Path("/etc/mcp-tunnel-kit/job-apps/tracker.env")
    PROBE = Path("/etc/mcp-tunnel-kit/job-apps/tracker-state-probe")
    DOCKER = "/usr/bin/docker"

    def __init__(self, probe_digest, *, run=None):
        self.run = run or _run
        if not isinstance(probe_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", probe_digest):
            raise ValueError("adoption_contract_invalid")
        for path, mode in ((self.ENV, 0o600), (self.PROBE, 0o700)):
            file = path.lstat()
            if (not stat.S_ISREG(file.st_mode) or file.st_uid != 0
                    or file.st_nlink != 1 or stat.S_IMODE(file.st_mode) != mode
                    or any(parent.is_symlink() or parent.stat().st_uid != 0
                           or parent.stat().st_mode & 0o022 for parent in path.parents)):
                raise ValueError("host_not_provisioned")
        if _file_digest(self.PROBE) != probe_digest:
            raise ValueError("host_not_provisioned")

    def _docker(self, *arguments, timeout=30):
        return self.run([self.DOCKER, "--host", "unix:///var/run/docker.sock", *arguments],
                        env={"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C"},
                        timeout=timeout)

    def bindings_exist(self, paths):
        for targets in paths.values():
            for source, rw in targets.values():
                path = Path(source)
                try:
                    status = path.lstat()
                    if any(parent.is_symlink() for parent in path.parents):
                        return False
                except OSError:
                    return False
                if not (stat.S_ISDIR(status.st_mode) or not rw and stat.S_ISREG(status.st_mode)):
                    return False
        return True

    def _inspect(self, identity):
        obj, = json.loads(self._docker("container", "inspect", identity))
        mounts = obj["Mounts"]
        if any(item["Type"] != "bind" for item in mounts):
            raise ValueError("adoption_mounts_mismatch")
        config = obj["Config"]
        host = obj["HostConfig"]
        labels = config.get("Labels") or {}
        restart = host["RestartPolicy"]
        policy = restart["Name"] or "no"
        if policy == "on-failure" and restart.get("MaximumRetryCount", 0):
            policy += ":" + str(restart["MaximumRetryCount"])
        return {"id": obj["Id"], "name": obj["Name"].removeprefix("/"), "image_id": obj["Image"],
                "standalone": not any(key.startswith("com.docker.compose.") for key in labels),
                "running": obj["State"]["Running"], "network_mode": host["NetworkMode"],
                "restart": policy, "mounts": [
                    {"source": item["Source"], "target": item["Destination"], "rw": item["RW"]}
                    for item in mounts]}

    def inventory(self):
        return self._inspect("jht-pi5-02-rails")

    def preflight(self, image, revision):
        self._docker("image", "pull", "--platform", "linux/arm64", image, timeout=120)
        info, = json.loads(self._docker("image", "inspect", image))
        return info

    def stage(self, image, mounts, intent):
        args = ["container", "create", "--name", intent["candidate_name"],
                "--network", "host", "--restart", "no", "--env-file", str(self.ENV),
                "--init", "--memory", "2g", "--cpus", "1.5", "--pids-limit", "256"]
        for mount in mounts:
            binding = "type=bind,source=" + mount["source"] + ",target=" + mount["target"]
            args.extend(("--mount", binding + ("" if mount["rw"] else ",readonly")))
        args.extend((intent["candidate_image_id"], "bin/rails", "server",
                     "--binding", "127.0.0.1", "--port", "3332"))
        identity = self._docker(*args).decode("ascii").strip()
        if not re.fullmatch(r"[a-f0-9]{64}", identity):
            raise ValueError("adoption_candidate_mismatch")
        return self._inspect(identity)

    def state(self, identity):
        if not re.fullmatch(r"[a-f0-9]{64}", identity):
            raise ValueError("adoption_contract_invalid")
        raw = self.run([str(self.PROBE), identity], timeout=45,
                       env={"PATH": "/usr/bin:/bin", "HOME": "/root", "LANG": "C"})
        if len(raw) > 4096:
            raise ValueError("adoption_contract_invalid")
        result = json.loads(raw, object_pairs_hook=_unique_object)
        if not isinstance(result, dict) or set(result) != {
            "database_fingerprint", "schema_fingerprint", "healthy"
        }:
            raise ValueError("adoption_contract_invalid")
        return result

    def set_restart(self, identity, policy):
        if not re.fullmatch(r"[a-f0-9]{64}", identity) or not re.fullmatch(
                r"no|always|unless-stopped|on-failure(?::[1-9][0-9]{0,5})?", policy):
            raise ValueError("adoption_contract_invalid")
        self._docker("container", "update", "--restart", policy, identity)

    def running(self, identity):
        return self._inspect(identity)["running"]

    def start(self, identity):
        self._docker("container", "start", identity)

    def stop(self, identity):
        self._docker("container", "stop", "--timeout", "15", identity)


def _secure_json(path, *, max_bytes, uid=0):
    """Read a non-symlink, root-owned, non-group/world-writable JSON file."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError("host_not_provisioned")
        raw = os.read(fd, max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("host_not_provisioned")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    finally:
        os.close(fd)


def _atomic_json(path, value):
    """Atomically persist root-only journal state on the same filesystem."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".job-apps-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def _run(argv, *, timeout=60, input_data=None, env=None):
    """Run only fixed local tools; callers never supply argv or raw output."""
    completed = subprocess.run(argv, input=input_data, capture_output=True, env=env,
                               timeout=timeout, check=False)
    if completed.returncode:
        raise RuntimeError("operation_failed")
    return completed.stdout


def _file_digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _host_files(profile):
    for name, app in profile["apps"].items():
        for key in ("compose_file", "environment_file"):
            path = Path(app[key])
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o022):
                raise ValueError("host_not_provisioned")
        if _file_digest(app["compose_file"]) != app["compose_sha256"]:
            raise ValueError("compose_contract_mismatch")


def _compose(profile, app_name, image):
    app = profile["apps"][app_name]
    override = dict(os.environ)
    override[app["image_environment"]] = image
    output = _run(["docker", "compose", "--project-name", app["project"],
                   "--file", app["compose_file"], "--env-file", app["environment_file"],
                   "config", "--format", "json"], timeout=30, env=override)
    config = json.loads(output)
    return validate_compose_config(profile, app_name, config, image)


def _compose_apply(profile, app_name, image):
    app = profile["apps"][app_name]
    env = dict(os.environ)
    env[app["image_environment"]] = image
    _run(["docker", "compose", "--project-name", app["project"],
          "--file", app["compose_file"], "--env-file", app["environment_file"],
          "up", "--detach", "--no-deps", "--no-build", "--pull", "never",
          *app["services"]], timeout=240, env=env)


def _healthy(profile, app_name):
    endpoint = profile["apps"][app_name]["health"]
    url = "http://{}:{}{}".format(endpoint["host"], endpoint["port"], endpoint["path"])
    body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"pi-lifecycle-check","version":"1"}}}' if endpoint["method"] == "POST" else None
    request = Request(url, data=body, method=endpoint["method"],
                      headers={"Content-Type": "application/json"} if body else {})
    try:
        with urlopen(request, timeout=4) as response:
            return response.status == endpoint["status"]
    except Exception as error:
        # Easy Apply's unauthenticated MCP endpoint must reject access.
        return endpoint["status"] == 401 and getattr(error, "code", None) == 401


def _blocked(reason):
    return {"status": "blocked", "reason": reason if reason in STATIC_REASONS else "operation_failed"}


def main(stdin=None, stdout=None):
    """Root-only forced-command entry. No command-line input is interpreted."""
    stdin = stdin or sys.stdin.buffer
    stdout = stdout or sys.stdout
    response = {"status": "blocked", "reason": "host_not_provisioned"}
    try:
        if os.geteuid() != 0:
            raise ValueError("host_not_provisioned")
        request = validate_request(stdin.read(MAX_REQUEST_BYTES + 1))
        profile = validate_profile(_secure_json(PROFILE, max_bytes=32768))
        _host_files(profile)
        # The verified Pi currently has a standalone Tracker container, not a
        # Compose-owned project.  Until an owner-reviewed adoption contract
        # captures its exact image and /data + /workspace bindings, Compose
        # reconciliation could create a second writer or orphan persisted
        # files.  Thus every requested verb, including check, is stopped here.
        raise ValueError("resource_inventory_mismatch")
    except ValueError as error:
        response = _blocked(str(error))
    except (OSError, RuntimeError, TimeoutError, subprocess.SubprocessError,
            json.JSONDecodeError, KeyError, TypeError):
        response = _blocked("operation_failed")
    stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
    return 0 if response["status"] == "ready" else 1


if __name__ == "__main__":
    raise SystemExit(main())
