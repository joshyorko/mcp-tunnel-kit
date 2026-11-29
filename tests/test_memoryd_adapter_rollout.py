"""Admission and recovery checks for a fenced adapter-only rollout."""
import hashlib
import base64
import fcntl
import json
import os
import stat
import itertools

import pytest

import vm_deploy_host as host
import deploy_control_plane as deploy


@pytest.fixture
def rollout_state(tmp_path, monkeypatch):
    state = tmp_path / 'state'
    store = state / 'deployment'
    bootstrap = state / 'bootstrap'
    store.mkdir(mode=0o700, parents=True)
    bootstrap.mkdir(mode=0o700)
    state.chmod(0o700)
    current = store / 'current.json'
    host.write(current, {'authority': 'kamal', 'identity': 'fixture-identity'})
    pin = bootstrap / 'memoryd-adapter-image.json'
    image = 'ghcr.io/joshyorko/codex-action-server@sha256:' + 'a' * 64
    old = 'b' * 64
    host.write(pin, {'schema_version': 1, 'image': image, 'adapter_sha256': old})
    payload = b'synthetic fixed adapter\n'
    digest = hashlib.sha256(payload).hexdigest()
    artifact = state / 'memoryd-adapter' / digest
    artifact.mkdir(mode=0o700, parents=True)
    artifact.parent.chmod(0o700)
    source = artifact / 'codex_memoryd_mcp.py'
    source.write_bytes(payload)
    source.chmod(0o600)
    host.write(artifact / 'artifact.json', {'adapter_sha256': digest,
               'size_bytes': len(payload), 'controller_sha': 'c' * 40})
    monkeypatch.setattr(host, 'STATE', state)
    monkeypatch.setattr(host, 'STORE', store)
    monkeypatch.setattr(host, 'memoryd_health', lambda: {'status': 'PASS', 'adapter_image': image,
                        'adapter_sha256': old})
    monkeypatch.setattr(host, '_verify_registered_memoryd_app', lambda: {'id': 'fixture'})
    monkeypatch.setattr(host, 'snapshot', lambda: {'authority': 'kamal', 'identity': 'fixture-identity',
                        'tunnel_count': 1, 'inventory': {'executor': {'state': 'running'}}})
    monkeypatch.setattr(host, '_memoryd_rollout_workers_clear', lambda: True, raising=False)
    monkeypatch.setattr(host, '_memoryd_rollout_exclusion', lambda _rollout_id: None, raising=False)
    monkeypatch.setattr(host, '_memoryd_rollout_container_identities', lambda: {'executor': 'fixture-id'}, raising=False)
    return {'state': state, 'store': store, 'bootstrap': bootstrap, 'pin': pin,
            'current': current, 'digest': digest, 'payload': payload, 'image': image,
            'request': {'rollout_id': 'd' * 32, 'adapter_sha256': digest,
                        'size_bytes': len(payload), 'controller_sha': 'c' * 40}}


def test_fence_blocks_legacy_lock_and_preserves_pin_bytes(rollout_state):
    fixture = rollout_state
    original_current, original_pin = fixture['current'].read_bytes(), fixture['pin'].read_bytes()
    result = host.memoryd_rollout_begin(fixture['request'])
    assert result['status'] == 'fenced'
    assert fixture['current'].read_bytes() == original_current
    assert fixture['pin'].read_bytes() == original_pin
    assert stat.S_IMODE(fixture['store'].stat().st_mode) == 0o500
    assert stat.S_IMODE(fixture['bootstrap'].stat().st_mode) == 0o500
    assert stat.S_IMODE(fixture['current'].stat().st_mode) == 0o400
    assert stat.S_IMODE(fixture['pin'].stat().st_mode) == 0o400
    with pytest.raises(ValueError, match='state directory is unsafe'):
        host._ensure_private_state_store()
    intent = json.loads((fixture['state'] / 'memoryd-adapter-rollouts' / ('d' * 32 + '.json')).read_text())
    assert intent['old_pin_sha256'] == hashlib.sha256(original_pin).hexdigest()
    assert intent['current_sha256'] == hashlib.sha256(original_current).hexdigest()
    assert intent['old_adapter_sha256'] == 'b' * 64
    assert intent['new_adapter_sha256'] == fixture['digest']
    assert intent['adapter_image'] == fixture['image']


def test_fence_refuses_active_worker_without_mutation(rollout_state, monkeypatch):
    monkeypatch.setattr(host, '_memoryd_rollout_workers_clear', lambda: False, raising=False)
    with pytest.raises(ValueError, match='workers'):
        host.memoryd_rollout_begin(rollout_state['request'])
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o700
    assert stat.S_IMODE(rollout_state['pin'].stat().st_mode) == 0o600
    assert not (rollout_state['state'] / 'memoryd-adapter-rollouts').exists()


def test_fence_refuses_changed_artifact_before_mutation(rollout_state):
    path = rollout_state['state'] / 'memoryd-adapter' / rollout_state['digest'] / 'codex_memoryd_mcp.py'
    path.write_bytes(b'altered')
    with pytest.raises(ValueError, match='artifact'):
        host.memoryd_rollout_begin(rollout_state['request'])
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o700


def test_select_requires_expected_live_container_and_keeps_admission_fenced(rollout_state, monkeypatch):
    host.memoryd_rollout_begin(rollout_state['request'])
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': rollout_state['digest'], 'image': rollout_state['image'],
        'state': 'running', 'health': 'healthy'}, raising=False)
    result = host.memoryd_rollout_select({'rollout_id': 'd' * 32})
    assert result['status'] == 'selected'
    assert json.loads(rollout_state['pin'].read_text())['adapter_sha256'] == rollout_state['digest']
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o500
    assert stat.S_IMODE(rollout_state['bootstrap'].stat().st_mode) == 0o500
    assert stat.S_IMODE(rollout_state['pin'].stat().st_mode) == 0o400
    assert stat.S_IMODE(rollout_state['current'].stat().st_mode) == 0o400
    assert host.memoryd_rollout_select({'rollout_id': 'd' * 32})['status'] == 'selected'


def test_select_rejects_unexpected_live_container_without_changing_pin(rollout_state, monkeypatch):
    old = rollout_state['pin'].read_bytes()
    host.memoryd_rollout_begin(rollout_state['request'])
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': 'b' * 64, 'image': rollout_state['image'],
        'state': 'running', 'health': 'healthy'}, raising=False)
    with pytest.raises(ValueError, match='live adapter'):
        host.memoryd_rollout_select({'rollout_id': 'd' * 32})
    assert rollout_state['pin'].read_bytes() == old
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o500


def selected(rollout_state, monkeypatch):
    host.memoryd_rollout_begin(rollout_state['request'])
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': rollout_state['digest'], 'image': rollout_state['image'],
        'state': 'running', 'health': 'healthy'}, raising=False)
    host.memoryd_rollout_select({'rollout_id': 'd' * 32})
    monkeypatch.setattr(host, 'memoryd_health', lambda: {'status': 'PASS',
                        'adapter_image': rollout_state['image'],
                        'adapter_sha256': rollout_state['digest']})
    monkeypatch.setattr(host, 'smoke', lambda _data=None: {'catalog': 'PASS',
                        'devsy_reads': 'PASS', 'memoryd_discovery': 'PASS'})
    monkeypatch.setattr(host, '_memoryd_rollout_executor_accept', lambda: {'status': 'PASS'}, raising=False)


def test_accept_remains_fenced_until_explicit_finish(rollout_state, monkeypatch):
    selected(rollout_state, monkeypatch)
    result = host.memoryd_rollout_accept({'rollout_id': 'd' * 32})
    assert result['status'] == 'accepted'
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o500
    assert stat.S_IMODE(rollout_state['pin'].stat().st_mode) == 0o400
    result = host.memoryd_rollout_finish({'rollout_id': 'd' * 32})
    assert result['status'] == 'complete'
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o700
    assert stat.S_IMODE(rollout_state['bootstrap'].stat().st_mode) == 0o700
    assert stat.S_IMODE(rollout_state['current'].stat().st_mode) == 0o600
    assert stat.S_IMODE(rollout_state['pin'].stat().st_mode) == 0o600
    assert not (rollout_state['state'] / 'memoryd-adapter-rollouts' / 'active.json').exists()
    assert host.memoryd_rollout_release_check({'rollout_id': 'd' * 32})['status'] == 'complete'


def test_failed_acceptance_remains_fenced(rollout_state, monkeypatch):
    selected(rollout_state, monkeypatch)
    monkeypatch.setattr(host, '_memoryd_rollout_executor_accept', lambda: {'status': 'FAILED'})
    with pytest.raises(ValueError, match='acceptance'):
        host.memoryd_rollout_accept({'rollout_id': 'd' * 32})
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o500
    assert stat.S_IMODE(rollout_state['pin'].stat().st_mode) == 0o400


def test_acceptance_rejects_an_unrelated_container_restart(rollout_state, monkeypatch):
    selected(rollout_state, monkeypatch)
    monkeypatch.setattr(host, '_memoryd_rollout_container_identities', lambda: {'executor': 'replacement-id'})
    with pytest.raises(ValueError, match='acceptance'):
        host.memoryd_rollout_accept({'rollout_id': 'd' * 32})
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o500


def test_release_check_refuses_when_an_active_rollout_still_exists(rollout_state, monkeypatch):
    selected(rollout_state, monkeypatch)
    with pytest.raises(ValueError, match='active'):
        host.memoryd_rollout_release_check({'rollout_id': 'd' * 32})
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode) == 0o500


def test_release_check_accepts_healthy_never_started_rollout(rollout_state):
    result=host.memoryd_rollout_release_check({'rollout_id': 'd' * 32})
    assert result == {'status': 'not-started', 'rollout_id': 'd' * 32, 'safe_to_release': True}
    assert not (rollout_state['state'] / 'memoryd-adapter-rollouts').exists()


def test_abort_restores_old_healthy_state_without_reboot(rollout_state, monkeypatch):
    old = rollout_state['pin'].read_bytes()
    host.memoryd_rollout_begin(rollout_state['request'])
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': 'b' * 64, 'image': rollout_state['image'],
        'state': 'running', 'health': 'healthy'}, raising=False)
    monkeypatch.setattr(host, 'smoke', lambda _data=None: {'catalog': 'PASS',
                        'devsy_reads': 'PASS', 'memoryd_discovery': 'PASS'})
    result=host.memoryd_rollout_abort({'rollout_id': 'd' * 32})
    assert result['status']=='aborted'
    assert rollout_state['pin'].read_bytes()==old
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode)==0o700
    assert stat.S_IMODE(rollout_state['pin'].stat().st_mode)==0o600
    assert host.memoryd_rollout_release_check({'rollout_id': 'd' * 32})['status']=='aborted'


def test_abort_refuses_new_or_unknown_live_adapter(rollout_state, monkeypatch):
    host.memoryd_rollout_begin(rollout_state['request'])
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': rollout_state['digest'], 'image': rollout_state['image'],
        'state': 'running', 'health': 'healthy'}, raising=False)
    with pytest.raises(ValueError, match='live adapter'):
        host.memoryd_rollout_abort({'rollout_id': 'd' * 32})
    assert stat.S_IMODE(rollout_state['store'].stat().st_mode)==0o500


def test_exclusion_requires_held_flock_and_exact_encoded_kamal_message(tmp_path, monkeypatch):
    state = tmp_path / 'state'
    store = state / 'deployment'
    store.mkdir(mode=0o700, parents=True)
    lock = store / 'deploy.lock'
    lock.touch(mode=0o600)
    kamal = tmp_path / '.kamal' / 'lock-mcp-control-plane'
    kamal.mkdir(parents=True)
    details = kamal / 'details'
    details.write_bytes(base64.encodebytes(('Locked by: fixture\nMessage: memoryd-adapter-rollout:' + 'd' * 32).encode()))
    monkeypatch.setattr(host, 'STORE', store)
    monkeypatch.setattr(host.Path, 'home', staticmethod(lambda: tmp_path))
    fd = os.open(lock, os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        host._memoryd_rollout_exclusion('d' * 32)
        with pytest.raises(ValueError, match='another operation'):
            host._memoryd_rollout_exclusion('e' * 32)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)
    with pytest.raises(ValueError, match='lock was lost'):
        host._memoryd_rollout_exclusion('d' * 32)


@pytest.mark.parametrize('modes', itertools.product((0o500, 0o700), (0o500, 0o700),
                                                     (0o400, 0o600), (0o400, 0o600)))
def test_reconcile_refences_every_partial_completion_mode(rollout_state, monkeypatch, modes):
    selected(rollout_state, monkeypatch)
    host.memoryd_rollout_accept({'rollout_id': 'd' * 32})
    journal = rollout_state['state'] / 'memoryd-adapter-rollouts' / ('d' * 32 + '.json')
    intent = json.loads(journal.read_text())
    intent['status'] = 'complete'
    host.write(journal, intent)
    for path, mode in zip((rollout_state['store'], rollout_state['bootstrap'],
                           rollout_state['current'], rollout_state['pin']), modes):
        path.chmod(mode)
    result = host.memoryd_rollout_reconcile({'rollout_id': 'd' * 32})
    assert result['status'] == 'fenced'
    assert result['requires_acceptance'] is True
    assert [stat.S_IMODE(path.stat().st_mode) for path in
            (rollout_state['store'], rollout_state['bootstrap'], rollout_state['current'], rollout_state['pin'])] == [0o500, 0o500, 0o400, 0o400]
    assert json.loads(journal.read_text())['status'] == 'selected'


def test_adapter_reboot_uses_prevalidated_config_and_only_owned_kamal_lock(tmp_path, monkeypatch):
    calls = []
    remote_calls = []
    monkeypatch.setattr(deploy, 'profile', lambda: {'state_dir': '/srv/private'})
    monkeypatch.setattr(deploy, 'remote', lambda action, data=None: remote_calls.append((action, data)))
    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        return type('Result', (), {'returncode': 0})()
    monkeypatch.setattr(deploy.subprocess, 'run', run)
    deploy.kamal_rollout_reboot(tmp_path / 'deploy.yml', 'd' * 32,
                                '/srv/private/deployment/anonymous-docker-config')
    assert remote_calls == [('memoryd-rollout-lock-check', {'rollout_id': 'd' * 32})]
    argv, options = calls[0]
    assert argv[-5:-2] == ['accessory', 'reboot', 'memoryd-mcp']
    assert options['env']['KAMAL_LOCK'] == 'true'
    assert options['env']['KAMAL_PUBLIC_DOCKER_CONFIG'] == '/srv/private/deployment/anonymous-docker-config'


def test_adapter_reboot_reports_unknown_and_never_retries(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, 'profile', lambda: {'state_dir': '/srv/private'})
    monkeypatch.setattr(deploy, 'remote', lambda *_args: None)
    calls = []
    def fail(argv, **kwargs):
        calls.append(argv)
        return type('Result', (), {'returncode': 1})()
    monkeypatch.setattr(deploy.subprocess, 'run', fail)
    with pytest.raises(RuntimeError, match='outcome unknown'):
        deploy.kamal_rollout_reboot(tmp_path / 'deploy.yml', 'd' * 32,
                                    '/srv/private/deployment/anonymous-docker-config')
    assert len(calls) == 1


@pytest.mark.parametrize('argv', [
    [b'/usr/bin/docker', b'exec', b'fixture'],
    [b'/usr/bin/scp', b'fixture'],
    [b'/usr/lib/openssh/sftp-server'],
    [b'/bin/sh', b'-c', b'docker cp fixture'],
    [b'/usr/bin/ruby', b'/opt/gems/kamal'],
    [b'python3', b'-c', b"'<mcp-controller>'", b'memoryd-import-bundles'],
])
def test_worker_inventory_refuses_active_mutators(tmp_path, monkeypatch, argv):
    proc = tmp_path / 'proc'
    process = proc / '99999999'
    process.mkdir(parents=True)
    (process / 'cmdline').write_bytes(b'\0'.join(argv) + b'\0')
    monkeypatch.setattr(host, '_memoryd_capture_import_quiescent', lambda: True)
    monkeypatch.setattr(host, '_memoryd_rollout_execs_clear', lambda: True)
    assert host._memoryd_rollout_workers_clear(proc=proc) is False


def test_worker_inventory_allows_only_its_deployment_lock_holder(tmp_path, monkeypatch):
    proc = tmp_path / 'proc'
    process = proc / '99999999'
    process.mkdir(parents=True)
    (process / 'cmdline').write_bytes(b'python3\0-c\0<mcp-controller>\0lock\0')
    monkeypatch.setattr(host, '_memoryd_capture_import_quiescent', lambda: True)
    monkeypatch.setattr(host, '_memoryd_rollout_execs_clear', lambda: True)
    assert host._memoryd_rollout_workers_clear(proc=proc) is True


def test_update_uses_existing_image_and_executes_only_one_adapter_reboot(tmp_path, monkeypatch):
    root = tmp_path / 'root'
    script = root / 'scripts/codex_memoryd_mcp.py'
    script.parent.mkdir(parents=True)
    script.write_bytes(b'synthetic adapter')
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    image = 'ghcr.io/joshyorko/codex-action-server@sha256:' + 'a' * 64
    original = 'b' * 64
    baseline = {'authority': 'kamal', 'identity': 'fixture', 'inventory': {}, 'tunnel_count': 1}
    health = {'status': 'PASS', 'adapter_sha256': original, 'adapter_image': image,
              'memoryd_image': host.MEMORYD_IMAGE}
    seen = []
    snapshots = [baseline, baseline]
    healths = [health, {**health, 'adapter_sha256': digest}]
    def remote(action, data=None):
        seen.append(action)
        if action == 'status': return {'authority': 'kamal', 'healthy': True, 'tunnel_count': 1}
        if action == 'snapshot': return snapshots.pop(0)
        if action == 'current': return {'authority': 'kamal', 'identity': 'fixture', 'manifest': {}}
        if action == 'memoryd-health': return healths.pop(0)
        if action == 'memoryd-registration-check': return {'registration_verified': True}
        if action == 'memoryd-adapter-prepare':
            return {'directory': '/srv/private/memoryd-adapter/' + digest,
                    'adapter_sha256': digest, 'needs_upload': False}
        if action == 'anonymous-docker-config': return {'path': '/srv/private/deployment/anonymous-docker-config'}
        if action == 'memoryd-rollout-accept': return {'status': 'accepted', 'executor': {'status': 'PASS'}}
        if action == 'memoryd-rollout-finish': return {'status': 'complete'}
        if action == 'memoryd-rollout-release-check': return {'safe_to_release': True}
        return {}
    configs, kamal = [], []
    monkeypatch.setattr(deploy, 'ROOT', root)
    monkeypatch.setattr(deploy, 'profile', lambda: {'state_dir': '/srv/private'})
    monkeypatch.setattr(deploy, 'remote', remote)
    monkeypatch.setattr(deploy, 'configuration', lambda _dir, _manifest, **kw: configs.append(kw) or 'fixture-config')
    monkeypatch.setattr(deploy, 'kamal_rollout_lock', lambda _cfg, op, _id, _dc: kamal.append(('lock', op)))
    monkeypatch.setattr(deploy, 'kamal_rollout_reboot', lambda *_args: kamal.append(('reboot', 'memoryd-mcp')))
    monkeypatch.setattr(deploy, 'smoke', lambda _: {'memoryd_discovery': 'PASS'})
    result = deploy.upgrade_memoryd_adapter('c' * 40, tmp_path)
    assert result['status'] == 'PASS'
    assert kamal == [('lock', 'acquire'), ('reboot', 'memoryd-mcp'), ('lock', 'release')]
    assert configs[0]['memoryd_recovery']['adapter_image'] == image
    assert configs[0]['memoryd_recovery']['adapter_sha256'] == digest
    assert seen.index('memoryd-rollout-accept') < seen.index('memoryd-rollout-finish')


def test_recovery_never_reboots_when_the_new_container_is_missing(tmp_path, monkeypatch):
    calls=[]
    def remote(action, data=None):
        calls.append(action)
        if action == 'memoryd-rollout-reconcile': return {'status': 'fenced', 'pin': 'old'}
        if action == 'memoryd-rollout-wait': raise ValueError('container absent')
        raise AssertionError(action)
    monkeypatch.setattr(deploy, 'remote', remote)
    monkeypatch.setattr(deploy, 'kamal_rollout_reboot', lambda *_args: pytest.fail('unexpected reboot'))
    monkeypatch.setattr(deploy, 'release_memoryd_rollout', lambda *_args: pytest.fail('unexpected release'))
    with pytest.raises(ValueError, match='container absent'):
        deploy.recover_memoryd_rollout('memoryd-rollout-complete', 'd' * 32, tmp_path)
    assert calls == ['memoryd-rollout-reconcile', 'memoryd-rollout-wait']
def test_changed_read_app_blocks_fence_release_after_acceptance(rollout_state, monkeypatch):
    selected(rollout_state, monkeypatch)
    request = {'rollout_id': 'd' * 32}
    host.memoryd_rollout_accept(request)
    monkeypatch.setattr(host, '_verify_registered_memoryd_app', lambda: {'id': 'changed'})
    with pytest.raises(ValueError, match='read app identity'):
        host.memoryd_rollout_finish(request)
    assert (rollout_state['state'] / 'memoryd-adapter-rollouts' / 'active.json').exists()


def test_backend_candidate_and_rollback_keep_the_fence(rollout_state, monkeypatch):
    host.memoryd_rollout_begin(rollout_state['request'])
    rollout_id = rollout_state['request']['rollout_id']
    candidate = 'ghcr.io/joshyorko/codex-memoryd@sha256:' + 'f' * 64
    path, intent, _ = host._memoryd_rollout_intent({'rollout_id': rollout_id})
    intent.update(backend_release_image=candidate,
                  backend_prepared={'backup_sha256': 'a' * 64,
                                    'source_sha256': hashlib.sha256(b'').hexdigest()})
    host.write(path, intent)
    monkeypatch.setattr(host, '_memoryd_capture_readonly_snapshot', lambda *args: None)
    live = {}

    def docker(argv):
        if argv[1] == 'volume':
            return json.dumps([{'Name': argv[-1], 'Driver': 'local', 'Scope': 'local',
                                'Labels': {'mcp-control-plane.memoryd-rollout': rollout_id}}]).encode()
        if argv[1] == 'ps':
            return b''
        if argv[1] == 'run':
            assert '--read-only' in argv and 'none' in argv
            return ('a' * 64 + '  /data/memory.db\n').encode()
        return json.dumps([live]).encode()

    monkeypatch.setattr(host, 'run', docker)
    for phase, image in (('candidate', candidate), ('rollback', host.MEMORYD_IMAGE)):
        request = {'rollout_id': rollout_id, 'phase': phase, 'image': image,
                   'release_image': candidate, 'backup_sha256': 'a' * 64}
        assert host.memoryd_rollout_backend(request)['status'] == 'switch-recorded'
        live.update(Config={'Image': image}, State={'Health': {'Status': 'healthy'}},
                    Mounts=[{'Destination': '/data', 'Name': 'wrong-volume'}])
        with pytest.raises(ValueError, match='healthy image and volume'):
            host.memoryd_rollout_backend(request, verify=True)
        live['Mounts'][0]['Name'] = f'codex-memoryd-{rollout_id}-{phase}'
        assert host.memoryd_rollout_backend(request, verify=True)['status'] == 'verified-fenced'
    with pytest.raises(ValueError, match='fence release'):
        host.memoryd_rollout_abort({'rollout_id': rollout_id})
    assert (rollout_state['state'] / 'memoryd-adapter-rollouts' / 'active.json').exists()


def test_backend_runner_reboots_only_memoryd_after_fence_admits(tmp_path, monkeypatch):
    config = tmp_path / 'cutover.json'
    rollout_id = 'd' * 32
    config.write_text(json.dumps({'accessories': {'memoryd': {
        'volumes': [f'codex-memoryd-{rollout_id}-candidate:/data'], 'image': 'fixture'}}}))
    calls = []

    def remote(action, data):
        calls.append(action)
        return {'status': 'verified-fenced' if action.endswith('-verify') else 'switch-recorded'}

    monkeypatch.setattr(deploy, 'remote', remote)
    monkeypatch.setattr(deploy, 'kamal_rollout_reboot',
                        lambda *args, accessory: calls.append(accessory))
    deploy.kamal_rollout_switch_backend(config, rollout_id, 'fixture', phase='candidate',
                                       backup_sha256='a' * 64, release_image='fixture')
    assert calls == ['memoryd-rollout-backend-prepare', 'memoryd', 'wait',
                     'memoryd-rollout-backend-verify']


def test_backend_health_wait_resolves_the_memoryd_accessory(monkeypatch):
    def inspect(argv):
        assert argv == ['docker', 'inspect', 'mcp-control-plane-memoryd']
        return b'[{"State":{"Health":{"Status":"healthy"}}}]'

    monkeypatch.setattr(host, 'run', inspect)
    host.wait_service('kamal', 'memoryd')


@pytest.mark.parametrize(('phase', 'status'), [('candidate', 'complete'), ('rollback', 'aborted')])
def test_backend_finish_preserves_read_app_and_records_selected_pin(rollout_state, monkeypatch, phase, status):
    request = {'rollout_id': rollout_state['request']['rollout_id']}
    host.memoryd_rollout_begin(rollout_state['request'])
    path, intent, _ = host._memoryd_rollout_intent(request)
    image = host.MEMORYD_IMAGE if phase == 'rollback' else 'ghcr.io/joshyorko/codex-memoryd@sha256:' + 'f' * 64
    selected = {'phase': phase, 'image': image, 'volume': f"codex-memoryd-{request['rollout_id']}-{phase}"}
    intent.update(backend_release_image='ghcr.io/joshyorko/codex-memoryd@sha256:' + 'f' * 64,
                  backend_prepared={'backup_sha256': 'a' * 64})
    intent['backend_switch'] = {**selected, 'release_image': 'ghcr.io/joshyorko/codex-memoryd@sha256:' + 'f' * 64,
                                'backup_sha256': 'a' * 64}
    host.write(path, intent)
    monkeypatch.setattr(host, 'run', lambda argv: json.dumps([{
        'Config': {'Image': image}, 'State': {'Health': {'Status': 'healthy'}},
        'Mounts': [{'Destination': '/data', 'Name': selected['volume']}],
    }]).encode())
    old_adapter = intent['old_adapter_sha256']
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': old_adapter, 'image': rollout_state['image'], 'state': 'running', 'health': 'healthy',
    })
    monkeypatch.setattr(host, '_memoryd_rollout_executor_accept', lambda: {'status': 'PASS'})
    monkeypatch.setattr(host, '_verify_registered_memoryd_app', lambda: {'id': 'replacement'})
    with pytest.raises(ValueError, match='read app identity'):
        host.memoryd_rollout_finish(request)
    backend_pin = rollout_state['bootstrap'] / 'memoryd-backend.json'
    assert not backend_pin.exists()
    monkeypatch.setattr(host, '_verify_registered_memoryd_app', lambda: {'id': 'fixture'})
    assert host.memoryd_rollout_finish(request)['status'] == status
    assert json.loads(backend_pin.read_text()) == selected
    monkeypatch.setattr(host, 'memoryd_health', lambda: {
        'status': 'PASS', 'adapter_image': rollout_state['image'], 'adapter_sha256': old_adapter,
        'memoryd_image': image, 'persistent_volume': selected['volume'],
    })
    assert host.memoryd_rollout_release_check(request)['safe_to_release'] is True


@pytest.mark.parametrize('phase', ['candidate', 'rollback'])
def test_protected_backend_caller_prepares_and_finishes_under_fence(rollout_state, monkeypatch, tmp_path, phase):
    from contextlib import contextmanager
    from pathlib import Path
    import shutil
    import subprocess
    import sys
    from types import SimpleNamespace
    from test_kamal_model import manifest, profile

    prior_binary = os.environ.get('MEMORYD_V010_BINARY')
    candidate_binary = os.environ.get('CODEX_MEMORYD_MIGRATION_TEST_BINARY')
    if not prior_binary or not candidate_binary:
        pytest.skip('pinned v0.1.0 and v0.1.2 binaries are required for the full backend rehearsal')
    native_env = {'HOME': str(tmp_path), 'PATH': '/usr/bin:/bin', 'CODEX_MEMORYD_LOG': 'error'}

    def native(binary, database, *args):
        completed = subprocess.run([binary, '--local', '--db', str(database), *map(str, args)],
                                   env=native_env, check=True, capture_output=True, timeout=30)
        return completed.stdout

    source = tmp_path / 'source.db'
    scope = ('--profile', 'personal', '--workspace', 'dakota-codex-only')
    native(prior_binary, source, 'conclude', *scope, '--content', 'synthetic fence fixture')
    original_sha256 = host.file_sha256(source)
    request = rollout_state['request']
    rollout_id = request['rollout_id']
    release = 'sha256:' + 'f' * 64
    adapter_sha256 = rollout_state['digest']
    pin = json.loads(rollout_state['pin'].read_text())
    host.write(rollout_state['pin'], {**pin, 'adapter_sha256': adapter_sha256})
    current = json.loads(rollout_state['current'].read_text())
    host.write(rollout_state['current'], {**current, 'manifest': manifest()})

    for key, value in {
        'GITHUB_REPOSITORY': 'joshyorko/mcp-tunnel-kit-deploy',
        'GITHUB_WORKFLOW_REF': 'joshyorko/mcp-tunnel-kit-deploy/.github/workflows/memoryd-backend-migration.yml@refs/heads/main',
        'GITHUB_REF': 'refs/heads/main', 'GITHUB_EVENT_NAME': 'workflow_dispatch',
        'GITHUB_ACTOR': 'joshyorko', 'GITHUB_TRIGGERING_ACTOR': 'joshyorko',
        'RUNNER_NAME': 'pi5-01-mcp-control-plane',
    }.items():
        monkeypatch.setenv(key, value)

    live = {'Config': {'Image': host.MEMORYD_IMAGE}, 'State': {'Health': {'Status': 'healthy'}},
            'Mounts': [{'Destination': '/data', 'Name': host.MEMORYD_VOLUME}]}
    calls = []
    locked = False
    kamal_locked = False
    reboots = []
    volumes = {}
    helpers = {}
    helper_root = tmp_path / 'helper'
    helper_root.mkdir()
    drift = False
    active = rollout_state['state'] / 'memoryd-adapter-rollouts' / 'active.json'

    @contextmanager
    def lock(selected=None):
        nonlocal locked
        assert not locked
        if selected is not None:
            assert selected == rollout_id and kamal_locked and active.exists()
        locked = True
        try:
            yield
        finally:
            locked = False

    def docker(argv):
        assert locked
        action = argv[1]
        if action == 'inspect':
            if argv[-1] == 'mcp-control-plane-memoryd-mcp':
                return b'[{"Config":{"Env":["CODEX_MEMORYD_MCP_BIND=127.0.0.1:8090"]}}]'
            return json.dumps([live]).encode()
        if action == 'volume':
            operation = argv[2]
            volume = argv[-1]
            if operation == 'ls':
                return '\n'.join(volumes).encode()
            if operation == 'create':
                assert active.exists() and volume not in volumes
                volumes[volume] = tmp_path / volume
                volumes[volume].mkdir()
                return volume.encode()
            assert operation == 'inspect' and volume in volumes
            return json.dumps([{'Name': volume, 'Driver': 'local', 'Scope': 'local',
                                'Labels': {'mcp-control-plane.memoryd-rollout': rollout_id}}]).encode()
        if action == 'ps':
            return b''
        if action in ('run', 'create'):
            mount = next(item for item in argv if item.startswith('type=volume,source='))
            volume = mount.split(',')[1].split('=')[1]
            if action == 'run':
                assert '--read-only' in argv and 'none' in argv
                return (host.file_sha256(volumes[volume] / 'memory.db') + '  /data/memory.db\n').encode()
            helper = 'a' * 64
            assert not helpers and '--network=none' in argv
            helpers[helper] = volumes[volume]
            return helper.encode()
        if action == 'start':
            assert argv[-1] in helpers
            return b''
        assert action == 'rm'
        helpers.pop(argv[-1])
        return b''

    def capture(path, *, include_source_digest):
        assert include_source_digest and active.exists() and kamal_locked
        assert host.private(rollout_state['current'])
        path.mkdir()
        backup = path / 'backup.db'
        snapshot = path / 'source.db'
        with snapshot.open('wb') as stream:
            snapshot_source(None, stream)
        created = json.loads(native(prior_binary, snapshot, 'backup', 'create', '--dest', backup))
        return {'status': 'captured', 'adapter_sha256': adapter_sha256,
                'backup_sha256': created['manifest']['sha256'][7:],
                'backup_manifest_sha256': host.file_sha256(path / 'backup.db.manifest.json'),
                'backup_size_bytes': created['manifest']['size_bytes'], 'source_sha256': host.file_sha256(snapshot)}

    def snapshot_source(_image, stream):
        result = subprocess.run([sys.executable, '-c', host.MEMORYD_READONLY_SNAPSHOT_CODE,
                                 str(source), str(host.MEMORYD_CAPTURE_MAX_BYTES)],
                                check=True, capture_output=True, timeout=30)
        stream.write(result.stdout + (b'changed' if drift else b''))
        stream.seek(0)

    def restore_exec(helper, *argv):
        if argv[0] in ('/usr/bin/sync', '/bin/mkdir'):
            return b''
        assert argv[0] == '/usr/local/bin/codex-memoryd'
        mapped = [str(helper_root / Path(arg).name) if arg.startswith('/tmp/restore/')
                  else str(helpers[helper] / 'memory.db') if arg=='/data/memory.db' else arg
                  for arg in argv[4:]]
        raw = native(prior_binary, helper_root / 'unused.db', *mapped)
        if mapped[1] == 'restore-apply':
            report = json.loads(raw)
            assert report['target_path'] == str(helpers[helper] / 'memory.db')
            report['target_path'] = '/data/memory.db'
            return json.dumps(report).encode()
        return raw

    def reboot(config, selected, docker_config, *, accessory):
        assert locked and kamal_locked and active.exists() and selected == rollout_id and accessory == 'memoryd'
        backend = json.loads(config.read_text())['accessories']['memoryd']
        volume = backend['volumes'][0].split(':')[0]
        database = volumes[volume] / 'memory.db'
        binary = prior_binary if backend['image'] == host.MEMORYD_IMAGE else candidate_binary
        status = json.loads(native(binary, database, 'status'))
        assert status['storage_schema_version'] == (13 if binary == prior_binary else 16)
        assert b'synthetic fence fixture' in native(binary, database, 'search', *scope,
                                                       '--query', 'synthetic fence fixture')
        if binary == candidate_binary:
            native(binary, database, 'conclude', *scope, '--content', 'candidateexclusive')
        else:
            assert b'candidateexclusive' not in native(binary, database, 'search', *scope,
                                                       '--query', 'candidateexclusive')
        reboots.append(volume)
        live.update(Config={'Image': backend['image']}, Mounts=[{'Destination': '/data', 'Name': volume}])

    def remote(action, data=None):
        assert locked
        calls.append(action)
        handlers = {
            'current': lambda: json.loads(rollout_state['current'].read_text()),
            'memoryd-health': host.memoryd_health,
            'memoryd-rollout-backend-begin': lambda: host.memoryd_rollout_begin(data, backend=True),
            'memoryd-rollout-backend-restore': lambda: host.memoryd_rollout_backend_restore(data),
            'memoryd-rollout-backend-prepare': lambda: host.memoryd_rollout_backend(data),
            'memoryd-rollout-backend-verify': lambda: host.memoryd_rollout_backend(data, verify=True),
            'memoryd-rollout-finish': lambda: host.memoryd_rollout_finish(data),
            'memoryd-rollout-release-check': lambda: host.memoryd_rollout_release_check(data),
            'memoryd-rollout-backend-baseline': lambda: host.memoryd_rollout_backend_baseline(data),
            'anonymous-docker-config': lambda: {'path': str(host.ensure_anonymous_docker_config())},
            'wait': lambda: {'status': 'healthy'},
        }
        return handlers[action]()

    monkeypatch.setattr(host, 'PUBLIC_DOCKER_CONFIG', rollout_state['store'] / 'anonymous-docker-config')
    monkeypatch.setattr(host, 'run', docker)
    monkeypatch.setattr(host, 'capture_memoryd', capture)
    monkeypatch.setattr(host, '_memoryd_capture_readonly_snapshot', snapshot_source)
    monkeypatch.setattr(host, '_memoryd_restore_exec', restore_exec)
    monkeypatch.setattr(host, '_memoryd_restore_pipe',
                        lambda _helper, source, dest: shutil.copyfile(source, helper_root / Path(dest).name))
    monkeypatch.setattr(host, '_memoryd_restore_target',
                        lambda helper, *, present: (helpers[helper] / 'memory.db').exists() == present
                        or pytest.fail('unexpected target'))
    monkeypatch.setattr(host, '_memoryd_rollout_live_adapter', lambda: {
        'adapter_sha256': adapter_sha256, 'image': rollout_state['image'],
        'state': 'running', 'health': 'healthy'})
    def executor_accept():
        if phase=='rollback' and len(reboots)==1:
            raise ValueError('fixture Executor read acceptance failed')
        return {'status': 'PASS'}

    monkeypatch.setattr(host, '_memoryd_rollout_executor_accept', executor_accept)
    monkeypatch.setattr(host, 'memoryd_health', lambda: {
        'status': 'PASS', 'adapter_sha256': adapter_sha256, 'adapter_image': rollout_state['image'],
        'memoryd_image': live['Config']['Image'], 'persistent_volume': live['Mounts'][0]['Name']})
    monkeypatch.setattr(deploy, 'LOCAL_CONFIGURED', False)
    monkeypatch.setattr(deploy, 'profile', profile)
    monkeypatch.setattr(deploy, 'lock', lock)
    monkeypatch.setattr(deploy, 'memoryd_rollout_recovery_lock', lock)
    monkeypatch.setattr(deploy, 'kamal_rollout_reboot', reboot)
    monkeypatch.setattr(deploy, 'remote', remote)

    def kamal_lock(config, operation, selected, docker_config):
        nonlocal kamal_locked
        assert locked and selected == rollout_id
        if operation == 'release':
            assert calls[-1] == 'memoryd-rollout-release-check' and not active.exists()
        else:
            assert operation == 'acquire' and not active.exists()
        kamal_locked = operation == 'acquire'

    monkeypatch.setattr(deploy, 'kamal_rollout_lock', kamal_lock)
    args = SimpleNamespace(local=False, approve_memoryd_backend=True, rollout_id=rollout_id,
                           memoryd_release_digest=release, memoryd_backend_phase='prepare',
                           memoryd_backup_sha256=None, memoryd_adapter_sha256=adapter_sha256)
    with monkeypatch.context() as untrusted:
        untrusted.setenv('GITHUB_TRIGGERING_ACTOR', 'someone-else')
        with pytest.raises(ValueError, match='approved private dispatch'):
            deploy.protected_memoryd_backend_switch(args)
    assert not calls
    prepared = deploy.protected_memoryd_backend_switch(args)
    assert prepared['status'] == 'prepared' and kamal_locked and active.exists()
    assert len(volumes) == 2 and not reboots
    assert set(map(lambda v: host.file_sha256(v / 'memory.db'), volumes.values())) == {prepared['backup_sha256']}

    args.memoryd_backend_phase = 'candidate'
    args.memoryd_backup_sha256 = 'c' * 64
    with pytest.raises(ValueError, match='verified preparation'):
        deploy.protected_memoryd_backend_switch(args)
    args.memoryd_backup_sha256 = prepared['backup_sha256']
    drift = True
    with pytest.raises(ValueError, match='source changed'):
        deploy.protected_memoryd_backend_switch(args)
    assert not reboots
    drift = False
    if phase == 'rollback':
        with pytest.raises(ValueError, match='Executor read acceptance failed'):
            deploy.protected_memoryd_backend_switch(args)
        assert active.exists() and kamal_locked
        args.memoryd_backend_phase = 'rollback'
        args.memoryd_release_digest = 'sha256:' + 'e' * 64
        with pytest.raises(ValueError, match='verified preparation'):
            deploy.protected_memoryd_backend_switch(args)
        args.memoryd_release_digest = release
    result = deploy.protected_memoryd_backend_switch(args)
    assert result['status'] == ('complete' if phase == 'candidate' else 'aborted')
    assert result['identity_preserved'] is True
    assert len(reboots) == (1 if phase=='candidate' else 2)
    assert not active.exists() and not kamal_locked and not helpers
    assert host.file_sha256(source) == original_sha256
