"""Direct workstation -> Kamal -> VM operations; uses the deployment controller."""
import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import deploy_control_plane as deploy

HELP = '''Usage:
  bin/kamal accessory deploy [all|cas|memoryd] Redeploy pinned images or add isolated MemoryD
  bin/kamal accessory update memoryd      Update only the content-addressed MemoryD adapter
  bin/kamal accessory reconcile-update memoryd --rollout-id ID
  bin/kamal accessory abort-update memoryd --rollout-id ID
  bin/kamal accessory complete-update memoryd --rollout-id ID
  bin/kamal accessory release-update memoryd --rollout-id ID
  bin/kamal accessory start [NAME|all]   Start existing containers in health order
  bin/kamal accessory stop [NAME|all]    Stop containers, tunnel first
  bin/kamal accessory details [NAME|all] Show current service health
  bin/kamal native COMMAND             Standard Kamal diagnostics and native options
  bin/kamal accessory logs [NAME|all]  Alias for native accessory logs
  bin/kamal native accessory logs --help
  bin/kamal native accessory details [NAME]
  bin/kamal accessory transfer memoryd   Import the prepared private portable bundles
  bin/kamal accessory network memoryd    Allow the owned bridge to reach MemoryD
  bin/kamal accessory register memoryd   Register the imported read-only app
  bin/kamal accessory reconcile-registration memoryd --confirm-import-quiescent
                                       Reconcile a quiescent interrupted import
  bin/kamal accessory reconcile-legacy memoryd --approve-legacy-abandon
                                       Fence a proven abandoned legacy transfer
  bin/kamal deploy | rollback | preflight | status
  bin/kamal setup-local                 Install the isolated Kamal bundle
  bin/kamal coordination-policy install --file PATH [--directory VM_DIRECTORY]
                                       Atomically install an owner-private CAS pair policy

NAME: executor, schema-proxy, cas, tunnel, memoryd. Loads .env.kamal.local.
Deploy/rollback reuse recorded image pins. No application image is built locally.
'''


def bundle_environment():
    """Reuse installed Ruby; keep deployment gems separate from Fizzy's bundle."""
    if shutil.which('mise'):
        result = subprocess.run(['mise', 'where', 'ruby@3.4.8'], capture_output=True,
                                text=True, timeout=15)
        if result.returncode == 0:
            os.environ['PATH'] = str(Path(result.stdout.strip()) / 'bin') + ':' + os.environ['PATH']
    os.environ.update(
        BUNDLE_GEMFILE=str(deploy.ROOT / 'Gemfile.deploy'),
        BUNDLE_PATH=str(Path.home() / '.local/share/bundle/mcp-control-plane-local'),
        BUNDLE_APP_CONFIG=str(deploy.ROOT / '.state/kamal/bundle'),
        BUNDLE_FROZEN='true',
    )


def parse_command(argv):
    if argv and argv[0] == 'accessory':
        if len(argv) not in (2, 3):
            raise ValueError(HELP)
        operation = argv[1]
        target = argv[2] if len(argv) == 3 else 'all'
        if operation == 'reboot':
            operation = 'deploy'
        if operation not in ('deploy', 'update', 'start', 'stop', 'details', 'transfer', 'network', 'register', 'reconcile-registration', 'reconcile-legacy', 'reconcile-update', 'abort-update', 'complete-update', 'release-update'):
            raise ValueError(HELP)
    elif len(argv) == 1 and argv[0] in ('deploy', 'rollback', 'preflight', 'status', 'setup-local'):
        operation, target = argv[0], 'all'
        if operation == 'status':
            operation = 'details'
    else:
        raise ValueError(HELP)
    if target != 'all' and target not in (*deploy.ORDER, 'memoryd'):
        raise ValueError('Unknown control-plane accessory')
    if operation == 'deploy' and target not in ('all', 'cas', 'memoryd'):
        raise ValueError('Use deploy cas, deploy memoryd, or deploy all to retain coordinated state and identity checks')
    if operation in ('update','transfer','network','register','reconcile-registration','reconcile-legacy','reconcile-update','abort-update','complete-update','release-update') and target != 'memoryd':
        raise ValueError('Only managed MemoryD transfer, network, and registration are supported')
    return operation, target


def memoryd_stopped(inventory):
    return all(item['state'] in ('exited', 'created') for item in inventory['services'].values())


def native(argv):
    """Use the real Kamal diagnostics CLI with the recorded private config."""
    if not argv or argv[0] in ('help', 'version', 'tree', '--help'):
        return subprocess.run(['bundle', 'exec', 'kamal', *argv], cwd=deploy.ROOT).returncode
    if argv[:2] not in (['accessory', 'logs'], ['accessory', 'details'], ['accessory', 'help']):
        raise ValueError('Native mode exposes Kamal accessory logs/details/help; use the managed commands for lifecycle operations')
    if argv[:2] == ['accessory', 'help'] or '--help' in argv[2:]:
        return subprocess.run(['bundle', 'exec', 'kamal', *argv], cwd=deploy.ROOT).returncode
    # The instance config and host pin remain selected by .env.kamal.local.
    for arg in argv:
        option = arg.split('=', 1)[0]
        if (option in ('-c', '-d', '-h', '-r')
                or (option.startswith('--') and any(
                    name.startswith(option) for name in
                    ('--config-file', '--destination', '--hosts', '--roles')))
                or (not option.startswith('--') and option.startswith(('-c', '-d', '-h', '-r')))):
            raise ValueError('Native mode uses the pinned instance configuration and host')
    deploy.configure_local(deploy.ROOT / '.env.kamal.local')
    deploy.trusted_context(os.environ, local=True)
    current = deploy.remote('current')
    if not current or current.get('authority') != 'kamal':
        raise ValueError('Native diagnostics require recorded Kamal ownership')
    with tempfile.TemporaryDirectory(prefix='mcp-local-kamal-native-') as directory:
        config = deploy.configuration(directory, current['manifest'], job_app_origins=None)
        accessories = json.loads(config.read_text())['accessories']
        # Kamal supplies its own options/parser. Only expand our historical "all"
        # alias, and skip accessories whose logging driver intentionally is none.
        commands = [argv]
        if argv[:2] == ['accessory', 'logs']:
            name = argv[2] if len(argv) > 2 and not argv[2].startswith('-') else 'all'
            if name != 'all' and name not in accessories:
                raise ValueError('Unknown control-plane accessory')
            options = argv[3:] if len(argv) > 2 and not argv[2].startswith('-') else argv[2:]
            names = deploy.ORDER if name == 'all' else (name,)
            if name == 'all' and any(arg.split('=', 1)[0] in ('--follow', '-f') for arg in options):
                raise ValueError('--follow requires one accessory name')
            commands = []
            for name in names:
                if accessories[name].get('options', {}).get('log-driver') == 'none':
                    print(f'{name}: logging is disabled in the deployment configuration', flush=True)
                else:
                    commands.append(['accessory', 'logs', name, *options])
        env = {**os.environ, 'KAMAL_PUBLIC_DOCKER_CONFIG':
               deploy.profile()['state_dir'] + '/deployment/anonymous-docker-config'}
        for command in commands:
            result = subprocess.run([
                'bundle', 'exec', 'ruby', str(deploy.ROOT / 'scripts/kamal_anonymous.rb'),
                *command, '--config-file', str(config),
            ], env=env, cwd=deploy.ROOT)
            if result.returncode:
                return result.returncode
    return 0


def lifecycle(operation, target):
    """Stop/start existing containers only; never create another writer/client."""
    with deploy.lock(), tempfile.TemporaryDirectory(prefix='mcp-local-kamal-') as directory:
        if target == 'memoryd' and operation == 'stop':
            current = deploy.remote('current')
            if not current or current.get('authority') != 'kamal':
                raise ValueError('MemoryD stop requires accepted Kamal ownership')
            state = deploy.remote('memoryd-inventory')
            if memoryd_stopped(state):
                return {'operation': operation, **state}
            config = deploy.configuration(directory, current['manifest'], job_app_origins=None)
            for name in reversed(deploy.MEMORYD_ORDER):
                item = state['services'].get('mcp-control-plane-' + name)
                if item and item['state'] not in ('exited', 'created'):
                    deploy.kamal(config, 'stop', name)
            after = deploy.remote('memoryd-inventory')
            if not memoryd_stopped(after):
                raise RuntimeError('MemoryD accessories did not stop; persistent data was retained')
            return {'operation': operation, **after}
        before = (deploy.remote('lifecycle-stop-check') if operation == 'stop'
                  else deploy.remote('status') if operation == 'details'
                  else deploy.remote('lifecycle-check'))
        if target == 'memoryd':
            state = deploy.remote('memoryd-status')
            if operation == 'details':
                return state
            if operation == 'start' and state['status'] == 'HEALTHY':
                return {'operation': operation, **state}
            current = deploy.remote('current')
            config = deploy.configuration(directory, current['manifest'])
            if state['status'] != 'STOPPED' or state['volume_exists'] is not True:
                raise ValueError('MemoryD start requires both existing stopped accessories and their persistent volume')
            for name in deploy.MEMORYD_ORDER:
                deploy.kamal(config, 'start', name)
            deploy.remote('memoryd-wait')
            after = deploy.remote('memoryd-status')
            if after['status'] != 'HEALTHY':
                raise RuntimeError('MemoryD accessories did not return healthy')
            return {'operation': operation, **after}
        if operation == 'details':
            return before if target == 'all' else before['inventory'][target]
        if target == 'all' and operation == 'stop':
            memoryd = deploy.remote('memoryd-inventory')
            if not memoryd_stopped(memoryd):
                raise ValueError('Stop MemoryD first: bin/kamal accessory stop memoryd')
        current = deploy.remote('current')
        config = (deploy.configuration(directory, current['manifest'], job_app_origins=None)
                  if operation == 'stop' else deploy.configuration(directory, current['manifest']))
        names = list(deploy.ORDER) if target == 'all' else [target]
        if operation == 'stop':
            for name in reversed(names):
                if name in before['inventory']:
                    deploy.kamal(config, 'stop', name)
            if target == 'all':
                deploy.remote('devsy-stop')
        else:
            if target == 'all':
                deploy.remote('devsy-ensure')
            for name in names:
                if name == 'tunnel':
                    deploy.remote('lifecycle-check')
                    deploy.remote('identity-check')
                deploy.kamal(config, 'start', name)
                deploy.remote('wait', {'owner': 'kamal', 'service': name})
            if target == 'all':
                if deploy.remote('snapshot')['identity'] != current['identity']:
                    raise RuntimeError('Started services do not match the recorded Executor identity')
        after = deploy.remote('status')
        if operation == 'stop' and any(after['inventory'][name]['state'] not in ('exited', 'created') for name in names if name in after['inventory']):
            raise RuntimeError('A requested accessory did not stop')
        if target == 'all' and operation == 'stop':
            memoryd = deploy.remote('memoryd-inventory')
            if not memoryd_stopped(memoryd):
                raise RuntimeError('MemoryD is running; stop-all did not complete')
            after['memoryd'] = memoryd
        return {'operation': operation, **after}


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    if argv in ([], ['--help'], ['help']):
        print(HELP)
        return 0
    try:
        if argv[:2] == ['coordination-policy', 'install']:
            parser = argparse.ArgumentParser()
            parser.add_argument('--file', type=Path, required=True)
            parser.add_argument('--directory')
            selected = parser.parse_args(argv[2:])
            deploy.configure_local(deploy.ROOT / '.env.kamal.local')
            deploy.coordination_policy_override(selected.directory)
            deploy.trusted_context(os.environ, local=True)
            with deploy.lock():
                result = deploy.install_coordination_policy(selected.file)
            print(json.dumps(result, indent=2))
            return 0
        if argv[:1] == ['native'] or argv[:2] == ['accessory', 'logs']:
            bundle_environment()
            return native(argv[1:] if argv[0] == 'native' else argv)
        confirmed = False
        legacy_approved = False
        rollout_id = None
        if len(argv)>=2 and argv[-2]=='--rollout-id':
            rollout_id=argv[-1];del argv[-2:]
            if not re.fullmatch(r'[a-f0-9]{32}',rollout_id):
                raise ValueError('MemoryD rollout ID is invalid')
        if argv and argv[-1] == '--confirm-import-quiescent':
            if argv[:-1] != ['accessory','reconcile-registration','memoryd']:
                raise ValueError('--confirm-import-quiescent is only valid for MemoryD registration reconciliation')
            argv.pop()
            confirmed = True
        if argv and argv[-1] == '--approve-legacy-abandon':
            if argv[:-1] != ['accessory','reconcile-legacy','memoryd']:
                raise ValueError('--approve-legacy-abandon is only valid for MemoryD legacy reconciliation')
            argv.pop()
            legacy_approved = True
        operation, target = parse_command(argv)
        recovery_operations=('reconcile-update','abort-update','complete-update','release-update')
        if (operation in recovery_operations) != (rollout_id is not None):
            raise ValueError('MemoryD rollout recovery requires exactly one --rollout-id')
        tunnel_api_key = deploy.deployment_tunnel_key(local=True) if operation == 'deploy' and target == 'all' else None
        bundle_environment()
        if operation == 'setup-local':
            return subprocess.run(['bundle', '_2.6.9_', 'install'], cwd=deploy.ROOT).returncode
        deploy.configure_local(deploy.ROOT / '.env.kamal.local')
        deploy.trusted_context(os.environ, local=True)
        if operation in ('start', 'stop', 'details'):
            result = lifecycle(operation, target)
        else:
            result = deploy.execute(argparse.Namespace(
                operation='cas' if operation == 'deploy' and target == 'cas' else
                          'memoryd' if operation == 'deploy' and target == 'memoryd' else
                          'memoryd-upgrade' if operation == 'update' and target == 'memoryd' else
                          'memoryd-rollout-reconcile' if operation == 'reconcile-update' else
                          'memoryd-rollout-abort' if operation == 'abort-update' else
                          'memoryd-rollout-complete' if operation == 'complete-update' else
                          'memoryd-rollout-release' if operation == 'release-update' else
                          'memoryd-transfer' if operation == 'transfer' and target == 'memoryd' else
                          'memoryd-network' if operation == 'network' and target == 'memoryd' else
                          'memoryd-register' if operation == 'register' and target == 'memoryd' else
                          'memoryd-registration-reconcile' if operation == 'reconcile-registration' else
                          'memoryd-legacy-reconcile' if operation == 'reconcile-legacy' else operation,
                confirm_import_quiescent=confirmed,
                approve_legacy_abandon=legacy_approved,
                rollout_id=rollout_id,
                local=True, approve_full_stack=True,
                tunnel_api_key=tunnel_api_key,
                native_target=os.environ.get('NATIVE_TARGET'),
                native_cwd=os.environ.get('NATIVE_CWD'),
                native_thread_id=os.environ.get('NATIVE_THREAD_ID'),
            ))
        print(json.dumps(result, indent=2))
        return 0
    except Exception as error:
        print(str(error), file=sys.stderr)
        return 1
