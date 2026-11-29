#!/usr/bin/env python3
"""Trusted runner -> Kamal accessories -> private VM operations."""
import argparse
import base64
import contextlib
import copy
import json
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import select
import shlex
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib
import uuid

from kamal_model import render,validate_manifest
from image_provenance import verify as verify_provenance
import cas_promotion
import coordination_policy
from instance_profile import DEFAULT_PATH as DEFAULT_INSTANCE_PROFILE, encode as encode_instance_profile, load as load_instance_profile
from devsy_vm_bootstrap import MISSING_KUBECTL_REASON
ROOT=Path(__file__).resolve().parents[1]
JOB_APP_RELEASE_PATH=ROOT/'config/job-app-release.json'
DEFAULT_SSH=Path.home()/'.local/share/mcp-control-plane-deploy/ssh_config'
DEFAULT_KEY=DEFAULT_SSH.parent/'identity'
DEFAULT_KNOWN=DEFAULT_SSH.parent/'known_hosts'
SSH=DEFAULT_SSH
KEY=DEFAULT_KEY
KNOWN=DEFAULT_KNOWN
LOCAL_CONFIGURED=False
HOST=None
ORDER=('executor','schema-proxy','cas','tunnel')
MEMORYD_ORDER=('memoryd','memoryd-mcp')
PINNED_WORKING_EXECUTOR={
    'repository':'ghcr.io/usefulsoftwareco/executor-selfhost:2.0.0-beta.12',
    'digest':'sha256:89a2b829150d01bc26305f844159ca8064ea8a4ace047490d09b6a3c8bdcf600',
}
MEMORYD_RELEASE_BINARY_SHA256={
    '6bd47e96dc225b88e5bf4eb0d45ef68eaec4df0e1582a0ad62b1930c459110e6',
    'e6030a46216ab0c811a0d8fd937fa54132891469a60300ec64bc07f36996eb3f',
}
VMROOT=None
VM_HOST_PIN=None
INSTANCE=None


def configure_instance(value):
    """Apply an already validated private profile before any VM transport."""
    global HOST,VMROOT,VM_HOST_PIN,INSTANCE
    candidate=load_instance_profile(value) if isinstance(value,(str,Path)) or value is None else value
    from instance_profile import validate
    INSTANCE=validate(candidate)
    HOST=INSTANCE['deploy_host']['alias']
    VMROOT=INSTANCE['vm']['repo_dir']
    VM_HOST_PIN=INSTANCE['deploy_host']['host_key_fingerprint']
    return INSTANCE


def _private_memoryd_dispatch(env, workflow):
    return (
        env.get('GITHUB_REPOSITORY') == 'joshyorko/mcp-tunnel-kit-deploy'
        and env.get('GITHUB_WORKFLOW_REF') == (
            f'joshyorko/mcp-tunnel-kit-deploy/.github/workflows/{workflow}@refs/heads/main'
        )
        and env.get('GITHUB_REF') == 'refs/heads/main'
        and env.get('GITHUB_EVENT_NAME') == 'workflow_dispatch'
        and env.get('GITHUB_ACTOR') == env.get('GITHUB_TRIGGERING_ACTOR') == 'joshyorko'
        and env.get('RUNNER_NAME') == 'pi5-01-mcp-control-plane'
    )


def _private_memoryd_writer_dispatch(env):
    return _private_memoryd_dispatch(env, 'memoryd-writer-adapter.yml')


JOB_ROUTE_OPERATIONS = ('job-app-route-deploy', 'job-app-route-recover', 'job-app-loopback-check',
                        'job-app-transport-refresh')


def job_route_dispatch(env):
    workflows = {
        'joshyorko/mcp-tunnel-kit': 'deploy-control-plane.yml',
        'joshyorko/mcp-tunnel-kit-deploy': 'job-app-route.yml',
    }
    repository = env.get('GITHUB_REPOSITORY')
    workflow = workflows.get(repository)
    return (
        workflow is not None
        and env.get('GITHUB_WORKFLOW_REF') == f'{repository}/.github/workflows/{workflow}@refs/heads/main'
        and env.get('GITHUB_ACTOR') == env.get('GITHUB_TRIGGERING_ACTOR') == 'joshyorko'
    )


def trusted_context(env, local=False, operation=None):
    if INSTANCE is None:raise ValueError('Private instance profile must be loaded before deployment')
    if not (local and LOCAL_CONFIGURED):
        if socket.gethostname()!='pi5-01' or os.uname().machine!='aarch64':raise ValueError('Deployment must run on the approved ARM64 Pi')
        repository = env.get('GITHUB_REPOSITORY')
        private_recovery = (
            repository == 'joshyorko/mcp-tunnel-kit-deploy'
            and env.get('GITHUB_WORKFLOW_REF') == 'joshyorko/mcp-tunnel-kit-deploy/.github/workflows/executor-beta12-recovery.yml@refs/heads/main'
            and env.get('GITHUB_ACTOR') == env.get('GITHUB_TRIGGERING_ACTOR') == 'joshyorko'
            and operation in ('executor-preflight', 'executor-redeploy-pinned')
        )
        private_writer = operation == 'memoryd-upgrade' and _private_memoryd_writer_dispatch(env)
        private_backend = operation == 'memoryd-backend-switch' and _private_memoryd_dispatch(
            env, 'memoryd-backend-migration.yml')
        private_route = operation in JOB_ROUTE_OPERATIONS and job_route_dispatch(env)
        if not local and (
            LOCAL_CONFIGURED
            or (repository != 'joshyorko/mcp-tunnel-kit' and not (private_recovery or private_writer or private_backend or private_route))
            or (operation in JOB_ROUTE_OPERATIONS and not private_route)
            or (operation == 'memoryd-upgrade' and not private_writer)
            or env.get('GITHUB_REF') != 'refs/heads/main'
            or env.get('GITHUB_EVENT_NAME') != 'workflow_dispatch'
            or env.get('RUNNER_NAME') != 'pi5-01-mcp-control-plane'
        ):
            raise ValueError('Untrusted workflow/runner context')
    for p in (SSH,KEY,KNOWN):
        s=p.lstat()
        if p.is_symlink() or not p.is_file() or s.st_uid!=os.getuid() or s.st_mode&0o777!=0o600:raise ValueError('Runner SSH file ownership/mode mismatch')
    validate_ssh_config(SSH,KEY,KNOWN)


def _read_private_file(path, limit=16384):
    try:
        metadata=path.lstat()
        if (path.is_symlink() or not path.is_file() or metadata.st_uid!=os.getuid()
                or metadata.st_mode&0o777!=0o600):raise ValueError('Local deployment file ownership/mode mismatch')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        opened=os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or opened.st_uid!=os.getuid() or opened.st_mode&0o777!=0o600:
            os.close(fd);raise ValueError('Local deployment file ownership/mode mismatch')
        with os.fdopen(fd,'rb') as stream: data=stream.read(limit+1)
        if len(data)>limit:raise ValueError('Local deployment file is too large')
        return data.decode('utf-8')
    except (OSError,UnicodeError):
        raise ValueError('Local deployment file is unavailable or invalid') from None


def configure_local(path, profile_path=None):
    """Explicitly load a private local SSH path file for the Dakota CLI."""
    global SSH,KEY,KNOWN,LOCAL_CONFIGURED,INSTANCE,HOST,VMROOT,VM_HOST_PIN
    LOCAL_CONFIGURED=False
    INSTANCE=None;HOST=None;VMROOT=None;VM_HOST_PIN=None
    SSH,KEY,KNOWN=DEFAULT_SSH,DEFAULT_KEY,DEFAULT_KNOWN
    config_path=Path(path)
    if not config_path.is_absolute():raise ValueError('Local config path must be absolute')
    values={}
    for raw in _read_private_file(config_path).splitlines():
        line=raw.strip()
        if not line or line.startswith('#'):continue
        name,separator,value=line.partition('=')
        if not separator or name not in {'KAMAL_SSH_CONFIG','KAMAL_SSH_KEY','KAMAL_KNOWN_HOSTS','KAMAL_INSTANCE_PROFILE'} or name in values:
            raise ValueError('Local deployment config has an invalid key set')
        try:parts=shlex.split(value,comments=True,posix=True)
        except ValueError:raise ValueError('Local deployment config has invalid quoting') from None
        if len(parts)!=1 or not parts[0]:raise ValueError('Local deployment config value is invalid')
        values[name]=Path(parts[0])
    if not {'KAMAL_SSH_CONFIG','KAMAL_SSH_KEY','KAMAL_KNOWN_HOSTS'} <= set(values):
        raise ValueError('Local deployment config is incomplete')
    config,key,known=(values['KAMAL_SSH_CONFIG'],values['KAMAL_SSH_KEY'],values['KAMAL_KNOWN_HOSTS'])
    if any(not value.is_absolute() for value in (config,key,known)):
        raise ValueError('Local SSH references must be absolute paths')
    for reference in (config,key,known):_read_private_file(reference)
    profile_reference=Path(profile_path or values.get('KAMAL_INSTANCE_PROFILE',DEFAULT_INSTANCE_PROFILE))
    if not profile_reference.is_absolute():raise ValueError('Instance profile path must be absolute')
    configure_instance(profile_reference)
    validate_ssh_config(config,key,known)
    SSH,KEY,KNOWN=config,key,known
    LOCAL_CONFIGURED=True
    return {'ssh_config':str(SSH),'ssh_key':str(KEY),'known_hosts':str(KNOWN)}


def validate_ssh_config(config,key,known,instance=None):
    instance=instance or INSTANCE
    if instance is None:raise ValueError('Private instance profile must be loaded before SSH validation')
    deploy_host=instance['deploy_host']
    expected={'host':deploy_host['alias'],'hostname':deploy_host['address'],'user':deploy_host['user'],'identityfile':str(key),'identitiesonly':'yes','batchmode':'yes','forwardagent':'no','stricthostkeychecking':'yes','userknownhostsfile':str(known),'globalknownhostsfile':'/dev/null','preferredauthentications':'publickey'}
    actual={}
    for line in config.read_text().splitlines():
        fields=shlex.split(line,comments=True)
        if not fields:continue
        if len(fields)!=2 or fields[0].lower() in actual:raise ValueError('Ambiguous runner SSH configuration')
        actual[fields[0].lower()]=fields[1]
    if actual!=expected:raise ValueError('Runner SSH configuration changed or is not strictly pinned')
    fields=known.read_text().split()
    if len(fields)!=3 or fields[0]!=deploy_host['alias']+','+deploy_host['address'] or fields[1]!='ssh-ed25519':raise ValueError('Unexpected VM host-key record')
    fingerprint='SHA256:'+base64.b64encode(hashlib.sha256(base64.b64decode(fields[2],validate=True)).digest()).decode().rstrip('=')
    if fingerprint!=deploy_host['host_key_fingerprint']:raise ValueError('VM SSH fingerprint mismatch')


def ssh_args(command):
    if INSTANCE is None:raise ValueError('Private instance profile must be loaded before SSH transport')
    return ['ssh','-F',str(SSH),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no',HOST,command]


REMOTE_STDIN_BOOTSTRAP="import sys;exec(compile(sys.stdin.buffer.readline().decode('utf-8'),'<mcp-controller>','exec'))"


def remote(action,data=None):
    source=remote_source()
    if '\n' in source:raise ValueError('Remote controller source must occupy one line')
    argv=ssh_args(shlex.join(['python3','-c',REMOTE_STDIN_BOOTSTRAP,action,encode_instance_profile(INSTANCE)]))
    payload=source+'\n'+('' if data is None else json.dumps(data))
    r=subprocess.run(argv,input=payload,text=True,capture_output=True,timeout=900)
    if r.returncode:raise RuntimeError('VM '+action+' refused; '+r.stderr.strip()[:300])
    return json.loads(r.stdout)


@contextlib.contextmanager
def lock():
    source=remote_source()
    if '\n' in source:raise ValueError('Remote controller source must occupy one line')
    p=subprocess.Popen(ssh_args(shlex.join(['python3','-c',REMOTE_STDIN_BOOTSTRAP,'lock',encode_instance_profile(INSTANCE)])),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        p.stdin.write(source+'\n');p.stdin.flush()
        if not select.select([p.stdout],[],[],15)[0] or p.stdout.readline().strip()!='LOCKED':raise RuntimeError('VM deployment lock unavailable')
        yield
        if p.poll() is not None:raise RuntimeError('VM deployment lock connection was lost')
    finally:
        p.stdin.close()
        try:p.wait(timeout=10)
        except subprocess.TimeoutExpired:p.terminate();p.wait(timeout=5)


def remote_source():
    bootstrap='import sys,types\n'
    for name in ('instance_profile','coordination_policy','prepare_recovery_generation','devsy_vm_bootstrap','scope_binding_rebind','bridge_kubectl_path','compose_control','native_drift','job_app_route_probe','job_app_executor','job_app_vm_runtime','job_app_socket_cutover'):
        source=(ROOT/'scripts'/(name+'.py')).read_text()
        bootstrap+=('_module=types.ModuleType('+repr(name)+')\n'
                    +'_module.__file__='+repr(str(ROOT/'scripts'/(name+'.py')))+'\n'
                    +'sys.modules['+repr(name)+']=_module\n'
                    +'exec('+repr(source)+',_module.__dict__)\n')
    source=bootstrap+(ROOT/'scripts/vm_deploy_host.py').read_text()
    payload=base64.b64encode(zlib.compress(source.encode(),9)).decode()
    return f"import base64,zlib;exec(compile(zlib.decompress(base64.b64decode({payload!r})), '<mcp-private-vm>', 'exec'))"


def devsy_payload():
    """Ship only reviewed nonsecret Devsy policy and source inputs to the VM boundary."""
    scripts = str(Path(VMROOT) / "scripts")
    starter = (
        "#!/usr/bin/env python3\n"
        "import sys\n"
        "sys.path.insert(0, " + repr(scripts) + ")\n"
        "from host_devsy_service import main\n"
        "raise SystemExit(main())\n"
    )
    return {
        "policy": json.loads((ROOT / "config/devsy-vm-bootstrap.json").read_text()),
        "unit_template": (ROOT / "config/codex-control-plane-devsy.service.in").read_text(),
        "starter_source": starter,
    }


def profile():
    if INSTANCE is None:raise ValueError('Private instance profile must be loaded before rendering deployment configuration')
    vm=INSTANCE['vm'];native=Path(vm['native_ssh_dir']);devsy=vm['devsy']
    result = {'host':HOST,'network':vm['network'],'ssh_user':INSTANCE['deploy_host']['user'],'ssh_key':str(KEY),'ssh_known_hosts':str(KNOWN),'ssh_config':str(SSH),'state_dir':vm['state_dir'],'repo_dir':VMROOT,
            'cas_ssh_config_source':str(native/'ssh_config.native'),'cas_ssh_known_hosts_source':str(native/'known_hosts.native'),'cas_identity_source':str(native/'identity'),
            'devsy':devsy}
    if 'cas_coordination_policy_dir' in vm:
        result['cas_coordination_policy_dir'] = vm['cas_coordination_policy_dir']
    return result


def coordination_policy_override(directory):
    """Overlay only the owner-selected policy directory without rewriting its profile."""
    if directory is None or directory == '':
        return
    if INSTANCE is None:
        raise ValueError('Private instance profile must be loaded before policy opt-in')
    selected = copy.deepcopy(INSTANCE)
    selected['vm']['cas_coordination_policy_dir'] = directory
    configure_instance(selected)


def install_coordination_policy(path):
    if INSTANCE is None or 'cas_coordination_policy_dir' not in INSTANCE['vm']:
        raise ValueError('CAS coordination policy directory is not opted in')
    raw = coordination_policy.read_file(path, owner=os.geteuid())
    return remote('coordination-policy-install', {'policy_json': raw.decode('utf-8')})


def require_coordination_policy(current):
    recorded = current.get('cas_coordination_policy_dir')
    desired = INSTANCE['vm'].get('cas_coordination_policy_dir')
    if recorded is not None and recorded != desired:
        raise ValueError('Existing CAS coordination policy must be preserved; supply its --cas-coordination-policy-dir')


def generation_configuration(directory, generation):
    recorded = generation.get('cas_coordination_policy_dir')
    if recorded is None and 'cas_coordination_policy_dir' not in INSTANCE['vm']:
        return configuration(directory, generation['manifest'])
    return configuration(directory, generation['manifest'], coordination_policy_dir=recorded)


def kamal(config,operation,name):
    # Public images only. Never run the unrelated top-level app/proxy/registry commands.
    if operation not in ('boot','reboot','start','stop','details') or name not in (*ORDER,*MEMORYD_ORDER):raise ValueError('Unsupported Kamal operation')
    docker_config=remote('anonymous-docker-config')['path']
    env={**os.environ,'BUNDLE_GEMFILE':str(ROOT/'Gemfile.deploy'),'KAMAL_PUBLIC_DOCKER_CONFIG':docker_config}
    r=subprocess.run(['bundle','exec','ruby',str(ROOT/'scripts/kamal_anonymous.rb'),'accessory',operation,name,'--config-file',str(config)],env=env,capture_output=True,text=True,timeout=300)
    if r.returncode:raise RuntimeError('Kamal accessory '+operation+' '+name+' failed; raw output withheld')


def _rollout_kamal_environment(docker_config, *, locked):
    expected=profile()['state_dir']+'/deployment/anonymous-docker-config'
    if docker_config!=expected:raise ValueError('Unexpected anonymous Docker config for MemoryD rollout')
    env={**os.environ,'BUNDLE_GEMFILE':str(ROOT/'Gemfile.deploy'),
         'KAMAL_PUBLIC_DOCKER_CONFIG':docker_config}
    env.pop('KAMAL_LOCK',None)
    if locked:env['KAMAL_LOCK']='true'
    return env


def kamal_rollout_reboot(config, rollout_id, docker_config, *, accessory='memoryd-mcp'):
    """Run one MemoryD accessory reboot under our verified persistent Kamal lock."""
    if not re.fullmatch(r'[a-f0-9]{32}',str(rollout_id)):
        raise ValueError('MemoryD rollout identity is invalid')
    if accessory not in ('memoryd','memoryd-mcp'):
        raise ValueError('Unsupported MemoryD rollout accessory')
    env=_rollout_kamal_environment(docker_config,locked=True)
    remote('memoryd-rollout-lock-check',{'rollout_id':rollout_id})
    argv=['bundle','exec','ruby',str(ROOT/'scripts/kamal_anonymous.rb'),
          'accessory','reboot',accessory,'--config-file',str(config)]
    try:result=subprocess.run(argv,env=env,capture_output=True,text=True,timeout=300)
    except (subprocess.TimeoutExpired,OSError):
        raise RuntimeError('MemoryD accessory reboot outcome unknown; retain fences and reconcile before retry') from None
    if result.returncode:
        raise RuntimeError('MemoryD accessory reboot outcome unknown; retain fences and reconcile before retry')


def kamal_rollout_switch_backend(config, rollout_id, docker_config, *, phase, backup_sha256, release_image):
    """Switch the prepared volume without releasing the lock or fence."""
    backend=json.loads(config.read_text())['accessories']['memoryd']
    if backend['volumes']!=[f'codex-memoryd-{rollout_id}-{phase}:/data']:
        raise ValueError('MemoryD cutover config volume does not match the fenced phase')
    data={'rollout_id':rollout_id,'phase':phase,'image':backend['image'],
          'backup_sha256':backup_sha256,'release_image':release_image}
    if remote('memoryd-rollout-backend-prepare',data).get('status')!='switch-recorded':
        raise ValueError('MemoryD backend switch was not authorized')
    kamal_rollout_reboot(config,rollout_id,docker_config,accessory='memoryd')
    remote('wait',{'owner':'kamal','service':'memoryd'})
    result=remote('memoryd-rollout-backend-verify',data)
    if result.get('status')!='verified-fenced':
        raise ValueError('MemoryD backend switch was not verified')
    return result


def kamal_rollout_complete_backend(config, rollout_id, docker_config, *, phase, backup_sha256, release_image):
    """Apply a prepared switch and finalize while the protected caller holds the VM lock."""
    kamal_rollout_switch_backend(config,rollout_id,docker_config,phase=phase,
                                 backup_sha256=backup_sha256,release_image=release_image)
    data={'rollout_id':rollout_id}
    result=remote('memoryd-rollout-finish',data)
    expected='complete' if phase=='candidate' else 'aborted'
    if result.get('status')!=expected or result.get('identity_preserved') is not True:
        raise ValueError('MemoryD backend finish was not verified')
    if remote('memoryd-rollout-release-check',data).get('safe_to_release') is not True:
        raise ValueError('MemoryD backend lock cannot be released')
    kamal_rollout_lock(config,'release',rollout_id,docker_config)
    return result


def protected_memoryd_backend_switch(args):
    from kamal_model import render_memoryd_cutover

    phase=args.memoryd_backend_phase
    if (args.local or LOCAL_CONFIGURED or not _private_memoryd_dispatch(
            os.environ, 'memoryd-backend-migration.yml') or not args.approve_memoryd_backend
            or not re.fullmatch(r'[a-f0-9]{32}', args.rollout_id or '')
            or not re.fullmatch(r'sha256:[a-f0-9]{64}', args.memoryd_release_digest or '')
            or phase not in ('prepare','candidate','rollback')
            or (bool(args.memoryd_backup_sha256) if phase=='prepare'
                else not re.fullmatch(r'[a-f0-9]{64}', args.memoryd_backup_sha256 or ''))
            or not re.fullmatch(r'[a-f0-9]{64}', args.memoryd_adapter_sha256 or '')):
        raise ValueError('MemoryD backend switch requires the approved private dispatch and exact pins')
    release_image='ghcr.io/joshyorko/codex-memoryd@'+args.memoryd_release_digest
    data={'rollout_id':args.rollout_id}
    controller_sha=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    if phase=='prepare':
        with lock(), tempfile.TemporaryDirectory(prefix='mcp-memoryd-prepare-') as directory:
            current=remote('current')
            health=remote('memoryd-health')
            if health.get('status')!='PASS' or health.get('adapter_sha256')!=args.memoryd_adapter_sha256:
                raise ValueError('MemoryD prepare requires the reviewed live adapter pin')
            prior={'status':'captured','backend_image':health['memoryd_image'],
                   'adapter_image':health['adapter_image'],'adapter_sha256':args.memoryd_adapter_sha256}
            _,rollback=render_memoryd_cutover(
                profile(),current['manifest'],prior=prior,release_image=release_image,
                adapter_sha256=args.memoryd_adapter_sha256,migration_id=args.rollout_id)
            config=Path(directory)/'memoryd.json'
            config.write_text(rollback)
            config.chmod(0o600)
            docker_config=remote('anonymous-docker-config')['path']
            kamal_rollout_lock(config,'acquire',args.rollout_id,docker_config)
            fenced=remote('memoryd-rollout-backend-begin',{
                **data,'adapter_sha256':args.memoryd_adapter_sha256,
                'controller_sha':controller_sha,'release_image':release_image})
            if fenced.get('status')!='fenced':
                raise ValueError('MemoryD backend fence was not verified')
            result=remote('memoryd-rollout-backend-restore',data)
            if (result.get('status')!='prepared' or result.get('rollout_id')!=args.rollout_id
                    or result.get('identity_preserved') is not True):
                raise ValueError('MemoryD backend preparation was not verified')
            return result
    with memoryd_rollout_recovery_lock(args.rollout_id), tempfile.TemporaryDirectory(prefix='mcp-memoryd-backend-') as directory:
        baseline=remote('memoryd-rollout-backend-baseline',data)
        if (baseline['candidate_adapter_sha256']!=args.memoryd_adapter_sha256
                or baseline['controller_sha']!=controller_sha):
            raise ValueError('MemoryD adapter or controller pin differs from the fenced rollout')
        candidate,rollback=render_memoryd_cutover(
            profile(),baseline['manifest'],prior=baseline['prior'],
            release_image=release_image,
            adapter_sha256=args.memoryd_adapter_sha256,migration_id=args.rollout_id)
        config=Path(directory)/'memoryd.json'
        config.write_text(candidate if args.memoryd_backend_phase=='candidate' else rollback)
        config.chmod(0o600)
        return kamal_rollout_complete_backend(
            config,args.rollout_id,baseline['docker_config'],phase=phase,
            backup_sha256=args.memoryd_backup_sha256,release_image=release_image)


def kamal_rollout_lock(config, operation, rollout_id, docker_config):
    if operation not in ('acquire','release') or not re.fullmatch(r'[a-f0-9]{32}',str(rollout_id)):
        raise ValueError('MemoryD rollout Kamal lock request is invalid')
    env=_rollout_kamal_environment(docker_config,locked=False)
    if operation=='release':remote('memoryd-rollout-lock-check',{'rollout_id':rollout_id})
    argv=['bundle','exec','ruby',str(ROOT/'scripts/kamal_anonymous.rb'),'lock',operation]
    if operation=='acquire':argv+=['--message','memoryd-adapter-rollout:'+rollout_id]
    argv+=['--config-file',str(config)]
    try:result=subprocess.run(argv,env=env,capture_output=True,text=True,timeout=90)
    except (subprocess.TimeoutExpired,OSError):
        raise RuntimeError('MemoryD rollout Kamal lock outcome unknown; inspect before retry') from None
    if result.returncode:
        raise RuntimeError('MemoryD rollout Kamal lock outcome unknown; inspect before retry')


@contextlib.contextmanager
def memoryd_rollout_recovery_lock(rollout_id):
    if not re.fullmatch(r'[a-f0-9]{32}',str(rollout_id)):
        raise ValueError('MemoryD rollout identity is invalid')
    source=remote_source()
    argv=ssh_args(shlex.join(['python3','-c',REMOTE_STDIN_BOOTSTRAP,'memoryd-rollout-lock',
                              encode_instance_profile(INSTANCE)]))
    process=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        process.stdin.write(source+'\n'+json.dumps({'rollout_id':rollout_id})+'\n');process.stdin.flush()
        if not select.select([process.stdout],[],[],15)[0] or process.stdout.readline().strip()!='LOCKED':
            raise RuntimeError('MemoryD rollout recovery lock unavailable')
        yield
        if process.poll() is not None:raise RuntimeError('MemoryD rollout recovery lock was lost')
    finally:
        process.stdin.close()
        try:process.wait(timeout=10)
        except subprocess.TimeoutExpired:process.terminate();process.wait(timeout=5)


_PROFILE_POLICY = object()
_JOB_ORIGINS_DEFAULT = object()


def configuration(directory,manifest,*,allow_memoryd_mcp=True,memoryd_recovery=None,coordination_policy_dir=_PROFILE_POLICY,cas_retired=False,job_app_origins=_JOB_ORIGINS_DEFAULT,memoryd_writer=False,job_app_executor_loopback=False):
    selected = profile()
    if coordination_policy_dir is not _PROFILE_POLICY:
        selected.pop('cas_coordination_policy_dir', None)
        if coordination_policy_dir is not None:
            selected['cas_coordination_policy_dir'] = coordination_policy_dir
    if job_app_origins is _JOB_ORIGINS_DEFAULT:
        job_app_origins=None
        desired=remote('job-app-origin-policy')
        if desired.get('socket_cutover') in {'pending','accepted'}:
            raise ValueError('Recover the socket route before a generic Executor replacement')
        if desired.get('enabled') is True:
            gateway=selected['network']['gateway']
            job_app_origins={'tracker':f'http://{gateway}:8091','easy_apply':f'http://{gateway}:8092'}
    params = dict(allow_memoryd_mcp=allow_memoryd_mcp, memoryd_recovery=memoryd_recovery, cas_retired=cas_retired)
    if memoryd_writer:
        params['memoryd_writer'] = True
    if job_app_origins is not None:
        params['job_app_origins'] = job_app_origins
    if job_app_executor_loopback:
        params['job_app_executor_loopback'] = True
    p=Path(directory)/'deploy.yml';p.write_text(render(selected,manifest,**params));p.chmod(0o600);return p


def native_codex_tuple(args, *, require_valid=True):
    """Return an explicit operator-supplied target/thread/worktree tuple."""
    values = [getattr(args, name, None) for name in (
        "native_target", "native_cwd", "native_thread_id")]
    values = [value or None for value in values]
    if not any(values):
        return None
    target, cwd, thread_id = values
    valid = (all(isinstance(value, str) and value for value in values)
             and bool(re.fullmatch(r"[a-z][a-z0-9-]{0,62}", target)))
    if valid:
        path = PurePosixPath(cwd)
        valid = (path.is_absolute() and ".." not in path.parts and str(path) == cwd
                 and not any(ord(char) < 32 for char in cwd)
                 and bool(re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", thread_id)))
    if not valid and require_valid:
        raise ValueError("native Codex tuple must explicitly bind a safe target name, cwd, and thread id")
    return {"target": target, "cwd": cwd, "thread_id": thread_id}


def smoke_request(native_tuple, *, require_native=False):
    return {"native_codex": native_tuple, "require_native": bool(require_native)}


def resolve_native_acceptance(native_tuple):
    if native_tuple is not None:
        return native_tuple
    saved = remote('native-acceptance')
    try:
        if not isinstance(saved, dict) or set(saved) != {'target', 'cwd', 'thread_id'}:
            raise ValueError('missing acceptance')
        return native_codex_tuple(argparse.Namespace(
            native_target=saved['target'], native_cwd=saved['cwd'],
            native_thread_id=saved['thread_id']))
    except ValueError:
        raise RuntimeError('Native acceptance is not configured: supply NATIVE_TARGET, NATIVE_CWD and NATIVE_THREAD_ID once to save verified VM settings') from None


def smoke(native_tuple, *, require_native=False):
    result = remote("smoke", smoke_request(native_tuple, require_native=require_native))
    if require_native and result.get("native_read", {}).get("status") != "PASS":
        raise RuntimeError("Qualified native read failed; production changes were not started")
    return result


def scope_binding_operation(native_tuple, source_sha, *, apply=False, bridge_path=False):
    """Keep the deployed source and all Kamal accessories untouched."""
    approval_file = 'config/issue27-bridge-kubectl-path.json' if bridge_path else 'config/issue27-scope-binding-rebind.json'
    approval = json.loads((ROOT / approval_file).read_text())
    before = remote('snapshot')
    current = remote('current')
    if (before.get('authority') != 'kamal' or before.get('tunnel_count') != 1
            or not current or current.get('identity') != before.get('identity')
            or before.get('source_sha') != approval['host_apply_source_sha']
            or current.get('source_sha') != before.get('source_sha')):
        raise ValueError('Scope repair requires the recorded healthy Kamal identity')
    remote('lifecycle-check')
    remote('profile')
    smoke(native_tuple, require_native=True)
    payload = {**devsy_payload(),
               'approval': approval,
               'scope_document': json.loads((ROOT / 'docs/devsy-worker-scope.proposed.json').read_text())}
    action = ('devsy-bridge-path-apply' if apply else 'devsy-bridge-path-check') if bridge_path else (
        'devsy-scope-rebind' if apply else 'devsy-scope-rebind-check')
    if apply:
        payload.update(approved=True, controller_sha=source_sha)
    result = remote(action, payload)
    after = remote('snapshot')
    if after != before:
        raise RuntimeError('Control-plane snapshot changed during scope repair; stop and inspect receipt')
    remote('lifecycle-check')
    smoke(native_tuple, require_native=True)
    return {**result, 'native_read': 'PASS', 'accessories_unchanged': True,
            'identity_preserved': True, 'source_unchanged': True}


def _devsy_plan_fingerprint(plan):
    return {key: plan.get(key) for key in (
        "tap_revision", "devsy_current_version", "provider", "systemd_unit",
        "bridge_starter", "service_active", "service_enabled")}


def _devsy_plan_fingerprint_differences(before, after):
    before_fingerprint = _devsy_plan_fingerprint(before)
    after_fingerprint = _devsy_plan_fingerprint(after)
    return [key for key in before_fingerprint
            if before_fingerprint[key] != after_fingerprint[key]]


def _host_devsy_apply_failure_code(error):
    """Expose only the VM bootstrap's allowlisted phase and safe error category."""
    detail = str(error)
    boundary = "Deployment boundary refused: "
    if boundary in detail:
        detail = detail.split(boundary, 1)[1]
    if detail == (
            "Devsy apply stopped before provider or Devsy changes; "
            "staged kubectl rollback failed"):
        return "kubectl-staging:rollback-failed"

    preflight_prefixes = (
        "Devsy apply stopped before provider or Devsy changes: ",
        "ROR admission preflight is blocked: ",
    )
    preflight_reason = None
    for prefix in preflight_prefixes:
        if detail.startswith(prefix):
            preflight_reason = detail[len(prefix):]
            break
    if preflight_reason is not None:
        if preflight_reason.startswith("ROR admission preflight remains blocked: "):
            preflight_reason = preflight_reason[
                len("ROR admission preflight remains blocked: "):]
        rollback_suffix = "; staged kubectl was rolled back"
        if preflight_reason.endswith(rollback_suffix):
            preflight_reason = preflight_reason[:-len(rollback_suffix)]
        preflight_codes = {
            "pinned Kubernetes kubectl source is unavailable": "kubectl-download:source-unavailable",
            "pinned Kubernetes kubectl download timed out": "kubectl-download:timeout",
            "pinned kubectl source URL is invalid": "kubectl-download:source-policy-invalid",
            "pinned kubectl does not support this Linux architecture": "kubectl-download:architecture-unsupported",
            "pinned Kubernetes kubectl exceeds its size limit": "kubectl-artifact:size-limit",
            "pinned Kubernetes kubectl checksum mismatch": "kubectl-artifact:checksum-mismatch",
            "kubectl candidate failed pinned source/hash validation": "kubectl-path:untrusted-existing",
            "installed pinned kubectl failed source/hash verification": "kubectl-path:verification-failed",
            "pinned kubectl is missing; ROR admission preflight was not run": "kubectl-path:missing-after-staging",
            "ROR Kubernetes authentication failed": "ror-kubectl:authentication",
            "ROR Kubernetes authorization failed": "ror-kubectl:authorization",
            "ROR Kubernetes connection failed": "ror-kubectl:connection",
            "ROR Kubernetes connection timed out": "ror-kubectl:connection-timeout",
            "ROR Kubernetes admission request rejected": "ror-admission:rejected",
            "ROR Kubernetes command failed; raw output withheld": "ror-kubectl:unclassified",
            "authorized ROR namespace devsy is unavailable": "ror-admission:namespace-unavailable",
            "ROR devsy quota or LimitRange changed; resource admission needs review": "ror-admission:constraints-changed",
            "ROR has no ready worker node matching the Devsy selector": "ror-admission:no-ready-worker",
            "ROR worker allocatable capacity cannot admit the bounded Devsy request": "ror-admission:capacity-insufficient",
            "ROR default storage class drift; PVC admission needs review": "ror-admission:storage-class-drift",
            "ROR returned invalid Kubernetes inventory": "ror-admission:invalid-inventory",
        }
        return preflight_codes.get(preflight_reason, "preflight:unclassified")

    marker = "Devsy apply failed at "
    if not detail.startswith(marker):
        return "unclassified"
    rest = detail[len(marker):]
    phase = rest.split(":", 1)[0].split(";", 1)[0]
    allowed_phases = {
        "stop-service", "homebrew", "tap", "devsy-install", "provider-config",
        "provider-readback", "bridge-starter", "systemd-unit", "service-start",
        "live-verification", "receipt",
    }
    if phase not in allowed_phases:
        return "unclassified"

    reason = rest.split(": ", 1)[1].split("; ", 1)[0] if ": " in rest else ""
    reason_codes = {
        "ROR provider readback did not match the approved resource policy": "provider-policy-mismatch",
        "running host kubectl failed pinned version/checksum verification": "kubectl-checksum-mismatch",
        "systemd unit readback did not match the managed unit": "systemd-unit-mismatch",
        "systemd Devsy unit identity or health readback failed": "systemd-unit-health",
        "running bridge does not use the tap-managed Devsy binary": "bridge-binary-binding",
        "running bridge Devsy binary failed version/checksum verification": "bridge-binary-checksum",
        "running bridge process identity did not match its receipt": "bridge-process-identity",
        "Host Devsy bridge health identity check failed": "bridge-health-identity",
        "VM Devsy bootstrap command failed; raw output withheld": "host-command-failed",
    }
    return f"{phase}:{reason_codes[reason]}" if reason in reason_codes else phase


def _host_tap_control_plane_guard(native_tuple):
    before = remote("snapshot")
    if before.get("authority") != "kamal" or before.get("tunnel_count") != 1:
        raise ValueError("Homebrew tap operation requires the healthy Kamal owner and one tunnel client")
    remote("lifecycle-check")
    current = remote("current")
    if (not isinstance(current, dict) or current.get("authority") != "kamal"
            or current.get("identity") != before.get("identity")):
        raise ValueError("Homebrew tap operation requires the recorded healthy Kamal generation")
    smoke(native_tuple, require_native=True)
    return before


def _verify_host_tap_control_plane(before, native_tuple):
    remote("lifecycle-check")
    after = remote("snapshot")
    if (after.get("authority") != "kamal"
            or after.get("identity") != before.get("identity")
            or after.get("inventory") != before.get("inventory")
            or after.get("source_sha") != before.get("source_sha")
            or after.get("tunnel_count") != 1):
        raise RuntimeError("Homebrew tap operation changed control-plane identity, source or accessories")
    smoke(native_tuple, require_native=True)
    return after


def _check_host_tap_reconciliation(native_tuple):
    before = _host_tap_control_plane_guard(native_tuple)
    plan = remote("devsy-tap-reconcile-plan", devsy_payload())
    after = _verify_host_tap_control_plane(before, native_tuple)
    return {"operation": "devsy-tap-reconcile-check", "ready": plan.get("ready") is True,
            "plan": plan, "identity_preserved": True,
            "accessories_unchanged": True, "source_unchanged": True,
            "tunnel_count": after["tunnel_count"], "mutated": False}


def _reconcile_host_tap(native_tuple, source_sha, github_run_id, github_run_attempt):
    payload = devsy_payload()
    before = _host_tap_control_plane_guard(native_tuple)
    plan = remote("devsy-tap-reconcile-plan", payload)
    if plan.get("ready") is not True:
        raise ValueError("Homebrew tap reconciliation plan is blocked: "
                         + str(plan.get("reason", "no ready plan returned")))
    run_identity = {"github_run_id": github_run_id,
                    "github_run_attempt": github_run_attempt}
    phase = "host-tap-reconciliation"
    changed = False
    try:
        result = remote("devsy-tap-reconcile", {
            **payload, "approved": True, "source_sha": source_sha, **run_identity,
        })
        if (result.get("operation") != "devsy-tap-reconcile"
                or result.get("status") not in ("completed", "already-reconciled")
                or type(result.get("changed")) is not bool):
            raise RuntimeError("Host tap reconciliation receipt was invalid")
        changed = result["changed"]
        phase = "tap-receipt-check"
        verified = remote("devsy-tap-reconcile-plan", payload)
        if (verified.get("ready") is not True
                or verified.get("status") != "already-reconciled"):
            raise RuntimeError("Host tap reconciliation receipt did not match the live tap")
        phase = "control-plane-check"
        after = _verify_host_tap_control_plane(before, native_tuple)
        return {"operation": "devsy-tap-reconcile", "host_tap": result,
                "verified_plan": verified, "identity_preserved": True,
                "accessories_unchanged": True, "source_unchanged": True,
                "tunnel_count": after["tunnel_count"], "native_read": "PASS"}
    except Exception as error:
        if changed:
            try:
                rollback = remote("devsy-tap-rollback", {
                    **payload, "approved": True, **run_identity,
                })
                if rollback.get("restored") is not True:
                    raise RuntimeError("protected rollback receipt was invalid")
            except Exception:
                raise RuntimeError("Homebrew tap reconciliation failed at " + phase
                                   + "; protected tap rollback FAILED; operator recovery required") from None
            raise RuntimeError("Homebrew tap reconciliation failed at " + phase
                               + "; protected tap rollback restored the observed tap") from None
        failure = str(error) if isinstance(error, (RuntimeError, ValueError)) else type(error).__name__
        raise RuntimeError("Homebrew tap reconciliation failed at " + phase + ": " + failure) from None


def _check_host_tap_rollback(native_tuple, github_run_id, github_run_attempt):
    before = _host_tap_control_plane_guard(native_tuple)
    plan = remote("devsy-tap-rollback-plan", {
        **devsy_payload(), "github_run_id": github_run_id,
        "github_run_attempt": github_run_attempt,
    })
    after = _verify_host_tap_control_plane(before, native_tuple)
    return {"operation": "devsy-tap-rollback-check", "ready": plan.get("ready") is True,
            "plan": plan, "identity_preserved": True,
            "accessories_unchanged": True, "source_unchanged": True,
            "tunnel_count": after["tunnel_count"], "mutated": False}


def _rollback_host_tap(native_tuple, github_run_id, github_run_attempt):
    payload = devsy_payload()
    before = _host_tap_control_plane_guard(native_tuple)
    run_identity = {"github_run_id": github_run_id,
                    "github_run_attempt": github_run_attempt}
    plan = remote("devsy-tap-rollback-plan", {**payload, **run_identity})
    if plan.get("ready") is not True:
        raise ValueError("Homebrew tap rollback plan is blocked: "
                         + str(plan.get("reason", "no ready rollback plan returned")))
    restored = remote("devsy-tap-rollback", {
        **payload, "approved": True, **run_identity,
    })
    if restored.get("restored") is not True:
        raise RuntimeError("Host tap rollback receipt was invalid")
    after = _verify_host_tap_control_plane(before, native_tuple)
    return {"operation": "devsy-tap-rollback", "host_tap": restored,
            "identity_preserved": True, "accessories_unchanged": True,
            "source_unchanged": True, "tunnel_count": after["tunnel_count"],
            "native_read": "PASS"}


def _attested_missing_kubectl_plan(plan, policy):
    """Allow only the exact pinned-tool absence that apply can safely stage."""
    if not isinstance(plan, dict) or not isinstance(policy, dict):
        return False
    configured = policy.get("kubectl")
    observation = plan.get("observed")
    changes = plan.get("changes")
    if (not isinstance(configured, dict) or not isinstance(observation, dict)
            or not isinstance(changes, list)):
        return False
    observed = observation.get("kubectl")
    if not isinstance(observed, dict):
        return False
    architecture = observed.get("platform")
    if architecture != "x86_64":
        return False
    expected_hash = configured.get("artifact_sha256", {}).get(architecture)
    if not isinstance(expected_hash, str) or not re.fullmatch(r"[a-f0-9]{64}", expected_hash):
        return False
    return (
        plan.get("ready") is False
        and plan.get("status") == "blocked"
        and plan.get("cluster") == {
            "ready": False, "status": "blocked",
            "reason": MISSING_KUBECTL_REASON,
        }
        and "install-pinned-kubectl" in changes
        and observed == {
            "status": "missing", "platform": architecture,
            "version": configured.get("version"), "sha256": None,
            "target_sha256": expected_hash,
            "install_location": configured.get("install_location"),
            "managed_path_present": False,
        }
    )


def _apply_host_devsy(native_tuple, source_sha):
    payload = devsy_payload()
    before = remote("snapshot")
    if before.get("authority") != "kamal" or before.get("tunnel_count") != 1:
        raise ValueError("Host Devsy apply requires the healthy Kamal owner and one tunnel client")
    remote("lifecycle-check")
    current = remote("current")
    if (not isinstance(current, dict) or current.get("authority") != "kamal"
            or current.get("identity") != before.get("identity")):
        raise ValueError("Host Devsy apply requires the recorded healthy Kamal generation")
    previous = remote("previous")
    plan_before = remote("devsy-plan", payload)
    if (plan_before.get("ready") is not True or plan_before.get("status") == "blocked") and not (
            _attested_missing_kubectl_plan(plan_before, payload["policy"])):
        raise ValueError("Host Devsy plan is blocked; no source or host changes were started")
    smoke(native_tuple, require_native=True)
    old_source_sha = before["source_sha"]
    changed = False
    phase = "source-sync"
    try:
        sync_source(source_sha)
        phase = "host-apply"
        applied = remote("devsy-apply", {
            **payload, "approved": True, "source_sha": source_sha,
        })
        if applied.get("operation") != "apply" or type(applied.get("changed")) is not bool:
            raise RuntimeError("Host Devsy apply receipt was invalid")
        changed = applied["changed"]
        phase = "drift-check"
        verified = remote("devsy-check", payload)
        if verified.get("status") != "current":
            raise RuntimeError("Host Devsy drift check failed")
        phase = "control-plane-check"
        after = remote("snapshot")
        if (after.get("identity") != before.get("identity")
                or after.get("inventory") != before.get("inventory")
                or after.get("tunnel_count") != 1
                or after.get("authority") != "kamal"):
            raise RuntimeError("control-plane identity or accessory state changed")
        phase = "native-acceptance"
        smoke(native_tuple, require_native=True)
        generation = dict(current)
        generation.update(authority="kamal", source_sha=source_sha,
                          identity=after["identity"])
        if not generation.get("publication_proof"):
            generation["publication_proof"] = prove_images(generation["manifest"], generation)
        phase = "generation-commit"
        remote("commit", generation)
        return {"operation": "devsy-apply", "source_sha": source_sha,
                "host_devsy": applied, "drift_check": "PASS",
                "native_read": "PASS", "identity_preserved": True,
                "accessories_unchanged": True,
                "rollback_ready": bool(applied.get("rollback_ready", not changed))}
    except Exception as error:
        host_apply_failure = (
            _host_devsy_apply_failure_code(error) if phase == "host-apply" else None
        )
        rollback_stage = "source-restore"
        rollback_failures = []
        try:
            try:
                sync_source(old_source_sha)
            except Exception:
                rollback_failures.append("source-restore")
            if changed:
                rollback_stage = "host-devsy-restore"
                remote("devsy-rollback", payload)
            rollback_stage = "control-plane-snapshot"
            restored = remote("snapshot")
            if (not isinstance(restored, dict)
                    or restored.get("source_sha") != old_source_sha
                    or restored.get("identity") != before.get("identity")
                    or restored.get("inventory") != before.get("inventory")
                    or restored.get("tunnel_count") != 1):
                rollback_failures.append("control-plane-snapshot")
            rollback_stage = "devsy-plan"
            plan_restored = remote("devsy-plan", payload)
            if not isinstance(plan_restored, dict):
                rollback_failures.append("devsy-plan:unavailable")
            else:
                plan_differences = _devsy_plan_fingerprint_differences(
                    plan_before, plan_restored,
                )
                if plan_differences:
                    rollback_failures.append("devsy-plan:" + ",".join(plan_differences))
            if rollback_failures:
                rollback_stage = rollback_failures[-1]
                raise RuntimeError("rollback verification differed from the prior state")
            rollback_stage = "generation-commit"
            remote("rollback-commit", {"current": current, "previous": previous})
        except Exception:
            failed_stages = rollback_failures.copy()
            if rollback_stage not in failed_stages:
                failed_stages.append(rollback_stage)
            failure_label = ("; host-apply-phase=" + host_apply_failure
                             if host_apply_failure else "")
            raise RuntimeError("Host Devsy apply failed at " + phase + failure_label
                               + "; automatic rollback FAILED at " + ",".join(failed_stages)
                               + "; operator recovery required") from None
        failure_label = ("; host-apply-phase=" + host_apply_failure
                         if host_apply_failure else "")
        raise RuntimeError("Host Devsy apply failed at " + phase + failure_label
                           + "; previous host state restored") from None


def _rollback_host_devsy(native_tuple):
    payload = devsy_payload()
    before = remote("snapshot")
    if before.get("authority") != "kamal" or before.get("tunnel_count") != 1:
        raise ValueError("Host Devsy rollback requires the healthy Kamal owner and one tunnel client")
    remote("lifecycle-check")
    current = remote("current")
    if (not isinstance(current, dict) or current.get("authority") != "kamal"
            or current.get("identity") != before.get("identity")):
        raise ValueError("Host Devsy rollback requires the recorded healthy Kamal generation")
    target = remote("devsy-rollback-plan", payload)
    target_sha = target.get("source_sha") if isinstance(target, dict) else None
    if not isinstance(target_sha, str) or not re.fullmatch(r"[a-f0-9]{40}", target_sha):
        raise ValueError("Host Devsy rollback plan is invalid")
    if not target.get("ready"):
        raise ValueError("Host Devsy rollback is not ready")

    sync_source(target_sha)
    restored = remote("devsy-rollback", payload)
    if restored.get("restored") is not True or restored.get("source_sha") != target_sha:
        raise RuntimeError("Host Devsy rollback receipt was invalid")
    after = remote("snapshot")
    if (after.get("source_sha") != target_sha
            or after.get("identity") != before.get("identity")
            or after.get("inventory") != before.get("inventory")
            or after.get("tunnel_count") != 1
            or after.get("authority") != "kamal"):
        raise RuntimeError("Host Devsy rollback changed control-plane identity or accessory state")
    plan_after = remote("devsy-plan", payload)
    native = smoke(native_tuple)
    generation = dict(current)
    generation.update(authority="kamal", source_sha=target_sha,
                      identity=after["identity"])
    if not generation.get("publication_proof"):
        generation["publication_proof"] = prove_images(generation["manifest"], generation)
    remote("commit", generation)
    return {"operation": "devsy-rollback", "host_devsy": restored,
            "plan_after": plan_after, "native_read": native,
            "identity_preserved": True, "accessories_unchanged": True,
            "source_sha": target_sha}


def prove_images(manifest,current=None):
    recorded=(current or {}).get('publication_proof',{})
    result={};checked={}
    for name in ('cas','schema_proxy'):
        image=manifest['images'][name];old=recorded.get(name,{})
        matching=all(old.get(key)==image[key] for key in ('repository','revision','digest'))
        if matching and old.get('publisher_tag')=='sha-'+image['revision'] and re.fullmatch('[a-f0-9]{40}',old.get('current_main','')):
            result[name]=old;continue
        key=(image['repository'],image['revision'],image['digest'])
        if key not in checked:
            projected=copy.deepcopy(manifest)
            projected['images']['cas']=image;projected['images']['schema_proxy']=image
            checked[key]=verify_provenance(projected)['cas']
        result[name]=checked[key]
    return result


def sync_source(sha):
    if not re.fullmatch('[a-f0-9]{40}',sha):raise ValueError('Invalid immutable source SHA')
    command='cd '+shlex.quote(VMROOT)+' && test -z "$(git status --porcelain)" && git fetch origin main && git merge-base --is-ancestor '+sha+' origin/main && git checkout --detach '+sha
    r=subprocess.run(ssh_args(command),capture_output=True,text=True,timeout=60)
    if r.returncode:raise RuntimeError('Trusted VM source update refused')


def stop_owned(config):
    present=remote('inventory')['kamal_present']
    for name in reversed(ORDER):
        if name in present:kamal(config,'stop',name)
    remote('remove-kamal')


def restore(previous,directory,native_tuple=None):
    config=generation_configuration(directory,previous)
    current=remote('inventory')
    if current['kamal_present']:stop_owned(config)
    sync_source(previous['source_sha'])
    if previous['authority']=='compose':
        remote('devsy-restore')
        remote('remove-network')
        remote('set-current',previous)
        remote('compose-start')
    else:
        remote('network',profile()['network'])
        for name in ORDER:
            kamal(config,'reboot',name);remote('wait',{'owner':'kamal','service':name})
        remote('devsy-start')
    smoke(native_tuple)
    after=remote('snapshot')
    if after['identity']!=previous['identity']:raise RuntimeError('Rollback identity mismatch')
    remote('set-current',previous)
    return after


def restore_cas(previous,directory,native_tuple=None,*,before=None):
    config=generation_configuration(directory,previous)
    for service in ('schema-proxy','cas'):
        kamal(config,'reboot',service);remote('wait',{'owner':'kamal','service':service})
    smoke(native_tuple);after=remote('snapshot')
    if after['identity']!=previous['identity']:raise RuntimeError('CAS rollback identity mismatch')
    if after['source_sha']!=previous['source_sha']:raise RuntimeError('CAS rollback found source drift; full deployment reconciliation required')
    image_ids=remote('image-check',previous['manifest'])['image_ids']
    if any(after['inventory'][service]['image']!=image_ids[key]
           for service,key in (('cas','cas'),('schema-proxy','schema_proxy'))):
        raise RuntimeError('CAS rollback image verification failed')
    if before is not None:_assert_cas_pair_rollout(before,after,image_ids)
    remote('set-current',previous)
    return after


def _cas_qualification_snapshot(current):
    """Report only evidence committed with the actually deployed CAS generation."""
    manifest=current.get('manifest') if isinstance(current,dict) else None
    pin=(manifest or {}).get('images',{}).get('cas',{}) if isinstance(manifest,dict) else {}
    revision=pin.get('revision') if isinstance(pin,dict) else None
    evidence=current.get('cas_promotion') if isinstance(current,dict) else None
    if evidence is None:
        return {'status':'NOT_RECORDED','source_revision':revision,
                'qualified_methods':{},'withheld_methods':None}
    try:
        checked=cas_promotion.validate_deployment_evidence(evidence,manifest)
    except (ValueError,TypeError,KeyError):
        return {'status':'INVALID','source_revision':revision,
                'qualified_methods':{},'withheld_methods':None}
    qualification=checked['qualification']
    if checked['source_revision']!=revision:
        return {'status':'MISMATCH','source_revision':revision,
                'qualified_methods':{},'withheld_methods':None}
    return {'status':'QUALIFIED','source_revision':revision,
            'qualified_methods':qualification['method_verdicts'],
            'withheld_methods':qualification['withheld_methods'],
            'qualification_run_url':qualification['run_url'],
            'required_ci_url':qualification['required_ci_url']}


def _assert_cas_pair_rollout(before,after,image_ids):
    """Prove the pair changed while Executor and tunnel kept their container ids."""
    prior, current = before.get('inventory',{}), after.get('inventory',{})
    for service in ('executor','tunnel'):
        old,new=prior.get(service,{}),current.get(service,{})
        if (not old.get('container_id') or not new.get('container_id')
                or old.get('container_id')!=new.get('container_id')
                or old.get('started_at')!=new.get('started_at')
                or old.get('image')!=new.get('image')):
            raise RuntimeError('CAS promotion changed an unrelated service: '+service)
    for service,key in (('cas','cas'),('schema-proxy','schema_proxy')):
        old,new=prior.get(service,{}),current.get(service,{})
        if (not old.get('container_id') or not new.get('container_id')
                or old.get('container_id')==new.get('container_id')
                or old.get('started_at')==new.get('started_at')
                or new.get('image')!=image_ids.get(key) or new.get('state')!='running'
                or new.get('health')!='healthy'):
            raise RuntimeError('CAS promotion pair did not return healthy at the approved image')


def _cas_deployment_receipt(current,manifest,evidence,*,status,failure_reason=None,rollback_status=None):
    handoff=evidence.get('handoff',{}) if isinstance(evidence,dict) else {}
    qualification=handoff.get('qualification',{}) if isinstance(handoff,dict) else {}
    publication=handoff.get('publication',{}) if isinstance(handoff,dict) else {}
    run_id=os.environ.get('GITHUB_RUN_ID','')
    attempt=os.environ.get('GITHUB_RUN_ATTEMPT','')
    deploy_url=(f'https://github.com/joshyorko/mcp-tunnel-kit/actions/runs/{run_id}'
                + (f'/attempts/{attempt}' if attempt else '')) if re.fullmatch(r'[1-9][0-9]*',run_id) else None
    old_images=(current or {}).get('manifest',{}).get('images',{})
    old=old_images.get('cas',{})
    new=manifest.get('images',{}).get('cas',{})
    return {'schema_version':1,'status':status,'source_revision':new.get('revision'),
            'image_digest':new.get('digest'),'qualification_run_url':qualification.get('run_url'),
            'required_ci_url':qualification.get('required_ci_url'),
            'publisher_run_url':publication.get('run_url'),'deploy_run_url':deploy_url,
            'rollback_digest':old.get('digest'),'rollback_source_revision':old.get('revision'),
            'rollback_images':{key:copy.deepcopy(old_images.get(key,{})) for key in ('cas','schema_proxy')},
            'rollback_generation_source_sha':(current or {}).get('source_sha'),
            'rollback_status':rollback_status,'failure_reason':failure_reason}


def _verified_cas_candidate(current_manifest,manifest,evidence):
    """Resolve a merged, evidence-bearing CAS pin; never accept user-supplied pins."""
    from kamal_model import validate_manifest
    validate_manifest(current_manifest)
    validate_manifest(manifest)
    if manifest['images']['cas']!=manifest['images']['schema_proxy']:
        raise ValueError('Merged CAS/schema-proxy production pins are not a coherent pair')
    for name in ('executor','tunnel'):
        if current_manifest['images'][name]!=manifest['images'][name]:
            raise ValueError('CAS promotion changed unrelated production image: '+name)
    validated=cas_promotion.validate_deployment_evidence(evidence,manifest)
    handoff=validated['handoff']
    source_proof=cas_promotion.verify_handoff_source(handoff,validated['handoff_source'])
    if evidence.get('comparison',{}).get('schema_proxy_promoted_together') is not True:
        raise ValueError('CAS promotion evidence does not record the paired image update')
    checked_revisions=set()
    for key in ('cas','schema_proxy'):
        previous=current_manifest['images'][key]
        if previous['revision'] not in checked_revisions:
            cas_promotion.verify_candidate_is_current_or_newer(
                previous['revision'],manifest['images']['cas']['revision'])
            checked_revisions.add(previous['revision'])
        if (manifest['images']['cas']['revision']==previous['revision']
                and manifest['images']['cas']['digest']!=previous['digest']):
            raise ValueError('CAS source revision was republished with a different image digest')
    run_proof=cas_promotion.verify_action_runs(handoff)
    if (not isinstance(source_proof,dict) or not isinstance(run_proof,dict)
            or source_proof.get('artifact')!=validated['handoff_source'].get('artifact')
            or run_proof.get('publication_artifact')!=validated['handoff_source'].get('artifact')):
        raise ValueError('CAS publisher artifact no longer matches the reviewed handoff evidence')
    platform_proof=cas_promotion.verify_publisher(handoff)
    for key in ('cas','schema_proxy'):
        if (platform_proof[key].get('digest')!=manifest['images']['cas']['digest']
                or platform_proof[key].get('revision')!=manifest['images']['cas']['revision']
                or platform_proof[key].get('platform')!='linux/amd64'):
            raise ValueError('CAS publisher image proof does not match the merged image pair')
    return validated


def _sha256_file(path):
    digest=hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda:stream.read(1024*1024),b''):
            digest.update(chunk)
    return digest.hexdigest()


def _memory_public_handle(record_id):
    digest=hashlib.sha256(b'mr_\x1f'+record_id.strip().encode()).hexdigest()
    return 'mr_'+digest[:32]


def _memoryd_frozen_sidecars(backup):
    result={}
    for suffix in ('-wal','-shm','-journal'):
        path=Path(str(backup)+suffix)
        if not os.path.lexists(path):
            result[suffix]=None;continue
        info=path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_nlink!=1
                or info.st_mode&0o077 or (suffix in ('-wal','-journal') and info.st_size!=0)
                or (suffix=='-shm' and info.st_size>4*1024*1024)):
            raise ValueError('Frozen source backup has unsafe or uncheckpointed WAL state')
        result[suffix]=(info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    return result


def load_memoryd_transfer_set(home=None, *, include_archived=False):
    """Verify a frozen, backup-backed source snapshot and its portable bundles."""
    home=Path(home or os.environ.get('CODEX_MEMORYD_HOME')
              or Path.home()/'.codex-memoryd/dakota-codex-only')
    root_stat=home.lstat()
    if (home.is_symlink() or not home.is_dir() or root_stat.st_uid!=os.getuid()
            or stat.S_IMODE(root_stat.st_mode)!=0o700):
        raise ValueError('Dakota MemoryD profile home must be a private owner directory')
    export_dir=home/'exports'
    export_stat=export_dir.lstat()
    if (export_dir.is_symlink() or not export_dir.is_dir() or export_stat.st_uid!=os.getuid()
            or stat.S_IMODE(export_stat.st_mode)!=0o700):
        raise ValueError('MemoryD export directory must be private')
    if type(include_archived) is not bool:
        raise ValueError('MemoryD selection policy is invalid')
    manifest_path=export_dir/('kamal-test-deploy-transfer-manifest.json' if include_archived
                              else 'kamal-test-deploy-transfer-manifest-active.json')
    manifest_text=_read_private_file(manifest_path,limit=1024*1024)
    manifest=json.loads(manifest_text)
    if (manifest.get('schema_version')!=1 or manifest.get('tool_version')!='0.1.0'
            or manifest.get('source_profile')!='personal'
            or manifest.get('source_workspace')!='dakota-codex-only'
            or manifest.get('source_snapshot_kind')!='codex-memoryd-backup'
            or manifest.get('include_archived') is not include_archived
            or type(manifest.get('source_record_count')) is not int
            or manifest.get('source_record_count')<1
            or type(manifest.get('source_database_record_count')) is not int
            or manifest.get('source_database_record_count')<manifest.get('source_record_count')):
        raise ValueError('MemoryD transfer manifest has an unexpected source scope or version')
    cursor=manifest.get('source_sync_cursor',{})
    if (cursor.get('status')!='synced' or cursor.get('unsynced_count')!=0
            or not isinstance(cursor.get('source_root'),str)
            or not Path(cursor.get('source_root','')).is_absolute()
            or not isinstance(cursor.get('last_completed_at'),str)
            or cursor.get('last_completed_at')!=manifest.get('source_cutoff_at')):
        raise ValueError('Frozen MemoryD source cursor is incomplete or inconsistent')
    if (type(manifest.get('source_markdown_file_count')) is not int
            or not re.fullmatch(r'[a-f0-9]{64}',str(manifest.get('source_markdown_manifest_sha256','')))):
        raise ValueError('Frozen native-source hash metadata is invalid')

    backup_info=manifest.get('verified_source_backup',{})
    backup_rel=Path(backup_info.get('path',''))
    if not backup_rel.parts or backup_rel.is_absolute() or '..' in backup_rel.parts:
        raise ValueError('MemoryD source backup path is invalid')
    backup=home/backup_rel
    backup_manifest=backup.with_name(backup.name+'.manifest.json')
    for path in (backup,backup_manifest):
        info=path.lstat()
        if path.is_symlink() or not path.is_file() or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError('MemoryD source backup must be owner-only')
    backup_data=json.loads(_read_private_file(backup_manifest,limit=1024*1024))
    backup_digest='sha256:'+_sha256_file(backup)
    sidecars=_memoryd_frozen_sidecars(backup)
    if (backup_info.get('verified') is not True
            or backup_digest!=backup_info.get('sha256')
            or backup_digest!=backup_data.get('sha256')
            or backup_data.get('size_bytes')!=backup.stat().st_size
            or backup_data.get('tool_version')!='0.1.0'
            or backup_data.get('schema_version')!=backup_data.get('expected_schema_version')
            or backup_digest[7:]!=manifest.get('source_database_sha256')):
        raise ValueError('Verified source backup changed')
    if sum(item.get('rows',0) for item in backup_data.get('tables',[]) if item.get('table')=='memory_records')!=manifest['source_database_record_count']:
        raise ValueError('Frozen source backup record count does not match the manifest')
    conn=sqlite3.connect(backup.resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        integrity=conn.execute('PRAGMA integrity_check').fetchone()[0]
        source_ids={row[0] for row in conn.execute(
            'SELECT id FROM memory_records WHERE profile_id=? AND workspace_id=?'
            + ('' if include_archived else ' AND archived=0'), ('personal','dakota-codex-only'))}
        total_records=conn.execute(
            'SELECT count(*) FROM memory_records WHERE profile_id=? AND workspace_id=?',
            ('personal','dakota-codex-only')).fetchone()[0]
    finally:
        conn.close()
    if _sha256_file(backup)!=backup_digest[7:] or _memoryd_frozen_sidecars(backup)!=sidecars:
        raise ValueError('Frozen source backup changed during selection validation')
    if (integrity!='ok' or len(source_ids)!=manifest['source_record_count']
            or total_records!=manifest['source_database_record_count']):
        raise ValueError('Frozen source backup profile/workspace record counts do not match')

    bundle_descriptors=manifest.get('bundles')
    if not isinstance(bundle_descriptors,list) or not bundle_descriptors:
        raise ValueError('No prepared portable bundles were supplied')
    selected_ids=set()
    paths=[]
    remote_bundles=[]
    total_bytes=0
    for item in bundle_descriptors:
        name=item.get('path','')
        if (not isinstance(name,str) or Path(name).name!=name or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.bundle',name)):
            raise ValueError('MemoryD bundle filename is invalid')
        path=export_dir/name
        info=path.lstat()
        if path.is_symlink() or not path.is_file() or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
            raise ValueError('MemoryD bundle must be an owner-only regular file')
        size=path.stat().st_size
        total_bytes+=size
        if (size!=item.get('size_bytes') or size>24*1024*1024
                or _sha256_file(path)!=item.get('sha256')):
            raise ValueError('MemoryD portable bundle hash or size changed')
        if (item.get('integrity_status')!='verified'
                or item.get('source_instance_id')!=manifest.get('source_instance_id')
                or item.get('source_scope')!={'profile':'personal','workspace':'dakota-codex-only','repo_id':None}
                or (item.get('destination_scope') is not None
                    and item.get('destination_scope')!={'profile':'personal','workspace':'dakota-codex-only','repo_id':None})):
            raise ValueError('MemoryD bundle provenance or scope does not match the transfer')
        omissions=item.get('omissions',{})
        counts=item.get('counts',{})
        if (not isinstance(omissions,dict) or not isinstance(counts,dict)
                or any(omissions.get(key,0) for key in
                       ('secret_blocked','boundary','portability','quarantined','external_reference'))
                or counts.get('rejected',0)!=0 or counts.get('conflicts',0)!=0):
            raise ValueError('MemoryD bundle policy preview includes rejected or out-of-boundary objects')
        with zipfile.ZipFile(path) as archive:
            if archive.getinfo('manifest.json').file_size>1024*1024:
                raise ValueError('Portable bundle manifest exceeds the release limit')
            bundle_manifest=json.loads(archive.read('manifest.json'))
        selection=bundle_manifest.get('selection',{}).get('record_ids',[])
        intent=bundle_manifest.get('intent',{})
        if (not isinstance(selection,list) or len(selection)>5000
                or not all(isinstance(record_id,str) and record_id for record_id in selection)):
            raise ValueError('Portable bundle root selection exceeds the release limit')
        ids=set(selection)
        if (not selection or len(ids)!=len(selection) or ids & selected_ids
                or bundle_manifest.get('producer',{}).get('instance_id')!=manifest['source_instance_id']
                or bundle_manifest.get('bundle_id')!=item.get('bundle_id')
                or bundle_manifest.get('counts',{}).get('root_memories')!=len(selection)
                or bundle_manifest.get('selection',{}).get('include_archived') is not include_archived
                or intent.get('source_profile')!='personal'
                or intent.get('source_workspace')!='dakota-codex-only'
                or intent.get('target_profile')!='personal'
                or intent.get('target_workspace')!='dakota-codex-only'):
            raise ValueError('Portable bundle selection or source provenance is invalid')
        selected_ids.update(ids)
        paths.append(path)
        remote_bundles.append({'path':item['path'],'sha256':item['sha256'],'size_bytes':item['size_bytes'],
                               'bundle_id':item['bundle_id'],'manifest_digest':item['manifest_digest'],
                               'root_count':len(selection)})
    expected_public_ids={_memory_public_handle(record_id) for record_id in source_ids}
    if total_bytes>128*1024*1024 or selected_ids!=expected_public_ids:
        raise ValueError('Portable bundle root selection does not exactly cover the source corpus')
    manifest_sha=hashlib.sha256(manifest_text.encode()).hexdigest()
    remote_manifest={
        'schema_version':1,
        'transfer_manifest_sha256':manifest_sha,
        'source_database_sha256':manifest['source_database_sha256'],
        'source_record_count':len(source_ids),
        'source_database_record_count':total_records,
        'source_cutoff_at':manifest['source_cutoff_at'],
        'include_archived':include_archived,
        'source_instance_id':manifest['source_instance_id'],
        'source_profile':'personal',
        'source_workspace':'dakota-codex-only',
        'target_profile':'personal',
        'target_workspace':'dakota-codex-only',
        'bundles':remote_bundles,
    }
    return {'manifest':manifest,'manifest_sha256':manifest_sha,'remote_manifest':remote_manifest,
            'manifest_text':manifest_text, 'selected_ids':selected_ids,
            'bundle_paths':paths,'backup_path':backup,'source_sidecars':sidecars}


def _verify_frozen_manifest(original, regenerated):
    ignored={'created_at','bundle_id'}
    if ({key:value for key,value in original.items() if key not in ignored}
            != {key:value for key,value in regenerated.items() if key not in ignored}):
        raise ValueError('Portable bundle contents differ from the frozen backup')


def _memoryd_release_binary():
    selected=os.environ.get('CODEX_MEMORYD_RELEASE_BIN')
    default=Path.home()/'.local/opt/codex-memoryd/v0.1.0/bin/codex-memoryd'
    candidate=Path(selected) if selected else (default if default.exists() else Path(shutil.which('codex-memoryd') or ''))
    try:
        if not candidate.is_absolute():raise ValueError
        binary=candidate.resolve(strict=True)
        if not binary.is_file() or _sha256_file(binary) not in MEMORYD_RELEASE_BINARY_SHA256:raise ValueError
        version=subprocess.run([str(binary),'--version'],capture_output=True,text=True,timeout=15)
    except (OSError,ValueError,subprocess.SubprocessError):
        raise ValueError('Released codex-memoryd v0.1.0 binary is unavailable')
    if version.returncode or version.stdout.strip()!='codex-memoryd 0.1.0':
        raise ValueError('Frozen bundle verification requires released codex-memoryd v0.1.0')
    return binary


def _verify_frozen_bundle_payloads(transfer):
    binary=_memoryd_release_binary()
    expected=transfer['manifest']['source_database_sha256']
    with tempfile.TemporaryDirectory(prefix='memoryd-frozen-proof-') as directory:
        scratch=Path(directory);snapshot=scratch/'snapshot.db'
        fd=os.open(snapshot,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with transfer['backup_path'].open('rb') as source,os.fdopen(fd,'wb') as target:
            shutil.copyfileobj(source,target);target.flush();os.fsync(target.fileno())
        if _sha256_file(snapshot)!=expected:
            raise ValueError('Frozen source backup copy failed its hash check')
        env={key:value for key,value in os.environ.items() if not key.startswith('CODEX_MEMORYD_')}
        env.update(CODEX_MEMORYD_HOME=str(scratch),CODEX_MEMORYD_DB=str(snapshot))
        for index,path in enumerate(transfer['bundle_paths'],1):
            with zipfile.ZipFile(path) as archive:
                original=json.loads(archive.read('manifest.json'))
            output=scratch/f'proof-{index:02d}.bundle'
            command=[str(binary),'bundle','export','--local','--db',str(snapshot),
                     '--profile','personal','--workspace','dakota-codex-only',
                     '--target-profile','personal','--target-workspace','dakota-codex-only']
            if transfer['manifest'].get('include_archived') is True:
                command.append('--include-archived')
            for record_id in original['selection']['record_ids']:
                command.extend(['--record-id',record_id])
            command.extend(['--write',str(output)])
            result=subprocess.run(command,env=env,capture_output=True,timeout=600)
            if result.returncode:
                raise ValueError('Released codex-memoryd could not verify the frozen bundle selection')
            with zipfile.ZipFile(output) as archive:
                regenerated=json.loads(archive.read('manifest.json'))
            _verify_frozen_manifest(original,regenerated)
            wal=Path(str(snapshot)+'-wal')
            if _sha256_file(snapshot)!=expected or (wal.exists() and wal.stat().st_size):
                raise ValueError('Frozen source backup copy changed during bundle verification')


def _verify_frozen_backup(transfer):
    binary=_memoryd_release_binary()
    original=transfer['backup_path']
    sidecar=original.with_name(original.name+'.manifest.json')
    original_hash=_sha256_file(original); sidecar_hash=_sha256_file(sidecar)
    sidecars=_memoryd_frozen_sidecars(original)
    with tempfile.TemporaryDirectory(prefix='memoryd-backup-proof-') as directory:
        snapshot=Path(directory)/'backup.db'
        scratch_sidecar=snapshot.with_name(snapshot.name+'.manifest.json')
        for source,destination in ((original,snapshot),(sidecar,scratch_sidecar)):
            fd=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with source.open('rb') as inp,os.fdopen(fd,'wb') as out:
                shutil.copyfileobj(inp,out);out.flush();os.fsync(out.fileno())
        if _sha256_file(snapshot)!=original_hash or _sha256_file(scratch_sidecar)!=sidecar_hash:
            raise ValueError('MemoryD frozen backup verification copy changed')
        command=[str(binary),'backup','verify','--local','--path',str(snapshot)]
        env={key:value for key,value in os.environ.items() if not key.startswith('CODEX_MEMORYD_')}
        env.update(CODEX_MEMORYD_HOME=str(Path(directory)/'home'),CODEX_MEMORYD_DB=str(snapshot))
        result=subprocess.run(command,env=env,capture_output=True,timeout=600)
        try:report=json.loads(result.stdout)
        except (json.JSONDecodeError,UnicodeDecodeError):
            raise ValueError('MemoryD frozen backup verification returned invalid JSON') from None
        if (result.returncode or not isinstance(report,dict)
                or any(report.get(key) is not True for key in ('ok','digest_matches','integrity_ok','schema_matches'))
                or report.get('manifest',{}).get('sha256')!='sha256:'+original_hash):
            raise ValueError('MemoryD frozen backup verification failed')
    if (_sha256_file(original)!=original_hash or _sha256_file(sidecar)!=sidecar_hash
            or _memoryd_frozen_sidecars(original)!=sidecars):
        raise ValueError('MemoryD frozen source changed during verification')


def memoryd_transfer_payload():
    transfer=load_memoryd_transfer_set()
    _verify_frozen_bundle_payloads(transfer)
    return transfer


def _memoryd_selection_digest(ids):
    return hashlib.sha256(('\n'.join(sorted(ids))+'\n').encode()).hexdigest()


def memoryd_legacy_reconciliation_payload(home=None):
    legacy=load_memoryd_transfer_set(home, include_archived=True)
    active=load_memoryd_transfer_set(home)
    old=legacy['manifest']; new=active['manifest']
    same=('source_database_sha256','source_instance_id','source_profile','source_workspace',
          'source_cutoff_at','source_database_record_count')
    if (any(old.get(key)!=new.get(key) for key in same) or legacy['backup_path']!=active['backup_path']
            or old.get('verified_source_backup')!=new.get('verified_source_backup')):
        raise ValueError('MemoryD source selections do not share one frozen backup')
    _verify_frozen_backup(legacy)
    for transfer in (legacy,active):
        _verify_frozen_bundle_payloads(transfer)
    conn=sqlite3.connect(legacy['backup_path'].resolve().as_uri()+'?mode=ro&immutable=1',uri=True)
    try:
        rows=conn.execute('SELECT id,archived FROM memory_records WHERE profile_id=? AND workspace_id=?',
                          ('personal','dakota-codex-only')).fetchall()
    finally:conn.close()
    if (_sha256_file(legacy['backup_path'])!=old['source_database_sha256']
            or _memoryd_frozen_sidecars(legacy['backup_path'])!=legacy['source_sidecars']):
        raise ValueError('MemoryD frozen source changed during reconciliation')
    if any(flag not in (0,1) for _,flag in rows):
        raise ValueError('MemoryD source contains invalid archive state')
    active_ids={_memory_public_handle(record_id) for record_id,flag in rows if flag==0}
    archived_ids={_memory_public_handle(record_id) for record_id,flag in rows if flag==1}
    if (active_ids & archived_ids or active['selected_ids']!=active_ids
            or legacy['selected_ids']!=active_ids|archived_ids
            or len(rows)!=len(active_ids)+len(archived_ids) or not archived_ids):
        raise ValueError('MemoryD frozen source selections do not reconcile')
    manifest_path=legacy['backup_path'].with_name(legacy['backup_path'].name+'.manifest.json')
    proof={'source_database_sha256':old['source_database_sha256'],
           'source_backup_manifest_sha256':_sha256_file(manifest_path),
           'legacy_selection_sha256':_memoryd_selection_digest(legacy['selected_ids']),
           'active_selection_sha256':_memoryd_selection_digest(active_ids),
           'excluded_archived_selection_sha256':_memoryd_selection_digest(archived_ids),
           'legacy_source_record_count':len(legacy['selected_ids']),
           'active_source_record_count':len(active_ids),
           'source_database_record_count':len(rows),
           'excluded_archived_record_count':len(archived_ids)}
    return {'legacy_manifest':legacy['manifest_text'],'active_manifest':active['manifest_text'],
            'source_proof':proof}


def upgrade_memoryd_adapter(source_sha,directory,*,memoryd_writer=False):
    """Roll the reviewed adapter only; retain admission gates on any failure."""
    status=remote('status');before=remote('snapshot');current=remote('current')
    health=remote('memoryd-health')
    if (status.get('authority')!='kamal' or status.get('healthy') is not True
            or status.get('tunnel_count')!=1 or before.get('tunnel_count')!=1
            or not current or current.get('identity')!=before.get('identity')
            or current.get('authority')!='kamal' or health.get('status')!='PASS'
            or remote('memoryd-registration-check').get('registration_verified') is not True):
        raise ValueError('MemoryD adapter rollout baseline is not healthy and registered')
    adapter=ROOT/'scripts/codex_memoryd_mcp.py';info=adapter.lstat()
    if (adapter.is_symlink() or not adapter.is_file() or info.st_uid!=os.getuid()
            or not 0<info.st_size<=1024*1024 or not re.fullmatch(r'[a-f0-9]{40}',source_sha)):
        raise ValueError('MemoryD adapter rollout source is invalid')
    desired=_sha256_file(adapter)
    if desired==health.get('adapter_sha256'):
        if memoryd_writer:
            raise ValueError('MemoryD writer opt-in requires a new adapter artifact under the existing rollout fence')
        return {'operation':'memoryd-upgrade','status':'already-current','adapter_sha256':desired,'mutated':False}
    data={'adapter_sha256':desired,'size_bytes':info.st_size,'controller_sha':source_sha}
    staged=remote('memoryd-adapter-prepare',data)
    expected=profile()['state_dir']+'/memoryd-adapter/'+desired
    if staged.get('directory')!=expected or staged.get('adapter_sha256')!=desired:
        raise ValueError('MemoryD rollout staging path is unexpected')
    if staged.get('needs_upload') is True:
        argv=['scp','-p','-F',str(SSH),'-o','BatchMode=yes','-o','StrictHostKeyChecking=yes',
              '-o','ForwardAgent=no',str(adapter),f'{HOST}:{expected}/codex_memoryd_mcp.py']
        result=subprocess.run(argv,capture_output=True,text=True,timeout=120)
        if result.returncode:raise RuntimeError('MemoryD rollout staging failed; inspect before retry')
    remote('memoryd-adapter-finalize',data)
    docker_config=remote('anonymous-docker-config')['path']
    recovery={'status':'captured','backend_image':health['memoryd_image'],
              'adapter_image':health['adapter_image'],'adapter_sha256':desired}
    config=configuration(directory,current['manifest'],memoryd_recovery=recovery,
                         **({'memoryd_writer':True} if memoryd_writer else {}))
    rollout_id=uuid.uuid4().hex
    phase='acquiring-kamal-lock'
    try:
        kamal_rollout_lock(config,'acquire',rollout_id,docker_config)
        phase='fencing'
        remote('memoryd-rollout-begin',{**data,'rollout_id':rollout_id})
        phase='adapter-reboot'
        kamal_rollout_reboot(config,rollout_id,docker_config)
        phase='adapter-readiness'
        remote('memoryd-rollout-wait',{'rollout_id':rollout_id})
        phase='select-pin'
        remote('memoryd-rollout-select',{'rollout_id':rollout_id})
        phase='acceptance'
        accepted=remote('memoryd-rollout-accept',{'rollout_id':rollout_id})
        if accepted.get('status')!='accepted':raise ValueError('MemoryD rollout acceptance was not recorded')
        phase='finish'
        finished=remote('memoryd-rollout-finish',{'rollout_id':rollout_id})
        if finished.get('status')!='complete':raise ValueError('MemoryD rollout completion was not recorded')
        phase='release-kamal-lock'
        if remote('memoryd-rollout-release-check',{'rollout_id':rollout_id}).get('safe_to_release') is not True:
            raise ValueError('MemoryD rollout lock release is not verified')
        kamal_rollout_lock(config,'release',rollout_id,docker_config)
        phase='final-verification'
        final=remote('memoryd-health');after=remote('snapshot');smoke_result=smoke(None)
        if (final.get('status')!='PASS' or final.get('adapter_sha256')!=desired
                or final.get('adapter_image')!=health['adapter_image']
                or after.get('identity')!=before.get('identity') or after.get('inventory')!=before.get('inventory')
                or after.get('tunnel_count')!=1 or smoke_result.get('memoryd_discovery')!='PASS'):
            raise ValueError('MemoryD rollout final verification failed')
        return {'operation':'memoryd-upgrade','status':'PASS','rollout_id':rollout_id,
                'old_adapter_sha256':health['adapter_sha256'],'adapter_sha256':desired,
                'adapter_image':health['adapter_image'],'identity_preserved':True,
                'tunnel_count':1,'executor':accepted.get('executor')}
    except Exception:
        raise RuntimeError('MemoryD adapter rollout stopped at '+phase+'; rollout '+rollout_id+
                           '; do not retry a reboot until lock and live state are reconciled') from None


def release_memoryd_rollout(rollout_id,directory):
    check=remote('memoryd-rollout-release-check',{'rollout_id':rollout_id})
    if check.get('safe_to_release') is not True:
        raise ValueError('MemoryD rollout lock release is not verified')
    current=remote('current')
    if not current or current.get('authority')!='kamal' or current.get('manifest') is None:
        raise ValueError('MemoryD rollout lock release lacks an accepted generation')
    config=configuration(directory,current['manifest'])
    docker_config=remote('anonymous-docker-config')['path']
    kamal_rollout_lock(config,'release',rollout_id,docker_config)
    return {'operation':'memoryd-rollout-release','status':check['status'],'rollout_id':rollout_id,
            'released':True,'automatic_reboot':False}


def recover_memoryd_rollout(operation,rollout_id,directory):
    if operation not in ('memoryd-rollout-reconcile','memoryd-rollout-abort','memoryd-rollout-complete'):
        raise ValueError('MemoryD rollout recovery operation is invalid')
    request={'rollout_id':rollout_id}
    reconciled=remote('memoryd-rollout-reconcile',request)
    if reconciled.get('status')!='fenced':raise ValueError('MemoryD rollout did not reconcile to a fence')
    if operation=='memoryd-rollout-reconcile':
        return {'operation':operation,**reconciled}
    if operation=='memoryd-rollout-abort':
        if reconciled.get('pin')!='old':raise ValueError('MemoryD rollout old-pin abort is not available')
        result=remote('memoryd-rollout-abort',request)
        if result.get('status')!='aborted':raise ValueError('MemoryD rollout abort was not recorded')
    else:
        # This only observes a healthy new container; it never starts or reboots one.
        remote('memoryd-rollout-wait',request)
        remote('memoryd-rollout-select',request)
        result=remote('memoryd-rollout-accept',request)
        if result.get('status')!='accepted':raise ValueError('MemoryD rollout acceptance was not recorded')
        result=remote('memoryd-rollout-finish',request)
        if result.get('status')!='complete':raise ValueError('MemoryD rollout completion was not recorded')
    release=release_memoryd_rollout(rollout_id,directory)
    return {'operation':operation,'status':result['status'],'rollout_id':rollout_id,
            'released':release['released'],'automatic_reboot':False}


def deploy_memoryd(source_sha, directory):
    """Add only the private MemoryD accessories after a read-only capacity gate."""
    before_status = remote('status')
    if (before_status.get('authority') != 'kamal' or before_status.get('healthy') is not True
            or before_status.get('tunnel_count') != 1):
        return {'operation':'memoryd','status':'BLOCKED','reason':'existing_control_plane_unhealthy_or_unowned',
                'mutated':False,'existing_status':before_status}
    before = remote('snapshot')
    if (before.get('authority') != 'kamal' or not before.get('identity')
            or before.get('tunnel_count') != 1):
        return {'operation':'memoryd','status':'BLOCKED','reason':'existing_control_plane_identity_unverified',
                'mutated':False}
    preflight = remote('memoryd-preflight')
    existing_memoryd=False
    app_registered=False
    if preflight.get('ready') is not True:
        if (preflight.get('target_container_count')==0
                and preflight.get('target_volume_exists') is False
                and not preflight.get('target_listeners')):
            return {'operation':'memoryd','status':'BLOCKED','reason':preflight.get('reason','memoryd_preflight_failed'),
                    'preflight':preflight,'mutated':False}
        expected_existing_blockers={'memoryd_container_state_already_exists',
                                    'memoryd_volume_already_exists',
                                    'memoryd_listener_port_already_in_use'}
        memoryd_state=remote('memoryd-status')
        adapter_sha=_sha256_file(ROOT/'scripts/codex_memoryd_mcp.py')
        if (set(preflight.get('blockers',[]))-expected_existing_blockers
                or preflight.get('existing_services_healthy') is not True
                or preflight.get('tunnel_count')!=1
                or preflight.get('target_container_count')!=2
                or preflight.get('target_volume_exists') is not True
                or set(preflight.get('target_listeners',[]))!={'127.0.0.1:8787',f"{INSTANCE['vm']['network']['gateway']}:8090"}
                or memoryd_state.get('status')!='HEALTHY'
                or type(memoryd_state.get('app_registered')) is not bool
                or memoryd_state.get('adapter_sha256')!=adapter_sha):
            return {'operation':'memoryd','status':'BLOCKED','reason':preflight.get('reason','memoryd_preflight_failed'),
                    'preflight':preflight,'memoryd_status':memoryd_state,'mutated':False}
        existing_memoryd=True
        app_registered=memoryd_state['app_registered']
    current = remote('current')
    if (not current or current.get('authority') != 'kamal'
            or current.get('identity') != before['identity']
            or current.get('manifest') is None):
        return {'operation':'memoryd','status':'BLOCKED','reason':'deployment_receipt_changed',
                'preflight':preflight,'mutated':False}
    profile_value = profile()
    remote('profile')
    remote('network-check',profile_value['network'])
    if app_registered and remote('memoryd-registration-check').get('registration_verified') is not True:
        raise ValueError('Existing MemoryD app registration could not be verified')
    adapter_path=ROOT/'scripts/codex_memoryd_mcp.py'
    adapter_stat=adapter_path.lstat()
    if adapter_path.is_symlink() or not adapter_path.is_file() or adapter_stat.st_uid!=os.getuid():
        raise ValueError('MemoryD adapter source is not an owned regular file')
    adapter_sha=_sha256_file(adapter_path)
    if not existing_memoryd:
        adapter_data={'adapter_sha256':adapter_sha,'size_bytes':adapter_stat.st_size,
                      'controller_sha':source_sha}
        staged=remote('memoryd-adapter-prepare',adapter_data)
        adapter_directory=profile_value['state_dir']+'/memoryd-adapter/'+adapter_sha
        if staged.get('directory')!=adapter_directory or staged.get('adapter_sha256')!=adapter_sha:
            raise ValueError('VM returned an unexpected MemoryD adapter staging path')
        if staged.get('needs_upload') is True:
            source_args=['scp','-p','-F',str(SSH),'-o','BatchMode=yes',
                         '-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no',
                         str(adapter_path),f'{HOST}:{adapter_directory}/codex_memoryd_mcp.py']
            result=subprocess.run(source_args,capture_output=True,text=True,timeout=120)
            if result.returncode:
                raise RuntimeError('Pinned SSH MemoryD adapter staging failed; source output withheld') from None
        remote('memoryd-adapter-finalize',adapter_data)
    config = configuration(directory,current['manifest'])
    phase = 'memoryd-boot'
    executor_reconfigured=False
    executor_origin_updated=False
    try:
        if not existing_memoryd:
            kamal(config,'boot','memoryd')
            phase = 'memoryd-mcp-boot'
            kamal(config,'boot','memoryd-mcp')
            phase = 'health'
            remote('memoryd-wait')
        origin=remote('memoryd-executor-origin-check')
        if origin.get('memoryd_origin_allowed') is not True:
            phase = 'executor-origin-update'
            executor_reconfigured=True
            kamal(config,'reboot','executor')
            remote('wait',{'owner':'kamal','service':'executor'})
            remote('identity-check')
            executor_origin_updated=True
        phase = 'existing-executor-smoke'
        smoke_result=smoke(None)
        after_status = remote('status')
        after = remote('snapshot')
        health = remote('memoryd-health')
        pin = remote('memoryd-pin-adapter-image')
        if (after_status.get('authority') != 'kamal' or after_status.get('healthy') is not True
                or after_status.get('tunnel_count') != 1
                or after.get('identity') != before['identity']
                or after.get('inventory') != before.get('inventory')
                or smoke_result.get('catalog')!='PASS'
                or smoke_result.get('devsy_reads')!='PASS'
                or (app_registered and smoke_result.get('memoryd_discovery')!='PASS')
                or health.get('status') != 'PASS'
                or pin.get('adapter_image_pinned') is not True
                or health.get('adapter_sha256') != adapter_sha):
            raise RuntimeError('post-deploy acceptance mismatch')
        return {'operation':'memoryd','status':'PASS','services':health,
                'executor_app_registered':app_registered,'executor_origin_updated':executor_origin_updated,
                'memoryd_already_running':existing_memoryd,
                'existing_identity_preserved':True,
                'existing_inventory_preserved':True,'tunnel_count':after_status['tunnel_count'],
                'controller_sha':source_sha,'adapter_sha256':adapter_sha,'preflight':preflight}
    except Exception:
        if executor_reconfigured:
            try:
                rollback_config=configuration(directory,current['manifest'],allow_memoryd_mcp=False)
                kamal(rollback_config,'reboot','executor')
                remote('wait',{'owner':'kamal','service':'executor'})
                remote('identity-check')
                rollback_smoke=smoke(None)
                if rollback_smoke.get('catalog')!='PASS' or rollback_smoke.get('devsy_reads')!='PASS':
                    raise RuntimeError('Executor rollback health failed')
            except Exception:
                raise RuntimeError('MemoryD deployment failed during '+phase+'; Executor allowlist rollback failed; inspect pinned service state') from None
            raise RuntimeError('MemoryD deployment failed during '+phase+'; Executor allowlist restored, MemoryD remains private and unregistered') from None
        raise RuntimeError('MemoryD deployment failed during '+phase+'; existing control plane was not restarted. Inspect the additive accessories before retrying.') from None


def transfer_memoryd(directory):
    """Transfer the prepared portable bundle set over the pinned SSH path."""
    before_status=remote('status')
    if (before_status.get('authority')!='kamal' or before_status.get('healthy') is not True
            or before_status.get('tunnel_count')!=1):
        return {'operation':'memoryd-transfer','status':'BLOCKED',
                'reason':'existing_control_plane_unhealthy_or_unowned','mutated':False}
    before=remote('snapshot')
    if before.get('identity') is None or before.get('tunnel_count')!=1:
        return {'operation':'memoryd-transfer','status':'BLOCKED',
                'reason':'existing_control_plane_identity_unverified','mutated':False}
    before_base=remote('memoryd-base-identity').get('identity')
    if not before_base:
        raise ValueError('Existing control-plane base identity is unavailable')
    memoryd=remote('memoryd-status')
    if memoryd.get('status')!='HEALTHY':
        return {'operation':'memoryd-transfer','status':'BLOCKED',
                'reason':'memoryd_accessories_not_healthy','memoryd_status':memoryd,'mutated':False}
    gate=remote('memoryd-transfer-preflight')
    if gate.get('ready') is not True:
        return {'operation':'memoryd-transfer','status':'BLOCKED',
                'reason':gate.get('reason','memoryd_transfer_preflight_failed'),
                'preflight':gate,'mutated':False}
    transfer=memoryd_transfer_payload()
    prepared=remote('memoryd-transfer-prepare',transfer['remote_manifest'])
    expected_dir=profile()['state_dir']+'/memoryd-transfer/'+transfer['manifest_sha256'][:16]
    if prepared.get('directory')!=expected_dir:
        raise ValueError('VM returned an unexpected private bundle directory')
    missing=set(prepared.get('missing_bundles',[]))
    bundle_names={path.name for path in transfer['bundle_paths']}
    if not missing.issubset(bundle_names):
        raise ValueError('VM requested an unknown bundle filename')
    phase='bundle-upload'
    try:
      for path in transfer['bundle_paths']:
        if path.name not in missing:
            continue
        remote_path=expected_dir+'/'+path.name
        args=['scp','-p','-F',str(SSH),'-o','BatchMode=yes',
              '-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no',
              str(path),f'{HOST}:{remote_path}']
        result=subprocess.run(args,capture_output=True,text=True,timeout=300)
        if result.returncode:
            raise RuntimeError('Pinned SSH bundle transfer failed; no bundle contents were printed') from None
      phase='bundle-import'
      receipt=remote('memoryd-import-bundles',{
          'transfer_manifest_sha256':transfer['manifest_sha256'],
      })
      phase='private-network'
      network=remote('memoryd-network-allow',{
          'transfer_manifest_sha256':transfer['manifest_sha256'],
      })
      phase='executor-registration'
      registration=remote('memoryd-app-register',{
          'transfer_manifest_sha256':transfer['manifest_sha256'],
      })
      phase='identity-reconciliation'
      identity_receipt=remote('memoryd-identity-reconcile',{
          'transfer_manifest_sha256':transfer['manifest_sha256'],
      })
      phase='executor-discovery'
      smoke_result=smoke(None)
      after_status=remote('status')
      after=remote('snapshot')
      after_base=remote('memoryd-base-identity').get('identity')
      current=remote('current')
      health=remote('memoryd-health')
      if (after_status.get('authority')!='kamal' or after_status.get('healthy') is not True
              or after_status.get('tunnel_count')!=1
              or after_base!=before_base or current.get('identity')!=after.get('identity')
              or after.get('inventory')!=before.get('inventory')
              or health.get('status')!='PASS'
              or receipt.get('status')!='complete'
              or registration.get('registered') is not True
              or smoke_result.get('memoryd_discovery')!='PASS'):
          raise RuntimeError('post-transfer acceptance mismatch')
      return {'operation':'memoryd-transfer','status':'PASS',
              'source_db_sha256':transfer['manifest']['source_database_sha256'],
              'source_instance_id':transfer['manifest']['source_instance_id'],
              'transfer_manifest_sha256':transfer['manifest_sha256'],
              'bundle_receipt':receipt,'private_network':network,'registration':registration,
              'identity_receipt':identity_receipt,'services':health,
              'executor_discovery':'PASS','existing_identity_preserved':True,
              'existing_inventory_preserved':True,'tunnel_count':after_status['tunnel_count'],
              'preflight':gate}
    except Exception as error:
      detail=str(error)
      safe_markers=('MemoryD CLI ','MemoryD import step ')
      safe_marker=next((marker for marker in safe_markers if marker in detail),None)
      if safe_marker:
          detail=detail[detail.index(safe_marker):].split(';',1)[0]
      else:
          detail='remote stage refused'
      raise RuntimeError('MemoryD transfer failed during '+phase+' ('+detail+'); verify the persistent transfer receipt before retrying. Existing control-plane services were not restarted.') from None


def finish_memoryd(operation):
    before_status=remote('status')
    before=remote('snapshot')
    if (before_status.get('authority')!='kamal' or before_status.get('healthy') is not True
            or before_status.get('tunnel_count')!=1 or not before.get('identity')):
        raise ValueError('Existing control-plane health or identity is not acceptable')
    before_base=remote('memoryd-base-identity').get('identity')
    if not before_base:
        raise ValueError('Existing control-plane base identity is unavailable')
    transfer=memoryd_transfer_payload()
    request={'transfer_manifest_sha256':transfer['manifest_sha256']}
    action='memoryd-network-allow' if operation=='memoryd-network' else 'memoryd-app-register'
    result=remote(action,request)
    identity_receipt=remote('memoryd-identity-reconcile',request) if operation=='memoryd-register' else None
    discovery=smoke(None) if operation=='memoryd-register' else None
    after_status=remote('status')
    after=remote('snapshot')
    after_base=remote('memoryd-base-identity').get('identity')
    current=remote('current') if operation=='memoryd-register' else None
    health=remote('memoryd-health')
    if (after_status.get('authority')!='kamal' or after_status.get('healthy') is not True
            or after_status.get('tunnel_count')!=1 or after_base!=before_base
            or after.get('inventory')!=before.get('inventory') or health.get('status')!='PASS'
            or (operation=='memoryd-register' and (result.get('registered') is not True
                or current.get('identity')!=after.get('identity')
                or discovery.get('memoryd_discovery')!='PASS'))):
        raise RuntimeError('MemoryD post-operation acceptance mismatch')
    return {'operation':operation,'status':'PASS','result':result,'identity_receipt':identity_receipt,
            'existing_identity_preserved':True,'existing_inventory_preserved':True,
            'tunnel_count':after_status['tunnel_count'],'services':health}


def _pin_memoryd_before_core_change():
    inventory=remote('memoryd-inventory')
    if inventory.get('status') in ('ABSENT','VOLUME_ONLY'):
        return
    if inventory.get('status') in ('UNVERIFIED','STOPPED') and remote('memoryd-adapter-pin-check').get('pinned') is True:
        return
    if inventory.get('status')!='UNVERIFIED' or remote('memoryd-status').get('status')!='HEALTHY':
        raise ValueError('Start and verify MemoryD before changing the core deployment')
    if remote('memoryd-pin-adapter-image').get('adapter_image_pinned') is not True:
        raise ValueError('MemoryD adapter image could not be pinned before the core deployment')


def deployment_tunnel_key(*, local=False):
    import compose_control as c
    values = c.credential_dotenv() if local else {}
    value = os.environ.get('CONTROL_PLANE_API_KEY', values.get('CONTROL_PLANE_API_KEY'))
    if value is not None and (not isinstance(value, str)
            or not re.fullmatch(r'[!-~]{1,8192}', value)
            or any(char in value for char in '\\"\'')):
        raise ValueError('Set CONTROL_PLANE_API_KEY to one nonempty literal token')
    return value


def rotate_tunnel_key(key, current, directory, native_tuple):
    if native_tuple is None:
        raise RuntimeError('Native acceptance is not configured: supply NATIVE_TARGET, NATIVE_CWD and NATIVE_THREAD_ID before staging credentials')
    request = {'api_key': key}
    plan = remote('tunnel-key-prepare', request)
    if not plan['changed']:
        return False
    config = configuration(directory, current.get('manifest', {}))
    phase = 'Devsy preflight'
    try:
        remote('devsy-check', devsy_payload())
        phase = 'native acceptance'
        smoke(native_tuple, require_native=True)
        phase = 'rotation'
        kamal(config, 'stop', 'tunnel')
        remote('tunnel-key-apply')
        kamal(config, 'start', 'tunnel')
        remote('wait', {'owner': 'kamal', 'service': 'tunnel'})
        remote('tunnel-key-accept')
        return True
    except Exception:
        if phase != 'rotation':
            raise RuntimeError('Key rotation blocked by ' + phase + '; live credentials unchanged; run bin/kamal preflight for details') from None
        try:
            # A lost acceptance reply must never roll back an accepted key.
            pending = remote('tunnel-key-prepare', request)
            if not pending['changed']:
                return True
            kamal(config, 'stop', 'tunnel')
            restored = remote('tunnel-key-restore')
            if restored.get('accepted'):
                kamal(config, 'start', 'tunnel')
                return True
            if restored['was_running']:
                kamal(config, 'start', 'tunnel')
                if restored['was_healthy']:
                    remote('wait', {'owner': 'kamal', 'service': 'tunnel'})
        except Exception:
            raise RuntimeError('Tunnel key rotation is incomplete; private recovery state retained; rerun bin/kamal deploy') from None
        raise RuntimeError('Tunnel key rotation failed; original key and running state restored') from None


def redeploy_pinned_executor(directory):
    """Replace only the already-live known beta.12 image, without migration."""
    defaults=json.loads((ROOT/'config/deploy-images.json').read_text())
    current=remote('current')
    pin=defaults['images']['executor']
    if (pin != PINNED_WORKING_EXECUTOR or not current
            or current['authority'] != 'kamal'
            or current['manifest']['images']['executor'] != pin):
        raise ValueError('The checked-in and recorded Executor must both be the working pin')
    before=remote('executor-snapshot-without-cas')
    if not isinstance(before.get('identity'),str) or not before['identity']:
        raise ValueError('Live Executor identity could not be verified')
    expected=remote('executor-image-check',pin)['image_id']
    if before['inventory']['executor']['image'] != expected:
        raise ValueError('Live Executor is not the working pinned image; no version switch attempted')
    # Existing authenticated reads must pass before any restart.
    smoke(None)
    config=configuration(directory,current['manifest'],cas_retired=True)
    kamal(config,'reboot','executor')
    remote('wait',{'owner':'kamal','service':'executor'})
    after=remote('executor-snapshot-without-cas')
    old=before['inventory']
    new=after['inventory']
    if (after['identity'] != before['identity'] or new['executor']['image'] != expected
            or new['executor']['container_id'] == old['executor']['container_id']
            or any(new[service] != old[service] for service in ('schema-proxy','tunnel'))):
        raise RuntimeError('Pinned Executor post-redeploy verification failed')
    result=smoke(None)
    return {'operation':'executor-redeploy-pinned','status':'redeployed',
            'version':'2.0.0-beta.12','digest':pin['digest'],'identity_preserved':True,
            'only_executor_replaced':True,'smoke':result}



def route_executor_restored(recovery, remote_call, check_smoke):
    """Do not treat a running container or matching origin bit as recovery."""
    try:
        expected = recovery['recovery_baseline']
        current = remote_call('executor-snapshot-without-cas')
        if (current['identity'] != expected['identity']
                or current['inventory']['executor']['image'] != expected['inventory']['executor']['image']
                or any(current['inventory'][unit] != expected['inventory'][unit]
                       for unit in ('schema-proxy', 'tunnel'))
                or remote_call('job-app-origins-exact', recovery['recovery_origins']) != {'compatible':True}):
            return False
        check_smoke(None)
        return True
    except (OSError, ValueError, TimeoutError, RuntimeError, KeyError, subprocess.SubprocessError):
        return False


def job_apps_workflow(operation, directory, *, route_attempt=None):
    """The protected runner holds the existing VM deployment lock."""
    from job_app_release import ForcedSSH, github_protection, operate, qualify
    lock_manifest = None if route_attempt is not None else json.loads(JOB_APP_RELEASE_PATH.read_text())
    initial = qualify(lock_manifest) if lock_manifest is not None else None
    env_review = github_protection(os.environ.get('JOB_APPS_GITHUB_TOKEN')) if initial is not None else False
    if initial is not None and initial['status']!='manifest-qualified':
        if operation=='preflight':
            from job_app_release import runner_ack
            receipt=runner_ack(Path.home()/'.config/mcp-control-plane/pi5-02-preflight')
            return {**initial,'github_owner_approval_rule':env_review,
                    'runner_transport':receipt}
        return {**initial,'github_owner_approval_rule':env_review}
    if route_attempt is None and not env_review and operation!='preflight':
        return {'status':'prerequisites-blocked','github_owner_approval_rule':False}
    if operation=='preflight':
        operation='check'
    pi=ForcedSSH(DEFAULT_SSH.parent/'job-apps', route_only=route_attempt is not None)
    baseline={}
    gateway=profile()['network']['gateway']
    origins={'tracker':f'http://{gateway}:8091','easy_apply':f'http://{gateway}:8092'}

    def executor_render(candidate, recovery=None):
        current=remote('current')
        if not current or current.get('authority')!='kamal' or (
                current['manifest']['images']['executor']!=PINNED_WORKING_EXECUTOR):
            raise ValueError('Job app rollout requires the recorded working Executor pin')
        before = recovery['recovery_baseline'] if recovery else remote('executor-snapshot-without-cas')
        expected=remote('executor-image-check',PINNED_WORKING_EXECUTOR)['image_id']
        if (not before.get('identity') or
                before['inventory']['executor']['image']!=expected):
            raise ValueError('Job app rollout requires the live working Executor pin')
        if not baseline:
            baseline.update(before)
        config=configuration(directory,current['manifest'],cas_retired=True,job_app_origins=candidate)
        if route_attempt is not None:
            rendered = json.loads(config.read_text())
            origins_env = rendered['accessories']['executor']['env']['clear']['EXECUTOR_URL_ALLOW_HTTP_ORIGINS']
            if recovery:
                if json.loads(origins_env) != recovery['recovery_origins']:
                    raise ValueError('Rendered recovery origins differ from the journal')
            else:
                if remote('job-app-origins-compatible', json.loads(origins_env)) != {'compatible': True}:
                    raise ValueError('Unrelated Executor origins would change')
                smoke(None)
        return config, expected

    def reboot(candidate, recovery=None):
        config, expected = executor_render(candidate, recovery)
        kamal(config,'reboot','executor')
        remote('wait',{'owner':'kamal','service':'executor'})
        after=remote('executor-snapshot-without-cas')
        if (after['identity']!=baseline['identity'] or
                after['inventory']['executor']['image']!=expected or any(
                    after['inventory'][x]!=baseline['inventory'][x] for x in ('schema-proxy','tunnel'))):
            raise ValueError('Unrelated control plane identity or runtime changed')
        smoke(None)

    attempt=route_attempt or os.environ.get('GITHUB_RUN_ID','')+':'+os.environ.get('GITHUB_RUN_ATTEMPT','')

    def vm(phase, request):
        if route_attempt is not None and phase=='check':
            executor_render(origins)
        payload={'phase':phase,'generation':request['generation'],'attempt':attempt}
        result=remote('job-app-runtime',payload)
        if result.get('status')!='ready':
            return result
        if phase=='apply' and result.get('origins_enabled') is False:
            # Record the attempt before the remote command; a lost response
            # does not imply that Kamal did not change the container.
            baseline.update(remote('executor-snapshot-without-cas'))
            reboot(origins)
        if phase=='rollback' and 'recovery_baseline' in result:
            candidate = origins if result['restore_origins_enabled'] else None
            if not route_executor_restored(result, remote, smoke):
                reboot(candidate, result)
            return remote('job-app-runtime',dict(payload, rollback_verified=True))
        return result

    if route_attempt is not None:
        from job_app_release import operate_routes
        generation = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        return operate_routes(operation, generation, attempt, pi=pi, vm=vm)
    return {**operate(operation,lock_manifest,pi=pi,vm=vm),
            'github_owner_approval_rule':env_review}


def job_app_socket_workflow(operation, attempt, directory):
    """Protected socket migration with an exact pre-change recovery journal."""
    origins = {"tracker": "http://127.0.0.1:8091", "easy_apply": "http://127.0.0.1:8092"}
    current = remote('current')
    if not current or current.get('authority') != 'kamal' or current['manifest']['images']['executor'] != PINNED_WORKING_EXECUTOR:
        raise ValueError('Job socket route requires the working beta.12 pin')

    def vm(phase, **fields):
        return remote('job-app-socket-runtime', {'phase':phase,'attempt':attempt,**fields})

    def ready(phase, **fields):
        result = vm(phase, **fields)
        if result['status'] != 'ready':
            raise ValueError('Socket route phase refused')
        return result

    if operation == 'transport-refresh':
        names = ('job_app_ssh_bridge.py', 'job_app_unix_forward.py')
        updated = ready('transport-refresh', source={name: (ROOT/'scripts'/name).read_text() for name in names})
        return {'status': 'transport-refreshed', 'catalogs': updated['catalogs']}

    def config(enabled):
        destination = Path(directory) / ('socket-proposed' if enabled else 'socket-fallback')
        destination.mkdir(mode=0o700, exist_ok=True)
        return configuration(destination, current['manifest'], cas_retired=True,
                             job_app_origins=origins if enabled else None,
                             job_app_executor_loopback=enabled)

    def rendered(path):
        return json.loads(json.loads(path.read_text())['accessories']['executor']['env']['clear']['EXECUTOR_URL_ALLOW_HTTP_ORIGINS'])

    def reboot(path):
        kamal(path, 'reboot', 'executor')
        remote('wait', {'owner':'kamal','service':'executor'})
        smoke(None)

    def recover():
        try:
            old = ready('stop')
            fallback = config(False)
            if rendered(fallback) != old['origins']:
                raise ValueError('Rollback renderer differs from recorded origins')
            if not route_executor_restored({'recovery_baseline':old['baseline'],'recovery_origins':old['origins']}, remote, smoke):
                reboot(fallback)
            if not route_executor_restored({'recovery_baseline':old['baseline'],'recovery_origins':old['origins']}, remote, smoke):
                raise ValueError('Prior Executor runtime not proven')
            ready('restore')
            ready('finish')
        except Exception:
            return {'status':'recovery-required'}
        return {'status':'rolled-back'}

    if operation == 'recover':
        return recover()
    check = vm('check')
    if check['status'] != 'ready':
        return {'status':'prerequisites-blocked','reason':check.get('reason')}
    from job_app_release import ForcedSSH
    from job_app_image_receipt import normalize
    release = ROOT / 'config/job-app-socket-release.json'
    if not release.is_file():
        return {'status':'prerequisites-blocked','reason':'app-publisher-receipt-missing'}
    entries = json.loads(release.read_text())
    if any(entries.get(app) is None for app in ('tracker','easy_apply')):
        return {'status':'prerequisites-blocked','reason':'app-publisher-receipt-missing'}
    expected = {app:normalize(app,entries[app]) for app in ('tracker','easy_apply')}
    generation = subprocess.check_output(['git','rev-parse','HEAD'], cwd=ROOT, text=True).strip()
    pi = ForcedSSH(DEFAULT_SSH.parent / 'job-apps', route_only=True)
    admission = pi('socket-check', {'generation':generation,'attempt':attempt,'images':expected})
    if admission.get('status') != 'ready':
        return {'status':'prerequisites-blocked','reason':admission.get('reason') or 'pi-admission-not-ready'}
    if operation == 'check':
        return {'status':'prerequisites-ready'}

    proposed, fallback = config(True), config(False)
    if (rendered(proposed) != rendered(fallback) + list(origins.values())
            or remote('job-app-origins-exact', rendered(fallback)) != {'compatible':True}):
        return {'status':'prerequisites-blocked','reason':'executor-origins-differ'}
    smoke(None)
    names = ('job_app_ssh_bridge.py','job_app_unix_forward.py','job_app_executor.py')
    ready('begin',source={name:(ROOT/'scripts'/name).read_text() for name in names})
    phase = 'executor-reboot'
    try:
        reboot(proposed)
        phase = 'socket-bridge-start'
        ready('start')
        phase = 'executor-source-discovery'
        ready('verify')
        phase = 'executor-discovery-commit'
        result = ready('commit')
        report = {'status':'accepted','catalogs':result['catalogs']}
        if result.get('discovery_issues'):
            report.update(status='deployed-awaiting-discovery',
                          discovery_issues=result['discovery_issues'])
        return report
    except Exception as error:
        phase = {
            'VM job-app-socket-runtime refused; Deployment boundary refused: Job source or profile reconciliation failed': 'executor-profile-reconcile',
            'VM job-app-socket-runtime refused; Deployment boundary refused: Job catalog discovery failed': 'executor-catalog-mismatch',
        }.get(str(error), phase)
        return {**recover(),'reason':phase}


def execute(args):
    memoryd_writer = getattr(args,'approve_memoryd_writer',False)
    if memoryd_writer and (args.operation!='memoryd-upgrade' or args.local or LOCAL_CONFIGURED
                           or not _private_memoryd_writer_dispatch(os.environ)):
        raise ValueError('MemoryD writer approval requires its exact private workflow dispatch')
    if args.operation=='memoryd-upgrade' and not args.local and not memoryd_writer:
        raise ValueError('Explicit MemoryD writer upgrade approval is required')
    tunnel_api_key = getattr(args, 'tunnel_api_key', None)
    if args.operation == 'deploy' and not hasattr(args, 'tunnel_api_key'):
        tunnel_api_key = deployment_tunnel_key()
    if getattr(args,'approve_legacy_abandon',False) and args.operation!='memoryd-legacy-reconcile':
        raise ValueError('Legacy abandonment approval is only valid for MemoryD legacy reconciliation')
    if args.operation=='memoryd-legacy-reconcile' and not getattr(args,'approve_legacy_abandon',False):
        raise ValueError('Explicit legacy abandonment approval is required')
    if (getattr(args,'confirm_import_quiescent',False)
            and args.operation!='memoryd-registration-reconcile'):
        raise ValueError('Import quiescence confirmation is only valid for MemoryD registration reconciliation')
    if (args.operation=='memoryd-registration-reconcile'
            and getattr(args,'confirm_import_quiescent',False) is not True):
        raise ValueError('Explicit confirmation that the MemoryD import is quiescent is required')
    host_tap_operations = (
        'devsy-tap-reconcile-check', 'devsy-tap-reconcile',
        'devsy-tap-rollback-check', 'devsy-tap-rollback',
    )
    native_tuple = native_codex_tuple(
        args, require_valid=args.operation in ('adopt','deploy','devsy-apply')
        or args.operation in host_tap_operations)
    if args.operation in host_tap_operations and native_tuple is None:
        raise ValueError('qualified native Codex tuple is required for protected Homebrew tap operations')
    if INSTANCE is None:
        configure_instance(getattr(args,'instance_profile',None) or os.environ.get('KAMAL_INSTANCE_PROFILE',DEFAULT_INSTANCE_PROFILE))
    coordination_policy_override(getattr(args, 'cas_coordination_policy_dir', None))
    trusted_context(os.environ,args.local,args.operation)
    if args.operation=='memoryd-backend-switch':
        return protected_memoryd_backend_switch(args)
    if args.operation in ('adopt','deploy','rollback','executor-redeploy-pinned') and not args.approve_full_stack:raise ValueError('Explicit full-stack approval input required')
    if args.operation in ('job-app-deploy','job-app-recover'):
        raise ValueError('Job app mutation is not enabled in this preflight release')
    sha=(None if memoryd_writer else os.environ.get('GITHUB_SHA')) or subprocess.check_output(
        ['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    rollout_recovery=('memoryd-rollout-reconcile','memoryd-rollout-abort','memoryd-rollout-complete')
    if args.operation in (*rollout_recovery,'memoryd-rollout-release'):
        rollout_id=getattr(args,'rollout_id',None)
        if not (args.local and LOCAL_CONFIGURED) or not re.fullmatch(r'[a-f0-9]{32}',str(rollout_id or '')):
            raise ValueError('MemoryD rollout recovery requires the private local profile and exact rollout ID')
        if args.operation in rollout_recovery:
            with memoryd_rollout_recovery_lock(rollout_id), tempfile.TemporaryDirectory(prefix='mcp-kamal-rollout-recovery-') as directory:
                return recover_memoryd_rollout(args.operation,rollout_id,directory)
    with lock(), tempfile.TemporaryDirectory(prefix='mcp-kamal-') as directory:
        if args.operation in JOB_ROUTE_OPERATIONS:
            if args.local or not job_route_dispatch(os.environ):
                raise ValueError('Job routes require an approved owner dispatch')
            if (args.operation == 'job-app-transport-refresh'
                    and os.environ.get('GITHUB_REPOSITORY') != 'joshyorko/mcp-tunnel-kit-deploy'):
                raise ValueError('Transport refresh requires the private owner dispatcher')
            if json.loads((ROOT/'config/deploy-images.json').read_text())['images']['executor'] != PINNED_WORKING_EXECUTOR:
                raise ValueError('Job routes require the checked-in beta.12 pin')
            recovery = args.operation.endswith('-recover')
            attempt = (args.job_route_recover_attempt if recovery else
                       os.environ.get('GITHUB_RUN_ID','')+':'+os.environ.get('GITHUB_RUN_ATTEMPT',''))
            if not re.fullmatch(r'[1-9][0-9]*:[1-9][0-9]*', attempt or ''):
                raise ValueError('Exact Job App route attempt required')
            operation = {'job-app-loopback-check': 'check', 'job-app-route-recover': 'recover',
                         'job-app-route-deploy': 'deploy', 'job-app-transport-refresh': 'transport-refresh'}[args.operation]
            return job_app_socket_workflow(operation, attempt, directory)
        if args.operation == 'job-app-route-check':
            from job_app_route_probe import check_source
            return {'check_only':True,'runner':check_source(),'executor_vm':remote('job-app-route-check')}
        if args.operation == 'job-app-preflight':
            return job_apps_workflow('preflight',directory)
        if args.operation == 'executor-preflight':
            return remote('executor-inventory')
        if args.operation == 'executor-redeploy-pinned':
            return redeploy_pinned_executor(directory)
        if args.operation == 'deploy':
            native_tuple = resolve_native_acceptance(native_tuple)
        if args.operation=='memoryd-rollout-release':
            return release_memoryd_rollout(rollout_id,directory)
        if args.operation in ('devsy-bridge-path-check', 'devsy-bridge-path-apply'):
            if native_tuple is None or args.local or LOCAL_CONFIGURED:
                raise ValueError('Bridge PATH repair requires the protected Pi and exact native tuple')
            apply = args.operation == 'devsy-bridge-path-apply'
            if apply and not getattr(args, 'approve_bridge_kubectl_path', False):
                raise ValueError('Explicit one-time bridge PATH approval is required')
            return scope_binding_operation(native_tuple, sha, apply=apply, bridge_path=True)
        if args.operation in ('devsy-scope-rebind-check', 'devsy-scope-rebind'):
            if native_tuple is None:
                raise ValueError('Scope repair requires the exact idle native tuple')
            apply = args.operation == 'devsy-scope-rebind'
            if apply and not getattr(args, 'approve_scope_binding_rebind', False):
                raise ValueError('Explicit one-time scope binding approval is required')
            if args.local or LOCAL_CONFIGURED:
                raise ValueError('Scope binding repair requires the protected Pi workflow')
            return scope_binding_operation(native_tuple, sha, apply=apply)
        if args.operation=='status':
            result=remote('status')
            result['devsy_plan']=remote('devsy-plan',devsy_payload())
            result['smoke']=smoke(native_tuple) if result['healthy'] else {'status':'BLOCKED: managed service unhealthy'}
            return result
        if args.operation=='native-reconcile':
            current=remote('current')
            drift=remote('native-drift',{})
            return {'operation':'native-reconcile','mutated':False,
                    'native_drift':drift,
                    'cas_method_qualification':_cas_qualification_snapshot(current)}
        if args.operation=='memoryd':
            if not (args.local and LOCAL_CONFIGURED):
                raise ValueError('MemoryD accessory deployment requires the private pinned local Kamal profile')
            return deploy_memoryd(sha,directory)
        if args.operation=='memoryd-upgrade':
            if memoryd_writer:
                return upgrade_memoryd_adapter(sha,directory,memoryd_writer=True)
            if not (args.local and LOCAL_CONFIGURED):
                raise ValueError('MemoryD adapter update requires the private pinned local Kamal profile')
            return upgrade_memoryd_adapter(sha,directory)
        if args.operation=='memoryd-transfer':
            if not (args.local and LOCAL_CONFIGURED):
                raise ValueError('MemoryD bundle transfer requires the private pinned local Kamal profile')
            return transfer_memoryd(directory)
        if args.operation=='memoryd-legacy-reconcile':
            if not (args.local and LOCAL_CONFIGURED):
                raise ValueError('MemoryD legacy reconciliation requires the private pinned local Kamal profile')
            return remote('memoryd-legacy-reconcile',
                          {**memoryd_legacy_reconciliation_payload(),'approved':True})
        if args.operation in ('memoryd-network','memoryd-register'):
            if not (args.local and LOCAL_CONFIGURED):
                raise ValueError('MemoryD integration requires the private pinned local Kamal profile')
            return finish_memoryd(args.operation)
        if args.operation=='memoryd-registration-reconcile':
            if not (args.local and LOCAL_CONFIGURED):
                raise ValueError('MemoryD reconciliation requires the private pinned local Kamal profile')
            return remote('memoryd-registration-reconcile',{'confirm_import_quiescent':True})
        if args.operation=='devsy-check':
            return {'operation':'devsy-check','plan':remote('devsy-plan',devsy_payload()),'mutated':False}
        if args.operation=='devsy-tap-reconcile-check':
            return _check_host_tap_reconciliation(native_tuple)
        if args.operation=='devsy-tap-reconcile':
            if not getattr(args, 'approve_host_tap_reconciliation', False):
                raise ValueError('explicit Homebrew tap reconciliation approval is required')
            return _reconcile_host_tap(
                native_tuple, sha, os.environ.get('GITHUB_RUN_ID', ''),
                os.environ.get('GITHUB_RUN_ATTEMPT', ''),
            )
        if args.operation=='devsy-tap-rollback-check':
            run_id = getattr(args, 'tap_reconciliation_run_id', '')
            attempt = getattr(args, 'tap_reconciliation_run_attempt', '')
            if not run_id or not attempt:
                raise ValueError('original tap reconciliation run id and attempt are required')
            return _check_host_tap_rollback(native_tuple, run_id, attempt)
        if args.operation=='devsy-tap-rollback':
            if not getattr(args, 'approve_host_tap_rollback', False):
                raise ValueError('explicit Homebrew tap rollback approval is required')
            run_id = getattr(args, 'tap_reconciliation_run_id', '')
            attempt = getattr(args, 'tap_reconciliation_run_attempt', '')
            if not run_id or not attempt:
                raise ValueError('original tap reconciliation run id and attempt are required')
            return _rollback_host_tap(native_tuple, run_id, attempt)
        if args.operation=='devsy-apply':
            if not getattr(args,'approve_host_devsy_apply',False):
                raise ValueError('explicit Host Devsy apply approval is required')
            return _apply_host_devsy(native_tuple,sha)
        if args.operation=='devsy-rollback':
            if not getattr(args,'approve_host_devsy_rollback',False):
                raise ValueError('explicit Host Devsy rollback approval is required')
            return _rollback_host_devsy(native_tuple)
        if args.operation=='rollback':
            current=remote('current');previous=remote('rollback-target')
            if current is None:raise ValueError('No recorded deployment generation exists')
            require_coordination_policy(current)
            require_coordination_policy(previous)
            _pin_memoryd_before_core_change()
            remote('profile')
            previous['publication_proof']=prove_images(previous['manifest'],previous)
            remote('images',previous['manifest'])
            state=remote('status')
            if state['inventory'].get('executor',{}).get('state')=='running':remote('backup')
            after=restore(previous,directory,native_tuple)
            remote('rollback-commit',{'current':previous,'previous':current})
            return {'operation':'rollback','authority':after['authority'],'inventory':after['inventory'],'identity_preserved':True}
        credentials_updated = False
        if args.operation == 'deploy' and tunnel_api_key is not None:
            recorded = remote('current')
            if not recorded or recorded.get('authority') != 'kamal':
                raise ValueError('Key rotation requires recorded Kamal ownership')
            credentials_updated = rotate_tunnel_key(tunnel_api_key, recorded, directory, native_tuple)
            if credentials_updated:
                print('Tunnel key accepted; subsequent image deployment failures or rollbacks retain the accepted key.', file=sys.stderr)
        before=remote('snapshot')
        remote('profile')
        remote('network-check',profile()['network'])
        current=remote('current');needs_baseline=current is None
        if args.operation=='cas' and needs_baseline:
            raise ValueError('CAS promotion requires a recorded generation for verified rollback')
        defaults=json.loads((ROOT/'config/deploy-images.json').read_text())
        if current is None:
            current={'authority':before['authority'],'source_sha':before['source_sha'],'manifest':defaults,'identity':before['identity']}
        require_coordination_policy(current)
        if before['identity']!=current['identity']:raise ValueError('Executor identity drift')
        current['publication_proof']=prove_images(current['manifest'],current)
        promotion_evidence=None
        if args.operation=='cas':
            promotion_path=ROOT/'config/cas-promotion.json'
            try:
                promotion_evidence=json.loads(promotion_path.read_text())
            except (OSError,UnicodeError,json.JSONDecodeError):
                raise ValueError('Merged CAS qualification promotion evidence is unavailable') from None
            manifest=defaults
            promotion_evidence=_verified_cas_candidate(current['manifest'],manifest,promotion_evidence)
        elif args.operation=='deploy':
            manifest={**current['manifest'], 'images':{
                **current['manifest']['images'], 'executor':defaults['images']['executor'],
            }}
        else:
            manifest=current['manifest']
        publication=prove_images(manifest,current)
        config=configuration(directory,manifest)
        provenance=remote('image-check',current['manifest'])
        for key,image_id in provenance['image_ids'].items():
            service='schema-proxy' if key=='schema_proxy' else key
            if before['inventory'][service]['image']!=image_id:raise ValueError('Current managed image differs from recorded generation')
        if args.operation in ('preflight','status'):
            devsy_plan=remote('devsy-plan',devsy_payload())
            smoke_result=smoke(native_tuple)
            return {'operation':args.operation,'authority':before['authority'],'inventory':before['inventory'],'devsy_plan':devsy_plan,'smoke':smoke_result,'pinned_images':manifest['images']}
        if args.operation=='cas' and before['authority']!='kamal':raise ValueError('Kamal adoption must precede accessory redeploy')
        if args.operation=='adopt' and before['authority']!='compose':raise ValueError('Adoption requires the sole Compose owner')
        if args.operation=='deploy' and before['authority']!='kamal':raise ValueError('Use explicit adoption first')
        remote('devsy-check',devsy_payload())
        smoke(native_tuple, require_native=args.operation!='cas')
        if args.operation == 'deploy':
            remote('native-acceptance-record', native_tuple)
        if (args.operation=='cas' and manifest==current['manifest']
                and current.get('cas_coordination_policy_dir') == INSTANCE['vm'].get('cas_coordination_policy_dir')):
            return {'operation':'cas','status':'already-current','mutated':False,
                    'source_revision':manifest['images']['cas']['revision'],
                    'image_digest':manifest['images']['cas']['digest'],
                    'cas_method_qualification':_cas_qualification_snapshot(current)}
        _pin_memoryd_before_core_change()
        remote('images',manifest)
        if needs_baseline:remote('baseline',current)
        backup=remote('backup-cas' if args.operation=='cas' else 'backup')
        phase='source-sync'
        try:
            if args.operation!='cas':sync_source(sha)
            if args.operation=='adopt':
                phase='compose-stop';remote('compose-stop')
                phase='network';remote('network',profile()['network'])
                phase='devsy-start';remote('devsy-start')
                for name in ORDER:
                    phase='boot-'+name
                    kamal(config,'boot',name);remote('wait',{'owner':'kamal','service':name})
            elif args.operation=='cas':
                phase='reboot-schema-proxy'
                kamal(config,'reboot','schema-proxy');remote('wait',{'owner':'kamal','service':'schema-proxy'})
                phase='reboot-cas'
                kamal(config,'reboot','cas');remote('wait',{'owner':'kamal','service':'cas'})
            else:
                for name in reversed(ORDER):
                    phase='stop-'+name;kamal(config,'stop',name)
                for name in ORDER:
                    phase='reboot-'+name
                    kamal(config,'reboot',name);remote('wait',{'owner':'kamal','service':name})
                phase='devsy-start'
                remote('devsy-start')
            phase='acceptance-snapshot'
            after=remote('snapshot')
            phase='acceptance-smoke'
            smoke_result=smoke(native_tuple, require_native=args.operation!='cas')
            phase='acceptance-identity'
            if after['identity']!=before['identity']:raise RuntimeError('Post-deploy Executor identity changed')
            deployed_source=current['source_sha'] if args.operation=='cas' else sha
            if args.operation=='cas':
                phase='acceptance-image-check'
                image_ids=remote('image-check',manifest)['image_ids']
                phase='acceptance-pair-isolation'
                _assert_cas_pair_rollout(before,after,image_ids)
                deploy_receipt=_cas_deployment_receipt(
                    current,manifest,promotion_evidence,status='deployed',rollback_status='available')
                generation={'authority':'kamal','source_sha':deployed_source,'manifest':manifest,
                            'identity':after['identity'],'publication_proof':publication,
                            'cas_promotion':promotion_evidence,
                            'cas_deployment_receipt':deploy_receipt}
            else:
                deploy_receipt=None
                generation={'authority':'kamal','source_sha':deployed_source,'manifest':manifest,
                            'identity':after['identity'],'publication_proof':publication}
            if 'cas_coordination_policy_dir' in INSTANCE['vm']:
                generation['cas_coordination_policy_dir'] = INSTANCE['vm']['cas_coordination_policy_dir']
            phase='acceptance-commit'
            remote('commit',generation)
            result={'operation':args.operation,'authority':'kamal','inventory':after['inventory'],
                    'smoke':smoke_result,'identity_preserved':True,'backup':backup,
                    'source_sha':deployed_source,'controller_sha':sha,'credentials_updated':credentials_updated}
            if deploy_receipt is not None:result.update(status='deployed',deployment_receipt=deploy_receipt)
            return result
        except Exception as error:
            # Report only our fixed phase names, never subprocess output or secrets.
            if (phase=='acceptance-smoke' and type(error) is RuntimeError
                    and len(error.args)==1 and isinstance(error.args[0],str)):
                phase={
                    'VM smoke refused; Deployment boundary refused: Acceptance smoke failed: catalog':'acceptance-smoke-catalog',
                    'VM smoke refused; Deployment boundary refused: Acceptance smoke failed: devsy':'acceptance-smoke-devsy',
                    'VM smoke refused; Deployment boundary refused: Acceptance smoke failed: memoryd':'acceptance-smoke-memoryd',
                }.get(error.args[0],phase)
            if args.operation=='cas':
                try:
                    restore_cas(current,directory,native_tuple,before=before)
                    failure_receipt=_cas_deployment_receipt(
                        current,manifest,promotion_evidence,status='failed',
                        failure_reason=phase,rollback_status='restored')
                    rollback_status='restored'
                except Exception:
                    failure_receipt=_cas_deployment_receipt(
                        current,manifest,promotion_evidence,status='failed',
                        failure_reason=phase,rollback_status='failed')
                    rollback_status='failed'
                raise RuntimeError(json.dumps({'operation':'cas','status':'failed',
                        'phase':phase,'automatic_rollback':rollback_status,
                        'deployment_receipt':failure_receipt},sort_keys=True)) from None
            try:
                restore(current,directory,native_tuple)
            except Exception:
                raise RuntimeError('Deployment failed at '+phase+'; automatic rollback FAILED; operator recovery required') from None
            raise RuntimeError('Deployment failed at '+phase+'; previous generation restored') from None


def main():
    p=argparse.ArgumentParser();p.add_argument('operation',choices=(*JOB_ROUTE_OPERATIONS,'job-app-route-check','job-app-preflight','executor-preflight','executor-redeploy-pinned','devsy-bridge-path-check','devsy-bridge-path-apply','devsy-scope-rebind-check','devsy-scope-rebind','preflight','status','native-reconcile','memoryd','memoryd-upgrade','memoryd-backend-switch','memoryd-transfer','memoryd-network','memoryd-register','memoryd-registration-reconcile','memoryd-legacy-reconcile','adopt','cas','deploy','rollback','devsy-check','devsy-apply','devsy-rollback','devsy-tap-reconcile-check','devsy-tap-reconcile','devsy-tap-rollback-check','devsy-tap-rollback'));p.add_argument('--approve-bridge-kubectl-path',action='store_true');p.add_argument('--approve-scope-binding-rebind',action='store_true');p.add_argument('--approve-full-stack',action='store_true');p.add_argument('--approve-host-devsy-apply',action='store_true');p.add_argument('--approve-host-devsy-rollback',action='store_true');p.add_argument('--approve-host-tap-reconciliation',action='store_true');p.add_argument('--approve-host-tap-rollback',action='store_true');p.add_argument('--tap-reconciliation-run-id',default=os.environ.get('TAP_RECONCILIATION_RUN_ID'));p.add_argument('--tap-reconciliation-run-attempt',default=os.environ.get('TAP_RECONCILIATION_RUN_ATTEMPT'));p.add_argument('--instance-profile',help='Absolute path to an owned mode-0600 private instance profile');p.add_argument('--native-target',default=os.environ.get('NATIVE_TARGET'));p.add_argument('--native-cwd',default=os.environ.get('NATIVE_CWD'));p.add_argument('--native-thread-id',default=os.environ.get('NATIVE_THREAD_ID'));p.add_argument('--local',action='store_true',help='Approved Pi break-glass, or bin/kamal with explicit private local config')
    p.add_argument('--job-route-recover-attempt')
    p.add_argument('--approve-memoryd-writer',action='store_true')
    p.add_argument('--approve-memoryd-backend',action='store_true')
    p.add_argument('--memoryd-release-digest')
    p.add_argument('--memoryd-adapter-sha256')
    p.add_argument('--memoryd-backup-sha256')
    p.add_argument('--memoryd-backend-phase',choices=('prepare','candidate','rollback'))
    p.add_argument('--rollout-id')
    p.add_argument('--confirm-import-quiescent',action='store_true')
    p.add_argument('--approve-legacy-abandon',action='store_true')
    p.add_argument('--cas-coordination-policy-dir', help='Owner-selected private VM policy directory; no profile or credential rewrite')
    args=p.parse_args()
    try:print(json.dumps(execute(args),indent=2))
    except Exception as e:print(str(e),file=sys.stderr);sys.exit(1)

if __name__=='__main__':main()
