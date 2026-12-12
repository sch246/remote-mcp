"""Run with python3 src/verify.py [unittest options]. No installed CLI required."""
from pathlib import Path
import hashlib, json, os, shutil, subprocess, sys, tempfile
from build import ROOT, render


def verify():
    failures = []
    artifact = render()
    digest = hashlib.sha256(artifact).hexdigest()[:12]
    with tempfile.TemporaryDirectory() as folder:
        for mode in ['src', 'dist']:
            work = Path(folder) / mode
            work.mkdir(exist_ok=True)
            env = dict(PATH=os.environ['PATH'], HOME=str(work/'home'), XDG_CONFIG_HOME=str(work/'config'), PYTHONDONTWRITEBYTECODE='1')
            if mode == 'src':
                for module in ROOT.glob('*.py'):
                    shutil.copy(module, work)
                subprocess.run([sys.executable, 'build.py'], cwd=work, env=env, check=True)
                assert (work.parent/'dist/rmcp.py').read_bytes() == artifact
            else:
                # The clean build above writes into this directory.
                assert [f.name for f in work.iterdir()] == ['rmcp.py']
            def run(*args):
                return subprocess.check_output([sys.executable,*args],cwd=work,env=env,text=True)
            info = json.loads(run(*(['-I'] if mode=='dist' else []),'-S','rmcp.py',':id'))
            print(mode,info['code_hash'],digest,flush=True)
            assert info['code_hash'] == digest
            run('-S','-c',"import rmcp, pathlib, hashlib; assert pathlib.Path(rmcp.__file__).resolve()==pathlib.Path('rmcp.py').resolve(); assert hashlib.sha256(rmcp._artifact_bytes()).hexdigest()[:12]==rmcp.CODE_HASH")
            for filename in ('wifi_relay_agent.py','agent.py','server.py'):
                shutil.copy(ROOT.parent/filename, work)
            shutil.copytree(ROOT.parent/'tests',work/'tests',ignore=shutil.ignore_patterns('__pycache__'))
            result = subprocess.run([sys.executable,'-m','unittest','discover','-s','tests','-p','test_rmcp*.py',*sys.argv[1:]],cwd=work,env=env,timeout=300)
            if result.returncode:
                failures.append(mode)
    if failures:
        raise SystemExit("tests failed: " + ", ".join(failures))

if __name__ == '__main__':
    verify()
