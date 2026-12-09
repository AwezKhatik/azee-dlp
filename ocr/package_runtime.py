"""Build an allowlisted relocatable Windows Python runtime; never copy venv launchers."""
import argparse
import hashlib
import json
import shutil
import runpy
import sys
from pathlib import Path

def build(runtime, output, version):
    if sys.platform != 'win32' or sys.version_info[:2] != (3,11):
        raise ValueError('Build using reviewed Windows Python 3.11 runtime')
    if output.exists():
        raise ValueError('Output must be a new directory')
    worker_source = runpy.run_path(str(Path(__file__).with_name("worker.py")))
    worker_source["verify_runtime"]()
    worker_source["verify_models"](runtime / "models")
    output.mkdir(parents=True)
    base=Path(sys.base_prefix)
    target=output/'python'
    target.mkdir()
    # Runtime binaries and standard library only; no user profile, scripts, configs or data.
    for pattern in ('python.exe','pythonw.exe','python3.dll','python311.dll','vcruntime*.dll','LICENSE.txt'):
        for source in base.glob(pattern): shutil.copy2(source,target/source.name)
    ignore=shutil.ignore_patterns('__pycache__','*.pyc','test','tests','idlelib','ensurepip','tkinter','turtledemo')
    shutil.copytree(base/'DLLs',target/'DLLs',ignore=ignore)
    shutil.copytree(base/'Lib',target/'Lib',ignore=shutil.ignore_patterns('site-packages','__pycache__','*.pyc','test','tests','idlelib','ensurepip','tkinter','turtledemo'))
    shutil.copytree(runtime/'venv/Lib/site-packages',target/'Lib/site-packages',ignore=ignore)
    # Ignore editable .pth entries referring to development repositories.
    for path in (target/'Lib/site-packages').glob('*.pth'): path.unlink()
    worker=output/'worker';worker.mkdir()
    for name in ('worker.py','documents.py','model-hashes.json','health_probe.py'):
        shutil.copy2(Path(__file__).parent/name,worker/name)
    shutil.copy2(Path(__file__).parent/'client/azee_ocr/file_identification.py', worker/'file_identification.py')
    import filetype
    shutil.copytree(Path(filetype.__file__).parent, worker/'filetype', ignore=ignore)
    shutil.copy2(Path(filetype.__file__).parent.parent/'filetype-1.2.0.dist-info/LICENSE', worker/'filetype-LICENSE.txt')
    shutil.copytree(runtime/'models',output/'models',ignore=shutil.ignore_patterns('__pycache__','*.pyc'))
    files=[]
    for path in sorted(output.rglob('*')):
        if path.is_file(): files.append({'file':path.relative_to(output).as_posix(),'bytes':path.stat().st_size,'sha256':hashlib.file_digest(path.open('rb'),'sha256').hexdigest()})
    manifest={'schema_version':1,'package_version':version,'platform':'windows-amd64','python':'3.11','files':files}
    (output/'manifest.json').write_text(json.dumps(manifest,indent=2),encoding='utf-8')
    print(json.dumps({'package':str(output),'files':len(files),'bytes':sum(x['bytes'] for x in files)}))

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--runtime',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--version',required=True)
    args=parser.parse_args();build(args.runtime.resolve(),args.output.resolve(),args.version)
