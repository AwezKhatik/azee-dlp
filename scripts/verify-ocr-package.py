"""Verify every packaged byte before executing packaged Python. Pin manifest externally."""
import argparse
import hashlib
import json
from pathlib import Path

def verify(root):
    root=root.resolve(strict=True)
    if (root/'manifest.json').is_symlink() or (root/'manifest.json').stat().st_size>8*1024*1024: raise ValueError('Unsafe manifest')
    manifest=json.loads((root/'manifest.json').read_text(encoding='utf-8'))
    if manifest.get('schema_version')!=1 or manifest.get('platform')!='windows-amd64': raise ValueError('Unsupported manifest')
    if not isinstance(manifest.get('files'),list) or not 1<=len(manifest['files'])<=50000: raise ValueError('Package file budget exceeded')
    listed=set()
    total_bytes=0
    for item in manifest['files']:
        relative=Path(item['file']);path=(root/relative).resolve(strict=True)
        # The complete inventory below checks each link once. Rechecking every
        # ancestor for every file is quadratic in directory depth on Windows.
        if relative.is_absolute() or '..' in relative.parts or not path.is_relative_to(root) or item['file'] in listed: raise ValueError('Unsafe path')
        listed.add(item['file'])
        if type(item['bytes']) is not int or not 0<=item['bytes']<=2*1024**3: raise ValueError('Package file byte budget exceeded')
        total_bytes+=item['bytes']
        if total_bytes>3*1024**3: raise ValueError('Package total byte budget exceeded')
        with path.open('rb') as stream: digest=hashlib.file_digest(stream,'sha256').hexdigest()
        if path.stat().st_size!=item['bytes'] or digest!=item['sha256']: raise ValueError('Checksum mismatch')
    inventory=list(root.rglob('*'))
    if any(p.is_symlink() or getattr(p,'is_junction',lambda:False)() for p in inventory): raise ValueError('Unsafe package link')
    actual={p.relative_to(root).as_posix() for p in inventory if p.is_file() and p!=root/'manifest.json'}
    if actual!=listed: raise ValueError('Unexpected package files')
    return {'verified':True,'package_version':manifest['package_version'],'files':len(listed)}

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('package',type=Path);args=parser.parse_args();print(json.dumps(verify(args.package)))
