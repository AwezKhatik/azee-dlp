"""Audit/export a source-only GitHub candidate without credentials or Git history.

Exports preserve LICENSE, NOTICE and LICENSES byte-for-byte. This is a conservative
release hygiene check, not a proof of originality or a comprehensive secret scanner.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
TREES = {'.github', 'agent', 'backend', 'frontend', 'ocr', 'scripts', 'docs', 'LICENSES'}
ROOT_FILES = {'.gitignore', '.gitattributes', '.dockerignore', '.env.example', 'README.md',
              'LICENSE', 'NOTICE', 'SECURITY.md', 'CONTRIBUTING.md', 'Dockerfile', 'compose.yaml'}
EXCLUDED_DIRS = {'.git', '.local', '.venv', 'node_modules', 'build', 'dist', 'outputs',
                 '__pycache__', '.pytest_cache', '.ruff_cache', '.mypy_cache', '.cache',
                 'coverage', 'htmlcov', 'playwright-report', 'test-results', '.agents', '.codex'}
EXCLUDED_FILES = {'AGENTS.md', 'dependency-install.log', 'document-results.json', 'synthetic-results.json',
                  'agent.json', 'device-service.json', 'lan-agent.json', 'admin-password.txt', 'server-key'}
SOURCE_SUFFIXES = {'.py', '.md', '.txt', '.json', '.jsonl', '.toml', '.ts', '.tsx', '.js', '.cjs', '.mjs',
                   '.css', '.html', '.svg', '.ps1', '.cmd', '.yml', '.yaml', '.sql', '.sh'}
SECRET_PATTERNS = {
    'private_key': re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s+[A-Za-z0-9+/=\s]{100,}-----END'),
    'github_token': re.compile(r'\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b'),
    'aws_access_key': re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'),
    'stripe_live_key': re.compile(r'\bsk_live_[A-Za-z0-9]{20,}\b'),
    'openai_project_key': re.compile(r'\bsk-proj-[A-Za-z0-9_-]{30,}\b'),
    'credential_url': re.compile(r'\b(?:https?|postgresql(?:\+\w+)?):\/\/[^\s/:]+:[^\s/@]{12,}@'),
}


def linked(path):
    return path.is_symlink() or bool(getattr(path.lstat(), 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024))


def sources(root):
    result = []
    for name in sorted(ROOT_FILES):
        path = root / name
        if not path.is_file() or linked(path):
            raise ValueError(f'Missing or linked required source file: {name}')
        result.append(path)
    for tree in sorted(TREES):
        start = root / tree
        if not start.is_dir() or linked(start):
            raise ValueError(f'Missing or linked source directory: {tree}')
        for base, dirs, files in os.walk(start, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS and not d.endswith('.egg-info'))
            for directory in dirs:
                if linked(Path(base) / directory):
                    raise ValueError(f'Linked directory is not exportable: {Path(base, directory).relative_to(root)}')
            for name in sorted(files):
                path = Path(base) / name
                if name in EXCLUDED_FILES or path.suffix.lower() not in SOURCE_SUFFIXES:
                    continue
                if name.startswith('.env') or name.endswith('.tsbuildinfo'):
                    continue
                if linked(path):
                    raise ValueError(f'Linked file is not exportable: {path.relative_to(root)}')
                result.append(path)
    return sorted(result)


def audit(root, paths):
    findings = []
    for path in paths:
        relative = path.relative_to(root).as_posix()
        if path.stat().st_size > 5 * 1024 * 1024:
            findings.append({'file': relative, 'kind': 'source_file_over_5MiB'})
            continue
        text = path.read_text(encoding='utf-8-sig')
        for kind, pattern in SECRET_PATTERNS.items():
            for match in pattern.finditer(text):
                findings.append({'file': relative, 'line': text.count('\n', 0, match.start()) + 1, 'kind': kind})
        if relative.endswith('.md'):
            for match in re.finditer(r'[A-Za-z]:[\\/]Users[\\/][^\s`]+', text):
                findings.append({'file': relative, 'line': text.count('\n', 0, match.start()) + 1, 'kind': 'personal_machine_path'})
    return findings


def tracked_check(root):
    """CI must also reject forbidden files already tracked by Git, despite ignores."""
    import subprocess
    repository = subprocess.run(['git', 'rev-parse', '--show-toplevel'], cwd=root, capture_output=True, text=True)
    if repository.returncode or Path(repository.stdout.strip()).resolve() != root.resolve():
        return []  # Workspace parent is a different repository; export uses the allowlist.
    run = subprocess.run(['git', 'ls-files', '-z'], cwd=root, capture_output=True, check=True)
    findings = []
    exportable = {p.relative_to(root).as_posix() for p in sources(root)}
    for raw in run.stdout.split(b'\0'):
        if raw:
            name = raw.decode('utf-8')
            if name not in exportable:
                findings.append({'file': name, 'kind': 'tracked_file_outside_source_allowlist'})
    return findings


def export(root, paths, name):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,80}', name):
        raise ValueError('Snapshot name must contain only letters, numbers, underscores or hyphens')
    output = root / 'outputs'
    if output.exists() and linked(output):
        raise ValueError('Output directory must not be a link')
    output.mkdir(exist_ok=True)
    destination = output / name
    archive = output / (name + '.zip')
    report_path = output / (name + '-audit.json')
    if destination.exists() or archive.exists() or report_path.exists():
        raise ValueError('Snapshot already exists; choose a new name (existing work is never overwritten)')
    destination.mkdir()
    for tree in TREES:
        (destination / tree).mkdir()
    manifest = []
    for source in paths:
        relative = source.relative_to(root)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        manifest.append({'path': relative.as_posix(), 'bytes': target.stat().st_size,
                         'sha256': hashlib.sha256(target.read_bytes()).hexdigest()})
    # Check copied contents too: source could have changed between scan and export.
    copied_findings = audit(destination, sources(destination))
    for name in ('LICENSE', 'NOTICE'):
        if (root / name).read_bytes() != (destination / name).read_bytes():
            copied_findings.append({'file': name, 'kind': 'notice_changed_during_export'})
    if copied_findings:
        raise ValueError('Copied snapshot failed revalidation; it was not archived')
    with zipfile.ZipFile(archive, 'x', zipfile.ZIP_DEFLATED) as package:
        for tree in sorted(TREES):
            package.writestr(destination.name + '/' + tree + '/', b'')
        for item in manifest:
            package.write(destination / item['path'], arcname=name_for_archive(destination.name, item['path']))
    report = {'files': len(manifest), 'source_bytes': sum(item['bytes'] for item in manifest),
              'secret_pattern_findings': copied_findings, 'required_notices_preserved': True,
              'git_history_exported': False, 'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
              'manifest': manifest,
              'limits': 'Pattern scan only; not a legal originality opinion, comprehensive secret scan or production certification.'}
    report_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    return {'snapshot': str(destination), 'archive': str(archive), 'report': str(report_path),
            'files': report['files'], 'source_bytes': report['source_bytes']}


def name_for_archive(folder, relative):
    return folder + '/' + relative


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true', help='Audit only; also inspect tracked files in a standalone repo')
    parser.add_argument('--name', default='azee-dlp-source-' + datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S'))
    args = parser.parse_args(argv)
    try:
        paths = sources(ROOT)
        findings = audit(ROOT, paths) + (tracked_check(ROOT) if args.check else [])
        if findings:
            print(json.dumps({'passed': False, 'findings': findings}, indent=2))
            return 1
        if args.check:
            print(json.dumps({'passed': True, 'source_files': len(paths), 'scope': 'allowlisted source and tracked-file hygiene; not comprehensive secret detection'}))
        else:
            print(json.dumps(export(ROOT, paths, args.name), indent=2))
        return 0
    except (OSError, UnicodeError, ValueError) as error:
        print('Source preparation failed: ' + str(error), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
