"""Publishing must never sweep runtime state or replace legal notices."""
import importlib.util
from pathlib import Path
import zipfile

import pytest

spec = importlib.util.spec_from_file_location('publication', Path(__file__).resolve().parents[2] / 'scripts/prepare_github.py')
publication = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publication)


def tree(tmp_path):
    root = tmp_path / 'source'
    root.mkdir()
    for name in publication.ROOT_FILES:
        (root / name).write_text('fixture source\n', encoding='utf-8')
    for name in publication.TREES:
        (root / name).mkdir()
    (root / 'backend/application.py').write_text('print("synthetic")\n')
    (root / 'LICENSES/example.txt').write_text('Preserve this copyright and notice.\n')
    return root


def test_export_excludes_credentials_dependencies_and_artifacts(tmp_path):
    root = tree(tmp_path)
    for name in ('.env', '.local/token.json', 'agent/build/agent.exe', 'frontend/node_modules/private/index.js',
                 'outputs/evidence.json', 'agent/enrollment.exe', 'backend/database.db', 'agent/private.pem',
                 'agent/agent.json', 'agent/device-service.json'):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('must not publish')
    result = publication.export(root, publication.sources(root), 'public-source')
    with zipfile.ZipFile(result['archive']) as archive:
        names = archive.namelist()
        assert not any('node_modules' in name or '/.local/' in name or '/outputs/' in name for name in names)
        assert not any(name.endswith(('.db', '.pem', '.exe', '/.env')) for name in names)
        assert not any(name.endswith(('/agent.json', '/device-service.json')) for name in names)
        for name in ('LICENSE', 'NOTICE', 'LICENSES/example.txt'):
            assert archive.read('public-source/' + name) == (root / name).read_bytes()


def test_secret_finding_does_not_echo_secret(tmp_path):
    root = tree(tmp_path)
    token = 'ghp_' + 'A' * 40
    (root / 'backend/application.py').write_text('token = "' + token + '"')
    result = publication.audit(root, publication.sources(root))
    assert result == [{'file': 'backend/application.py', 'line': 1, 'kind': 'github_token'}]
    assert token not in str(result)


def test_snapshot_never_overwrites_existing_work(tmp_path):
    root = tree(tmp_path)
    publication.export(root, publication.sources(root), 'public-source')
    with pytest.raises(ValueError, match='already exists'):
        publication.export(root, publication.sources(root), 'public-source')


@pytest.mark.parametrize('name', ['../outside', 'a/b', 'a\\b', '.', '..'])
def test_snapshot_path_cannot_escape_output_directory(tmp_path, name):
    root = tree(tmp_path)
    with pytest.raises(ValueError):
        publication.export(root, publication.sources(root), name)


def test_snapshot_rechecks_source_for_secrets(tmp_path):
    root = tree(tmp_path)
    paths = publication.sources(root)
    assert not publication.audit(root, paths)
    (root / 'backend/application.py').write_text('token = "' + 'ghp_' + 'A' * 40 + '"')
    with pytest.raises(ValueError, match='revalidation'):
        publication.export(root, paths, 'public-source')
    assert not (root / 'outputs/public-source.zip').exists()
