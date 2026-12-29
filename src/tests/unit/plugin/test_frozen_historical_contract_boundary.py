from pathlib import Path

from src.apps.plugin.core.boundary_policy import _is_frozen_historical_contract_migration


def test_only_exact_reviewed_historical_migration_is_recognized(tmp_path):
    """仅精确审查过的历史迁移文件被识别为冻结契约，改动、改名或错目录均拒绝。"""
    source = Path(__file__).resolve().parents[4]
    migrations = Path('src/apps/plugin/migrations')
    original, = (source / migrations).glob('0037_*.py')
    relative = migrations / original.name
    target = tmp_path / relative
    target.parent.mkdir(parents=True)
    target.write_bytes(original.read_bytes())
    assert _is_frozen_historical_contract_migration(tmp_path, relative)
    target.write_bytes(original.read_bytes() + b'\n# unexpected change\n')
    assert not _is_frozen_historical_contract_migration(tmp_path, relative)
    other = migrations / ('9999_' + original.name.split('_', 1)[1])
    (tmp_path / other).write_bytes(original.read_bytes())
    assert not _is_frozen_historical_contract_migration(tmp_path, other)
    wrong_directory = Path('src/apps/plugin/tests') / original.name
    (tmp_path / wrong_directory).parent.mkdir(parents=True)
    (tmp_path / wrong_directory).write_bytes(original.read_bytes())
    assert not _is_frozen_historical_contract_migration(tmp_path, wrong_directory)
