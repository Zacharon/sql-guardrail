import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sql_guardrail.db import build_db  # noqa: E402


@pytest.fixture(scope="session")
def base_db(tmp_path_factory) -> Path:
    return build_db(tmp_path_factory.mktemp("base") / "inventory.db")


@pytest.fixture
def sandbox(base_db, tmp_path, monkeypatch) -> Path:
    """A folder holding a throwaway copy of the database, set as the working directory."""
    shutil.copyfile(base_db, tmp_path / "inventory.db")
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.fixture
def db(sandbox) -> Path:
    return sandbox / "inventory.db"
