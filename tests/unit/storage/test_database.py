import pytest
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from netsentry.storage import (
    Base,
    create_database_engine,
    create_session_factory,
)


@pytest.fixture
def engine() -> Engine:
    database_engine = create_database_engine("sqlite:///:memory:")
    yield database_engine
    database_engine.dispose()

def test_creates_database_engine(engine: Engine) -> None:
    assert engine.dialect.name == "sqlite"

def test_rejects_empty_database_url() -> None:
    with pytest.raises(ValueError, match="cannot be empty"):
        create_database_engine("")

def test_creates_session_factory(engine: Engine) -> None:
    factory = create_session_factory(engine)

    with factory() as session:
        assert isinstance(session, Session)

def test_session_executes_query(engine: Engine) -> None:
    factory = create_session_factory(engine)

    with factory() as session:
        result = session.execute(text("SELECT 1")).scalar_one()

    assert result == 1

def test_sqlite_foreign_keys_are_enabled(engine: Engine) -> None:
    with engine.connect() as connection:
        result = connection.execute(
            text("PRAGMA foreign_keys")
        ).scalar_one()

    assert result == 1

def test_base_has_metadata() -> None:
    assert Base.metadata is not None
    assert Base.metadata.naming_convention is not None