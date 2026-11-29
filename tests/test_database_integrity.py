from app.core.database import engine


def test_sqlite_foreign_key_enforcement_is_enabled():
    if engine.dialect.name != 'sqlite':
        return
    with engine.connect() as connection:
        assert connection.exec_driver_sql('PRAGMA foreign_keys').scalar_one() == 1
