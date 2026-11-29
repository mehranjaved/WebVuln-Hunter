from app.core.database import normalize_database_url


def test_legacy_postgres_scheme_is_normalized_to_psycopg():
    assert normalize_database_url('postgres://user:pass@db.example/test') == (
        'postgresql+psycopg://user:pass@db.example/test'
    )


def test_postgresql_scheme_is_normalized_to_psycopg():
    assert normalize_database_url('postgresql://user:pass@db.example/test') == (
        'postgresql+psycopg://user:pass@db.example/test'
    )


def test_explicit_driver_and_sqlite_urls_are_preserved():
    assert normalize_database_url('postgresql+psycopg://db/test') == (
        'postgresql+psycopg://db/test'
    )
    assert normalize_database_url('sqlite:///./test.db') == 'sqlite:///./test.db'
