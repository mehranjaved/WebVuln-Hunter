"""Add encrypted TOTP MFA, one-time recovery codes and hashed API keys."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
revision = '0005_mfa_api_keys'
down_revision = '0004_rbac_users'
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind(); inspector = inspect(bind)
    cols = {c['name'] for c in inspector.get_columns('users')}
    if 'mfa_secret_encrypted' not in cols:
        op.add_column('users', sa.Column('mfa_secret_encrypted', sa.String(500), nullable=True))
    if 'mfa_enabled' not in cols:
        op.add_column('users', sa.Column('mfa_enabled', sa.Boolean(), nullable=False, server_default=sa.false()))
    tables = set(inspector.get_table_names())
    if 'recovery_codes' not in tables:
        op.create_table('recovery_codes', sa.Column('id',sa.Integer(),primary_key=True), sa.Column('user_id',sa.Integer(),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False), sa.Column('code_hash',sa.String(64),nullable=False,unique=True), sa.Column('used_at',sa.DateTime(timezone=True)), sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
        op.create_index('ix_recovery_codes_user_id','recovery_codes',['user_id'])
    if 'api_keys' not in tables:
        op.create_table('api_keys', sa.Column('id',sa.Integer(),primary_key=True), sa.Column('user_id',sa.Integer(),sa.ForeignKey('users.id',ondelete='CASCADE'),nullable=False), sa.Column('name',sa.String(80),nullable=False), sa.Column('prefix',sa.String(16),nullable=False), sa.Column('key_hash',sa.String(64),nullable=False,unique=True), sa.Column('created_at',sa.DateTime(timezone=True),nullable=False), sa.Column('last_used_at',sa.DateTime(timezone=True)), sa.Column('revoked_at',sa.DateTime(timezone=True)))
        op.create_index('ix_api_keys_user_id','api_keys',['user_id']); op.create_index('ix_api_keys_prefix','api_keys',['prefix']); op.create_index('ix_api_keys_key_hash','api_keys',['key_hash'])

def downgrade():
    op.drop_index('ix_api_keys_key_hash',table_name='api_keys'); op.drop_index('ix_api_keys_prefix',table_name='api_keys'); op.drop_index('ix_api_keys_user_id',table_name='api_keys'); op.drop_table('api_keys')
    op.drop_index('ix_recovery_codes_user_id',table_name='recovery_codes'); op.drop_table('recovery_codes')
    op.drop_column('users','mfa_enabled'); op.drop_column('users','mfa_secret_encrypted')
