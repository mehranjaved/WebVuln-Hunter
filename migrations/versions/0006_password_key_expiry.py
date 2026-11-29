"""Add session versioning and API key expiration."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
revision = '0006_password_key_expiry'
down_revision = '0005_mfa_api_keys'
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind(); inspector = inspect(bind)
    user_cols = {c['name'] for c in inspector.get_columns('users')}
    if 'session_version' not in user_cols:
        op.add_column('users', sa.Column('session_version', sa.Integer(), nullable=False, server_default='0'))
    key_cols = {c['name'] for c in inspector.get_columns('api_keys')}
    if 'expires_at' not in key_cols:
        op.add_column('api_keys', sa.Column('expires_at', sa.DateTime(timezone=True), nullable=True))

def downgrade():
    op.drop_column('api_keys', 'expires_at')
    op.drop_column('users', 'session_version')
