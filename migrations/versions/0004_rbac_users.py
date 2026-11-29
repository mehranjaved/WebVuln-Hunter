"""Add account activation state for RBAC user administration."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect
revision = '0004_rbac_users'
down_revision = '0003_investigation_center'
branch_labels = None
depends_on = None
def upgrade():
    columns = {c['name'] for c in inspect(op.get_bind()).get_columns('users')}
    if 'is_active' not in columns:
        op.add_column('users', sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.true()))
def downgrade():
    op.drop_column('users', 'is_active')
