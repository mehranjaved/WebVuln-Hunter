"""Add background assessment progress and cancellation state."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = '0002_assessment_jobs'
down_revision = '0001_bootstrap'
branch_labels = None
depends_on = None

def upgrade():
    columns = {c['name'] for c in inspect(op.get_bind()).get_columns('assessments')}
    if 'progress' not in columns:
        op.add_column('assessments', sa.Column('progress', sa.Integer(), nullable=False, server_default='0'))
    if 'progress_message' not in columns:
        op.add_column('assessments', sa.Column('progress_message', sa.String(length=240), nullable=False, server_default='Queued'))
    if 'cancel_requested' not in columns:
        op.add_column('assessments', sa.Column('cancel_requested', sa.Boolean(), nullable=False, server_default=sa.false()))

def downgrade():
    columns = {c['name'] for c in inspect(op.get_bind()).get_columns('assessments')}
    for name in ('cancel_requested','progress_message','progress'):
        if name in columns: op.drop_column('assessments', name)
