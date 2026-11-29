"""Add finding investigation records and CVSS v4 vector provenance."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy import inspect

revision = '0003_investigation_center'
down_revision = '0002_assessment_jobs'
branch_labels = None
depends_on = None

def upgrade():
    bind = op.get_bind(); inspector = inspect(bind)
    cols = {c['name'] for c in inspector.get_columns('findings')}
    if 'cvss_vector' not in cols:
        op.add_column('findings', sa.Column('cvss_vector', sa.String(512), nullable=True))
    if 'cvss_source' not in cols:
        op.add_column('findings', sa.Column('cvss_source', sa.String(300), nullable=True))
    tables = set(inspector.get_table_names())
    if 'analyst_notes' not in tables:
        op.create_table('analyst_notes',
            sa.Column('id',sa.Integer(),primary_key=True),
            sa.Column('finding_id',sa.Integer(),sa.ForeignKey('findings.id',ondelete='CASCADE'),nullable=False),
            sa.Column('author',sa.String(80),nullable=False),sa.Column('body',sa.Text(),nullable=False),
            sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
        op.create_index('ix_analyst_notes_finding_id','analyst_notes',['finding_id'])
    if 'retest_records' not in tables:
        op.create_table('retest_records',
            sa.Column('id',sa.Integer(),primary_key=True),
            sa.Column('finding_id',sa.Integer(),sa.ForeignKey('findings.id',ondelete='CASCADE'),nullable=False),
            sa.Column('tester',sa.String(80),nullable=False),sa.Column('outcome',sa.String(30),nullable=False),
            sa.Column('notes',sa.Text(),nullable=False),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
        op.create_index('ix_retest_records_finding_id','retest_records',['finding_id'])
    if 'framework_mappings' not in tables:
        op.create_table('framework_mappings',
            sa.Column('id',sa.Integer(),primary_key=True),
            sa.Column('finding_id',sa.Integer(),sa.ForeignKey('findings.id',ondelete='CASCADE'),nullable=False),
            sa.Column('framework',sa.String(40),nullable=False),sa.Column('reference',sa.String(120),nullable=False),
            sa.Column('explanation',sa.Text(),nullable=False),sa.Column('created_at',sa.DateTime(timezone=True),nullable=False))
        op.create_index('ix_framework_mappings_finding_id','framework_mappings',['finding_id'])

def downgrade():
    op.drop_index('ix_framework_mappings_finding_id',table_name='framework_mappings'); op.drop_table('framework_mappings')
    op.drop_index('ix_retest_records_finding_id',table_name='retest_records'); op.drop_table('retest_records')
    op.drop_index('ix_analyst_notes_finding_id',table_name='analyst_notes'); op.drop_table('analyst_notes')
    op.drop_column('findings','cvss_source'); op.drop_column('findings','cvss_vector')
