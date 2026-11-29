"""Bootstrap schema for fresh installs and register legacy databases."""
from alembic import op
from app.core.database import Base
from app.models import entities  # noqa: F401

revision = '0001_bootstrap'
down_revision = None
branch_labels = None
depends_on = None

def upgrade():
    # create_all is intentionally used as a compatibility bootstrap: it creates
    # missing tables but leaves existing tables untouched for the next revisions.
    Base.metadata.create_all(bind=op.get_bind())

def downgrade():
    Base.metadata.drop_all(bind=op.get_bind())
