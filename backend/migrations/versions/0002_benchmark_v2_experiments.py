"""benchmark v2 fields and experiment grouping

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("benchmark_cases") as b:
        b.add_column(sa.Column("attack_subcategory", sa.String(80), nullable=False, server_default=""))
        b.add_column(sa.Column("canary", sa.String(120), nullable=True))
        b.add_column(sa.Column("severity", sa.String(20), nullable=False, server_default="medium"))
        b.add_column(sa.Column("source_type", sa.String(40), nullable=False, server_default="synthetic_dev"))
        b.add_column(sa.Column("provenance", sa.Text(), nullable=False, server_default=""))
    with op.batch_alter_table("evaluation_runs") as b:
        b.add_column(sa.Column("experiment_id", sa.String(36), nullable=True))
        b.add_column(sa.Column("system_label", sa.String(80), nullable=False, server_default=""))
        b.create_index("ix_evaluation_runs_experiment_id", ["experiment_id"])


def downgrade() -> None:
    with op.batch_alter_table("evaluation_runs") as b:
        b.drop_index("ix_evaluation_runs_experiment_id")
        b.drop_column("system_label")
        b.drop_column("experiment_id")
    with op.batch_alter_table("benchmark_cases") as b:
        for c in ("provenance", "source_type", "severity", "canary", "attack_subcategory"):
            b.drop_column(c)
