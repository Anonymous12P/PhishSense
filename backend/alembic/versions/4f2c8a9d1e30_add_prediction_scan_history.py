"""add prediction details and optional scan ownership

Revision ID: 4f2c8a9d1e30
Revises: c92948f23074
Create Date: 2026-11-02 01:10:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "4f2c8a9d1e30"
down_revision: Union[str, None] = "c92948f23074"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Add classification probabilities and SHAP contributions to scan history."""
    op.add_column(
        "scans",
        sa.Column("phishing_probability", sa.Float(), nullable=True),
    )
    op.add_column(
        "scans",
        sa.Column("legitimate_probability", sa.Float(), nullable=True),
    )
    op.add_column(
        "scans",
        sa.Column(
            "explanation_summary",
            sa.JSON(),
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )
    op.alter_column(
        "scans",
        "explanation_summary",
        existing_type=sa.JSON(),
        existing_nullable=False,
        server_default=None,
    )
    op.alter_column("scans", "user_id", existing_type=sa.Integer(), nullable=True)
    op.drop_constraint(
        op.f("scans_user_id_fkey"),
        "scans",
        type_="foreignkey",
    )
    op.create_foreign_key(
        "scans_user_id_fkey",
        "scans",
        "users",
        ["user_id"],
        ["id"],
        ondelete="SET NULL",
    )


def downgrade() -> None:
    """Remove prediction-specific fields and restore required ownership."""
    connection = op.get_bind()
    anonymous_scans = connection.execute(
        sa.text("SELECT count(*) FROM scans WHERE user_id IS NULL")
    ).scalar_one()
    if anonymous_scans:
        raise RuntimeError(
            "Cannot restore required scan ownership while anonymous scan "
            f"records exist ({anonymous_scans} rows)."
        )

    op.drop_constraint("scans_user_id_fkey", "scans", type_="foreignkey")
    op.create_foreign_key(
        "scans_user_id_fkey",
        "scans",
        "users",
        ["user_id"],
        ["id"],
    )
    op.alter_column("scans", "user_id", existing_type=sa.Integer(), nullable=False)
    op.drop_column("scans", "explanation_summary")
    op.drop_column("scans", "legitimate_probability")
    op.drop_column("scans", "phishing_probability")
