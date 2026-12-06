"""add scan_history table for realtime extension timeline

Revision ID: 7b8e1c4a2d90
Revises: 4f2c8a9d1e30
Create Date: 2026-12-02 22:42:00.000000
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "7b8e1c4a2d90"
down_revision: Union[str, None] = "4f2c8a9d1e30"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Create the scan_history table for continuous extension monitoring."""
    op.create_table(
        "scan_history",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("tab_id", sa.String(length=64), nullable=False),
        sa.Column("session_id", sa.String(length=64), nullable=True),
        sa.Column("url", sa.String(length=2048), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("prediction", sa.String(length=32), nullable=False),
        sa.Column("raw_label", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.Float(), nullable=True),
        sa.Column("risk_score", sa.Float(), nullable=True),
        sa.Column("trigger_reason", sa.String(length=128), nullable=True),
        sa.Column("dom_hash", sa.String(length=64), nullable=True),
        sa.Column("screenshot_hash", sa.String(length=64), nullable=True),
        sa.Column("cache_hit", sa.Boolean(), nullable=False),
        sa.Column("reasons", sa.JSON(), nullable=False),
        sa.Column("metadata_summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        op.f("ix_scan_history_tab_id"),
        "scan_history",
        ["tab_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_scan_history_session_id"),
        "scan_history",
        ["session_id"],
        unique=False,
    )


def downgrade() -> None:
    """Drop the scan_history table."""
    op.drop_index(op.f("ix_scan_history_session_id"), table_name="scan_history")
    op.drop_index(op.f("ix_scan_history_tab_id"), table_name="scan_history")
    op.drop_table("scan_history")
