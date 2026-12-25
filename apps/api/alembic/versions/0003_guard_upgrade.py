"""Guard upgrade: alert webhook, API-key limits, NHI rotation interval,
inspection direction/api-key attribution, alert attempts, NHI risk snapshots.

Revision ID: 0003_guard_upgrade
Revises: 0002_rls_defense_in_depth
"""
from alembic import op
import sqlalchemy as sa

revision = "0003_guard_upgrade"
down_revision = "0002_rls_defense_in_depth"
branch_labels = None
depends_on = None

NEW_TENANT_TABLES = ["alert_webhook_attempts", "nhi_risk_snapshots"]


def upgrade() -> None:
    op.add_column("orgs", sa.Column("alert_webhook_url", sa.Text(),
                                    nullable=False, server_default=""))
    op.add_column("orgs", sa.Column("alert_webhook_secret", sa.Text(),
                                    nullable=False, server_default=""))
    op.add_column("api_keys", sa.Column("rate_limit_per_minute", sa.Integer(),
                                        nullable=True))
    op.add_column("api_keys", sa.Column("monthly_quota", sa.Integer(),
                                        nullable=True))
    op.add_column("inspections", sa.Column("api_key_id", sa.String(length=36),
                                           nullable=True))
    op.create_index("ix_inspections_api_key_id", "inspections", ["api_key_id"])
    # Canonical direction values are input|output|tool; normalise legacy rows.
    op.execute("UPDATE inspections SET direction='input' WHERE direction='prompt'")
    op.add_column("nhis", sa.Column("rotation_interval_days", sa.Integer(),
                                    nullable=False, server_default="90"))
    op.create_table(
        "alert_webhook_attempts",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("inspection_id", sa.String(length=36), nullable=False,
                  server_default=""),
        sa.Column("event", sa.String(length=60), nullable=False,
                  server_default="guard.inspection"),
        sa.Column("action", sa.String(length=20), nullable=False, server_default=""),
        sa.Column("status", sa.String(length=40), nullable=False, server_default=""),
        sa.Column("http_status", sa.Integer(), nullable=True),
        sa.Column("detail", sa.String(length=400), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_alert_webhook_attempts_org_id",
                    "alert_webhook_attempts", ["org_id"])
    op.create_index("ix_alert_webhook_attempts_inspection_id",
                    "alert_webhook_attempts", ["inspection_id"])
    op.create_index("ix_alert_attempt_org_created",
                    "alert_webhook_attempts", ["org_id", "created_at"])
    op.create_table(
        "nhi_risk_snapshots",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("org_id", sa.String(length=36), nullable=False),
        sa.Column("snapshot_date", sa.Date(), nullable=False),
        sa.Column("avg_risk", sa.Float(), nullable=False, server_default="0"),
        sa.Column("max_risk", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total_nhis", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("severity_counts", sa.JSON(), nullable=False),
        sa.Column("rotation_counts", sa.JSON(), nullable=False),
        sa.Column("source", sa.String(length=40), nullable=False,
                  server_default="overview"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("org_id", "snapshot_date"),
    )
    op.create_index("ix_nhi_risk_snapshots_org_id", "nhi_risk_snapshots", ["org_id"])
    op.create_index("ix_nhi_risk_snapshots_snapshot_date",
                    "nhi_risk_snapshots", ["snapshot_date"])
    op.create_index("ix_nhi_snap_org_date", "nhi_risk_snapshots",
                    ["org_id", "snapshot_date"])
    if op.get_bind().dialect.name == "postgresql":
        for table in NEW_TENANT_TABLES:
            op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
            op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
            op.execute(f"""
                CREATE POLICY tenant_isolation ON {table}
                USING (COALESCE(current_setting('app.org_id', true), '') = ''
                       OR org_id = current_setting('app.org_id', true))
                WITH CHECK (COALESCE(current_setting('app.org_id', true), '') = ''
                            OR org_id = current_setting('app.org_id', true))""")


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for table in NEW_TENANT_TABLES:
            op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    op.drop_table("nhi_risk_snapshots")
    op.drop_table("alert_webhook_attempts")
    op.drop_column("nhis", "rotation_interval_days")
    op.drop_index("ix_inspections_api_key_id", table_name="inspections")
    op.drop_column("inspections", "api_key_id")
    op.drop_column("api_keys", "monthly_quota")
    op.drop_column("api_keys", "rate_limit_per_minute")
    op.drop_column("orgs", "alert_webhook_secret")
    op.drop_column("orgs", "alert_webhook_url")
