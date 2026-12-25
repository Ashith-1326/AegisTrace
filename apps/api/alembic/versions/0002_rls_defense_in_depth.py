"""Postgres row-level security (defense in depth).

RLS caveat, stated honestly: policies restrict rows only when app.org_id is
bound for the transaction (the API binds it after authentication via
set_config('app.org_id', ..., true)). When unset - auth lookup, webhooks,
seed, migrations - policies are permissive so those flows keep working. The
application's mandatory org_id predicates on every query remain the primary
tenant-isolation layer; RLS is a second net for authenticated requests.
FORCE ROW LEVEL SECURITY applies even to the table owner; on Neon the app
role owns the tables, so FORCE is required for policies to bite at all.
"""
from alembic import op

revision = "0002_rls_defense_in_depth"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

TENANT_TABLES = ["memberships", "sessions", "guard_policies", "inspections",
                 "api_keys", "nhis", "tool_policies", "approvals", "audit_logs",
                 "invoices", "payment_orders"]


def upgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return  # SQLite (tests/dev) has no RLS; predicates still apply
    for table in TENANT_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(f"""
            CREATE POLICY tenant_isolation ON {table}
            USING (COALESCE(current_setting('app.org_id', true), '') = ''
                   OR org_id = current_setting('app.org_id', true))
            WITH CHECK (COALESCE(current_setting('app.org_id', true), '') = ''
                        OR org_id = current_setting('app.org_id', true))""")


def downgrade() -> None:
    if op.get_bind().dialect.name != "postgresql":
        return
    for table in TENANT_TABLES:
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {table}")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
