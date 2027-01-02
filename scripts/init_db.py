"""Initialize database tables, verify schema, and optionally seed the initial admin user.

Run from the autonomous-soc-agent root:
    python scripts/init_db.py
"""

import sys
from pathlib import Path

# Allow importing `app.*` from backend/
PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import inspect, select  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.security import UserRole, hash_password  # noqa: E402
from app.db.models import AuditLog, User  # noqa: E402
from app.db.session import SessionLocal, engine, init_db  # noqa: E402

EXPECTED_TABLES = {
    "users",
    "model_versions",
    "security_events",
    "threat_detections",
    "investigations",
    "threat_intel_references",
    "risk_assessments",
    "incident_reports",
    "analyst_approvals",
    "audit_logs",
}


def seed_admin_user() -> None:
    """Create the initial admin account if SEED_ADMIN_PASSWORD is configured."""
    if not settings.SEED_ADMIN_PASSWORD:
        print("[SKIP] SEED_ADMIN_PASSWORD is empty; skipping admin user seed.")
        return

    with SessionLocal() as db:
        existing = db.scalar(select(User).where(User.email == settings.SEED_ADMIN_EMAIL))
        if existing:
            print(f"[OK] Admin user already exists: {existing.email}")
            return

        admin = User(
            email=settings.SEED_ADMIN_EMAIL,
            full_name=settings.SEED_ADMIN_NAME,
            password_hash=hash_password(settings.SEED_ADMIN_PASSWORD),
            role=UserRole.ADMIN.value,
            is_active=True,
        )
        db.add(admin)
        db.flush()

        db.add(
            AuditLog(
                actor_user_id=admin.id,
                actor_agent="system_bootstrap",
                action="seed_admin_user",
                entity_type="users",
                entity_id=admin.id,
                outcome="success",
                details_json={"email": admin.email, "role": admin.role},
            )
        )
        db.commit()
        print(f"[OK] Seeded admin user: {admin.email} (role={admin.role})")


def main() -> None:
    dialect = engine.dialect.name
    print(f"[INFO] Initializing database using dialect: {dialect}")
    init_db()

    inspector = inspect(engine)
    found_tables = set(inspector.get_table_names())
    missing = EXPECTED_TABLES - found_tables
    if missing:
        raise RuntimeError(f"Missing expected tables after init_db(): {sorted(missing)}")

    print(f"[OK] Verified all {len(EXPECTED_TABLES)} tables:")
    for table_name in sorted(EXPECTED_TABLES):
        print(f"  - {table_name}")

    seed_admin_user()
    print("[DONE] Database initialization completed successfully.")


if __name__ == "__main__":
    main()
