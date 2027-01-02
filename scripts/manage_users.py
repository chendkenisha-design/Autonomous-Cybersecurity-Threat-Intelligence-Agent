"""CLI utility to create or promote SOC user accounts (analyst / lead / admin).

Self-registration via `/api/v1/auth/register` always assigns least-privilege `analyst`.
Use this local admin script to provision `lead` or `admin` accounts for HITL approvals.

Usage (from autonomous-soc-agent/):
    python scripts/manage_users.py --email lead@soc.local --name "SOC Lead" --password "LeadPassword!123" --role lead
    python scripts/manage_users.py --email your@email.com --role admin --promote
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from sqlalchemy import select  # noqa: E402

from app.core.security import UserRole, hash_password  # noqa: E402
from app.db.models import AuditLog, User  # noqa: E402
from app.db.session import SessionLocal, init_db  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Create or promote a SOC user role.")
    parser.add_argument("--email", required=True, help="User email address")
    parser.add_argument("--role", choices=[r.value for r in UserRole], default="lead")
    parser.add_argument("--name", default="SOC Lead", help="Full name (when creating)")
    parser.add_argument("--password", default="", help="Password min 8 chars (when creating)")
    parser.add_argument(
        "--promote",
        action="store_true",
        help="Promote/update role of an existing user without changing password.",
    )
    args = parser.parse_args()

    init_db()
    email_norm = args.email.strip().lower()

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email_norm))
        if user is not None:
            old_role = user.role
            user.role = args.role
            password_updated = False
            if args.password:
                if len(args.password) < 8:
                    print("[ERROR] Password must be at least 8 characters.")
                    sys.exit(1)
                user.password_hash = hash_password(args.password)
                password_updated = True
            db.add(
                AuditLog(
                    actor_user_id=user.id,
                    actor_agent="cli_user_manager",
                    action="user_role_updated",
                    entity_type="users",
                    entity_id=user.id,
                    outcome="success",
                    details_json={
                        "email": email_norm,
                        "old_role": old_role,
                        "new_role": args.role,
                        "password_updated": password_updated,
                    },
                )
            )
            db.commit()
            print(f"[OK] Updated {email_norm} role: {old_role} -> {args.role}")
            return

        if args.promote:
            print(f"[ERROR] User {email_norm} not found. Omit --promote and pass --password to create.")
            sys.exit(1)

        if len(args.password) < 8:
            print("[ERROR] Password must be at least 8 characters when creating a new user.")
            sys.exit(1)

        new_user = User(
            email=email_norm,
            full_name=args.name.strip(),
            password_hash=hash_password(args.password),
            role=args.role,
            is_active=True,
        )
        db.add(new_user)
        db.flush()
        db.add(
            AuditLog(
                actor_user_id=new_user.id,
                actor_agent="cli_user_manager",
                action="user_created_cli",
                entity_type="users",
                entity_id=new_user.id,
                outcome="success",
                details_json={"email": email_norm, "role": args.role},
            )
        )
        db.commit()
        print(f"[OK] Created user {email_norm} with role={args.role}")


if __name__ == "__main__":
    main()
