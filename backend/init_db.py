#!/usr/bin/env python3
"""
Database Initialization & Migration Runner for CYVANTA SECURITY.
Idempotently creates all PostgreSQL tables via SQLAlchemy ORM, ensures the
default monitoring sensor record exists, and initializes the bootstrap
administrator account from environment variables.
"""
import sys
from app.main import initialize_platform_database
from app.database import db_repo

if __name__ == "__main__":
    print("[*] Initializing CYVANTA SECURITY PostgreSQL schema and bootstrap records...")
    initialize_platform_database()
    health = db_repo.check_health()
    if not health.get("connected"):
        print(f"[!] Database health check failed: {health}")
        sys.exit(1)
    print(f"[+] Database initialized successfully: {health}")
