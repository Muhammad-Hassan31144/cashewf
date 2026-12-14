import platform
import sys
import sqlite3
from contextlib import closing

def doctor() -> dict:
    checks = [
        {"name": "linux", "ok": platform.system() == "Linux", "code": "CSH-ENV-001"},
        {"name": "python", "ok": sys.version_info >= (3, 12), "code": "CSH-ENV-001"},
    ]
    try:
        with closing(sqlite3.connect(":memory:")) as db:
            db.execute("PRAGMA foreign_keys=ON")
            ok = db.execute("PRAGMA foreign_keys").fetchone() == (1,)
    except sqlite3.Error:
        ok = False
    checks.append({"name": "sqlite_foreign_keys", "ok": ok, "code": "CSH-ENV-002"})
    return {"schema_version": 1, "ok": all(c["ok"] for c in checks), "checks": checks}
