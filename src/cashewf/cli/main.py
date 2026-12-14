import argparse
import getpass
from dataclasses import asdict
from cashewf.auth.login import login
import json
import sys
import sqlite3
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from cashewf.identities.membership import review
from cashewf.identities import history
from cashewf.diff.membership import compare
from cashewf.diff.directory import compare_directory
from cashewf import __version__
from cashewf.diagnostics import doctor
from cashewf.errors import ErrorCode, CashewfError
from cashewf.logging import debug_event

class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CashewfError(ErrorCode.INPUT)

def main(argv=None) -> int:
    debug = False
    try:
        parser = Parser(prog="cashewf")
        parser.add_argument("--version", action="version", version=__version__)
        parser.add_argument("--debug", action="store_true")
        parser.add_argument("--workspace", default="workspace.sqlite3")
        sub = parser.add_subparsers(dest="command", required=True)
        check = sub.add_parser("doctor")
        check.add_argument("--json", action="store_true")
        sub.add_parser("init")
        auth = sub.add_parser("login")
        auth.add_argument("--dc", required=True)
        auth.add_argument("--username", required=True)
        imp = sub.add_parser("import")
        imp.add_argument("file")
        snap = sub.add_parser("snapshots")
        snap.add_argument("action", choices=["list"])
        membership = sub.add_parser("membership")
        membership.add_argument("revision")
        membership.add_argument("identity")
        sets = sub.add_parser("identity-set")
        setsub = sets.add_subparsers(dest="action", required=True)
        register = setsub.add_parser("register")
        register.add_argument("revision")
        register.add_argument("identities", nargs="+")
        setsub.add_parser("list")
        run = sub.add_parser("analyze")
        run.add_argument("identity_set")
        runs = sub.add_parser("runs")
        runsub = runs.add_subparsers(dest="action", required=True)
        runsub.add_parser("list")
        show = runsub.add_parser("show")
        show.add_argument("id")
        diff = sub.add_parser("diff")
        diff.add_argument("before")
        diff.add_argument("after")
        directory = sub.add_parser("directory-diff")
        directory.add_argument("before")
        directory.add_argument("after")
        sub.add_parser("audit")
        comparisons = sub.add_parser("comparisons")
        cs = comparisons.add_subparsers(dest="action", required=True)
        save = cs.add_parser("save")
        save.add_argument("kind", choices=["membership", "directory"])
        save.add_argument("before")
        save.add_argument("after")
        cs.add_parser("list")
        retrieve = cs.add_parser("show")
        retrieve.add_argument("id")
        args = parser.parse_args(argv)
        debug = args.debug
        if args.command == "login":
            if not sys.stdin.isatty():
                raise CashewfError(ErrorCode.INPUT)
            result = login(args.dc, args.username, getpass.getpass("AD password: "))
            print(json.dumps(asdict(result), sort_keys=True))
            return 0 if result.ok else (2 if result.code == "CSH-INPUT-001" else 1)
        if args.command != "doctor":
            if args.command == "init":
                workspace.init(args.workspace)
                print("Workspace initialized.")
            elif args.command == "audit":
                result = audit(args.workspace)
                print(json.dumps(result, sort_keys=True))
                return 0 if result['ok'] else 1
            elif args.command == "comparisons":
                if args.action == "save":
                    engine = compare if args.kind == "membership" else compare_directory
                    print(history.save(args.workspace, "comparison", engine(args.workspace,args.before,args.after)))
                else:
                    print(json.dumps(history.load(args.workspace,"comparison",getattr(args,"id",None)),sort_keys=True))
            elif args.command == "import":
                print(workspace.import_fixture(args.workspace, args.file))
            elif args.command == "membership":
                print(json.dumps(review(args.workspace, args.revision, args.identity), sort_keys=True))
            elif args.command == "identity-set":
                if args.action == "register":
                    print(history.register(args.workspace,args.revision,args.identities))
                else:
                    print(json.dumps(history.load(args.workspace,"set")))
            elif args.command == "analyze":
                print(history.analyze(args.workspace,args.identity_set))
            elif args.command == "directory-diff":
                print(json.dumps(compare_directory(args.workspace,args.before,args.after),sort_keys=True))
            elif args.command == "diff":
                print(json.dumps(compare(args.workspace,args.before,args.after),sort_keys=True))
            elif args.command == "runs":
                print(json.dumps(history.load(args.workspace,"run",getattr(args,"id",None)),sort_keys=True))
            else:
                print(json.dumps(workspace.snapshots(args.workspace)))
            return 0
        result = doctor()
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            for item in result["checks"]:
                print(f"{item['name']}: {'PASS' if item['ok'] else 'FAIL ' + item['code']}")
        return 0 if result["ok"] else 1
    except KeyboardInterrupt:
        code, status, message = ErrorCode.INTERRUPTED, 130, "Interrupted."
    except CashewfError as exc:
        code, status, message = exc.code, 2, "Invalid input. Use --help."
    except ValueError:
        code, status, message = ErrorCode.INPUT, 2, "Invalid fixture or schema."
    except (OSError, sqlite3.Error):
        code, status, message = ErrorCode.SQLITE, 1, "Workspace or file operation failed."
    except Exception:
        code, status, message = ErrorCode.INTERNAL, 1, "Unexpected failure. Report the error code."
    print(f"{code.value}: {message}", file=sys.stderr)
    if debug:
        debug_event(code, sys.stderr)
    return status
