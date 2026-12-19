import argparse
import getpass
from contextlib import closing
from dataclasses import asdict
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from cashewf.auth.login import AuthenticationError, login
from cashewf.application import discovery, catalogue, quality
from cashewf.collection.ldap import CollectionError, capture_decoding, collect, read_domain, read_observations, resolve_controller
from cashewf.api.server import serve
import json
import sys
import sqlite3
import warnings
from cashewf.storage import workspace
from cashewf.storage.audit import audit
from cashewf.identities.membership import review
from cashewf.identities import history
from cashewf.diff.membership import compare
from cashewf.diff.directory import compare_directory
from cashewf import __version__, limits
from cashewf.diagnostics import doctor
from cashewf.errors import ErrorCode, CashewfError
from cashewf.logging import debug_event

class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CashewfError(ErrorCode.INPUT)


def _password() -> str:
    if not sys.stdin.isatty():
        raise CashewfError(ErrorCode.INPUT)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            return getpass.getpass("AD password: ")
    except (getpass.GetPassWarning, EOFError):
        raise CashewfError(ErrorCode.INPUT) from None


def _trust_evidence(path):
    with Path(path).open('rb') as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError('oversized trust evidence')
    data = workspace.decode_document(raw)
    if not isinstance(data, dict) or set(data) != {'domain_guid', 'trusts'}:
        raise ValueError('invalid trust evidence')
    workspace.validate_trusts(data['trusts'])
    return data


def _dashboard(args) -> int:
    path = Path(args.workspace)
    open_browser = args.command is None
    port = getattr(args, 'port', 0)
    if not 0 <= port <= 65535:
        raise CashewfError(ErrorCode.INPUT)
    if open_browser and not files('cashewf.api').joinpath('ui/index.html').is_file():
        print('CSH-UI-001: Dashboard unavailable. Run npm ci --prefix web and npm run build --prefix web '
              'before installing Cashewf.', file=sys.stderr)
        return 1

    if args.scan_domain:
        if path.exists():
            with closing(workspace.connect(path)):
                pass  # Check the destination before requesting credentials.
        started = datetime.now(UTC).isoformat()
        publishing = False
        try:
            evidence = _trust_evidence(args.trust_evidence) if args.trust_evidence else None
            print('Signing in and reading the selected scope over LDAPS…', file=sys.stderr)
            controller = args.scan_dc or (
                resolve_controller(args.scan_domain) if args.scan_discover else args.scan_domain
            )
            options = {}
            if args.scan_permissions:
                options['include_permissions'] = True
            if args.scan_tls_name:
                options['tls_name'] = args.scan_tls_name
            with capture_decoding() as decoding:
                if args.scan_inventory:
                    data = read_domain(
                        controller, args.scan_domain, args.scan_user, _password(),
                        page_size=args.scan_page_size, **options,
                    )
                else:
                    if args.scan_gpos:
                        options['include_gpos'] = True
                    data = read_observations(
                        controller, args.scan_domain, args.scan_user, _password(), args.scan_dns,
                        account_scan=True, **options,
                    )
            if evidence:
                if evidence['domain_guid'] != data['domain_guid']:
                    raise CollectionError('CSH-INPUT-001', 'Trust evidence belongs to a different domain.')
                diagnostics = data.setdefault('diagnostics', dict(malformed=0, unavailable=0))
                data['schema_version'] = 4
                if diagnostics.get('trust_source') == 'directory':
                    data['supplied_trusts'] = evidence['trusts']
                else:
                    diagnostics['trust_source'] = 'operator'
                    data['trusts'] = evidence['trusts']
            print('Saving observations and reviewing available evidence…', file=sys.stderr)
            publishing = True
            saved_run = discovery.save_scan(path, data, decoding=decoding)
        except (AuthenticationError, CollectionError, KeyboardInterrupt, sqlite3.Error, OSError,
                ValueError, RuntimeError) as exc:
            if isinstance(exc, ValueError) and not publishing and not isinstance(exc, limits.LimitError):
                print('CSH-INPUT-001: No observation saved. Reviews skipped. Check the domain, account, controller, object DNs and trust file.',
                      file=sys.stderr)
                return 2
            status = 'Save failed' if publishing else 'Collection failed'
            limit = isinstance(exc, ValueError) and 'record limit' in str(exc)
            if isinstance(exc, AuthenticationError):
                status = {
                    'CSH-AUTH-002': 'Authentication rejected',
                    'CSH-AUTH-004': 'Connection failed',
                }.get(exc.result.code, 'Authentication unavailable')
            elif isinstance(exc, CollectionError) and exc.code == 'CSH-LDAP-005':
                status = 'Access denied'
            elif isinstance(exc, limits.LimitError):
                status = str(exc)
            elif isinstance(exc, CollectionError) and exc.code == 'CSH-LDAP-008':
                status = 'Evidence interrupted'
            elif limit or (isinstance(exc, CollectionError) and exc.code == 'CSH-LDAP-007'):
                status = 'Evidence limit exceeded'
            elif isinstance(exc, KeyboardInterrupt):
                status = 'Interrupted'
            elif isinstance(exc, ValueError):
                status = 'Observation validation failed'
            elif publishing and isinstance(exc, RuntimeError):
                status = 'Analysis failed'
            failure = workspace.failure_context(status)
            if status == 'Observation validation failed':
                decision = quality.decide(data, 'ldaps_base')
                affected = [key for key, row in decision['categories'].items()
                            if row['state'] in ('malformed', 'missing') and
                            (row['state'] == 'malformed' or key == 'objects')]
                print('CSH-INPUT-001 · Check ' + (', '.join(affected) or 'identity, scope and provenance'),
                      file=sys.stderr)
            print(f"{failure['category']} · No new observation saved. Reviews skipped. {failure['retry']}",
                  file=sys.stderr)
            try:
                workspace.record_failure(path, started, args.scan_domain, args.scan_user, status)
            except (OSError, sqlite3.Error):
                print('Could not record this attempt. Check workspace permissions and free space.', file=sys.stderr)
            if isinstance(exc, limits.LimitError):
                raise
            if publishing and limit:
                print('CSH-INPUT-001: Evidence limit exceeded. No new scan was saved.', file=sys.stderr)
                return 2
            if publishing and isinstance(exc, (ValueError, RuntimeError)):
                print(f"{failure['code']}: {status}. No new scan was saved.", file=sys.stderr)
                return 1
            raise
        print(f"Saved {len(data['objects'])} objects. {len(data['not_observed'])} requested objects "
              "were not observed. Directory coverage is partial.", file=sys.stderr)
        try:
            revision = discovery.run_summary(path, saved_run)['dir_id']
            summary = discovery.assessments(path, revision, limit=1)
            print(f"Observation {revision} · {summary['decision']}", file=sys.stderr)
            for module in summary['modules']:
                outcome = module.get('reason') or (
                    f"{module['review_count']} flagged for review · {module['unknown_count']} unknown")
                print(f"{module['rule']['id']} · {module['status']} · {outcome}", file=sys.stderr)
                if module['status'] == 'failed':
                    print(f"{module['code']} · Observation saved. Check cashewf audit before retrying assessments.",
                          file=sys.stderr)
        except limits.LimitError as exc:
            print(f'CSH-LIMIT-001: Observation saved. Review stopped at the {exc.resource} limit. Retry assessments after reducing the workload.', file=sys.stderr)
        except (ValueError, RuntimeError, sqlite3.Error, OSError):
            print('CSH-ANALYSIS-001: Observation saved. Configuration review unavailable. '
                  'Check the catalogue and run cashewf audit.', file=sys.stderr)
    elif not path.exists():
        workspace.init(path)

    if open_browser:
        serve(path, open_browser=True)
    else:
        serve(path, port)
    return 0


def main(argv=None) -> int:
    debug = False
    try:
        parser = Parser(
            prog="cashewf", allow_abbrev=False,
            usage="cashewf\n       cashewf -d DOMAIN -u USER [--dc HOST]\n       cashewf COMMAND [options]",
            description="Open the local dashboard, or sign in once for an authorized read-only scan.",
            epilog="Use cashewf COMMAND --help for individual commands. See README.md for legacy workflows.",
        )
        parser.add_argument("--version", action="version", version=__version__)
        parser.add_argument("--debug", action="store_true")
        parser.add_argument("--workspace", help="Override the managed SQLite database")
        parser.add_argument("-d", "--domain", dest="scan_domain", metavar="DOMAIN")
        parser.add_argument("-u", "--user", dest="scan_user", metavar="USER")
        parser.add_argument("--dc", dest="scan_dc", metavar="HOST",
                            help="LDAPS hostname or IP address (defaults to DOMAIN)")
        parser.add_argument("--discover", dest="scan_discover", action="store_true",
                            help="Resolve a controller through the domain LDAP SRV record")
        parser.add_argument("--all", dest="scan_inventory", action="store_true",
                            help="Read a paged inventory of the whole selected domain")
        parser.add_argument("--include-permissions", dest="scan_permissions", action="store_true",
                            help="Read directory security descriptors as permission evidence")
        parser.add_argument("--include-gpos", dest="scan_gpos", action="store_true",
                            help="Read GPO metadata referenced by selected objects")
        parser.add_argument("--tls-name", dest="scan_tls_name", metavar="NAME",
                            help="Certificate name to verify when --dc is an IP address")
        parser.add_argument("--page-size", dest="scan_page_size", type=int, default=500,
                            help="LDAP page size for --all (100-2000)")
        parser.add_argument("--object-dn", dest="scan_dns", action="append", default=[], metavar="DN",
                            help="Additional authorized object, repeat up to 19 times")
        parser.add_argument("--trust-evidence", metavar="FILE", help="Attach supplied trust records to this scan")
        sub = parser.add_subparsers(dest="command", metavar="COMMAND",
                                    help="demo (offline sample), doctor (local checks), serve (headless dashboard)")
        check = sub.add_parser("doctor")
        check.add_argument("--json", action="store_true")
        sub.add_parser("init")
        sub.add_parser("demo")
        auth = sub.add_parser("login")
        auth.add_argument("--dc", required=True)
        auth.add_argument("--username", required=True)
        auth.add_argument("--tls-name")
        collector = sub.add_parser("collect")
        collector.add_argument("--dc", required=True)
        collector.add_argument("--domain", required=True)
        collector.add_argument("--username", required=True)
        collector.add_argument("--object-dn", action="append", default=[])
        collector.add_argument("--all", dest="inventory", action="store_true")
        collector.add_argument("--include-permissions", dest="permissions", action="store_true")
        collector.add_argument("--include-gpos", dest="gpos", action="store_true")
        collector.add_argument("--tls-name")
        collector.add_argument("--page-size", type=int, default=500)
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
        identity = sub.add_parser("identity")
        identity_action = identity.add_subparsers(dest="action", required=True)
        identity_list = identity_action.add_parser("list")
        identity_list.add_argument("identity_set", nargs="?")
        for action in ("add", "remove"):
            edit = identity_action.add_parser(action)
            edit.add_argument("identity_set")
            edit.add_argument("identity")
        run = sub.add_parser("analyze")
        run.add_argument("identity_set")
        runs = sub.add_parser("runs")
        runsub = runs.add_subparsers(dest="action", required=True)
        runlist = runsub.add_parser("list")
        runlist.add_argument("--findings", action="store_true")
        show = runsub.add_parser("show")
        show.add_argument("id")
        rules = sub.add_parser("ruleset")
        rule_action = rules.add_subparsers(dest="action", required=True)
        rule_action.add_parser("list")
        configure = rule_action.add_parser("save")
        configure.add_argument("--critical", action="append", default=[])
        analysis = sub.add_parser("run")
        analysis.add_argument("identity_set")
        analysis.add_argument("--ruleset", default=discovery.DEFAULT_RULESET)
        result = sub.add_parser("findings")
        result.add_argument("action", choices=["list"])
        result.add_argument("run")
        result.add_argument("--origin")
        result.add_argument("--offset", type=int, default=0)
        result.add_argument("--limit", type=int, default=discovery.LIMIT)
        result.add_argument("--status", choices=["observed", "unknown"])
        inspect = sub.add_parser("inspect")
        inspect.add_argument("run")
        inspect.add_argument("id")
        evidence = sub.add_parser("evidence")
        evidence.add_argument("revision")
        evidence.add_argument("id")
        export = sub.add_parser("export")
        export.add_argument("run")
        board = sub.add_parser("serve")
        board.add_argument("--port", type=int, default=0)
        diff = sub.add_parser("diff")
        diff.add_argument("before")
        diff.add_argument("after")
        directory = sub.add_parser("directory-diff")
        directory.add_argument("before")
        directory.add_argument("after")
        sub.add_parser("audit")
        sub.add_parser("quality").add_argument("revision")
        assessments = sub.add_parser("assessments")
        assessments.add_argument("revision")
        assessments.add_argument("--offset", type=int, default=0)
        assessments.add_argument("--limit", type=int, default=discovery.LIMIT)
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
        if (any(value is not None for value in (args.scan_domain, args.scan_user, args.scan_dc,
                                                args.scan_tls_name, args.trust_evidence))
                or args.scan_dns or args.scan_discover or args.scan_inventory
                or args.scan_permissions or args.scan_gpos):
            if args.command or not args.scan_domain or not args.scan_user:
                raise CashewfError(ErrorCode.INPUT)
        if args.scan_inventory and args.scan_dns:
            raise CashewfError(ErrorCode.INPUT)
        if args.scan_discover and args.scan_dc:
            raise CashewfError(ErrorCode.INPUT)
        if not 100 <= args.scan_page_size <= 2000:
            raise CashewfError(ErrorCode.INPUT)
        if args.scan_domain or args.command in ('collect', 'demo', 'import'):
            catalogue.collection()
        if args.command not in ("login", "doctor") and args.workspace is None:
            args.workspace = workspace.managed_path()
        if args.command in (None, "serve"):
            return _dashboard(args)
        if args.command == "login":
            result = login(args.dc, args.username, _password(), tls_name=args.tls_name)
            print(json.dumps(asdict(result), sort_keys=True))
            return 0 if result.ok else (2 if result.code == "CSH-INPUT-001" else 1)
        if args.command == "collect":
            if not 100 <= args.page_size <= 2000:
                raise CashewfError(ErrorCode.INPUT)
            if not args.inventory and not args.object_dn:
                raise CashewfError(ErrorCode.INPUT)
            if args.inventory and args.object_dn:
                raise CashewfError(ErrorCode.INPUT)
            with closing(workspace.connect(args.workspace)):
                pass
            if args.inventory:
                with capture_decoding() as decoding:
                    data = read_domain(args.dc, args.domain, args.username, _password(),
                                       include_permissions=args.permissions,
                                       page_size=args.page_size, tls_name=args.tls_name)
                revision = workspace.store_revision(
                    args.workspace, workspace.validate_live(data),
                    data['domain_guid'], 'ldaps_base', decoding=decoding)
                result = {'id': revision, 'objects': data['objects'],
                          'not_observed': data['not_observed'], 'coverage': 'partial'}
            else:
                result = collect(
                    args.workspace, args.dc, args.domain, args.username, _password(),
                    args.object_dn, include_permissions=args.permissions,
                    include_gpos=args.gpos, tls_name=args.tls_name,
                )
            print(json.dumps(result, sort_keys=True))
            return 0
        if args.command != "doctor":
            if args.command == "init":
                workspace.init(args.workspace)
                print("Workspace initialized.")
            elif args.command == "demo":
                with files('cashewf.application').joinpath('membership.json').open('rb') as fixture:
                    payload = workspace.read_fixture(fixture)
                if not Path(args.workspace).exists():
                    workspace.init(args.workspace)
                revision = workspace.import_payload(args.workspace, payload)
                selection = history.register(args.workspace, revision, ['demo-1'])
                run_id = discovery.analyze(args.workspace, selection)
                print(json.dumps(discovery.run_summary(args.workspace, run_id), sort_keys=True))
            elif args.command == "ruleset":
                if args.action == "save":
                    print(discovery.ruleset(args.workspace, args.critical))
                else:
                    print(json.dumps([discovery.DEFAULT_RULESET, *history.load(args.workspace, 'ruleset')]))
            elif args.command == "run":
                print(discovery.analyze(args.workspace, args.identity_set, args.ruleset))
            elif args.command == "findings":
                print(json.dumps(discovery.findings(
                    args.workspace, args.run, args.origin, args.offset, args.limit, args.status
                ), sort_keys=True))
            elif args.command == "inspect":
                print(json.dumps(discovery.inspect(args.workspace, args.run, args.id), sort_keys=True))
            elif args.command == "evidence":
                print(json.dumps(discovery.evidence(args.workspace, args.revision, args.id), sort_keys=True))
            elif args.command == "export":
                print(json.dumps(discovery.export_run(args.workspace, args.run), sort_keys=True))
            elif args.command == "quality":
                print(json.dumps(quality.read(args.workspace, args.revision), sort_keys=True))
            elif args.command == "assessments":
                print(json.dumps(discovery.assessments(
                    args.workspace, args.revision, args.offset, args.limit), sort_keys=True))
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
            elif args.command in ("identity-set", "identity"):
                if args.action == "register":
                    print(history.register(args.workspace, args.revision, args.identities))
                elif args.action == "list":
                    print(json.dumps(history.load(args.workspace, "set", getattr(args, "identity_set", None)),
                                     sort_keys=True))
                else:
                    print(history.edit(args.workspace, args.identity_set, args.action, args.identity))
            elif args.command == "analyze":
                print(history.analyze(args.workspace,args.identity_set))
            elif args.command == "directory-diff":
                print(json.dumps(compare_directory(args.workspace,args.before,args.after),sort_keys=True))
            elif args.command == "diff":
                print(json.dumps(discovery.compare_runs(args.workspace,args.before,args.after),sort_keys=True))
            elif args.command == "runs":
                if args.action == "list":
                    runs = discovery.list_runs(args.workspace) if args.findings else history.load(args.workspace, "run")
                    print(json.dumps(runs, sort_keys=True))
                else:
                    try:
                        run = discovery.run_summary(args.workspace, args.id)
                    except ValueError:
                        run = history.load(args.workspace, "run", args.id)
                    print(json.dumps(run, sort_keys=True))
            elif args.command == "snapshots":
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
    except AuthenticationError as exc:
        print(f"{exc.result.code}: {exc.result.message}", file=sys.stderr)
        return 2 if exc.result.code == ErrorCode.INPUT.value else 1
    except CollectionError as exc:
        print(f"{exc.code}: {exc}", file=sys.stderr)
        return 2 if exc.code == ErrorCode.INPUT.value else 1
    except limits.LimitError as exc:
        print(f'CSH-LIMIT-001: {exc}. Reduce the workload and retry.', file=sys.stderr)
        return 1
    except catalogue.CatalogueError:
        print('CSH-CONFIG-001: Invalid catalogue. Check the installed package.', file=sys.stderr)
        return 1
    except CashewfError as exc:
        code, status, message = exc.code, 2, "Invalid input. Use --help."
    except ValueError:
        code, status, message = ErrorCode.INPUT, 2, "Invalid fixture or schema."
    except (OSError, sqlite3.Error):
        code, status, message = ErrorCode.SQLITE, 1, "Cannot open or update the workspace or input file. Check permissions, locks and free space."
    except Exception:
        code, status, message = ErrorCode.INTERNAL, 1, "Unexpected failure. Report the error code."
    print(f"{code.value}: {message}", file=sys.stderr)
    if debug:
        debug_event(code, sys.stderr)
    return status
