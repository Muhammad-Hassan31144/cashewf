import argparse
import json
import sys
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
        sub = parser.add_subparsers(dest="command", required=True)
        check = sub.add_parser("doctor")
        check.add_argument("--json", action="store_true")
        args = parser.parse_args(argv)
        debug = args.debug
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
    except Exception:
        code, status, message = ErrorCode.INTERNAL, 1, "Unexpected failure. Report the error code."
    print(f"{code.value}: {message}", file=sys.stderr)
    if debug:
        debug_event(code, sys.stderr)
    return status
