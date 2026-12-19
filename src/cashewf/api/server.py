"""Loopback-only, read-only workspace API and dashboard host."""
from contextlib import closing, ExitStack
import errno
import hashlib
import os
import socket
import struct
import sys
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import re
import secrets
from threading import Thread
from urllib.parse import parse_qs, urlsplit
import webbrowser

from cashewf import limits
from cashewf.application import discovery, catalogue, quality
from cashewf.storage.workspace import connect, failures
from cashewf.storage.reader import Reader

ASSET = re.compile(r'/assets/[a-zA-Z0-9_.-]+')
MAX_RESPONSE = 32 * 1024 * 1024
IDENTIFIER = re.compile(r'[a-f0-9]{64}')


def _id(value: str) -> str:
    if not IDENTIFIER.fullmatch(value):
        raise ValueError('invalid identifier')
    return value


@limits.bounded
def _dispatch(workspace: str | Path, route: str, query: dict[str, list[str]]) -> dict:
    if any(len(values) != 1 for values in query.values()):
        raise ValueError('repeated query parameter')
    allowed = {
        '/api/uncertainties': ('revision', 'offset', 'limit'),
        '/api/quality': ('revision',), '/api/assessments': ('revision', 'offset', 'limit'),
        '/api/evidence': ('revision', 'id'),
        '/api/runs': ('revision',), '/api/collections': (),
        '/api/overview': ('revision',), '/api/object': ('revision', 'id'),
        '/api/export': ('revision', 'format'),
        '/api/objects': ('revision', 'offset', 'limit', 'q', 'type'),
        '/api/observations': ('before', 'after', 'offset', 'limit', 'kind'),
        '/api/identities': ('run',), '/api/findings': ('run', 'origin', 'offset', 'limit', 'status'),
        '/api/inspect': ('run', 'id'), '/api/graph': ('run', 'origin', 'limit', 'permissions'),
        '/api/compare': ('before', 'after', 'offset', 'limit'),
    }
    if route not in allowed:
        raise LookupError('unknown route')
    if query.keys() - set(allowed[route]):
        raise ValueError('unknown query parameter')
    params = {key: values[0] for key, values in query.items()}
    match route:
        case '/api/uncertainties':
            return discovery.uncertainties(workspace, _id(params.get('revision', '')),
                                           int(params.get('offset', 0)), int(params.get('limit', 25)))
        case '/api/quality':
            return quality.read(workspace, _id(params.get('revision', '')))
        case '/api/assessments':
            return discovery.assessments(workspace, _id(params.get('revision', '')),
                                         int(params.get('offset', 0)), int(params.get('limit', discovery.LIMIT)))
        case '/api/evidence':
            return discovery.evidence(workspace, _id(params.get('revision', '')), _id(params.get('id', '')))
        case '/api/runs':
            revision = _id(params['revision']) if 'revision' in params else None
            return {'items': discovery.list_runs(workspace, revision)}
        case '/api/collections':
            return {'items': discovery.collections(workspace), 'failures': failures(workspace)}
        case '/api/overview':
            return discovery.overview(workspace, _id(params.get('revision', '')))
        case '/api/object':
            return discovery.object_detail(workspace, _id(params.get('revision', '')), params.get('id', ''))
        case '/api/export':
            if params.get('format') not in ('json', 'csv'):
                raise ValueError('invalid export format')
            return discovery.report(workspace, _id(params.get('revision', '')))
        case '/api/objects':
            return discovery.objects(
                workspace, _id(params.get('revision', '')), int(params.get('offset', 0)),
                int(params.get('limit', discovery.LIMIT)), params.get('q', ''), params.get('type', ''),
            )
        case '/api/observations':
            return discovery.observations(
                workspace, _id(params.get('before', '')), _id(params.get('after', '')),
                int(params.get('offset', 0)), int(params.get('limit', discovery.LIMIT)),
                params.get('kind', 'objects'),
            )
        case '/api/identities':
            return {'items': discovery.identities(workspace, _id(params.get('run', '')))}
        case '/api/findings':
            return discovery.findings(
                workspace, _id(params.get('run', '')), params.get('origin'),
                int(params.get('offset', 0)), int(params.get('limit', discovery.LIMIT)), params.get('status'),
            )
        case '/api/inspect':
            return discovery.inspect(workspace, _id(params.get('run', '')), _id(params.get('id', '')))
        case '/api/graph':
            if params.get('permissions') not in (None, '1'):
                raise ValueError('invalid relationship filter')
            return discovery.graph(
                workspace, _id(params.get('run', '')), params.get('origin', ''),
                int(params.get('limit', discovery.LIMIT)), permissions='permissions' in params,
            )
        case '/api/compare':
            return discovery.compare_page(
                workspace, _id(params.get('before', '')), _id(params.get('after', '')),
                int(params.get('offset', 0)), int(params.get('limit', discovery.LIMIT)),
            )
    raise AssertionError('unhandled API route')


def create_server(
    workspace: str | Path, port: int = 0, *, assets: Path | None = None
) -> tuple[ThreadingHTTPServer, str]:
    workspace = Path(workspace).resolve()
    with closing(connect(workspace)):
        pass
    ui = assets or Path(__file__).with_name('ui')
    token = secrets.token_urlsafe(32)

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def log_message(self, format, *args):
            # Do not record query paths, headers or workspace identifiers.
            pass

        def _reply(self, body: bytes, status: int, media_type: str) -> None:
            self.send_response(status)
            self.send_header('Content-Type', media_type)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Referrer-Policy', 'no-referrer')
            # Cytoscape 3.33.1 inserts one static positioning rule for its canvas.
            self.send_header('Content-Security-Policy',
                             "default-src 'none'; script-src 'self'; style-src 'self' "
                             "'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='; "
                             "img-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str, *, code: str = '', phase: str = 'output',
                   category: str = 'api') -> None:
            self._json({'schema_version': 1, 'error': message,
                        'code': code or f'CSH-API-{status}', 'phase': phase, 'category': category,
                        'operation': 'read', 'recoverable': status in (400, 401, 403, 404, 413),
                        'context': {'status': status}}, status)

        def _json(self, data: dict, status: int = 200) -> None:
            body = json.dumps(data, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()
            if status == 200 and len(body) > MAX_RESPONSE:
                self._error(413, 'Response exceeds the 32 MiB display limit.')
                return
            self._reply(body, status, 'application/json; charset=utf-8')

        def do_GET(self):
            authority = f'127.0.0.1:{self.server.server_port}'
            origins = self.headers.get_all('Origin', [])
            if self.headers.get_all('Host', []) != [authority] or origins not in ([], [f'http://{authority}']):
                self._error(403, 'Invalid request origin.')
                return
            if self.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
                self._error(403, 'Invalid request origin.')
                return
            try:
                target = urlsplit(self.path)
                if target.scheme or target.netloc:
                    raise ValueError('invalid request target')
                path = target.path
                if path.startswith('/api/'):
                    authorization = self.headers.get_all('Authorization', [])
                    expected = f'Bearer {token}'.encode('ascii')
                    if len(authorization) != 1 or not hmac.compare_digest(
                        authorization[0].encode('latin-1'), expected
                    ):
                        self._error(401, 'Missing or invalid session token.')
                        return
                    query = parse_qs(target.query, keep_blank_values=True, max_num_fields=5)
                    if path in ('/api/collections', '/api/compare', '/api/observations'):
                        result = _dispatch(workspace, path, query)
                    else:
                        with self.server.reader.snapshot() as db:
                            result = _dispatch(db, path, query)
                    if path == '/api/export' and query.get('format') == ['csv']:
                        body = discovery.report_csv(result).encode()
                        if len(body) > MAX_RESPONSE:
                            self._error(413, 'Export exceeds the 32 MiB download limit.')
                            return
                        self._reply(body, 200, 'text/csv; charset=utf-8')
                    else:
                        self._json({'schema_version': 1, **result})
                    return
                if path != '/' and not ASSET.fullmatch(path):
                    raise LookupError('unknown asset')
                if path != '/' and Path(path).name in ('.', '..'):
                    raise LookupError('unknown asset')
                asset = ui / ('index.html' if path == '/' else path.lstrip('/'))
                try:
                    body = asset.read_bytes()
                except FileNotFoundError:
                    if path == '/':
                        self._error(503, 'Dashboard assets unavailable. Build the web application.')
                        return
                    raise LookupError('unknown asset') from None
                media_type = mimetypes.guess_type(asset.name)[0] or 'application/octet-stream'
                self._reply(body, 200, media_type)
            except limits.LimitError as exc:
                self._error(413, f'{exc}. Reduce the workload and retry.', code='CSH-LIMIT-001',
                            phase='processing', category='resource')
            except catalogue.CatalogueError:
                self._error(503, 'Invalid catalogue. Check the installed package.',
                            code='CSH-CONFIG-001', phase='input', category='configuration')
            except RuntimeError:
                self._error(500, 'Review unavailable. Check workspace integrity with cashewf audit.',
                            code='CSH-ANALYSIS-001', phase='processing', category='validation')
            except ValueError:
                self._error(400, 'Invalid request or unknown workspace record.')
            except LookupError:
                self._error(404, 'Resource unavailable.')
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                self._error(500, 'Workspace query failed.')

    server = DashboardServer(('127.0.0.1', port), Handler)
    server.reader = Reader(workspace)
    return server, token


def _open(url: str) -> None:
    try:
        webbrowser.open(url)
    except (webbrowser.Error, OSError):
        pass  # The terminal also displays the local URL for headless hosts.


def _same_user(peer):
    credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('iII'))
    return struct.unpack('iII', credentials)[1] == os.geteuid()


class DashboardServer(ThreadingHTTPServer):
    # A Linux abstract socket lets a second launch reopen this board without
    # storing a URL or token on disk. It lives only as long as the server.
    local_socket = None
    reader = None

    def server_close(self):
        super().server_close()
        if self.reader:
            self.reader.close()

    def service_actions(self):
        if self.local_socket is None:
            return
        try:
            peer, _ = self.local_socket.accept()
            with peer:
                if _same_user(peer):
                    peer.sendall(self.url.encode('ascii'))
        except OSError:
            pass  # Normally no second launch is waiting on this nonblocking socket.


def _reuse(server, channel, workspace):
    path = Path(workspace).resolve()
    digest = hashlib.sha256(os.fsencode(path)).hexdigest()
    address = f'\0cashewf-board-v2-{os.geteuid()}-{digest}'
    try:
        channel.bind(address)
        channel.listen(4)
        channel.setblocking(False)
        server.local_socket = channel
    except OSError as exc:
        if exc.errno != errno.EADDRINUSE:
            return None
        try:
            channel.settimeout(2)
            channel.connect(address)
            if _same_user(channel):
                with channel.makefile('rb') as stream:
                    url = stream.read(128).decode('ascii')
                if re.fullmatch(r'http://127[.]0[.]0[.]1:[0-9]{1,5}/#session=[\w-]{43}', url):
                    return url
        except (OSError, UnicodeError):
            pass
    return None


def serve(workspace: str | Path, port: int = 0, *, open_browser: bool = False) -> None:
    try:
        server, token = create_server(workspace, port)
    except OSError as exc:
        if not port or exc.errno != errno.EADDRINUSE:
            raise
        print('Dashboard port in use. Selecting an available local port.', file=sys.stderr)
        server, token = create_server(workspace)
    with server, ExitStack() as stack:
        server.url = f'http://127.0.0.1:{server.server_port}/#session={token}'
        if open_browser and not port and sys.platform == 'linux':
            channel = stack.enter_context(socket.socket(socket.AF_UNIX))
            existing = _reuse(server, channel, workspace)
            if existing:
                print(existing, flush=True)
                _open(existing)
                return
        print(server.url, flush=True)
        if open_browser:
            Thread(target=_open, args=(server.url,), daemon=True).start()
        server.serve_forever()
