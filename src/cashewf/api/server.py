"""Loopback-only, read-only workspace API and dashboard host."""
from contextlib import closing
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

from cashewf.application import discovery
from cashewf.storage.workspace import connect

ASSET = re.compile(r'/assets/[a-zA-Z0-9_.-]+')
IDENTIFIER = re.compile(r'[a-f0-9]{64}')


def _id(value: str) -> str:
    if not IDENTIFIER.fullmatch(value):
        raise ValueError('invalid identifier')
    return value


def _dispatch(workspace: str | Path, route: str, query: dict[str, list[str]]) -> dict:
    if any(len(values) != 1 for values in query.values()):
        raise ValueError('repeated query parameter')
    allowed = {
        '/api/runs': ('revision',), '/api/collections': (),
        '/api/objects': ('revision', 'offset', 'limit', 'q'),
        '/api/observations': ('before', 'after', 'offset', 'limit'),
        '/api/identities': ('run',), '/api/findings': ('run', 'origin', 'offset', 'limit', 'status'),
        '/api/inspect': ('run', 'id'), '/api/graph': ('run', 'origin', 'limit'),
        '/api/compare': ('before', 'after', 'offset', 'limit'),
    }
    if route not in allowed:
        raise LookupError('unknown route')
    if query.keys() - set(allowed[route]):
        raise ValueError('unknown query parameter')
    params = {key: values[0] for key, values in query.items()}
    match route:
        case '/api/runs':
            revision = _id(params['revision']) if 'revision' in params else None
            return {'items': discovery.list_runs(workspace, revision)}
        case '/api/collections':
            return {'items': discovery.collections(workspace)}
        case '/api/objects':
            return discovery.objects(
                workspace, _id(params.get('revision', '')), int(params.get('offset', 0)),
                int(params.get('limit', discovery.LIMIT)), params.get('q', ''),
            )
        case '/api/observations':
            return discovery.observations(
                workspace, _id(params.get('before', '')), _id(params.get('after', '')),
                int(params.get('offset', 0)), int(params.get('limit', discovery.LIMIT)),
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
            return discovery.graph(
                workspace, _id(params.get('run', '')), params.get('origin', ''),
                int(params.get('limit', discovery.LIMIT)),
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

        def _json(self, data: dict, status: int = 200) -> None:
            body = json.dumps(data, sort_keys=True, ensure_ascii=True, allow_nan=False).encode()
            self._reply(body, status, 'application/json; charset=utf-8')

        def do_GET(self):
            authority = f'127.0.0.1:{self.server.server_port}'
            origins = self.headers.get_all('Origin', [])
            if self.headers.get_all('Host', []) != [authority] or origins not in ([], [f'http://{authority}']):
                self._json({'error': 'Invalid request origin.'}, 403)
                return
            if self.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
                self._json({'error': 'Invalid request origin.'}, 403)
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
                        self._json({'error': 'Missing or invalid session token.'}, 401)
                        return
                    query = parse_qs(target.query, keep_blank_values=True, max_num_fields=5)
                    self._json({'schema_version': 1, **_dispatch(workspace, path, query)})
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
                        self._json({'error': 'Dashboard assets unavailable. Build the web application.'}, 503)
                        return
                    raise LookupError('unknown asset') from None
                media_type = mimetypes.guess_type(asset.name)[0] or 'application/octet-stream'
                self._reply(body, 200, media_type)
            except ValueError:
                self._json({'error': 'Invalid request or unknown workspace record.'}, 400)
            except LookupError:
                self._json({'error': 'Resource unavailable.'}, 404)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                self._json({'error': 'Workspace query failed.'}, 500)

    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    return server, token


def _open(url: str) -> None:
    try:
        webbrowser.open(url)
    except (webbrowser.Error, OSError):
        pass  # The terminal also displays the local URL for headless hosts.


def serve(workspace: str | Path, port: int = 0, *, open_browser: bool = False) -> None:
    server, token = create_server(workspace, port)
    with server:
        url = f'http://127.0.0.1:{server.server_port}/#session={token}'
        print(url, flush=True)
        if open_browser:
            Thread(target=_open, args=(url,), daemon=True).start()
        server.serve_forever()
