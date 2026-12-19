"""Linux benchmark for the offline v3 fixture, local HTTP server and browser test."""
import argparse
from contextlib import closing
from http.client import HTTPConnection
from io import BytesIO
import json
from pathlib import Path
import resource
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
from time import perf_counter_ns

from cashewf.api.server import create_server
from cashewf.application import discovery, quality
from cashewf.identities import history
from cashewf.storage import workspace

SIZES = (100, 1000, 5000, 10000)


def fixture(n: int) -> dict:
    """n objects, n-1 direct edges, n/10 groups of effects, one opposing pair."""
    return {
        'schema_version': 3, 'domain': 'demo.invalid', 'collection': {'coverage': 'partial'},
        'objects': [{'id': 'u', 'type': 'user', 'name': 'Synthetic user'}] + [
            {'id': str(i), 'type': 'group', 'name': f'Group {i}'} for i in range(1, n)],
        'relationships': [{'source': 'u', 'target': str(i), 'type': 'member_of'} for i in range(1, n)],
        'permission_records': [
            {'principal': 'u', 'target': str(i), 'permission': 'Example', 'effect': 'allow'}
            for i in range(1, n, 10)
        ] + [{'principal': 'u', 'target': '1', 'permission': 'Example', 'effect': 'deny'}],
    }


def measure(n: int, db: Path, http: bool = True, *, cold_graph: bool = False) -> dict:
    times = {'objects': n}

    def timed(key, func, *args):
        start = perf_counter_ns()
        result = func(*args)
        times[key] = round((perf_counter_ns() - start) / 1e6, 2)
        return result

    data = fixture(n)
    raw = history.encode(data).encode()
    times['bytes'] = len(raw)
    workspace.init(db)
    payload = timed('parse_ms', workspace.read_fixture, BytesIO(raw))
    decision = timed('quality_ms', quality.decide, data, 'synthetic_fixture')
    assert decision['decision'] == 'ACCEPTED_WITH_LIMITATIONS'
    revision = timed('ingest_ms', workspace.import_payload, db, payload)
    selection = history.register(db, revision, ['u'])
    run = timed('analysis_ms', discovery.analyze, db, selection)
    times['db_bytes'] = db.stat().st_size
    if not http:
        return times
    result = timed('control_ms', discovery.assessments, db, revision)
    assert result['total'] == n // 10 and result['modules'][0]['review_count'] == 1
    origin = history.load(db, 'run', discovery.run_summary(db, run)['membership_run'])['results'][0]['identity']
    server, token = create_server(db)
    with server:
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        try:
            routes = {
                'objects': f'objects?revision={revision}&limit=25',
                'assessments': f'assessments?revision={revision}&limit=25',
                'graph': f'graph?run={run}&origin={origin}&limit=100&permissions=1',
            }
            # The standard workflow primes the projection via assessments.
            # The cold probe makes graph the first request on a new reader.
            keys = ('graph',) if cold_graph else routes
            for key in keys:
                route = routes[key]
                start = perf_counter_ns()
                with closing(HTTPConnection('127.0.0.1', server.server_port, timeout=120)) as client:
                    client.request('GET', '/api/' + route, headers={'Authorization': 'Bearer ' + token})
                    reply = client.getresponse()
                    raw = reply.read()
                    times[key + '_http_ms'] = round((perf_counter_ns() - start) / 1e6, 2)
                    assert reply.status == 200
                    page = json.loads(raw)
                    if key == 'graph':
                        assert len(page['edges']) == 100 and page['truncated'] is True
                        assert page['coverage'] == 'partial'
                    else:
                        assert page['total'] == (n if key == 'objects' else n // 10)
        finally:
            server.shutdown()
            thread.join()
    times['peak_kib'] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return times


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', type=int, choices=SIZES)
    parser.add_argument('--browser-fixture', type=int, choices=SIZES)
    parser.add_argument('--cold-graph', type=int, choices=SIZES,
                        help='Measure a graph request before the dashboard primes the server reader.')
    args = parser.parse_args()
    if args.browser_fixture:
        # Never select the user's managed path. The browser test supplies an empty temp directory.
        measure(args.browser_fixture, Path('benchmark.sqlite3'), http=False)
    elif args.worker or args.cold_graph:
        with TemporaryDirectory() as tmp:
            print(json.dumps(measure(args.worker or args.cold_graph, Path(tmp) / 'bench.sqlite3',
                                     cold_graph=bool(args.cold_graph))))
    else:
        for n in SIZES:
            results = [json.loads(subprocess.check_output(
                [sys.executable, __file__, '--worker', str(n)])) for _ in range(3)]
            medians = {k: statistics.median(r[k] for r in results) for k in results[0]}
            print(json.dumps({'median': medians, 'samples': results}), flush=True)


if __name__ == '__main__':
    main()
