import React, { lazy, Suspense, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import logo from '../../assets/logo.svg';
import './styles.css';

const GraphCanvas = lazy(() => import('./components/GraphCanvas.jsx'));

const session = new URLSearchParams(location.hash.slice(1)).get('session');
if (session) history.replaceState(null, '', location.pathname);

function useQuery(path, params = {}) {
  const url = path && `/api/${path}?${new URLSearchParams(params)}`;
  const [response, setResponse] = useState({});
  useEffect(() => {
    if (!url || !session) return;
    const request = new AbortController();
    fetch(url, {
      headers: { Authorization: `Bearer ${session}` },
      signal: request.signal,
    }).then(async (reply) => {
      const data = await reply.json();
      if (!reply.ok) throw new Error(data.error || 'Workspace query failed.');
      setResponse({ url, data });
    }).catch((error) => {
      if (!request.signal.aborted) setResponse({ url, error: error.message });
    });
    return () => request.abort();
  }, [url]);
  return response.url === url ? response : {};
}

function Result({ response, children }) {
  if (response.error) return <p role="alert" className="error">{response.error}</p>;
  if (!response.data) return <p role="status">Loading…</p>;
  return children(response.data);
}

function Select({ label, value, onChange, choices, empty }) {
  return <label>{label}
    <select value={value} onChange={(event) => onChange(event.target.value)}>
      {empty && <option value="">{empty}</option>}
      {choices.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
    </select>
  </label>;
}

function Revision({ run }) {
  return <dl className="revision">
    <div><dt>Directory</dt><dd>{run.dir_id}</dd></div>
    <div><dt>Identity set</dt><dd>{run.identity_id}</dd></div>
    <div><dt>Ruleset</dt><dd>{run.ruleset_id}</dd></div>
    <div><dt>Trigger</dt><dd>{run.trigger}</dd></div>
    <div><dt>Created</dt><dd><time dateTime={run.created_at}>{run.created_at}</time></dd></div>
  </dl>;
}

function Inspector({ run, finding }) {
  const record = useQuery(finding ? 'inspect' : null, { run, id: finding });
  return <aside className="panel">
    <h2>Evidence inspector</h2>
    {finding ? <Result response={record}>{(data) => <>
      <h3>{data.summary}</h3>
      <dl>
        <dt>Status</dt><dd>{data.status}</dd>
        <dt>Origin</dt><dd>{data.origin_principal_id}</dd>
        <dt>Target</dt><dd>{data.target_object_id}</dd>
        {data.critical_asset && <><dt>Critical asset source</dt><dd>{data.critical_asset_source}</dd></>}
      </dl>
      {data.limitations.map((text) => <p key={text}>{text}</p>)}
      {data.evidence.map((item) => <details key={item.id} open>
        <summary>{item.source} · {item.coverage}</summary>
        <p className="identifier">{item.id}</p>
        <pre>{JSON.stringify(item.excerpt, null, 2)}</pre>
      </details>)}
    </>}</Result> : <p>Select a finding to inspect its evidence.</p>}
  </aside>;
}

function Discovery({ run, identities }) {
  const [origin, setOrigin] = useState('');
  const [status, setStatus] = useState('');
  const [finding, setFinding] = useState('');
  const [offset, setOffset] = useState(0);
  const limit = 25;
  const result = useQuery('findings', {
    run, ...(origin ? { origin } : {}), ...(status ? { status } : {}), offset, limit,
  });
  const names = new Map(identities.map(({ id, name }) => [id, name]));
  function selectOrigin(value) {
    setOrigin(value);
    setOffset(0);
    setFinding('');
  }
  return <div className="discovery">
    <section className="panel">
      <h2>Identity</h2>
      <Select label="Assessed identity" value={origin} onChange={selectOrigin}
        choices={identities} empty="All assessed identities" />
      <Select label="Finding status" value={status} onChange={(value) => {
        setStatus(value); setFinding(''); setOffset(0);
      }} empty="All statuses" choices={[{ id: 'observed', name: 'Observed' }, { id: 'unknown', name: 'Unknown' }]} />
    </section>
    <section className="panel">
      <h2>Findings</h2>
      <Result response={result}>{({ items, total }) => items.length ? <>
        <table>
          <thead><tr><th scope="col">Finding</th><th scope="col">Origin</th><th scope="col">Status</th></tr></thead>
          <tbody>{items.map((item) => <tr key={item.id}>
            <td><button className="link" aria-pressed={item.id === finding}
              onClick={() => setFinding(item.id)}>{item.summary}</button>
              {item.critical_asset && <span className="warning">Critical asset</span>}</td>
            <td>{names.get(item.origin_principal_id) ?? item.origin_principal_id}</td>
            <td>{item.status}</td>
          </tr>)}</tbody>
        </table>
        {total > limit && <div className="actions">
          <button disabled={!offset} onClick={() => setOffset(offset - limit)}>Previous</button>
          <span>{offset + 1}–{Math.min(offset + limit, total)} of {total}</span>
          <button disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>Next</button>
        </div>}
      </> : <p>{origin || status ? 'No findings match these filters.' : 'This run has no findings.'}</p>}</Result>
    </section>
    <Inspector run={run} finding={finding} />
  </div>;
}

function RelationshipGraph({ run, identities }) {
  const [origin, setOrigin] = useState('');
  const result = useQuery(origin ? 'graph' : null, { run, origin });
  return <section className="panel">
    <h2>Observed relationships</h2>
    <Select label="Focus identity" value={origin} onChange={setOrigin}
      choices={identities} empty="Select an assessed identity" />
    {origin && <Result response={result}>{({ nodes, edges, coverage, truncated }) => {
      const names = new Map(nodes.map(({ id, name }) => [id, name]));
      return <>
        <p>Coverage <strong>{coverage}</strong>{truncated && <span className="warning">First 100 edges shown</span>}</p>
        {edges.length ? <>
          <Suspense fallback={<p role="status">Loading graph…</p>}>
            <GraphCanvas nodes={nodes} edges={edges} origin={origin} />
          </Suspense>
          <p>Arrows show observed membership.</p>
          <ul className="relationships" aria-label="Observed member-of relationships">
          {edges.map(({ source, target, evidence_id }) => <li key={evidence_id}>
            <span className="node" title={source}>{names.get(source)}</span>
            <span className="edge">member of <span aria-hidden="true">→</span></span>
            <span className="node" title={target}>{names.get(target)}</span>
          </li>)}
          </ul>
        </> : <p>No membership edges were observed for this identity.</p>}
      </>;
    }}</Result>}
  </section>;
}

function Compare({ runs }) {
  const choices = runs.map((run) => ({ id: run.id, name: `${run.created_at} · ${run.id.slice(0, 10)}` }));
  const [before, setBefore] = useState('');
  const [after, setAfter] = useState('');
  const [offset, setOffset] = useState(0);
  const result = useQuery(before && after ? 'compare' : null, { before, after, offset, limit: 25 });
  return <section className="panel">
    <h2>Compare analysis runs</h2>
    <div className="actions">
      <Select label="Base run" value={before} onChange={(value) => { setBefore(value); setOffset(0); }}
        choices={choices} empty="Choose a base run" />
      <Select label="Target run" value={after} onChange={(value) => { setAfter(value); setOffset(0); }}
        choices={choices} empty="Choose a target run" />
    </div>
    {before && after && <Result response={result}>{(diff) => <>
      <p>Changed dimensions <strong>{diff.changed_dimensions.join(', ') || 'None'}</strong></p>
      {diff.status === 'not_comparable' ? <p className="warning">{diff.reason}</p> : <>
        {diff.changes.length ? <table>
          <thead><tr><th scope="col">Finding</th><th scope="col">Change</th><th scope="col">Reason</th></tr></thead>
          <tbody>{diff.changes.map((item) => <tr key={item.fingerprint}>
            <td>{(item.after || item.before).summary}</td><td>{item.status.replaceAll('_', ' ')}</td>
            <td>{item.reason}</td>
          </tr>)}</tbody>
        </table> : <p>No findings to compare.</p>}
        {diff.total > 25 && <div className="actions">
          <button disabled={!offset} onClick={() => setOffset(offset - 25)}>Previous</button>
          <button disabled={offset + 25 >= diff.total} onClick={() => setOffset(offset + 25)}>Next</button>
        </div>}
      </>}
    </>}</Result>}
  </section>;
}

function Collections({ collections }) {
  return <Result response={collections}>{({ items }) => <section className="panel">
    <h2>Collection health</h2>
    {items.length ? <table>
      <thead><tr><th scope="col">Revision</th><th scope="col">Domain</th><th scope="col">Source</th>
        <th scope="col">Scope and interval</th><th scope="col">Coverage</th></tr></thead>
      <tbody>{items.map((item) => <tr key={item.id}>
        <td className="identifier">{item.id}</td><td>{item.domain_id}</td><td>{item.source}</td>
        <td>
          {item.scope ? <details>
            <summary>{item.scope.length} selected {item.scope.length === 1 ? 'object' : 'objects'}</summary>
            <ul>{item.scope.map((dn) => <li key={dn}>{dn}</li>)}</ul>
          </details> : 'Scope unavailable'}
          <div>{item.started_at && item.ended_at
            ? `${item.started_at} to ${item.ended_at}` : 'Interval unavailable'}</div>
          {item.not_observed?.length > 0 && <div className="warning">{item.not_observed.length} not observed</div>}
        </td>
        <td>{item.coverage}</td>
      </tr>)}</tbody>
    </table> : <p>No directory observations have been imported.</p>}
  </section>}</Result>;
}

function Workspace({ runs, collections }) {
  const [page, setPage] = useState('Discovery');
  const [selectedRun, setSelectedRun] = useState('');
  const run = runs.find(({ id }) => id === selectedRun) ?? runs[0];
  const identities = useQuery(run && ['Discovery', 'Graph'].includes(page) ? 'identities' : null,
    { run: run?.id });
  const domain = collections.data?.items.find(({ id }) => id === run?.dir_id)?.domain_id;
  return <>
    <header>
      <img src={logo} alt="" width="32" height="32" />
      <strong>Cashewf</strong>
      {domain && <span>{domain}</span>}
      <nav aria-label="Workspace views">
        {['Discovery', 'Compare', 'Graph', 'Collections'].map((view) => <button key={view}
          aria-current={page === view ? 'page' : undefined} onClick={() => setPage(view)}>{view}</button>)}
      </nav>
    </header>
    <main>
      <h1>{page === 'Discovery' ? 'Discovery Board' : page}</h1>
      {page === 'Collections' ? <Collections collections={collections} /> : !run
        ? <p>No analysis runs. Import observations and run an analysis from the CLI.</p>
        : page === 'Compare' ? <Compare runs={runs} /> : <>
          <section className="panel run">
            <Select label="Analysis run" value={run.id} onChange={setSelectedRun}
              choices={runs.map((item) => ({ id: item.id, name: `${item.created_at} · ${item.id.slice(0, 10)}` }))} />
            <Revision run={run} />
          </section>
          <Result response={identities}>{({ items }) => page === 'Discovery'
            ? <Discovery key={run.id} run={run.id} identities={items} />
            : <RelationshipGraph key={run.id} run={run.id} identities={items} />}
          </Result>
        </>}
    </main>
  </>;
}

function App() {
  const runs = useQuery('runs');
  const collections = useQuery('collections');
  if (!session) return <main><h1>Cashewf</h1><p role="alert">Open the session URL printed by cashewf serve.</p></main>;
  return <Result response={runs}>{({ items }) => <Workspace runs={items} collections={collections} />}</Result>;
}

createRoot(document.getElementById('root')).render(<App />);
