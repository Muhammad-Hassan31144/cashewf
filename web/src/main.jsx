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
  const [origin, setOrigin] = useState(identities[0]?.id ?? '');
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
  const choices = runs.map((run, i) => ({
    id: run.id, name: `#${runs.length - i} · ${new Date(run.created_at).toLocaleString()} · ${run.trigger}`,
  }));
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

function Pager({ total, offset, setOffset }) {
  return total > 25 && <div className="actions">
    <button disabled={!offset} onClick={() => setOffset(offset - 25)}>Previous</button>
    <span>{offset + 1}–{Math.min(offset + 25, total)} of {total}</span>
    <button disabled={offset + 25 >= total} onClick={() => setOffset(offset + 25)}>Next</button>
  </div>;
}

function Objects({ scan }) {
  const [offset, setOffset] = useState(0);
  const response = useQuery('objects', { revision: scan.id, offset, limit: 25 });
  return <section className="panel">
    <Result response={response}>{({ items, total }) => <>
      <h2>Directory objects · {total}</h2>
      {items.length ? <table>
        <thead><tr><th>Name</th><th>Type</th><th>Distinguished name</th></tr></thead>
        <tbody>{items.map((item) => <tr key={item.id}>
          <td><details><summary>{item.name}</summary><span className="identifier">{item.id}</span></details></td>
          <td>{item.type}</td><td>{item.dn ?? 'Unavailable'}</td>
        </tr>)}</tbody>
      </table> : <p>No objects observed.</p>}
      <Pager total={total} offset={offset} setOffset={setOffset} />
    </>}</Result>
    {!!scan.not_observed?.length && <details>
      <summary>Requested but not observed · {scan.not_observed.length}</summary>
      <ul>{scan.not_observed.map((dn) => <li key={dn}>{dn}</li>)}</ul>
    </details>}
  </section>;
}

function DomainRelationships({ scan }) {
  return <section className="panel">
    <h2>Domain relationships</h2>
    <p>Forest root reported by the directory <strong>{scan.forest_root ?? 'Unknown'}</strong></p>
    {scan.trusts.length ? <>
      <h3>Operator-supplied trust evidence</h3>
      <ul className="relationships">{scan.trusts.map((trust, i) => <li key={i}>
        <span className="node">{scan.domain_id}</span>
        <span className="edge">{trust.direction}</span>
        <span className="node">{trust.target}</span>
      </li>)}</ul>
    </> : <p>No trust evidence recorded for this scan.</p>}
  </section>;
}

function ScanHistory({ scans, select }) {
  return <section className="panel">
    <h2>Scan history · {scans.length}</h2>
    <table>
      <thead><tr><th>Open scan</th><th>Source</th><th>Scope</th><th>Coverage</th></tr></thead>
      <tbody>{scans.map((scan) => <tr key={scan.id}>
        <td><button className="link" onClick={() => select(scan.id)}>{scan.name}</button></td>
        <td>{scan.source === 'synthetic_fixture' ? 'Fixture' : 'LDAPS'}</td>
        <td>{scan.scope ? <details>
          <summary>{scan.scope.length} selected · {scan.not_observed.length} not observed</summary>
          <ul>{scan.scope.map((dn) => <li key={dn}>{dn}</li>)}</ul>
        </details> : 'Unavailable'}</td>
        <td>{scan.coverage}</td>
      </tr>)}</tbody>
    </table>
  </section>;
}

function CompareScans({ scans, current }) {
  const [before, setBefore] = useState(scans.find((item) => item.id !== current)?.id ?? '');
  const [after, setAfter] = useState(current);
  const [offset, setOffset] = useState(0);
  const response = useQuery(before && after && before !== after ? 'observations' : null,
    { before, after, offset, limit: 25 });
  return <section className="panel">
    <h2>Compare observations</h2>
    {scans.length < 2 ? <p>Save another scan of this domain to compare observations.</p> : <>
      <div className="actions">
        <Select label="First scan" choices={scans} value={before}
          onChange={(id) => { setBefore(id); setOffset(0); }} />
        <Select label="Second scan" choices={scans} value={after}
          onChange={(id) => { setAfter(id); setOffset(0); }} />
      </div>
      <p>Missing data does not establish deletion. Access and coverage can differ between scans.</p>
      {before === after ? <p>Choose two different scans.</p> :
        <Result response={response}>{({ items, total, visibility_only }) => <>
          {visibility_only && <p className="warning">Visibility comparison only. The collecting identity or scope differs.</p>}
          <table>
            <thead><tr><th>First scan</th><th>Second scan</th><th>Observation</th></tr></thead>
            <tbody>{items.map((item) => <tr key={item.object_id}>
              {[item.before, item.after].map((obj, i) => <td key={i}>{obj ?
                <>{obj.name} · {obj.type}<small>{obj.dn}</small></> : 'Not observed'}</td>)}
              <td>{item.status.toLowerCase().replaceAll('_', ' ')}
                <small>{item.changed_fields.join(', ')}</small></td>
            </tr>)}</tbody>
          </table>
          <Pager total={total} offset={offset} setOffset={setOffset} />
        </>}</Result>}
    </>}
  </section>;
}

// Prefer the most recent display name. A name never determines identity.
function choices(rows, key, label) {
  const labels = new Map();
  for (const row of rows) {
    if (row[key] && !labels.has(row[key])) labels.set(row[key], row[label]);
  }
  const names = [...labels.values()];
  return [...labels].map(([id, name], i) => ({
    id, name: names.indexOf(name) === names.lastIndexOf(name) ? name : name + ' · #' + (labels.size - i),
  }));
}

function Workspace({ runs, collections }) {
  const [page, setPage] = useState('Objects');
  const [domain, setDomain] = useState(collections[0]?.domain_key);
  const [identity, setIdentity] = useState('');
  const [selected, setSelected] = useState('');
  const [selectedRun, setSelectedRun] = useState('');
  const domains = choices(collections, 'domain_key', 'domain_id');
  const records = collections.filter((item) => item.domain_key === domain);
  const accounts = choices(records, 'identity_guid', 'identity_name');
  const scans = records.map((item, i) => {
    const time = item.started_at ? new Date(item.started_at).toLocaleString() : 'Fixture';
    const account = accounts.find(({ id }) => id === item.identity_guid);
    const label = account?.name ?? (item.started_at ? 'Unknown identity' : 'Synthetic');
    return { ...item, name: '#' + (records.length - i) + ' · ' + time + ' · ' + label };
  });
  const visible = scans.filter((item) => !identity || item.identity_guid === identity);
  const scan = visible.find(({ id }) => id === selected) ?? visible[0];
  const analyses = runs.filter((item) => item.dir_id === scan?.id);
  const run = analyses.find(({ id }) => id === selectedRun) ?? analyses[0];
  const identities = useQuery(run && ['Findings', 'Relationships'].includes(page) ? 'identities' : null,
    { run: run?.id });
  return <>
    <header>
      <img src={logo} alt="" width="32" height="32" />
      <strong>Cashewf</strong>
      <nav aria-label="Workspace views">
        {scan && ['Objects', 'Relationships', 'Findings', 'History', 'Compare'].map((view) => <button key={view}
          aria-current={page === view ? 'page' : undefined} onClick={() => setPage(view)}>{view}</button>)}
      </nav>
    </header>
    <main>
      <h1>Discovery Board</h1>
      {!scan ? <section className="panel">
        <h2>No scans yet</h2>
        <p>In an authorized environment, run <code>cashewf -d DOMAIN -u USER</code> in the terminal.</p>
        <p>For a local example, run <code>cashewf demo</code> and reopen the dashboard.</p>
      </section> : <>
        <section className="panel">
          <div className="actions selectors">
            <Select label="Domain" choices={domains} value={domain}
              onChange={(id) => { setDomain(id); setIdentity(''); setSelected(''); }} />
            <Select label="Collecting identity" choices={accounts} empty={accounts.length ? 'All identities' : 'Unavailable'}
              value={identity} onChange={(id) => { setIdentity(id); setSelected(''); }} />
            <Select label="Scan" choices={visible} value={scan.id} onChange={setSelected} />
          </div>
          <p>Coverage <strong>{scan.coverage}</strong>
            {scan.domain_key.startsWith('unverified:') && ' · Legacy observation with unverified domain identity'}
            {scan.source === 'ldaps_base' && ' · Object metadata only. Membership and effective permissions remain unknown.'}</p>
          {scan.identity_guid && <details key={scan.id}><summary>Scan details</summary>
            <p>Domain GUID {scan.domain_key}</p><p>Account GUID {scan.identity_guid}</p>
            <p>{scan.started_at} to {scan.ended_at}</p>
          </details>}
        </section>
        {page === 'Objects' && <Objects key={scan.id} scan={scan} />}
        {page === 'History' && <ScanHistory scans={visible} select={(id) => { setSelected(id); setPage('Objects'); }} />}
        {page === 'Compare' && <>
          <CompareScans key={scan.id} scans={scans} current={scan.id} />
          {analyses.length > 1 && <Compare key={scan.id} runs={analyses} />}
        </>}
        {page === 'Relationships' && <DomainRelationships scan={scan} />}
        {['Findings', 'Relationships'].includes(page) && (run ? <>
          <details className="panel" open={analyses.length > 1}>
            <summary>Analysis details</summary>
            {analyses.length > 1 && <Select label="Analysis run" value={run.id} onChange={setSelectedRun}
              choices={analyses.map((item, i) => ({ id: item.id, name: '#' + (analyses.length - i) + ' · ' + item.created_at }))} />}
            <Revision run={run} />
          </details>
          <Result response={identities}>{({ items }) => page === 'Findings'
            ? <Discovery key={run.id} run={run.id} identities={items} />
            : <RelationshipGraph key={run.id} run={run.id} identities={items} />}
          </Result>
        </> : <p>No saved analysis for this scan.</p>)}
      </>}
    </main>
  </>;
}

function App() {
  const runs = useQuery('runs');
  const collections = useQuery('collections');
  if (!session) return <main><h1>Cashewf</h1><p role="alert">Open the session URL printed by Cashewf.</p></main>;
  return <Result response={collections}>{({ items }) =>
    <Result response={runs}>{(data) => <Workspace runs={data.items} collections={items} />}</Result>
  }</Result>;
}

createRoot(document.getElementById('root')).render(<App />);
