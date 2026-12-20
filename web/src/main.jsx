import React, { lazy, Suspense, useEffect, useMemo, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import logo from '../../assets/logo.svg';
import { session, useQuery, Result, Evidence, Pager } from './components/WorkspaceUI.jsx';
import { AssessmentDelta, Uncertainties } from './components/ReviewEvidence.jsx';
import './styles.css';

const GraphCanvas = lazy(() => import('./components/GraphCanvas.jsx'));

function Select({ label, value, onChange, choices, empty }) {
  return <label>{label}
    <select value={value} onChange={(event) => onChange(event.target.value)}>
      {empty && <option value="">{empty}</option>}
      {choices.map(({ id, name }) => <option key={id} value={id}>{name}</option>)}
    </select>
  </label>;
}

function FindingText({ item }) {
  return <>
    <strong>{item.source} → {item.target}</strong>
    <small>{item.permission ? item.permission + ' · ' + item.effects.join(' / ') : 'Member of'}
      {' · '}{item.interpretation}</small>
    {item.principal_id !== item.source_id && <small>Reviewed for {item.principal}</small>}
  </>;
}

function Downloads({ scan }) {
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  async function download(format) {
    setBusy(true);
    setMessage('Preparing export…');
    try {
      const params = new URLSearchParams({ revision: scan.id, format });
      const reply = await fetch('/api/export?' + params, { headers: { Authorization: 'Bearer ' + session } });
      if (reply.status === 401) {
        setMessage('Session expired. Reopen Cashewf to export this observation.');
        return;
      }
      if (!reply.ok) {
        setMessage((await reply.json()).error || 'Export exceeds the download limit.');
        return;
      }
      const link = document.createElement('a');
      link.href = URL.createObjectURL(await reply.blob());
      link.download = 'cashewf-' + (scan.started_at?.slice(0, 10) || 'fixture') + '.' + format;
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 10000);
      setMessage('Complete report prepared. Check browser downloads.');
    } catch {
      setMessage('Export unavailable. Check that Cashewf is running.');
    } finally {
      setBusy(false);
    }
  }
  return <div className="actions">
    <button disabled={busy} onClick={() => download('json')}>Export JSON</button>
    <button disabled={busy} onClick={() => download('csv')}>Export CSV</button>
    <small role="status">{message}</small>
  </div>;
}

const objectTypes = [
  { id: 'user', name: 'Users' }, { id: 'group', name: 'Groups' },
  { id: 'computer', name: 'Computers' }, { id: 'ou', name: 'Organizational units' },
  { id: 'container', name: 'Containers' }, { id: 'gpo', name: 'Group Policy objects' },
];

function hasReviewInputs(scan) {
  return scan.membership_records != null || scan.permission_records != null;
}

const unavailableReview = 'Authorization review unavailable. This scan contains no membership or permission inputs.';

const human = (value) => value.toLowerCase().replaceAll('_', ' ');

function Quality({ scan, explore }) {
  const response = useQuery('quality', { revision: scan.id });
  return <Result response={response}>{({ decision, categories, reasons, modules, policy_version, decoding_recorded }) =>
    <div className="quality-layout grid gap-4">
      <section className="panel">
        <small className="eyebrow">Ingestion policy v{policy_version}</small>
        <h2 className="decision">{human(decision)}</h2>
        <p>{decoding_recorded ? 'Field counts describe decoding attempts. Multiple reads can refer to the same object.' : 'Field decoding counts were not recorded for this observation.'}</p>
        <p>Counts describe this observation. An empty list cannot establish directory-wide absence.</p>
        <table>
          <thead><tr><th>Category</th><th>Availability</th><th>Count</th></tr></thead>
          <tbody>{Object.values(categories).map((row) => <tr key={row.id}>
            <td>{row.name}</td>
            <td><span className={'badge ' + row.state}>{human(row.state)}</span>
              <small>Scope · {human(row.completeness)}</small>
              {Object.entries(row.field_gaps).map(([field, gaps]) => <small key={field}>
                {field} · {gaps.omitted > 0 && gaps.omitted + ' omitted '}{gaps.unavailable > 0 && gaps.unavailable + ' unavailable'}
              </small>)}
              {row.decoding && <details className="decode"><summary>Field details</summary>
                {Object.entries(row.decoding).map(([field, counts]) => <p key={field}>
                  <strong>{human(field)}</strong>
                  {Object.entries(counts).map(([state, n]) => <small key={state}>{human(state)} · {n}</small>)}
                </p>)}
              </details>}
              {!!row.rejected_records && <small>{row.rejected_records} malformed</small>}
              {!!row.unavailable_records && <small>{row.unavailable_records} unavailable</small>}</td>
            <td>{row.count ?? '—'}</td>
          </tr>)}</tbody>
        </table>
      </section>
      <aside className="panel">
        <button onClick={explore}>Inspect evidence gaps</button>
        <h2>Eligible reviews</h2>
        {Object.entries(modules).map(([name, module]) => <p key={name}>
          <strong className="capitalize">{name}</strong> · {module.eligible ? 'Eligible' : 'Insufficient evidence'}
          <small>Requires {module.requires.map((key) => categories[key].name).join(', ')}</small>
        </p>)}
        <h3>Limitations</h3>
        {reasons.length ? <ul>{reasons.map((reason) => <li key={reason}>{human(reason)}</li>)}</ul>
          : <p>No additional limitations recorded.</p>}
        <small>Older observations may lack request details and descriptor diagnostics.</small>
      </aside>
    </div>
  }</Result>;
}

function Assessments({ scan, compact = false, open, explore }) {
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState('');
  const response = useQuery('assessments', { revision: scan.id, offset, limit: compact ? 1 : 25 });
  return <section className="panel">
    <div className="flex items-center justify-between gap-3 flex-wrap">
      <h2>Configuration review</h2>
      {compact ? <button onClick={open}>Review evidence</button> : <button onClick={explore}>Inspect evidence gaps</button>}
    </div>
    <Result response={response}>{({ modules, items, total, catalogue_id, recorded_catalogue_id }) => <>
      {!compact && <details><summary>Catalogue provenance</summary>
        <p>Current evaluation</p><code className="identifier">{catalogue_id}</code>
        <p>When first saved</p><code className="identifier">{recorded_catalogue_id ?? 'Unknown'}</code>
      </details>}
      {modules.map(({ rule, status, verdict, evaluated, review_count, unknown_count, reason, completeness }) =>
        <div key={rule.id} className="review">
          <strong>{rule.title}</strong> · v{rule.version}
          <p>{status === 'failed' ? 'Evaluation failed. No conclusions are available.'
            : status === 'skipped' ? 'Skipped · ' + human(verdict) + ' · ' + human(reason)
            : !evaluated ? 'Not applicable · no attributed groups to evaluate.'
            : evaluated + (evaluated === 1 ? ' group checked · ' : ' groups checked · ') + review_count + ' flagged for review only'}</p>
          <small>Scope · {human(completeness)}{unknown_count > 0 && ' · ' + unknown_count + ' unknown'}</small>
          <small>{rule.impact}</small>
          {!compact && <>
            <p>{rule.description} The review includes all attributed subjects in this observation.</p>
            <p>{rule.false_positives}</p>
            <p><strong>Reviewer action</strong> · {rule.remediation}</p>
          </>}
        </div>)}
      {!compact && <>
        {selected && <ObjectDetail key={selected} scan={scan} id={selected} select={select} />}
        {items.map((item) => <article key={item.id} className="review-result">
          <div className="flex flex-wrap items-center gap-2">
            <strong>{modules.find(m => m.rule.id === item.rule_id).rule.title}</strong>
            <span className={'badge ' + (item.review_only ? 'review-only' : item.verdict)}>
              {item.review_only ? 'Review only' : item.verdict === 'unknown' ? 'Unknown' : 'Consistent evidence'}
            </span>
            <small>{item.severity} · {item.confidence} evidence</small>
          </div>
          <div className="actions">
            {Object.entries(item.group).map(([key, value]) => item.labels[key]
              ? <button className="link" key={key} onClick={() => select(value)}>{key === 'ou_id' ? 'Link owner' : key} · {item.labels[key]}</button>
              : <strong key={key}>{value}</strong>)}
            {item.related_object && <button className="link" onClick={() => select(item.related_object)}>Recorded target</button>}
            <span>{item.values.map(human).join(' / ')}</span>
          </div>
          <Evidence revision={scan.id} ids={item.evidence_ids} />
        </article>)}
        <Pager total={total} offset={offset} setOffset={(value) => { select(''); setOffset(value); }} />
      </>}
    </>}</Result>
  </section>;
}

function Reports({ scan }) {
  return <section className="panel">
    <h2>Observation report</h2>
    <p>{scan.name} · {scan.domain_id}</p>
    <p>JSON includes data quality, control definitions, evaluations and supporting excerpts. CSV includes recorded objects,
      findings, review results and evidence IDs. Keep downloads private.</p>
    <p>Each download is limited to 32 MiB. Larger reports stop with an error before any file is sent.</p>
    <small>Observation ID</small><code className="identifier">{scan.id}</code>
    <Downloads scan={scan} />
  </section>;
}

function Overview({ scan, browse, open }) {
  const result = useQuery('overview', { revision: scan.id });
  return <div className="overview-layout grid gap-4">
    <section className="panel">
      <h2>{scan.domain_id} · {scan.identity_name ?? (scan.started_at ? 'Unknown account' : 'Synthetic fixture')}</h2>
      <p>{scan.status} · {scan.ended_at ? new Date(scan.ended_at).toLocaleString() : 'Collection time unavailable'}</p>
      <Result response={result}>{({ counts, finding_count, findings }) => <>
        <p>Objects observed in this scan. Directory totals are unknown.</p>
        <div className="metrics">
          {objectTypes.map(({ id, name }) => <button key={id} onClick={() => browse(id)}>
            <strong>{counts[id] ?? 0}</strong>{name}
          </button>)}
        </div>
        <h3>{!hasReviewInputs(scan) ? 'Authorization review unavailable'
          : finding_count == null ? 'No saved default analysis' : 'Findings · ' + finding_count}</h3>
        <p>Membership records supplied · {scan.membership_records ?? 'Unavailable'}<br />
          Permission records supplied · {scan.permission_records ?? 'Unavailable'}</p>
        {findings.map((item, i) => <p key={i}><FindingText item={item} /></p>)}
        {finding_count > 5 && <p>Showing five results. Open Findings to review the full analysis.</p>}
        <small>Membership and permission records alone cannot establish effective access.</small>
      </>}</Result>
      <Downloads scan={scan} />
    </section>
    <div className="grid gap-4">
      <Assessments scan={scan} compact open={open} />
      <DomainRelationships scan={scan} />
    </div>
  </div>;
}

function ObjectDetail({ scan, id, select }) {
  const [membershipOffset, setMembershipOffset] = useState(0);
  const [findingOffset, setFindingOffset] = useState(0);
  const response = useQuery('object', { revision: scan.id, id, limit: 25,
    membership_offset: membershipOffset, finding_offset: findingOffset });
  const panel = useRef(null);
  const opener = useRef(document.activeElement);
  useEffect(() => { panel.current.focus(); }, []);
  function dismiss() {
    select('');
    if (opener.current?.isConnected) opener.current.focus();
  }
  return <aside className="panel detail" aria-label="Object details" tabIndex={-1} ref={panel}
    onKeyDown={event => { if (event.key === 'Escape') dismiss(); }}>
    <div className="actions"><h2>Object details</h2><button onClick={dismiss}>Close</button></div>
    <Result response={response}>{(item) => <>
      <h3>{item.name}</h3>
      <dl>{[['Type', item.type], ['Object ID', id], ['DN', item.dn], ['SID', item.sid],
            ['Observed', item.observed_at], ['Collecting account', scan.identity_name]].map(([title, value]) =>
        <div key={title}><dt>{title}</dt><dd>{value ?? 'Unavailable'}</dd></div>)}</dl>
      <Evidence revision={scan.id} ids={[item.evidence_id]} />
      <h3>Observed memberships</h3>
      {item.memberships.length ? item.memberships.map((edge) => <div className="review" key={edge.evidence_id}>
        <button className="link" onClick={() => select(edge.related)}>{edge.source} → {edge.target}</button>
        <Evidence revision={scan.id} ids={[edge.evidence_id]} />
      </div>) : <p>{scan.membership_records == null ? 'Membership data unavailable.'
        : 'No membership records for this object in the supplied data.'}</p>}
      <Pager label="Membership" total={item.membership_total} offset={membershipOffset} setOffset={setMembershipOffset} />
      <h3>Associated findings</h3>
      {item.findings.length ? item.findings.map((finding) => <div className="review" key={finding.evidence_ids[0]}>
        <FindingText item={finding} /><small>{finding.limitations.join(' ')}</small>
        <Evidence revision={scan.id} ids={finding.evidence_ids} />
      </div>) : <p>{!hasReviewInputs(scan) ? unavailableReview
        : item.analysis_available ? 'No associated findings in the default analysis.' : 'No saved default analysis.'}</p>}
      <Pager label="Finding" total={item.finding_total} offset={findingOffset} setOffset={setFindingOffset} />
    </>}</Result>
  </aside>;
}

function Failures({ items }) {
  if (!items.length) return null;
  return <section className="panel">
    <h2>Unsuccessful attempts · {items.length}</h2>
    <p>These requests across the workspace published no observation or assessment results. Check the reported outcome before retrying in the terminal.</p>
    <table className="history-table failure-table">
      <thead><tr><th>Time</th><th>Requested domain</th><th>Requested account</th><th>Outcome</th></tr></thead>
      <tbody>{items.map((item, i) => <tr key={i}>
        <td>{new Date(item.started_at).toLocaleString()}</td>
        <td><span className="mobile-label" aria-hidden="true">Requested domain</span>{item.requested_domain}</td>
        <td><span className="mobile-label" aria-hidden="true">Requested account</span>{item.requested_account}</td><td>
          {item.status === 'Observation validation failed' && <strong>Rejected · </strong>}{item.status}
          <small>{human(item.completeness)} · No results published</small>
          <small>{item.code} · {item.affected} · Reviews skipped</small>
          <small>{item.retry}</small>
        </td>
      </tr>)}</tbody>
    </table>
  </section>;
}

function Inspector({ run, finding, scan }) {
  const [object, select] = useState('');
  const record = useQuery(finding ? 'inspect' : null, { run, id: finding });
  return <aside className="panel">
    <h2>Evidence inspector</h2>
    {finding ? <Result response={record}>{(data) => <>
      <h3>{data.summary}</h3>
      <dl>
        <dt>Status</dt><dd>{data.status}</dd>
        <dt>Collected by</dt><dd>{scan.identity_name ?? 'Unavailable'}</dd>
        <dt>Assessed principal</dt><dd>{data.details.principal}</dd>
        <dt>Evidence</dt><dd>{human(data.details.evidence_kind)}</dd>
        <dt>Review priority</dt><dd>{data.details.priority_basis}</dd>
        <dt>Owner review</dt><dd>{data.details.review_reason}</dd>
        <dt>Observed relationship</dt><dd><FindingText item={data.details} /></dd>
        {data.critical_asset && <><dt>Critical asset source</dt><dd>{data.critical_asset_source}</dd></>}
      </dl>
      <div className="actions">
        {data.details.principal_id !== data.details.source_id &&
          <button onClick={() => select(data.details.principal_id)}>Assessed principal</button>}
        <button onClick={() => select(data.details.source_id)}>Source object</button>
        <button onClick={() => select(data.details.target_id)}>Target object</button>
      </div>
      {object && <ObjectDetail key={object} scan={scan} id={object} select={select} />}
      <small>Observation · {scan.id}</small>
      {data.limitations.map((text) => <p key={text}>{text}</p>)}
      {data.evidence.map((item) => <details key={item.id} open>
        <summary>{item.source} · {item.coverage}</summary>
        <pre>{JSON.stringify(item.excerpt, null, 2)}</pre>
      </details>)}
    </>}</Result> : <p>Select a finding to inspect its evidence.</p>}
  </aside>;
}

function Discovery({ run, identities, scan }) {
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
        <Pager total={total} offset={offset} setOffset={setOffset} />
      </> : <p>{!hasReviewInputs(scan) ? unavailableReview
        : origin || status ? 'No findings match these filters.' : 'No findings in the supplied evidence.'}</p>}</Result>
    </section>
    <Inspector key={finding} scan={scan} run={run} finding={finding} />
  </div>;
}

function RelationshipGraph({ run, identities, scan }) {
  const [selected, select] = useState('');
  const [limit, setLimit] = useState(12);
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState('');
  const [origin, setOrigin] = useState(identities[0]?.id ?? '');
  const [focus, setFocus] = useState('');
  const [offset, setOffset] = useState(0);
  function reset(next = '') {
    setOffset(0);
    select('');
    setLimit(12);
    setSearch('');
    setFilter('');
    setFocus(next);
  }
  const result = useQuery(origin ? 'graph' : null, {
    run, origin, limit, permissions: 1, focus, offset, kind: filter, q: search.trim(),
  });
  const names = useMemo(() => new Map(result.data?.nodes.map(({ id, name }) => [id, name])), [result.data]);
  return <section className="panel">
    <h2>Observed relationships</h2>
    <Select label="Focus identity" value={origin} onChange={(id) => { setOrigin(id); reset(); }}
      choices={identities} empty="Select an assessed identity" />
    <div className="actions search">
      <label>Search all matching nodes<input type="search" value={search} maxLength={256}
        onChange={(event) => { setOffset(0); select(''); setSearch(event.target.value); }} /></label>
      <Select label="Relationship" choices={[{id: 'member_of', name: 'Membership'}, {id: 'permission', name: 'Permission'}]}
        empty="All types" value={filter} onChange={value => { setOffset(0); select(''); setFilter(value); }} />
    </div>
    {focus && <button onClick={() => reset()}>Back to assessed relationships</button>}
    {origin && <Result response={result}>{({ nodes, edges, coverage, truncated, total }) => {
      function page(next) { setOffset(next); select(''); }
      return <>
        {focus && <h3>Neighborhood · {names.get(focus)}</h3>}
        <p role="status">{edges.length} displayed relationships · {total} matching in this analysis · Coverage <strong>{coverage}</strong>
          {truncated && <span className="warning">{offset ? 'Displaying edges ' + (offset + 1) + '–' + (offset + edges.length)
            : 'Display limited to the first ' + limit + ' edges'}. Display limits do not change collection coverage.</span>}</p>
        <div className="actions">
          {offset > 0 && <button onClick={() => page(Math.max(0, offset - limit))}>Previous edges</button>}
          {offset + limit < total && <button onClick={() => page(offset + limit)}>Next edges</button>}
          {offset + limit < total && limit < 100 && <button onClick={() => setLimit(Math.min(100, limit + 20))}>Show more relationships</button>}
          {limit > 12 && <button onClick={() => setLimit(12)}>Collapse to 12 edges</button>}
        </div>
        {edges.length ? <>
          <Suspense fallback={<p role="status">Loading graph…</p>}>
            <GraphCanvas nodes={nodes} edges={edges} origin={focus || origin} select={select} />
          </Suspense>
          <p>Select a node to inspect it. Solid arrows show recorded membership. Dashed arrows show permission records. Nested membership is derived by following multiple edges. Effective access remains unknown.</p>
          {selected && <>
            {names.has(selected) && <button onClick={() => reset(selected)}>Explore neighborhood</button>}
            <ObjectDetail key={selected} scan={scan} id={selected} select={select} />
          </>}
          <ul className="relationships" aria-label="Observed relationships">
          {edges.map(({ source, target, evidence_id, evidence_ids, kind, permission, effects, status }) => <li key={evidence_id}>
            <button className="node" onClick={() => select(source)}>{names.get(source)}</button>
            <span className="edge">{kind === 'member_of' ? 'member of' : permission + ' · ' + effects.join(' / ')}
              {status === 'unknown' && ' · conflicting records'} <span aria-hidden="true">→</span></span>
            <button className="node" onClick={() => select(target)}>{names.get(target)}</button>
            <Evidence revision={scan.id} ids={evidence_ids ?? [evidence_id]} />
          </li>)}
          </ul>
        </> : <p>{search || filter ? 'No matching relationships in this analysis.' : hasReviewInputs(scan) ? 'No relationships were recorded for this identity.' : unavailableReview}</p>}
      </>;
    }}</Result>}
  </section>;
}

function Objects({ scan, initialType }) {
  const [selected, setSelected] = useState('');
  const [type, setType] = useState(initialType);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const q = search.trim();
  const response = useQuery('objects', { revision: scan.id, offset, limit: 25, q, type });
  function changeSearch(value) {
    setSearch(value);
    setSelected('');
    setOffset(0);
  }
  return <div className={selected ? 'object-layout' : ''}>
    <section className="panel">
    <div className="actions search"  role="search">
      <label>Search this scan
        <input type="search" maxLength={256} value={search} placeholder="Name, type, DN or object ID"
          onChange={(event) => changeSearch(event.target.value)} />
      </label>
      <Select label="Object type" choices={objectTypes} empty="All types" value={type}
        onChange={(value) => { setType(value); changeSearch(search); }} />
      <button disabled={!search && !type} onClick={() => { setType(''); changeSearch(''); }}>Clear</button>
    </div>
    <Result response={response}>{({ items, total }) => <>
      <h2 aria-live="polite">Directory objects · {total}</h2>
      {items.length ? <table className="object-table">
        <thead><tr><th>Name</th><th>Type</th><th>Distinguished name</th></tr></thead>
        <tbody>{items.map((item) => <tr key={item.id}>
          <td><button className="link" aria-pressed={selected === item.id}
            onClick={() => setSelected(item.id)}>{item.name}</button></td>
          <td>{item.type}</td><td>{item.dn ?? 'Unavailable'}</td>
        </tr>)}</tbody>
      </table> : <p>{q ? 'No matching objects in this scan.' : 'No objects observed.'}</p>}
      <Pager total={total} offset={offset} setOffset={setOffset} />
    </>}</Result>
    {!q && !!scan.not_observed?.length && <details>
      <summary>Requested but not observed · {scan.not_observed.length}</summary>
      <ul>{scan.not_observed.map((dn) => <li key={dn}>{dn}</li>)}</ul>
    </details>}
    </section>
    {selected && <ObjectDetail key={selected} scan={scan} id={selected} select={setSelected} />}
  </div>;
}

function DomainRelationships({ scan }) {
  const observed = scan.trust_source === 'directory';
  const trusts = scan.trusts ?? [];
  return <section className="panel">
    <h2>Domain relationships</h2>
    <p>Domain SID <strong>{scan.domain_sid ?? 'Not collected'}</strong></p>
    <p>Forest root reported by the directory <strong>{scan.forest_root ?? 'Not collected'}</strong></p>
    {(scan.gpo_links != null || scan.gpos != null) && <p>
      Group Policy links recorded: <strong>{scan.gpo_links ?? 'Not collected'}</strong>
      {' · '}GPO metadata records: <strong>{scan.gpos ?? 'Not collected'}</strong>
    </p>}
    <p>Domain identity · {scan.identity_status}. Related domains · {scan.relationship_status}.</p>
    <p>Parent-child domain relationships are not inferred.</p>
    {!!scan.domain_references.length && <p>Named endpoints lack verified domain identifiers. Directions describe each source independently.</p>}
    {scan.decode_gaps.includes('trusts') && <p className="warning">Some trust information could not be decoded. Check Data quality.</p>}
    {scan.trust_source === 'operator' && !trusts.length && <p>The operator supplied an empty trust list.</p>}
    {trusts.length ? <>
      <h3>{observed ? 'Observed trust evidence' : scan.trust_source === 'operator' ? 'Operator-supplied trust evidence' : 'Trust evidence · source unverified'}</h3>
      <ul className="relationships">{trusts.map((trust, i) => <li key={i}>
        <span className="node">{scan.domain_id}</span>
        <span className="edge">{trust.direction}</span>
        <span className="node">{trust.target}</span>
      </li>)}</ul>
      {observed && <p>Trust direction and type are read from directory trust objects. Effective access across trusts is not evaluated.</p>}
    </> : <p>{scan.decode_gaps.includes('trusts') ? 'Trust evidence is incomplete.' : observed
      ? 'No trust records were observed for this domain.'
      : scan.trust_source === 'not_requested' ? 'Trust records were not requested.' : 'Directory trust coverage is unavailable.'}</p>}
    {scan.supplied_trusts?.length > 0 && <><h3>Operator-supplied trust evidence</h3>
      {scan.supplied_trusts.map((item, i) => <p key={i}>{item.target} · {item.direction}</p>)}</>}
    {scan.source === 'ldaps_base' && <p>Group Policy links and metadata do not establish policy contents, security filtering or effective enforcement.</p>}
  </section>;
}

function ScanHistory({ scans, select, compare }) {
  return <section className="panel">
    <h2>Scan history · {scans.length}</h2>
    <table className="history-table">
      <thead><tr><th>Open scan</th><th>Domain</th><th>Scope</th><th>Outcome</th><th>Compare</th></tr></thead>
      <tbody>{scans.map((scan) => <tr key={scan.id}>
        <td><button className="link" onClick={() => select(scan.id)}>{scan.name}</button></td>
        <td><small className="mobile-label" aria-hidden="true">Domain</small>{scan.domain_id}</td>
        <td><small className="mobile-label" aria-hidden="true">Scope</small>{scan.scope ? <details>
          <summary>{scan.scope.length} selected · {scan.not_observed?.length ?? 0} not observed</summary>
          <ul>{scan.scope.map((dn) => <li key={dn}>{dn}</li>)}</ul>
        </details> : 'Unavailable'}</td>
        <td><small className="mobile-label" aria-hidden="true">Outcome</small>{scan.status}<small>{scan.coverage} coverage</small></td>
        <td><button onClick={() => compare(scan.id)}>Compare</button></td>
      </tr>)}</tbody>
    </table>
  </section>;
}

function CompareScans({ scans, current, base }) {
  const [kind, setKind] = useState('objects');
  const [before, setBefore] = useState(base && base !== current ? base : scans.find((item) => item.id !== current)?.id ?? '');
  const [after, setAfter] = useState(current);
  const [offset, setOffset] = useState(0);
  const response = useQuery(before && after && before !== after ? 'observations' : null,
    { before, after, offset, limit: 25, kind });
  return <section className="panel">
    <h2>Compare observations</h2>
    {scans.length < 2 ? <p>Save another scan of this domain to compare observations.</p> : <>
      <div className="actions">
        <Select label="First scan" choices={scans} value={before}
          onChange={(id) => { setBefore(id); setOffset(0); }} />
        <Select label="Second scan" choices={scans} value={after}
          onChange={(id) => { setAfter(id); setOffset(0); }} />
      </div>
      <div className="actions">{['objects', 'memberships', 'findings', 'assessments'].map((tab) =>
        <button key={tab} aria-pressed={kind === tab} onClick={() => { setKind(tab); setOffset(0); }}>
          {tab[0].toUpperCase() + tab.slice(1)}</button>)}</div>
      <p>Both selectors include all collecting identities for this domain. Findings compare saved observations only. Configuration reviews are separate.</p>
      <p>Absence cannot establish deletion or revocation. Time, access and coverage can differ.</p>
      {before === after ? <p>Choose two different scans.</p> :
        kind === 'assessments' ? <Result response={response}>{data =>
          <AssessmentDelta data={data} offset={offset} setOffset={setOffset} />}</Result> :
        <Result response={response}>{({ items, total, visibility_only, missing_inputs = [], missing_analysis, quality_context }) => <>
          <div className="evidence-grid grid gap-4">
            {quality_context.map((side, i) => <details className="evidence-card" key={side.revision}>
              <summary>{i ? 'Second' : 'First'} scan · {human(side.completeness)}</summary>
              <p>{human(side.decision)}</p>
              <ul>{side.limitations.map(value => <li key={value}>{human(value)}</li>)}</ul>
            </details>)}
          </div>
          {visibility_only && <p className="warning">Visibility comparison only. The collecting identity, scope or assessed selection differs.</p>}
          {missing_inputs.length > 0 && <p className="warning">
            Cannot compare {missing_inputs.join(' or ')}. One or both scans lack this evidence.
          </p>}
          {missing_analysis && <p>A saved default analysis is missing for one or both scans.</p>}
          {!items.length && !missing_analysis && !missing_inputs.length && <p>No recorded observations in this category.</p>}
          {items.length > 0 && <table>
            <thead><tr><th>First scan</th><th>Second scan</th><th>Observation</th></tr></thead>
            <tbody>{items.map((item, index) => <tr key={item.object_id ?? index}>
              {[item.before, item.after].map((obj, i) => <td key={i}>{!obj ? 'Not observed'
                : kind === 'memberships' ? obj : kind === 'findings' ? <FindingText item={obj} />
                : <>{obj.name} · {obj.type}<small>{obj.dn}</small></>}
                {obj && <Evidence revision={i ? after : before} ids={kind === 'findings' ? obj.evidence_ids :
                  [kind === 'memberships' ? item[i ? 'after_evidence' : 'before_evidence'] : obj.evidence_id]} />}
              </td>)}
              <td>{item.status.toLowerCase().replaceAll('_', ' ')}
                <small>{item.changed_fields?.join(', ')}</small>
                {!!item.unavailable_fields?.length && <small>Unavailable on one side · {item.unavailable_fields.join(', ')}</small>}</td>
            </tr>)}</tbody>
          </table>}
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

function Analysis({ runs, page, scan }) {
  const [selected, setSelected] = useState('');
  const run = runs.find(({ id }) => id === selected) ?? runs[0];
  const identities = useQuery(run ? 'identities' : null, { run: run?.id });
  if (!run) return <p>No saved analysis for this scan.</p>;
  return <>
    {runs.length > 1 && <Select label="Analysis run" value={run.id} onChange={setSelected}
      choices={runs.map((item, i) => ({ id: item.id, name: '#' + (runs.length - i) + ' · ' + item.created_at }))} />}
    <Result response={identities}>{({ items }) => page === 'Findings'
      ? <Discovery scan={scan} key={run.id} run={run.id} identities={items} />
      : <RelationshipGraph scan={scan} key={run.id} run={run.id} identities={items} />}
    </Result>
  </>;
}

function Workspace({ collections, failures }) {
  const [page, setPage] = useState('Overview');
  const [theme, setTheme] = useState('dark');
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);
  const [initialType, setType] = useState('');
  const [base, setBase] = useState('');
  function navigate(view, type = '', before = '') {
    setPage(view);
    setType(type);
    setBase(before);
  }
  const [domain, setDomain] = useState(collections[0]?.domain_key);
  const [identity, setIdentity] = useState('');
  const [selected, setSelected] = useState('');
  const domains = choices(collections, 'domain_key', 'domain_id');
  const records = collections.filter((item) => item.domain_key === domain);
  const accounts = choices(records, 'identity_guid', 'identity_name');
  const scans = records.map((item, i) => {
    const time = item.started_at ? new Date(item.started_at).toLocaleString() : 'Fixture';
    const label = item.identity_name ?? (item.started_at ? 'Unknown identity' : 'Synthetic');
    return { ...item, name: '#' + (records.length - i) + ' · ' + time + ' · ' + label };
  });
  const visible = scans.filter((item) => !identity || item.identity_guid === identity);
  const scan = visible.find(({ id }) => id === selected) ?? visible[0];
  const showAnalysis = scan && ['Findings', 'Relationships'].includes(page);
  const runs = useQuery(showAnalysis ? 'runs' : null, { revision: scan?.id });
  return <>
    <header>
      <img className="brand" src={logo} alt="" width="36" height="36" />
      <strong>Cashewf</strong>
      <nav aria-label="Workspace views">
        {scan && ['Overview', 'Objects', 'Relationships', 'Findings', 'History', 'Compare', 'Data quality', 'Evidence', 'Reports'].map((view) => <button key={view}
          aria-current={page === view ? 'page' : undefined} onClick={() => navigate(view)}>{view}</button>)}
      </nav>
      <button className="theme-switch" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
        {theme === 'dark' ? 'Light' : 'Dark'} theme
      </button>
    </header>
    <main>
      <div className="flex items-baseline justify-between gap-2 flex-wrap">
        <h1>Discovery Board</h1>
        <span className="eyebrow">Local workspace · {scan ? page : 'Getting started'}</span>
      </div>
      {(!scan || page === 'History') && <Failures items={failures} />}
      {!scan ? <section className="panel">
        <h2>No scans yet</h2>
        <p>Open saved observations offline at any time. Enter the password only at the secure terminal prompt.</p>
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
          {scan.name_collision && <p className="warning">Multiple domain identities use this name. Check the domain GUID in Scan details.</p>}
          <small>{visible.length} of {scans.length} scans in this domain · {identity ? 'Filtered by collecting identity' : 'All collecting identities'}</small>
          <p>Coverage <strong>{scan.coverage}</strong>
            {scan.domain_key.startsWith('unverified:') && ' · Legacy observation with unverified domain identity'}
            {scan.source !== 'ldaps_base' && ' · Synthetic sample data. No directory connection was made.'}
            {scan.source === 'ldaps_base' && (
              scan.membership_records == null && scan.permission_records == null
                ? ' · Object metadata only. Membership and effective permissions remain unknown.'
                : ` · Membership records: ${scan.membership_records ?? 'unavailable'} · Permission records: ${scan.permission_records ?? 'unavailable'}. Effective access remains unknown.`)}</p>
          {scan.source === 'ldaps_base' && (scan.unresolved_memberships || scan.unresolved_permissions) ? <p>
            Unresolved records · External memberships {scan.unresolved_memberships ?? 'unavailable'} · Permission trustees {scan.unresolved_permissions ?? 'unavailable'}.
            Open Evidence to inspect the recorded endpoints.
          </p> : null}
          {scan.decode_gaps.length > 0 && <p className="warning">Incomplete decoding · {scan.decode_gaps.map(human).join(', ')}. Review Data quality.</p>}
          {scan.permission_gaps && <p className="warning">Some permission descriptors were unavailable or malformed. Review Data quality for counts.</p>}
          {scan.identity_conflict && <p className="warning">Conflicting domain SIDs. This observation is isolated from comparisons.</p>}
          {scan.identity_guid && <details key={scan.id}><summary>Scan details</summary>
            <p>Domain GUID {scan.domain_guid}</p><p>Account GUID {scan.identity_guid}</p>
            <p>{scan.started_at} to {scan.ended_at}</p>
          </details>}
        </section>
        {page === 'Overview' && <Overview key={scan.id} scan={scan} open={() => navigate('Findings')} browse={(type) => navigate('Objects', type)} />}
        {page === 'Data quality' && <Quality key={scan.id} scan={scan} explore={() => navigate('Evidence')} />}
        {page === 'Evidence' && <Uncertainties key={scan.id} scan={scan} Detail={ObjectDetail} />}
        {page === 'Reports' && <Reports key={scan.id} scan={scan} />}
        {page === 'Findings' && <Assessments key={scan.id} scan={scan} explore={() => navigate('Evidence')} />}
        {page === 'Objects' && <Objects key={scan.id} scan={scan} initialType={initialType} />}
        {page === 'History' && <ScanHistory scans={visible} select={(id) => { setSelected(id); navigate('Objects'); }}
          compare={(id) => { setSelected(scans[0].id); setIdentity(''); navigate('Compare', '', id); }} />}
        {page === 'Compare' && <CompareScans key={scan.id} scans={scans} current={scan.id} base={scans.some((s) => s.id === base) ? base : ''} />}
        {page === 'Relationships' && <DomainRelationships scan={scan} />}
        {showAnalysis && <Result response={runs}>{({ items }) =>
          <Analysis scan={scan} key={scan.id} runs={items} page={page} />}
        </Result>}
      </>}
    </main>
  </>;
}

function App() {
  const collections = useQuery('collections');
  if (!session) return <main><h1>Cashewf</h1><p role="alert">Open the session URL printed by Cashewf.</p></main>;
  return <Result response={collections}>{({ items, failures }) => <Workspace collections={items} failures={failures} />}</Result>;
}

createRoot(document.getElementById('root')).render(<App />);
