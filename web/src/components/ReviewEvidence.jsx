import React, { useState } from 'react';
import { Evidence, Pager, Result, useQuery } from './WorkspaceUI.jsx';

const human = (value) => value.replaceAll('_', ' ');
const explanations = {
  invalid_reference: 'The recorded policy reference has no usable DN structure.',
  unresolved_reference: 'No object in this scan matches the referenced DN.',
  metadata_unavailable: 'This scan contains no policy metadata list.',
  metadata_missing: 'The matching policy has no entry in the supplied metadata.',
  identifier_unknown: 'The recorded identifiers cannot be compared reliably.',
  identifier_conflict: 'The policy identifier differs from the recorded link identifier.',
  target_type_conflict: 'The matching object has a different recorded type.',
  unresolved_member_endpoint: 'Only one endpoint of this membership was observed.',
  unresolved_trustee: 'The recorded trustee could not be attributed to an observed principal.',
  decoding_gap: 'Some optional information was unavailable or could not be decoded.',
  malformed: 'No valid records could be evaluated in this category.',
  descriptor_gaps: 'Some descriptors could not be read or interpreted.',
  evaluation_failed: 'A module failed validation. Its results were withheld.',
  missing: 'This category was omitted. Earlier request details may be unknown.',
  unavailable: 'No usable records were available for this category.',
  not_requested: 'This observation did not request this category.',
};

export function Uncertainties({ scan, Detail }) {
  const [offset, setOffset] = useState(0);
  const [selected, select] = useState('');
  const response = useQuery('uncertainties', { revision: scan.id, offset, limit: 25 });
  return <section className="panel">
    <small className="eyebrow">Evidence explorer · {scan.domain_id}</small>
    <h2>Unresolved evidence and review items</h2>
    <p>{scan.name}</p><small className="identifier">{scan.id}</small>
    <Result response={response}>{({ items, total }) => <>
      <p role="status">{total ? total + ' items in this observation' : 'No recorded exceptions in this observation.'}</p>
      {selected && <Detail key={selected} scan={scan} id={selected} select={select} />}
      <div className="evidence-grid grid gap-4">
        {items.map((row, i) => <article className="evidence-card" key={row.evidence_ids[0] ?? i}>
          <span className="badge">{row.review_only ? 'Review only' : human(row.reason)}</span>
          <h3>{human(row.category).replaceAll('-', ' ')}</h3>
          <p>{explanations[row.reason] ?? 'Recorded effects differ. Effective access remains unknown.'}</p>
          {row.counts && <p>{human(row.field)} · {Object.entries(row.counts).map(([k,n]) => human(k) + ' ' + n).join(' · ')}</p>}
          {row.reference && <p className="identifier">{row.reference}</p>}
          {(row.unavailable > 0 || row.malformed > 0) && <p>{row.unavailable} unavailable · {row.malformed} malformed</p>}
          {row.object_id && <button className="link" onClick={() => select(row.object_id)}>Inspect recorded object</button>}
          {row.evidence_ids.length > 0 && <Evidence revision={scan.id} ids={row.evidence_ids} />}
        </article>)}
      </div>
      <Pager total={total} offset={offset} setOffset={(n) => { select(''); setOffset(n); }} />
    </>}</Result>
  </section>;
}

export function AssessmentDelta({ data, offset, setOffset }) {
  return <>
    <p>Both observations use the installed catalogue. An absent review flag does not prove remediation.</p>
    {data.recorded_catalogues?.includes(null) && <p className="warning">Publication catalogue unknown for at least one scan. Showing current evaluations only.</p>}
    <p role="status">Coverage · {data.coverage.join(' → ')}</p>
    {data.status !== 'comparable' ? <p className="warning">{human(data.status)} · {data.reason}</p> : <>
      {data.unevaluable_rules.length > 0 && <p className="warning">Unavailable for comparison · {data.unevaluable_rules.join(', ')}</p>}
      {data.limitations.map((reasons, i) => reasons.length > 0 && <details key={i}>
        <summary>{i ? 'Second' : 'First'} scan limitations</summary>
        <ul>{reasons.map(reason => <li key={reason}>{human(reason)}</li>)}</ul>
      </details>)}
      {!data.total && <p>No comparable review flags or uncertain groups were returned.</p>}
      {data.items.map((row) => <article className="review-result" key={(row.before || row.after).id}>
        <h3>{row.rule_id} · {human(row.status)}</h3>
        <div className="evidence-grid grid gap-4">
          {[row.before, row.after].map((item, i) => <div key={i} className="evidence-card">
            <strong>{i ? 'Second' : 'First'} scan</strong>
            {!item ? <p>Group unavailable in this scan.</p> : <>
              <p>{Object.entries(item.group).map(([key, value]) => item.labels[key] ?? value).join(' · ')}</p>
              <p>{item.review_only ? 'Review only' : human(item.verdict)} · {item.values.map(human).join(' / ')}</p>
              <Evidence revision={item.revision} ids={item.evidence_ids} />
            </>}
          </div>)}
        </div>
      </article>)}
      <Pager total={data.total} offset={offset} setOffset={setOffset} />
    </>}
  </>;
}
