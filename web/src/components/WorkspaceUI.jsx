import React, { useEffect, useState } from 'react';

export const session = new URLSearchParams(location.hash.slice(1)).get('session');
if (session) history.replaceState(null, '', location.pathname);

export function useQuery(path, params = {}) {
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
      if (data.schema_version !== 1) throw new Error('Incompatible workspace response. Reopen Cashewf.');
      if (reply.status === 401) throw new Error('Session expired. Open the session URL printed by Cashewf.');
      if (!reply.ok) throw new Error(data.error || 'Workspace query failed.');
      setResponse({ url, data });
    }).catch((error) => {
      if (!request.signal.aborted) setResponse({ url, error: error.message });
    });
    return () => request.abort();
  }, [url]);
  return response.url === url ? response : {};
}

export function Result({ response, children }) {
  if (response.error) return <p role="alert" className="error">{response.error}</p>;
  if (!response.data) return <p role="status">Loading…</p>;
  return children(response.data);
}

export function Evidence({ revision, ids }) {
  const [open, setOpen] = useState(false);
  return <details onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>Evidence · {ids.length}</summary>
    {open && ids.map((id) => <EvidenceRecord key={id} revision={revision} id={id} />)}
  </details>;
}

function EvidenceRecord({ revision, id }) {
  const response = useQuery('evidence', { revision, id });
  return <Result response={response}>{(row) => <>
    <small>{row.source} · {row.coverage} coverage</small>
    <pre>{JSON.stringify(row.excerpt, null, 2)}</pre>
    <small className="identifier">{row.id}</small>
  </>}</Result>;
}

export function Pager({ total, offset, setOffset }) {
  return total > 25 && <div className="actions">
    <button disabled={!offset} onClick={() => setOffset(offset - 25)}>Previous</button>
    <span>{offset + 1}–{Math.min(offset + 25, total)} of {total}</span>
    <button disabled={offset + 25 >= total} onClick={() => setOffset(offset + 25)}>Next</button>
  </div>;
}
