import React, { useEffect, useState } from 'react';

export const session = new URLSearchParams(location.hash.slice(1)).get('session');
if (session) history.replaceState(null, '', location.pathname);

export function useQuery(path, params = {}) {
  const url = path && `/api/${path}?${new URLSearchParams(params)}`;
  const [response, setResponse] = useState({});
  useEffect(() => {
    if (!url || !session) return;
    const request = new AbortController();
    async function readPage(target) {
      const reply = await fetch(target, {
        headers: { Authorization: `Bearer ${session}` },
        signal: request.signal,
      });
      const data = await reply.json();
      if (data.schema_version !== 1) throw new Error('Incompatible workspace response. Reopen Cashewf.');
      if (reply.status === 401) throw new Error('Session expired. Open the session URL printed by Cashewf.');
      if (!reply.ok) throw new Error(data.error || 'Workspace query failed.');
      return data;
    }
    async function load() {
      const data = await readPage(url);
      if (path === 'collections' || path === 'runs') {
        const total = Math.max(data.total, data.failures_total ?? 0);
        const changed = 'Workspace history changed during loading. Reopen this view.';
        if (!Number.isInteger(data.limit) || data.limit < 1) throw new Error(changed);
        for (let offset = data.limit; offset < total; offset += data.limit) {
          const next = new URL(url, location.origin);
          next.searchParams.set('offset', offset);
          const page = await readPage(next);
          if (page.total !== data.total || page.failures_total !== data.failures_total ||
              page.offset !== offset || page.limit !== data.limit) throw new Error(changed);
          data.items.push(...page.items);
          if (data.failures) data.failures.push(...page.failures);
        }
        if (new Set(data.items.map(row => row.id)).size !== data.total) throw new Error(changed);
      }
      if (!request.signal.aborted) setResponse({ url, data });
    }
    load().catch((error) => {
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

export function Pager({ total, offset, setOffset, label = 'Results' }) {
  return total > 25 && <div className="actions" role="group" aria-label={label + ' pages'}>
    <button disabled={!offset} onClick={() => setOffset(offset - 25)}>Previous</button>
    <span role="status">{offset + 1}–{Math.min(offset + 25, total)} of {total}</span>
    <button disabled={offset + 25 >= total} onClick={() => setOffset(offset + 25)}>Next</button>
  </div>;
}
