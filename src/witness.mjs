import { buildConsistencyProof } from './merkle.mjs';
import { parseSignedNote, verifyCosignatureV1, verifyCheckpointWithPolicy } from './note.mjs';

export function witnessEndpoint(prefix) {
  const url = new URL(prefix);
  if (url.username || url.password || url.search || url.hash ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)))) {
    throw new Error('expected HTTPS witness prefix');
  }
  url.pathname = url.pathname.replace(/\/$/, '') + '/add-checkpoint';
  return url;
}

async function submit(prefix, checkpoint, leaves, oldSize) {
  const url = witnessEndpoint(prefix);
  for (let attempt = 0; ; attempt++) {
    const proof = buildConsistencyProof(leaves, oldSize);
    const body = [`old ${oldSize}`, ...proof.map(h => h.toString('base64')), '', checkpoint].join('\n');
    const response = await fetch(url, {
      method: 'POST', body, redirect: 'error', signal: AbortSignal.timeout(15000),
      headers: { 'Content-Type': 'text/plain' },
    });
    let raw = Buffer.alloc(0);
    for await (const chunk of response.body ?? []) {
      if (raw.length + chunk.length > 16384) throw new Error('oversized witness response');
      raw = Buffer.concat([raw, chunk]);
    }
    const result = raw.toString();
    if (response.status === 200) return result;
    if (attempt || response.status !== 409 || response.headers.get('content-type')?.split(';')[0] !== 'text/x.tlog.size' ||
        !/^(0|[1-9]\d*)\n$/.test(result)) throw new Error(`witness HTTP ${response.status}`);
    oldSize = Number(result);
  }
}

// Keep local-only store operations synchronous. Never publish before quorum verification.
export function withWitnesses({ urls, checkpoint, leaves, oldSize, policy, origin, scope, timestampSec }, publish) {
  function finish(raw) {
    const nowSec = urls.length ? Math.floor(Date.now() / 1000) : timestampSec;
    const verified = verifyCheckpointWithPolicy(raw, origin, policy, { scope, nowSec });
    return publish(raw, verified);
  }
  if (!urls.length) return finish(checkpoint);
  const { body, signatures: [log, ...candidates] } = parseSignedNote(checkpoint);
  const signed = `${body}\n${log.raw}\n`;
  return Promise.allSettled(urls.map(url => submit(url, signed, leaves, oldSize))).then(results => {
    const errors = [];
    for (const result of results) {
      try {
        if (result.status === 'rejected') throw result.reason;
        candidates.push(...parseSignedNote(body + '\n' + result.value).signatures);
      } catch (error) {
        errors.push(error.message);
      }
    }
    const now = Math.floor(Date.now() / 1000);
    const lines = [];
    for (const key of policy.witnessKeys) {
      let newest = -1, line;
      for (const sig of candidates) {
        const time = verifyCosignatureV1(body, sig, key);
        if (time !== null && time <= now && time > newest) {
          newest = time;
          line = sig.raw;
        }
      }
      if (line) lines.push(line);
    }
    if (!lines.length) throw new Error(`no valid witness signatures: ${errors.join('; ')}`);
    return finish(signed + lines.join('\n') + '\n');
  });
}
