import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fetchJson, stringField } from '../src/core/auth/fetch.ts';
import { openFlow } from '../src/core/auth/flow.ts';
import { base64urlEncode, hmacSign } from '../src/core/crypto.ts';

const CONFIG = {
  appOrigin: 'http://localhost:4900',
  signingKeys: ['k'.repeat(32)],
};

async function signedFlowRequest(rawJson: string): Promise<Request> {
  const payload = base64urlEncode(new TextEncoder().encode(rawJson));
  const sig = await hmacSign(`oa-flow.${payload}`, CONFIG.signingKeys);
  return new Request('http://localhost:4900/auth/github/callback', {
    headers: { cookie: `oa_flow=${payload}.${sig}` },
  });
}

test('openFlow rejects non-finite exp and non-string optional nonce/verifier fields', async () => {
  const now = new Date('2026-01-01T00:00:00Z');
  const infReq = await signedFlowRequest('{"p":"github","s":"st","r":"/","exp":1e309}');
  assert.equal(await openFlow(infReq, 'github', 'st', CONFIG, now), null);

  const badNonceReq = await signedFlowRequest('{"p":"github","s":"st","r":"/","n":123,"exp":2000000000}');
  assert.equal(await openFlow(badNonceReq, 'github', 'st', CONFIG, now), null);

  const badVerifierReq = await signedFlowRequest('{"p":"github","s":"st","r":"/","v":["x"],"exp":2000000000}');
  assert.equal(await openFlow(badVerifierReq, 'github', 'st', CONFIG, now), null);

  const goodReq = await signedFlowRequest('{"p":"github","s":"st","r":"/a/1","n":"n1","v":"v1","exp":2000000000}');
  assert.deepEqual(await openFlow(goodReq, 'github', 'st', CONFIG, now), {
    p: 'github',
    s: 'st',
    r: '/a/1',
    n: 'n1',
    v: 'v1',
    exp: 2000000000,
  });
});

test('fetchJson cancels non-OK response bodies without buffering them', async () => {
  let pulled = false;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>(
    {
      pull() {
        pulled = true;
      },
      cancel() {
        cancelled = true;
      },
    },
    { highWaterMark: 0 },
  );
  const fetcher: typeof fetch = async () => new Response(body, { status: 502 });
  await assert.rejects(() => fetchJson(fetcher, 'https://idp.example/token', { method: 'POST' }), /POST https:\/\/idp\.example\/token answered 502/);
  assert.equal(pulled, false);
  assert.equal(cancelled, true);
});

test('stringField only reads own non-empty string properties on plain objects', () => {
  const proto = { inherited: 'from-proto' };
  const obj = Object.assign(Object.create(proto) as Record<string, unknown>, { own: 'ok', empty: '' });
  assert.equal(stringField(obj, 'own'), 'ok');
  assert.equal(stringField(obj, 'empty'), undefined);
  assert.equal(stringField(obj, 'inherited'), undefined);
  assert.equal(stringField(['zero'], '0'), undefined);
});
