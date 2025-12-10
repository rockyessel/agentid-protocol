// src/create-aat.ts
import fs from 'fs';
import { sha512 } from '@noble/hashes/sha2.js';
import { createMLDSA65 } from '@openforge-sh/liboqs';
import { base58btc } from 'multiformats/bases/base58';
import { sign as edSign, hashes as edHashes } from '@noble/ed25519';

// register noble sha512 (required)
edHashes.sha512 = sha512;
edHashes.sha512Async = async (m: Uint8Array) => Promise.resolve(sha512(m));

// helper: read base64-keyfile -> Uint8Array
function base64FileToUint8(pathStr: string): Uint8Array {
  const b64 = fs.readFileSync(pathStr, 'utf8').trim();
  const buf = Buffer.from(b64, 'base64');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function nowSec() {
  return Math.floor(Date.now() / 1000);
}

// usage: node src/create-aat.ts '{"aud":"https://uhpenry.com","nonce":"abc","scope":"read"}'
async function main() {
  const rawArg = process.argv[2] || '{}';
  const params = JSON.parse(rawArg);

  // read DID doc & keys
  const didDoc = JSON.parse(fs.readFileSync('./data/did.json', 'utf8'));
  const edPriv = base64FileToUint8('./data/ed25519');
  const pqPriv = base64FileToUint8('./data/mldsa65');

  const iss = didDoc.id;
  const sub = iss;
  const aud = params.aud || 'https://uhpenry.com';
  const nonce = params.nonce || Math.random().toString(36).slice(2);
  const scope = params.scope || 'openid';
  const iat = nowSec();
  const exp = iat + (params.ttl || 60 * 5); // default 5 minutes

  const payload = {
    iss,
    sub,
    aud,
    iat,
    exp,
    nonce,
    scope,
  };

  // canonicalize payload for signing (simple deterministic string)
  const payloadStr = JSON.stringify(payload);

  // Ed25519 signature
  const edSigBytes = await edSign(new TextEncoder().encode(payloadStr), edPriv);

  // PQ signature
  const pq = await createMLDSA65();
  // pq.sign expects (message, secretKey)
  const pqSigBytes = pq.sign(new TextEncoder().encode(payloadStr), pqPriv);
  pq.destroy();

  const aat = {
    ...payload,
    proof: {
      type: 'HybridProof2025',
      edSig: Buffer.from(edSigBytes).toString('base64'),
      pqSig: Buffer.from(pqSigBytes).toString('base64'),
    },
  };

  // output to console (or write to file)
  console.log(JSON.stringify(aat, null, 2));
  // optional: write to ./data/aat.json
  fs.writeFileSync('./data/aat.json', JSON.stringify(aat, null, 2), 'utf8');
  console.log('Saved ./data/aat.json');
}

main().catch((err) => {
  console.error('create-aat error:', err);
  process.exit(1);
});
