import fs from 'fs';
import { sign as edSign, hashes } from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { createMLDSA65 } from '@openforge-sh/liboqs';

// --- Register SHA-512 for noble v3
hashes.sha512 = sha512;
hashes.sha512Async = async (m: Uint8Array) => Promise.resolve(sha512(m));

function base64FileToUint8(pathStr: string): Uint8Array {
  const b64 = fs.readFileSync(pathStr, 'utf8').trim();
  const buf = Buffer.from(b64, 'base64');
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

async function signMessage(message: string) {
  const edPriv = base64FileToUint8('./data/ed25519');
  const pqPriv = base64FileToUint8('./data/mldsa65');

  console.log(
    'Loaded key sizes -> edPriv:',
    edPriv.length,
    'pqPriv:',
    pqPriv.length
  );

  const msgBytes = new TextEncoder().encode(message);

  // --- Ed25519 signature
  const edSig = await edSign(msgBytes, edPriv);

  // --- PQ signature
  const pq = await createMLDSA65();
  const pqSig = pq.sign(msgBytes, pqPriv); // ✅ Correct argument order: (message, secretKey)
  pq.destroy();

  // --- Output
  const signed = {
    message,
    edSig: Buffer.from(edSig).toString('base64'),
    pqSig: Buffer.from(pqSig).toString('base64'),
  };

  fs.writeFileSync(
    './data/signed.json',
    JSON.stringify(signed, null, 2),
    'utf8'
  );
  console.log('✅ Signed successfully. Output saved to data/signed.json');
}

const msg = process.argv[2] || 'Hello hybrid world!';
signMessage(msg).catch((err) => {
  console.error('❌ sign failed:', err);
});
