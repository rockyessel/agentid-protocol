import fs from 'fs';
import { verify as edVerify, hashes as edHashes } from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { createMLDSA65 } from '@openforge-sh/liboqs';
import { base58btc } from 'multiformats/bases/base58';

// --- Register SHA-512 for noble v3 (required for Ed25519)
edHashes.sha512 = sha512;
edHashes.sha512Async = async (m: Uint8Array) => Promise.resolve(sha512(m));

async function verifySignature() {
  const didDoc = JSON.parse(fs.readFileSync('./data/did.json', 'utf8'));
  const signed = JSON.parse(fs.readFileSync('./data/signed.json', 'utf8'));

  // --- Load public keys
  const edPub = base58btc.decode(
    didDoc.verificationMethod.find((v: any) => v.id === '#ed25519')
      .publicKeyMultibase
  );
  const pqPubB64 = didDoc.verificationMethod.find(
    (v: any) => v.id === '#mldsa65'
  ).publicKeyBase64;
  const pqPub = new Uint8Array(Buffer.from(pqPubB64, 'base64'));

  // --- Extract message and signatures
  const message = new TextEncoder().encode(signed.message);
  const edSig = new Uint8Array(Buffer.from(signed.edSig, 'base64'));
  const pqSig = new Uint8Array(Buffer.from(signed.pqSig, 'base64'));

  // --- Verify Ed25519
  const edOk = await edVerify(edSig, message, edPub);
  console.log({ edOk });

  // --- Verify ML-DSA-65
  const pq = await createMLDSA65();
  const pqOk = pq.verify(message, pqSig, pqPub); // ✅ strictly Uint8Array for all args
  pq.destroy();

  console.log(`Ed25519 ✅ ${edOk}`);
  console.log(`MLDSA65 ✅ ${pqOk}`);
  console.log(
    edOk && pqOk ? '\n✅ All signatures verified' : '\n❌ Verification failed'
  );
}

verifySignature().catch((err) => {
  console.error('❌ Verification failed:', err);
});
