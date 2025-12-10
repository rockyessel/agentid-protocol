import fs from 'fs';
import path from 'path';
import { createMLDSA65 } from '@openforge-sh/liboqs';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { base58btc } from 'multiformats/bases/base58';

// --- Register SHA512 for noble v3
ed25519.hashes.sha512 = sha512;
ed25519.hashes.sha512Async = async (m: Uint8Array) => Promise.resolve(sha512(m));

async function createHybridDID() {
  // --- Post-Quantum key (ML-DSA-65)
  const pq = await createMLDSA65();
  const { publicKey: pqPubRaw, secretKey: pqPrivRaw } = pq.generateKeyPair();

  // copy raw bytes before destroying pq
  const pqPub = new Uint8Array(pqPubRaw);
  const pqPriv = new Uint8Array(pqPrivRaw);

  // --- Classical key (Ed25519)
  const { secretKey: edPriv, publicKey: edPub } = ed25519.keygen();

  // --- Encode public keys
  const edPubBase58 = base58btc.encode(edPub);
  const pqPubBase64 = Buffer.from(pqPub.buffer, pqPub.byteOffset, pqPub.byteLength).toString('base64');

  const did = `did:agent:${edPubBase58}`;

  // --- Build DID Document
  const didDoc = {
    '@context': 'https://www.w3.org/ns/did/v1',
    id: did,
    verificationMethod: [
      {
        id: '#ed25519',
        type: 'Ed25519VerificationKey2020',
        controller: did,
        publicKeyMultibase: edPubBase58,
      },
      {
        id: '#mldsa65',
        type: 'MLDSA65VerificationKey2025',
        controller: did,
        publicKeyBase64: pqPubBase64,
      },
    ],
    authentication: [`${did}#sign`],
    assertionMethod: [`${did}#sign`, `${did}#pq`],
  };

  // --- Save to disk
  const dir = path.join(process.cwd(), 'data');
  fs.mkdirSync(dir, { recursive: true });

  // Save keys as base64 (plaintext for MVP)
  fs.writeFileSync(
    path.join(dir, 'ed25519'),
    Buffer.from(edPriv.buffer, edPriv.byteOffset, edPriv.byteLength).toString(
      'base64'
    ),
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'mldsa65'),
    Buffer.from(pqPriv.buffer, pqPriv.byteOffset, pqPriv.byteLength).toString(
      'base64'
    ),
    'utf8'
  );
  fs.writeFileSync(
    path.join(dir, 'did.json'),
    JSON.stringify(didDoc, null, 2),
    'utf8'
  );

  pq.destroy();

  console.log('✅ Hybrid DID created.');
  console.log('DID Document:\n', JSON.stringify(didDoc, null, 2));
}

createHybridDID().catch(console.error);
