import fs from 'fs';
import express from 'express';
import jwt from 'jsonwebtoken';
import { sha512 } from '@noble/hashes/sha2.js';
import { createMLDSA65 } from '@openforge-sh/liboqs';
import { base58btc } from 'multiformats/bases/base58';
import { verify as edVerify, hashes as edHashes } from '@noble/ed25519';

// --- Register SHA-512 for Ed25519
edHashes.sha512 = sha512;
edHashes.sha512Async = async (m: Uint8Array) => Promise.resolve(sha512(m));

const app = express();

// Server secret (temporary, for MVP)
const SERVER_SECRET = 'uhpenry-server-secret';

// Load DID document once
const didDoc = JSON.parse(fs.readFileSync('./data/did.json', 'utf8'));

// --- Hybrid verification
async function verifyHybridProof(aat: any): Promise<boolean> {
  try {
    const { iss, sub, aud, iat, exp, nonce, scope, proof } = aat;
    if (!proof) throw new Error('Missing proof');

    const now = Math.floor(Date.now() / 1000);
    if (exp < now) throw new Error('Token expired');
    if (aud !== 'https://uhpenry.com') throw new Error('Invalid audience');

    const edPub = base58btc.decode(didDoc.verificationMethod.find((v: any) => v.id === '#ed25519').publicKeyMultibase);
    const pqPub = new Uint8Array(Buffer.from(didDoc.verificationMethod.find((v: any) => v.id === '#mldsa65').publicKeyBase64, 'base64'));

    const payload = { iss, sub, aud, iat, exp, nonce, scope };
    const msg = new TextEncoder().encode(JSON.stringify(payload));

    // --- Ed25519
    const edSig = new Uint8Array(Buffer.from(proof.edSig, 'base64'));
    const edOk = await edVerify(edSig, msg, edPub);

    // --- PQ
    const pq = await createMLDSA65();
    const pqSig = new Uint8Array(Buffer.from(proof.pqSig, 'base64'));
    const pqOk = pq.verify(msg, pqSig, pqPub);
    pq.destroy();

    console.log('✅ Hybrid verification result:', { edOk, pqOk });
    return edOk && pqOk;
  } catch (err) {
    console.error('verifyHybridProof failed:', err);
    return false;
  }
}

// --- GET /token (reads local AAT)
app.get('/token', async (_req, res) => {
  try {
    const aat = JSON.parse(fs.readFileSync('./data/aat.json', 'utf8'));
    const valid = await verifyHybridProof(aat);

    if (!valid) {
      return res.status(401).json({ error: 'Invalid or expired AAT' });
    }

    // Issue a short-lived access token
    const accessToken = jwt.sign(
      {
        sub: aat.sub,
        iss: 'https://uhpenry.com',
        scope: aat.scope,
      },
      SERVER_SECRET,
      { expiresIn: '10m' }
    );

    return res.json({
      access_token: accessToken,
      token_type: 'Bearer',
      expires_in: 600,
    });
  } catch (err: any) {
    console.error('Error verifying AAT:', err);
    return res.status(500).json({ error: 'Server error', detail: err.message });
  }
});

app.get('/userinfo', (req, res) => {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing Authorization header' });
  }

  const token = auth.slice('Bearer '.length);
  try {
    const payload = jwt.verify(token, SERVER_SECRET) as any;
    return res.json({
      sub: payload.sub,
      iss: payload.iss,
      scope: payload.scope,
      message: '✅ Token verified and resource access granted.',
    });
  } catch (err: any) {
    return res
      .status(401)
      .json({ error: 'Invalid or expired token', detail: err.message });
  }
});

app.listen(3000, () => {
  console.log('✅ Token server running at http://localhost:3000/token');
});
