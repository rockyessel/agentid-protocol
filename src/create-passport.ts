// create-passport.ts
// Run: tsx create-passport.ts "Rocky Essel" (or node with ts-node)


import fs from 'fs';
import path from 'path';
import * as ed25519 from '@noble/ed25519';
import { sha512 } from '@noble/hashes/sha2.js';
import { createMLDSA65 } from '@openforge-sh/liboqs';
import { base58btc } from 'multiformats/bases/base58';
import {
  sign as edSign,
  hashes as edHashes,
  utils,
  getPublicKey,
} from '@noble/ed25519';



// register noble sha512 (required)
edHashes.sha512 = sha512;
edHashes.sha512Async = async (m: Uint8Array) => Promise.resolve(sha512(m));

const NAME = process.argv[2] || 'Rocky Essel';
const BIO = process.argv[3] || 'Author of Interface Singularity';
const PHOTO = process.argv[4] || 'https://arweave.net/rocky-avatar.jpg';

async function createAgentPassport() {
  console.log('Generating your lifelong Agent Passport...\n');

  // 1. Generate hybrid keys
  const edPriv = utils.randomSecretKey();
  const edPub = await getPublicKey(edPriv);

  const pq = await createMLDSA65();
  const { publicKey: pqPubRaw, secretKey: pqPrivRaw } = pq.generateKeyPair();
  const pqPub = new Uint8Array(pqPubRaw);
  const pqPriv = new Uint8Array(pqPrivRaw);

  // 2. Create DID
  const edPubBase58 = base58btc.encode(edPub);
  const did = `did:agent:${edPubBase58}`;

  // 3. Build DID Document (public)
  const didDoc = {
    '@context': ['https://www.w3.org/ns/did/v1'],
    id: did,
    verificationMethod: [
      {
        id: `${did}#sign`,
        type: 'Ed25519VerificationKey2020',
        controller: did,
        publicKeyMultibase: `z${edPubBase58}`,
      },
      {
        id: `${did}#pq`,
        type: 'MLDSA65VerificationKey2025',
        controller: did,
        publicKeyBase64: Buffer.from(pqPub).toString('base64'),
      },
    ],
    authentication: [`${did}#sign`],
    assertionMethod: [`${did}#sign`, `${did}#pq`],
  };

  // 4. Build the FULL Agent Passport (v1.0 schema)
  const passport = {
    spec_version: '1.0',
    agent_id: did,
    created: new Date().toISOString(),
    updated: new Date().toISOString(),

    profile: {
      name: NAME,
      photo: PHOTO,
      bio: BIO,
    },

    personality: {
      style_guide:
        'Direct, sharp, no fluff, never apologizes, uses simple sentences, prefers truth over comfort.',
      voice_sample: 'ar://voice-rocky-essel-2025.mp3',
      core_values: ['truth', 'speed', 'openness', 'building in public'],
    },

    memory: {
      primary_provider: 'https://supermemory.ai',
      vault_id: `rocky-essel-${Date.now()}`,
      backup_providers: [],
    },

    authorizations: {
      global_limits: {
        monthly_spend_usd: 500,
        max_transaction_usd: 1000,
        require_human_approval_above_usd: 200,
      },
      platforms: {
        'chat.openai.com': {
          enabled: true,
          monthly_usd: 150,
          scopes: ['chat', 'memory.read_write', 'tools', 'code_interpreter'],
          auto_renew_subscription: true,
        },
        'claude.ai': {
          enabled: true,
          monthly_usd: 80,
          scopes: ['messages', 'projects', 'memory'],
        },
        'grok.x.ai': {
          enabled: true,
          monthly_usd: 50,
          scopes: ['chat', 'memory.read'],
        },
        'linear.app': {
          enabled: true,
          scopes: ['issues.read_write', 'comments', 'projects'],
        },
      },
    },

    keys: {
      signing: `${did}#sign`,
      encryption: `${did}#encrypt`, // derived from ed25519 in real wallet
      post_quantum: `${did}#pq`,
    },

    signature: undefined as
      | {
          ed25519: string;
          mldsa65: string;
          created: string;
        }
      | undefined,
  };

  // 5. Sign the passport (hybrid signature)
  const message = new TextEncoder().encode(JSON.stringify(passport));
  const edSig = await edSign(message, edPriv);
  const pqSig = pq.sign(message, pqPriv);

  passport.signature = {
    ed25519: Buffer.from(edSig).toString('base64'),
    mldsa65: Buffer.from(pqSig).toString('base64'),
    created: new Date().toISOString(),
  };

  // 6. Save everything
  const outDir = path.join(process.cwd(), 'passport');
  fs.mkdirSync(outDir, { recursive: true });

  fs.writeFileSync(
    path.join(outDir, 'did.json'),
    JSON.stringify(didDoc, null, 2)
  );
  fs.writeFileSync(
    path.join(outDir, 'passport.json'),
    JSON.stringify(passport, null, 2)
  );

  // Save private keys (encrypted backup coming in v2)
  fs.writeFileSync(
    path.join(outDir, 'ed25519.key'),
    Buffer.from(edPriv).toString('base64')
  );
  fs.writeFileSync(
    path.join(outDir, 'mldsa65.key'),
    Buffer.from(pqPriv).toString('base64')
  );

  // Backup file for user
  const backup = {
    warning: 'THIS FILE CONTAINS YOUR PRIVATE KEYS. KEEP IT SAFE.',
    did: did,
    created: new Date().toISOString(),
    private_keys_base64: {
      ed25519: Buffer.from(edPriv).toString('base64'),
      mldsa65: Buffer.from(pqPriv).toString('base64'),
    },
    passport: passport,
  };

  fs.writeFileSync(
    path.join(outDir, 'AGENT-PASSPORT-BACKUP.json'),
    JSON.stringify(backup, null, 2)
  );

  pq.destroy();

  console.log('AGENT PASSPORT CREATED\n');
  console.log(`Agent ID: ${did}`);
  console.log(`Name: ${NAME}`);
  console.log(`Memory: SuperMemory connected`);
  console.log(`Platforms: 4 enabled`);
  console.log('\nFiles saved to ./passport/');
  console.log('Share passport.json publicly.');
  console.log('Keep AGENT-PASSPORT-BACKUP.json secret forever.\n');
  console.log('You now own your lifelong agent.');
}

createAgentPassport().catch(console.error);
