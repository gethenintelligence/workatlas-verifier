#!/usr/bin/env node
/**
 * WorkAtlas.co Standalone Offline Certificate Verifier (MIT License)
 * https://workatlas.co/verify-workatlas-cert.mjs
 *
 * Verifies a self-contained WorkAtlas Notary / Web Witness JSON bundle completely offline,
 * with ZERO network calls to workatlas.co:
 *   1. Optional local file SHA-256 verification (supports optional --salt)
 *   2. Canonical payload integrity & lineage / agent-identity inspection
 *   3. Instant RFC 3161 TSA verification via local OpenSSL (`openssl ts -verify`)
 *   4. NIST FN-DSA (Falcon-512) signature verification (when @noble/post-quantum is installed)
 *
 * Usage:
 *   node verify-workatlas-cert.mjs certificate.json
 *   node verify-workatlas-cert.mjs certificate.json --file ./report.pdf
 *   node verify-workatlas-cert.mjs certificate.json --file ./report.pdf --salt <hex_or_string>
 *   node verify-workatlas-cert.mjs certificate.json --cafile /etc/ssl/cert.pem
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

function parseArgs(argv) {
  const args = { certPath: null, filePath: null, salt: null, caFile: null };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--file' && argv[i + 1]) args.filePath = argv[++i];
    else if (a === '--salt' && argv[i + 1]) args.salt = argv[++i];
    else if (a === '--cafile' && argv[i + 1]) args.caFile = argv[++i];
    else if (!a.startsWith('-') && !args.certPath) args.certPath = a;
  }
  return args;
}

function sha256Hex(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

function detectSystemCaFile() {
  const candidates = [
    '/etc/ssl/cert.pem',
    '/etc/ssl/certs/ca-certificates.crt',
    '/etc/pki/tls/certs/ca-bundle.crt',
  ];
  return candidates.find((p) => fs.existsSync(p)) || null;
}

async function main() {
  const { certPath, filePath, salt, caFile } = parseArgs(process.argv);
  if (!certPath) {
    console.error('Usage: node verify-workatlas-cert.mjs <certificate.json> [--file <artifact>] [--salt <salt>] [--cafile <ca.pem>]');
    process.exit(1);
  }

  const cert = JSON.parse(fs.readFileSync(certPath, 'utf8'));
  const canonicalPayload = cert.canonical_payload || cert.canonicalPayload;
  const sigB64 = cert.falcon_signature_base64 || cert.falconSignatureBase64;
  const pubB64 = cert.falcon_public_key_base64 || cert.falconPublicKeyBase64;
  const expectedContentHash = (cert.content_hash_sha256 || cert.contentHashSha256 || '').toLowerCase();
  const instantRfc = cert.instant_rfc3161 || cert.instantRfc3161 || null;

  if (!canonicalPayload || !sigB64 || !pubB64) {
    console.error('ERROR: Certificate JSON is missing canonical_payload, falcon_signature_base64, or falcon_public_key_base64.');
    process.exit(1);
  }

  const parsedPayload = JSON.parse(canonicalPayload);
  const payloadHash = sha256Hex(Buffer.from(canonicalPayload, 'utf8'));
  let allPassed = true;

  console.log('=== WorkAtlas Offline Certificate Verification ===');
  console.log(`Certificate ID : ${parsedPayload.notary_id}`);
  console.log(`Title          : ${parsedPayload.title}`);
  console.log(`Notarized At   : ${parsedPayload.notarized_at}`);
  console.log(`Algorithm      : ${parsedPayload.algorithm}`);
  console.log(`Payload SHA256 : ${payloadHash}`);
  if (parsedPayload.agent_id) {
    console.log(
      `Agent Identity : ${parsedPayload.agent_id} (${parsedPayload.agent_name})${
        parsedPayload.operator_domain ? ` | operator: ${parsedPayload.operator_domain} (verified=${Boolean(parsedPayload.operator_verified)})` : ''
      }`
    );
  }
  if (parsedPayload.parent_notary_id) {
    console.log(`Parent Lineage : ${parsedPayload.parent_notary_id} (seal sha256: ${parsedPayload.parent_seal_hash_sha256 || 'n/a'})`);
  }
  console.log('');

  // 1. Optional local artifact hash check
  if (filePath) {
    const raw = fs.readFileSync(filePath);
    const actualHash = salt ? sha256Hex(Buffer.concat([raw, Buffer.from(salt, 'utf8')])) : sha256Hex(raw);
    if (actualHash === expectedContentHash) {
      console.log(`[PASS] Local file SHA-256 matches certificate (${actualHash})`);
    } else {
      console.error(`[FAIL] Local file SHA-256 mismatch!\n  Expected: ${expectedContentHash}\n  Actual  : ${actualHash}`);
      allPassed = false;
    }
  } else {
    console.log(`[INFO] Content SHA-256 in certificate: ${expectedContentHash} (pass --file <path> to verify a local file)`);
  }

  // 2. Instant RFC 3161 TSA verification via local OpenSSL
  if (instantRfc && instantRfc.tsrBase64) {
    if (instantRfc.digestSha256 && instantRfc.digestSha256 !== payloadHash) {
      console.error(`[FAIL] RFC 3161 digest (${instantRfc.digestSha256}) does not match canonical payload SHA-256 (${payloadHash})`);
      allPassed = false;
    } else {
      const tmpTsr = path.join(os.tmpdir(), `workatlas-${parsedPayload.notary_id}.tsr`);
      fs.writeFileSync(tmpTsr, Buffer.from(instantRfc.tsrBase64, 'base64'));
      const resolvedCa = caFile || detectSystemCaFile();
      try {
        const verifyArgs = ['ts', '-verify', '-in', tmpTsr, '-digest', payloadHash];
        if (resolvedCa) verifyArgs.push('-CAfile', resolvedCa);
        const out = execFileSync('openssl', verifyArgs, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
        console.log(`[PASS] Offline RFC 3161 TSA verification (${instantRfc.tsaName}): ${out.trim()}`);
      } catch (err) {
        const msg = err && err.stderr ? String(err.stderr).trim() : String(err);
        console.error(`[WARN] OpenSSL ts -verify failed (${msg}). Pass --cafile <DigiCertRootCA.pem> if your OS CA bundle omits the TSA root.`);
        allPassed = false;
      } finally {
        fs.rmSync(tmpTsr, { force: true });
      }
    }
  } else {
    console.log('[INFO] No bundled instant RFC 3161 .tsr in this certificate (verify against the daily Merkle root at /api/anchors/latest).');
  }

  // 3. Offline NIST FN-DSA (Falcon-512) signature verification
  try {
    const { falcon512 } = await import('@noble/post-quantum/falcon.js');
    const ok = falcon512.verify(
      new Uint8Array(Buffer.from(sigB64, 'base64')),
      new Uint8Array(Buffer.from(canonicalPayload, 'utf8')),
      new Uint8Array(Buffer.from(pubB64, 'base64'))
    );
    if (ok) {
      console.log('[PASS] Offline NIST FN-DSA (Falcon-512) post-quantum signature verified.');
    } else {
      console.error('[FAIL] Falcon-512 signature verification FAILED.');
      allPassed = false;
    }
  } catch {
    console.log('[INFO] To also verify the Falcon-512 lattice signature offline, run: npm install @noble/post-quantum');
  }

  process.exit(allPassed ? 0 : 2);
}

main().catch((err) => {
  console.error('Verification error:', err);
  process.exit(1);
});
