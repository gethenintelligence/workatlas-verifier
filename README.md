# WorkAtlas Offline Verifier & Public Anchor Mirror

Standalone MIT-licensed offline verifier and independent GitHub archive of daily external RFC 3161 Merkle roots and public NIST FN-DSA (Falcon-512) verification keys for **[WorkAtlas.co](https://workatlas.co)** (a product of **[Gethen Intelligence](https://gethenintelligence.com)**).

## Why This Repository Exists

Cryptographic proof should outlive any single cloud account or domain. This public repository mirrors only already-public verification material:

- **`verify-workatlas-cert.mjs`**: Standalone Node.js script to verify self-contained WorkAtlas Notary and Independent Web Witness JSON bundles completely offline (zero network calls to `workatlas.co`).
- **`anchors/public-key.json`**: WorkAtlas's public NIST FN-DSA (Falcon-512) verification key.
- **`anchors/YYYY-MM-DD.json` & `.tsr`**: Daily SHA-256 Merkle roots and raw DER RFC 3161 Timestamp Authority responses (DigiCert / FreeTSA), mirrored daily via GitHub Actions so independent Git commit history preserves the chain outside GCP.

## Verify a Certificate Offline

Download any self-contained certificate JSON from `https://workatlas.co/api/notary/<notary_id>` (or click **Self-Contained Bundle (.json)** on `/notary/<notary_id>`), then run:

```bash
# Verify certificate payload, instant DigiCert RFC 3161 .tsr, and lineage offline
node verify-workatlas-cert.mjs certificate.json

# Also verify a local original file (with optional salt) against the signed SHA-256 hash
node verify-workatlas-cert.mjs certificate.json --file ./report.pdf
node verify-workatlas-cert.mjs certificate.json --file ./report.pdf --salt "<your-salt>"

# Optional: also verify the NIST FN-DSA (Falcon-512) lattice signature offline
npm install @noble/post-quantum
node verify-workatlas-cert.mjs certificate.json --file ./report.pdf
```

## Verify a Daily Merkle Anchor with OpenSSL

```bash
ROOT=$(jq -r '.merkle_root_sha256' anchors/latest.json)
DATE=$(jq -r '.date' anchors/latest.json)

# Inspect the raw RFC 3161 TSA reply
openssl ts -reply -in "anchors/${DATE}.tsr" -text

# Cryptographically verify the TSA signature and Merkle root digest offline
openssl ts -verify -in "anchors/${DATE}.tsr" -digest "$ROOT" -CAfile /etc/ssl/cert.pem
```

## Key Custody, Rotation & Revocation

- WorkAtlas's Notary signing key is an isolated NIST FN-DSA (Falcon-512) keypair whose public key is archived in `anchors/public-key.json`.
- If a signing key is rotated or revoked, the historical public key remains archived here with its effective UTC window so prior certificates remain verifiable offline forever.

## Links

- **Post-Quantum Notary & Web Witness:** [https://workatlas.co/notary](https://workatlas.co/notary)
- **WorkAtlas Blackbox (Zero-Repaint Performance Ledger):** [https://workatlas.co/blackbox](https://workatlas.co/blackbox)
- **Methodology & Fetch Policy:** [https://workatlas.co/methodology](https://workatlas.co/methodology)
- **Enterprise & Institutional Inquiries:** [https://gethenintelligence.com](https://gethenintelligence.com) (`workatlas@gethenintelligence.com`)
