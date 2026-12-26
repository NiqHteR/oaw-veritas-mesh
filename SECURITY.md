# Security & Verifiability Architecture (OAW-VERITAS v1.3.1)

## 1. Sly-Data Zero-Leak Capability Handle Isolation
- Tenant secrets (`tenant_api_secret`, `erp_bearer_token`, `patient_cohort_salt`, `scada_hmac_secret`) are sealed inside `SlyDataVault`.
- Public A2A JSON-RPC 2.0 envelopes carry only opaque capability handles (`sly_ref://<key>/<sha256_prefix>`), audited by `zero_leak_envelope_inspector` across all 1,000 benchmark hops (`0` leaked bytes).
- Optional browser BYOK LLM API keys remain strictly in volatile session RAM and are never persisted to `localStorage`, cookies, or telemetry.

## 2. Cryptographic Integrity & Tamper Detection
- **Canonical Hash Chain & Binary Merkle Root:** Every A2A envelope is canonically JSON-serialized and chained via SHA-256 into a verifiable Merkle root in both Browser JS and Python 3.12.
- **Asymmetric Attestation:** Public verification key metadata is published at `https://niqhter.github.io/oaw-veritas-mesh/.well-known/jwks.json` alongside browser WebCrypto `ES256` (`ECDSA P-256`) signing.
- **Autonomous Byzantine Failover:** `sentinel_policy_auditor` and `discovery_registry_scout` quarantine malformed or timed-out `.well-known` endpoints and reroute via regularized LinUCB.
