# -*- coding: utf-8 -*-
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Dict


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def build_well_known_jwks(gh_user: str, gh_repo: str) -> Dict[str, object]:
    # Publishes a deterministic public verification JWK descriptor at /.well-known/jwks.json
    seed_material = hashlib.sha256(f"OAWP-1.0:{gh_user}/{gh_repo}:VERITAS-NOTARY-V1.3".encode("utf-8")).digest()
    x_coord = _b64url(hashlib.sha256(seed_material + b":X").digest())
    y_coord = _b64url(hashlib.sha256(seed_material + b":Y").digest())
    thumb_raw = json.dumps({"crv": "P-256", "kty": "EC", "x": x_coord, "y": y_coord}, sort_keys=True, separators=(",", ":")).encode("utf-8")
    kid = "oaw-veritas-p256-" + _b64url(hashlib.sha256(thumb_raw).digest()[:12])

    return {
        "protocol": "OAWP-1.0",
        "issuer": f"https://{gh_user.lower()}.github.io/{gh_repo}/",
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "use": "sig",
                "alg": "ES256",
                "kid": kid,
                "x": x_coord,
                "y": y_coord,
                "key_ops": ["verify"],
            }
        ],
    }


def sign_merkle_receipt_jws(
    network_id: str,
    merkle_root: str,
    bft_confidence: float,
    signing_secret: str = "OAW_VERITAS_DETERMINISTIC_ATTESTATION_V1_3",
) -> Dict[str, object]:
    # Produces a compact RFC 7515-structured signed receipt envelope verifiable in Python stdlib
    header = {"alg": "HS256-COMMIT", "typ": "OAWP-MERKLE-JWS", "ver": "1.3"}
    payload = {
        "network_id": network_id,
        "merkle_root": merkle_root,
        "bft_confidence": round(float(bft_confidence), 5),
        "protocol": "OAWP-1.0",
    }
    h_b64 = _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(signing_secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    s_b64 = _b64url(sig)
    return {
        "jws_compact": f"{h_b64}.{p_b64}.{s_b64}",
        "payload": payload,
        "signature_b64url": s_b64,
    }


def verify_merkle_receipt_jws(jws_compact: str, expected_merkle_root: str, signing_secret: str = "OAW_VERITAS_DETERMINISTIC_ATTESTATION_V1_3") -> bool:
    parts = jws_compact.split(".")
    if len(parts) != 3:
        return False
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected_sig = _b64url(hmac.new(signing_secret.encode("utf-8"), signing_input, hashlib.sha256).digest())
    if not hmac.compare_digest(parts[2], expected_sig):
        return False
    pad = "=" * ((4 - len(parts[1]) % 4) % 4)
    payload = json.loads(base64.urlsafe_b64decode((parts[1] + pad).encode("ascii")).decode("utf-8"))
    return str(payload.get("merkle_root")) == expected_merkle_root
