#![no_main]

use hallow::async_enrich::parse_resp_frame;
use hallow::control::{base64url_decode, base64url_encode};
use hallow::enterprise::auth::{
    AuthConfig, AuthManager, JwtConfig, encode_rsa_pkcs1_der,
    extract_x509_client_identity, parse_jwks_json, sign_hs256_jwt,
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const TEST_HS256_SECRET: &str = "fuzz-test-hs256-signing-material-0001";

static AUTH_MANAGER: LazyLock<AuthManager> = LazyLock::new(|| {
    let mut modulus = vec![0u8; 256];
    modulus[0] = 0x80;
    modulus[255] = 0x01;
    let mut cfg = AuthConfig::default();
    cfg.jwt = JwtConfig {
        enabled: true,
        hs256_secret: TEST_HS256_SECRET.to_owned(),
        rs256_jwks: vec![hallow::enterprise::auth::RsaJwk {
            kid: "fuzz-k1".to_owned(),
            n: base64url_encode(&modulus),
            e: base64url_encode(&[0x01, 0x00, 0x01]),
        }],
        issuer: "https://idp.fuzz.local".to_owned(),
        audience: "hallow-control".to_owned(),
        ..JwtConfig::default()
    };
    AuthManager::from_config(&cfg).expect("fuzz auth manager builds")
});

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    match sel % 4 {
        0 => {
            // Raw JWT token parsing + signed claims parsing (exercises header + claims validator).
            if let Ok(s) = std::str::from_utf8(payload) {
                let _ = std::hint::black_box(AUTH_MANAGER.verify_jwt_token(s));
                let signed = sign_hs256_jwt(s, TEST_HS256_SECRET.as_bytes());
                let _ = std::hint::black_box(AUTH_MANAGER.verify_jwt_token(&signed));
                if let Some(decoded) = base64url_decode(s) {
                    let _ = std::hint::black_box(base64url_encode(&decoded));
                }
            }
        }
        1 => {
            // JWKS JSON parser + RS256 PKCS#1 DER key encoder.
            if let Ok(jwks) = parse_jwks_json(payload) {
                for jwk in jwks.iter().take(8) {
                    if let (Some(n), Some(e)) = (base64url_decode(&jwk.n), base64url_decode(&jwk.e))
                    {
                        let _ = std::hint::black_box(encode_rsa_pkcs1_der(&n, &e));
                    }
                }
            }
            let mid = payload.len() / 2;
            let _ = std::hint::black_box(encode_rsa_pkcs1_der(&payload[..mid], &payload[mid..]));
        }
        2 => {
            // X.509 v3 client-certificate DER extractor (mTLS Subject CN/OU & SAN URI/DNS).
            let _ = std::hint::black_box(extract_x509_client_identity(payload));
        }
        _ => {
            // Redis RESP2 / RESP3 wire frame decoder.
            let mut off = 0usize;
            let mut frames = 0usize;
            while off < payload.len() && frames < 32 {
                match parse_resp_frame(&payload[off..]) {
                    Ok(Some((val, consumed))) if consumed > 0 => {
                        std::hint::black_box(val);
                        off += consumed;
                        frames += 1;
                    }
                    Ok(_) | Err(_) => break,
                }
            }
        }
    }
});
