#![no_main]

use hallow::async_enrich::parse_resp_frame;
use hallow::control::{base64url_decode, base64url_encode};
use hallow::enterprise::auth::{
    AuthConfig, AuthManager, JwtConfig, encode_rsa_pkcs1_der,
    extract_x509_client_identity, parse_jwks_json, sign_hs256_jwt,
};
use hallow::enterprise::saml::{
    SamlConfig, extract_x509_spki_from_pem, parse_form_urlencoded_field, verify_saml_response,
};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const TEST_HS256_SECRET: &str = "fuzz-test-hs256-signing-material-0001";

fn push_der_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
    out.push(tag);
    let len = value.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(value);
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Construct a synthetic self-contained DER X.509 certificate carrying a 2048-bit public RSA key
/// (public key material only, no private key) so SAML signature verification parsing is exercised.
fn synthetic_rsa_cert_pem() -> String {
    let mut modulus = vec![0u8; 256];
    modulus[0] = 0x80;
    modulus[255] = 0x01;
    let rsa_der = encode_rsa_pkcs1_der(&modulus, &[0x01, 0x00, 0x01]).expect("rsa der");

    // AlgorithmIdentifier: SEQUENCE { OID rsaEncryption (1.2.840.113549.1.1.1), NULL }
    let mut alg_inner = Vec::new();
    push_der_tlv(
        &mut alg_inner,
        0x06,
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
    );
    push_der_tlv(&mut alg_inner, 0x05, &[]);

    let mut spki_inner = Vec::new();
    push_der_tlv(&mut spki_inner, 0x30, &alg_inner);
    let mut bit_string = Vec::with_capacity(rsa_der.len() + 1);
    bit_string.push(0x00); // 0 unused bits
    bit_string.extend_from_slice(&rsa_der);
    push_der_tlv(&mut spki_inner, 0x03, &bit_string);

    // TBSCertificate: serialNumber INTEGER, signature, issuer, validity, subject, SPKI
    let mut tbs_inner = Vec::new();
    push_der_tlv(&mut tbs_inner, 0x02, &[0x01]);
    for _ in 0..4 {
        push_der_tlv(&mut tbs_inner, 0x30, &[]);
    }
    push_der_tlv(&mut tbs_inner, 0x30, &spki_inner);

    let mut cert_inner = Vec::new();
    push_der_tlv(&mut cert_inner, 0x30, &tbs_inner);
    push_der_tlv(&mut cert_inner, 0x30, &alg_inner);
    push_der_tlv(&mut cert_inner, 0x03, &[0x00, 0x01]);

    let mut cert_der = Vec::new();
    push_der_tlv(&mut cert_der, 0x30, &cert_inner);

    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        encode_base64_std(&cert_der)
    )
}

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

static SAML_CFG_NOSIG: LazyLock<SamlConfig> = LazyLock::new(|| SamlConfig {
    enabled: true,
    entity_id: "https://hallow.fuzz.local/sp".to_owned(),
    session_secret: TEST_HS256_SECRET.to_owned(),
    allow_idp_initiated: true,
    require_signature: false,
    ..SamlConfig::default()
});

static SAML_CFG_SIG: LazyLock<SamlConfig> = LazyLock::new(|| SamlConfig {
    enabled: true,
    entity_id: "https://hallow.fuzz.local/sp".to_owned(),
    idp_cert_pem: synthetic_rsa_cert_pem(),
    session_secret: TEST_HS256_SECRET.to_owned(),
    allow_idp_initiated: true,
    require_signature: true,
    ..SamlConfig::default()
});

fuzz_target!(|data: &[u8]| {
    let Some((&sel, payload)) = data.split_first() else {
        return;
    };

    match sel % 7 {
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
        3 => {
            // SAML 2.0 XML <Response> / <Assertion> / <Conditions> / timestamp parser (unsigned).
            let b64 = encode_base64_std(payload);
            let _ = std::hint::black_box(verify_saml_response(&SAML_CFG_NOSIG, &b64, 1_700_000_000));
            if let Ok(raw_b64) = std::str::from_utf8(payload) {
                let _ = std::hint::black_box(verify_saml_response(
                    &SAML_CFG_NOSIG,
                    raw_b64,
                    1_700_000_000,
                ));
            }
        }
        4 => {
            // SAML 2.0 XML signature verification path + form-urlencoded ACS extractor.
            let b64 = encode_base64_std(payload);
            let _ = std::hint::black_box(verify_saml_response(&SAML_CFG_SIG, &b64, 1_700_000_000));
            let _ = std::hint::black_box(parse_form_urlencoded_field(payload, "SAMLResponse"));
        }
        5 => {
            // X.509 PEM/DER RSA SPKI extractor (both raw PEM input and PEM-wrapped DER bytes).
            if let Ok(s) = std::str::from_utf8(payload) {
                let _ = std::hint::black_box(extract_x509_spki_from_pem(s));
            }
            let pem = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                encode_base64_std(payload)
            );
            let _ = std::hint::black_box(extract_x509_spki_from_pem(&pem));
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
