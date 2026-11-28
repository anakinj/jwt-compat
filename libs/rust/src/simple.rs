use std::collections::HashSet;

use jwt_simple::prelude::*;
use serde_json::{Map, Value};

use crate::{text, Keys};

type Custom = Map<String, Value>;

fn b64url(value: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value).map_err(text)
}

fn claims(payload: &Value) -> JWTClaims<Custom> {
    let mut custom = payload.as_object().cloned().unwrap_or_default();
    let issued_at = custom.remove("iat").and_then(|value| value.as_u64());
    let expires_at = custom.remove("exp").and_then(|value| value.as_u64());
    let subject = custom.remove("sub").and_then(|value| value.as_str().map(String::from));
    let mut claims = Claims::with_custom_claims(custom, Duration::from_secs(60));
    claims.issued_at = issued_at.map(Duration::from_secs);
    claims.expires_at = expires_at.map(Duration::from_secs);
    claims.invalid_before = None;
    claims.subject = subject;
    claims
}

fn jwk_field(keys: &Keys, alg: &str, signing: bool, field: &str) -> Result<Vec<u8>, String> {
    let jwk = if signing { "private_jwk" } else { "public_jwk" };
    b64url(keys.input["keys"][keys.family(alg)][jwk][field].as_str().unwrap_or(""))
}

fn pem(keys: &Keys, alg: &str, signing: bool) -> String {
    String::from_utf8(keys.pem(alg, signing)).unwrap_or_default()
}

pub fn sign(keys: &Keys, alg: &str, payload: &Value) -> Result<String, String> {
    let claims = claims(payload);
    match alg {
        "HS256" => HS256Key::from_bytes(&keys.secret()).authenticate(claims),
        "RS256" => RS256KeyPair::from_pem(&pem(keys, alg, true)).map_err(text)?.sign(claims),
        "PS256" => PS256KeyPair::from_pem(&pem(keys, alg, true)).map_err(text)?.sign(claims),
        "ES256" => ES256KeyPair::from_pem(&pem(keys, alg, true)).map_err(text)?.sign(claims),
        "ES384" => ES384KeyPair::from_pem(&pem(keys, alg, true)).map_err(text)?.sign(claims),
        "EdDSA" => Ed25519KeyPair::from_pem(&pem(keys, alg, true)).map_err(text)?.sign(claims),
        "ML-DSA-44" => MLDSA44KeyPair::from_bytes(&jwk_field(keys, alg, true, "priv")?).map_err(text)?.sign(claims),
        "ML-DSA-65" => MLDSA65KeyPair::from_bytes(&jwk_field(keys, alg, true, "priv")?).map_err(text)?.sign(claims),
        "ML-DSA-87" => MLDSA87KeyPair::from_bytes(&jwk_field(keys, alg, true, "priv")?).map_err(text)?.sign(claims),
        _ => return Err(format!("Unsupported algorithm {alg}")),
    }
    .map_err(text)
}

pub fn verify(keys: &Keys, alg: &str, token: &str) -> Result<(), String> {
    let options = Some(VerificationOptions::default());
    match alg {
        "HS256" => HS256Key::from_bytes(&keys.secret()).verify_token::<Custom>(token, options).map(|_| ()),
        "RS256" => RS256PublicKey::from_pem(&pem(keys, alg, false)).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "PS256" => PS256PublicKey::from_pem(&pem(keys, alg, false)).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "ES256" => ES256PublicKey::from_pem(&pem(keys, alg, false)).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "ES384" => ES384PublicKey::from_pem(&pem(keys, alg, false)).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "EdDSA" => Ed25519PublicKey::from_pem(&pem(keys, alg, false)).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "ML-DSA-44" => MLDSA44PublicKey::from_bytes(&jwk_field(keys, alg, false, "pub")?).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "ML-DSA-65" => MLDSA65PublicKey::from_bytes(&jwk_field(keys, alg, false, "pub")?).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        "ML-DSA-87" => MLDSA87PublicKey::from_bytes(&jwk_field(keys, alg, false, "pub")?).map_err(text)?.verify_token::<Custom>(token, options).map(|_| ()),
        _ => return Err(format!("Unsupported algorithm {alg}")),
    }
    .map_err(text)
}

pub fn load_key(jwk: &Value, alg: &str) -> Result<(), String> {
    let json = jwk.to_string();
    match alg {
        "RS256" => RS256PublicKey::from_jwk(&json).map(|_| ()),
        "RS384" => RS384PublicKey::from_jwk(&json).map(|_| ()),
        "RS512" => RS512PublicKey::from_jwk(&json).map(|_| ()),
        "PS256" => PS256PublicKey::from_jwk(&json).map(|_| ()),
        "PS384" => PS384PublicKey::from_jwk(&json).map(|_| ()),
        "PS512" => PS512PublicKey::from_jwk(&json).map(|_| ()),
        "ES256" => ES256PublicKey::from_jwk(&json).map(|_| ()),
        "ES384" => ES384PublicKey::from_jwk(&json).map(|_| ()),
        "ES256K" => ES256kPublicKey::from_jwk(&json).map(|_| ()),
        "EdDSA" | "Ed25519" => Ed25519PublicKey::from_jwk(&json).map(|_| ()),
        "ML-DSA-44" => MLDSA44PublicKey::from_jwk(&json).map(|_| ()),
        "ML-DSA-65" => MLDSA65PublicKey::from_jwk(&json).map(|_| ()),
        "ML-DSA-87" => MLDSA87PublicKey::from_jwk(&json).map(|_| ()),
        _ => return Err(format!("jwt-simple has no public key type for {alg}")),
    }
    .map_err(text)
}

pub fn github(github: &Value) -> Result<(), String> {
    let key = RS256PublicKey::from_jwk(&github["jwk"].to_string()).map_err(text)?;
    let options = VerificationOptions {
        allowed_issuers: Some(HashSet::from([github["issuer"].as_str().unwrap_or("").to_string()])),
        allowed_audiences: Some(HashSet::from([github["audience"].as_str().unwrap_or("").to_string()])),
        ..Default::default()
    };
    key.verify_token::<Custom>(github["token"].as_str().unwrap_or(""), Some(options)).map(|_| ()).map_err(text)
}
